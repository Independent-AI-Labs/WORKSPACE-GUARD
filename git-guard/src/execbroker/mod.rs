//! Git exec-path broker (SPEC-GIT-WSGIT section 7.2, REQ-GGUARD-220/221/223).
//!
//! Real Git runs as the confined `wsgit` identity with an empty capability
//! bounding set. The kernel refuses execve of any capability-dumb binary
//! (capabilities(7), "Safety checking for capability-dumb binaries"), so Git
//! can never exec the guarded `/usr/bin/git` from that domain. The exec path
//! therefore holds a capless client, and every `git-*` helper symlink resolves
//! to it.
//!
//! The client forwards argv, Git's own environment and its ACTUAL stdin, stdout
//! and stderr over an inherited `AF_UNIX` socket, passing the three descriptors
//! with `SCM_RIGHTS`. Descriptor passing is mandatory: Git wires `send-pack`'s
//! pack output straight to the transport descriptor (`po.out = fd`) and reads
//! `index-pack`'s stdout while it runs (`cmd.in = demux.out`), so a
//! capture-and-return channel cannot carry a pack.
//!
//! This parent forks a policy child that installs the received descriptors as
//! 0, 1 and 2 and runs the SAME engine as a typed invocation, including
//! multi-call normalisation, then execs real Git. Confinement is unchanged: the
//! engine still drops to `wsgit` inside a policy-protected repo and still runs
//! as the calling uid outside one. The channel adds a transport, not a privilege.
//!
//! Every brokered execution is recorded before real Git runs (7.3). There is no
//! alternate path: with no channel the client exits nonzero and Git aborts.

use std::ffi::{CString, OsString};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use nix::fcntl::{fcntl, FcntlArg, FdFlag};
use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
use nix::sys::socket::{setsockopt, socketpair, sockopt, AddressFamily, SockFlag, SockType};
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::{chdir, dup2, write, Pid};

mod request;
pub mod worktree_add;

use request::{recv_request, Request};

/// The Git exec path. Every `git-*` helper here is a symlink to `git`, which the
/// installer fills with the capless client rather than the guarded binary.
pub const GIT_CORE_PATH: &str = "/usr/lib/git-core";
/// PATH for the confined Git child. Git resolves some helpers by PATH instead
/// of GIT_EXEC_PATH: the local transport spawns `git-upload-pack` that way, and
/// `/usr/bin/git-upload-pack` is a dpkg symlink to the capability-bearing guard.
/// A confined identity has an empty bounding set, so execve of that guard fails
/// with EPERM under the capability-dumb safety check (capabilities(7)). The
/// capless exec path therefore precedes `/usr/bin`. Hook execution is unaffected:
/// the broker runs hooks in the caller domain under its own HOOK_PATH.
pub const CONFINED_PATH: &str = "/usr/lib/workspace-guard/hookbin:/usr/lib/git-core:/usr/bin:/bin";
/// Guard-owned descriptor number naming the inherited socket.
pub const EXEC_FD_ENV: &str = "WORKSPACE_GUARD_EXEC_FD";
const MAGIC: &str = "WSGE1";
const MAX_ARGS: usize = 256;
const MAX_ENV: usize = 64;
const MAX_TEXT: usize = 4096;
const MAX_REQUESTS: usize = 4096;
const RECV_BUF: usize = 64 * 1024;
const REFUSED: u8 = 126;
const BROKER_FAIL: u8 = 125;

/// Git variables the parent re-injects into a brokered exec. The client
/// forwards the same names; the parent filters again because the client is
/// untrusted. Repo-selecting names are absent: `GIT_DIR` is injected from the
/// parent's OWN resolved git dir, so a forged value cannot aim the brokered Git
/// at a repository the engine never checked.
const FORWARDED_VARS: [&str; 14] = [
    "GIT_PREFIX",
    "GIT_OBJECT_FORMAT",
    "GIT_DEFAULT_HASH",
    "GIT_QUARANTINE_PATH",
    "GIT_SHALLOW_FILE",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_AUTHOR_DATE",
    "GIT_COMMITTER_NAME",
    "GIT_COMMITTER_EMAIL",
    "GIT_COMMITTER_DATE",
    "GIT_REFLOG_ACTION",
    "GIT_REF_FORMAT",
    "GIT_PROTOCOL",
];

/// One inherited `AF_UNIX` socket. The parent holds the server end; Git and
/// every descendant client hold the other. Both are close-on-exec in the
/// parent, so neither leaks into a hook shell; the child branch clears the flag
/// on the client end immediately before execve into real Git.
pub struct ExecChannel {
    server: OwnedFd,
    client: OwnedFd,
    client_fd_num: i32,
    served: usize,
    /// Policy children still running, each with the reply socket of the client
    /// that asked for it. Git's helpers overlap (`remote-https` lives for the
    /// whole transfer while `index-pack` runs), so the parent must not block on
    /// one child while another client waits.
    pending: Vec<(Pid, OwnedFd)>,
    /// The sealed real Git this guard forked, and the subcommand the engine
    /// validated for it (REQ-GGUARD-239). Unset authorizes nothing.
    launched: Option<(i32, String)>,
}

impl ExecChannel {
    pub fn new() -> Result<Self, String> {
        // SeqPacket, not Stream: Git runs helpers concurrently (`clone` keeps
        // `remote-https` alive while `index-pack` runs). On a stream socket two
        // requests interleave and one `recvmsg` swallows both. SeqPacket keeps
        // every request a discrete message.
        let (server, client) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::empty(),
        )
        .map_err(|e| format!("exec channel socketpair: {e}"))?;
        for fd in [&server, &client] {
            fcntl(fd.as_raw_fd(), FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))
                .map_err(|e| format!("exec channel cloexec: {e}"))?;
        }
        // REQ-GGUARD-239: have the kernel name the sender of every request.
        // Set before the client end is inherited, so no request precedes it.
        setsockopt(&server, sockopt::PassCred, &true)
            .map_err(|e| format!("exec channel passcred: {e}"))?;
        let client_fd_num = client.as_raw_fd();
        // The client uses this descriptor directly. A socket inode has no
        // filesystem path, so reopening it through /proc/self/fd returns ENXIO
        // at every mode; widening the inode would grant nothing and fix nothing.
        // Inheritance is the only access path, and it needs no inode permission.
        Ok(Self {
            server,
            client,
            client_fd_num,
            served: 0,
            pending: Vec::new(),
            launched: None,
        })
    }

    /// Record the sealed real Git this guard just forked and the subcommand
    /// the engine validated for it. The caller binds only a Git that runs in a
    /// domain the requester cannot control (confined `wsgit`, or operator
    /// root): a Git running as the caller's own uid proves nothing about its
    /// children.
    pub fn bind_launched(&mut self, git_pid: i32, op: Option<&str>) {
        self.launched = op.map(|o| (git_pid, o.to_owned()));
    }

    /// The validated subcommand of the launched Git, only when `sender` is its
    /// DIRECT child. `PPid` comes from the world-readable `/proc/<pid>/status`
    /// of the kernel-named sender; an unreadable or reparented sender gets
    /// nothing.
    fn sender_parent_op(&self, sender: i32) -> Option<&str> {
        let (git_pid, op) = self.launched.as_ref()?;
        (crate::child::read_ppid_of(Some(sender)) == Some(*git_pid)).then_some(op.as_str())
    }

    /// Guard-owned environment entry naming the inherited descriptor.
    pub fn env_entries(&self) -> Vec<CString> {
        vec![
            CString::new(format!("{EXEC_FD_ENV}={}", self.client_fd_num))
                .expect("static env name has no NUL"),
        ]
    }

    pub fn server_fd(&self) -> BorrowedFd<'_> {
        self.server.as_fd()
    }

    /// Called in the fork child just before execve: let the client end survive
    /// into real Git so its own subcommands reach this parent.
    pub fn pass_to_child(&self) -> Result<(), String> {
        fcntl(self.client.as_raw_fd(), FcntlArg::F_SETFD(FdFlag::empty()))
            .map_err(|e| format!("exec channel inherit: {e}"))?;
        Ok(())
    }

    /// Serve one pending exec request, if any. Returns false when the channel
    /// must be abandoned. Called from the hook service loop's idle branch, so
    /// both channels are driven without a second thread: the guard stays
    /// single-threaded, which is what makes the policy-child fork safe.
    ///
    /// The policy child is NOT waited for here. Blocking would stall every
    /// other client on the channel for the lifetime of one helper.
    pub fn serve_ready(&mut self, git_dir: Option<&Path>) -> bool {
        let mut fds = [PollFd::new(self.server.as_fd(), PollFlags::POLLIN)];
        let zero = PollTimeout::try_from(0).expect("static poll timeout");
        match poll(&mut fds, zero) {
            Ok(0) => return true,
            Ok(_) => {}
            Err(_) => return false,
        }
        if self.served >= MAX_REQUESTS {
            let _ = refuse(&self.server, "too many exec requests");
            return false;
        }
        let (req, fds, reply) = match recv_request(&self.server) {
            Ok(v) => v,
            Err(e) => {
                let _ = refuse(&self.server, &e);
                return false;
            }
        };
        self.served += 1;
        let parent_op = self.sender_parent_op(req.client);
        match spawn_policy_child(&req, fds, git_dir, parent_op) {
            Some(pid) => {
                self.pending.push((pid, reply));
                true
            }
            None => respond(&reply, BROKER_FAIL, b"").is_ok(),
        }
    }

    /// Answer every policy child that has exited, without blocking. Called each
    /// turn of the service loop so overlapping helpers are serviced together.
    pub fn reap_pending(&mut self) {
        let mut i = 0;
        while i < self.pending.len() {
            let pid = self.pending[i].0;
            match waitpid(Some(pid), Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::StillAlive) => i += 1,
                Ok(status) => {
                    let (_, reply) = self.pending.swap_remove(i);
                    let _ = respond(&reply, exit_code(status), b"");
                }
                Err(_) => {
                    let (_, reply) = self.pending.swap_remove(i);
                    let _ = respond(&reply, BROKER_FAIL, b"");
                }
            }
        }
    }

    /// Blocking drain used once the Git child has been reaped. No client may be
    /// left waiting for a reply that will never be written.
    pub fn drain_pending(&mut self) {
        while let Some((pid, reply)) = self.pending.pop() {
            let code = match waitpid(Some(pid), None) {
                Ok(status) => exit_code(status),
                Err(_) => BROKER_FAIL,
            };
            let _ = respond(&reply, code, b"");
        }
    }
}

fn exit_code(status: WaitStatus) -> u8 {
    match status {
        WaitStatus::Exited(_, code) => u8::try_from(code).unwrap_or(BROKER_FAIL),
        WaitStatus::Signaled(_, sig, _) => 128u8.saturating_add(sig as u8),
        _ => BROKER_FAIL,
    }
}

/// Guard-owned environment for a brokered exec: the filtered forwarded pairs
/// plus `GIT_DIR` from the parent's own resolution, never from the request.
pub fn env_entries(pairs: &[(String, String)], git_dir: Option<&Path>) -> Vec<CString> {
    let mut out = Vec::new();
    for (k, v) in pairs {
        if !FORWARDED_VARS.contains(&k.as_str()) {
            continue;
        }
        if let Ok(entry) = CString::new(format!("{k}={v}")) {
            out.push(entry);
        }
    }
    if let Some(gd) = git_dir {
        if let Ok(entry) = CString::new(format!("GIT_DIR={}", gd.display())) {
            out.push(entry);
        }
    }
    out
}

/// Create the exec channel and extend the real-Git environment with it, plus
/// the guard-owned brokered pairs. Called for EVERY caller: the exec path holds
/// the capless client, so root's own Git subcommands need the channel too.
pub fn prepare(
    envp: &mut Vec<CString>,
    brokered: Option<&crate::exec_env::BrokeredExec<'_>>,
    git_dir: Option<&Path>,
) -> Result<ExecChannel, crate::GuardError> {
    if let Some(b) = brokered {
        envp.extend(env_entries(b.env, git_dir));
        // The broker that forked this guard named its repository through
        // GIT_DIR. That value is now resolved and copied into `envp`. Left in
        // place it would beat `-C <dir>` and the cwd when this guard resolves
        // its OWN requests: under `pull`, the fetch guard aimed the source-side
        // upload-pack at the clone, and pack-objects died with "bad object".
        std::env::remove_var("GIT_DIR");
    }
    let ch = ExecChannel::new().map_err(crate::GuardError::GuardUnavailable)?;
    envp.extend(ch.env_entries());
    Ok(ch)
}

/// REQ-GGUARD-221: record the approval before real Git runs. Fail closed, so an
/// unrecorded brokered approval can never execute.
pub fn audit_allow(
    sub: Option<&str>,
    argv: &[std::ffi::OsString],
    client: i32,
) -> Result<(), crate::GuardError> {
    let fields = crate::log::audit_argv_fields(sub.unwrap_or(""), argv);
    crate::log::audit_exec(&fields, true, client)
        .map_err(|e| crate::GuardError::GuardUnavailable(format!("exec allow audit: {e}")))
}

fn write_all(fd: &OwnedFd, mut buf: &[u8]) -> Result<(), String> {
    while !buf.is_empty() {
        let n = write(fd.as_fd(), buf).map_err(|e| format!("exec response write: {e}"))?;
        if n == 0 {
            return Err("exec response write made no progress".into());
        }
        buf = &buf[n..];
    }
    Ok(())
}

fn respond(fd: &OwnedFd, code: u8, err: &[u8]) -> Result<(), String> {
    let head = format!("{MAGIC}\nEXIT {code}\nERRLEN {}\n", err.len());
    write_all(fd, head.as_bytes())?;
    write_all(fd, err)
}

fn refuse(fd: &OwnedFd, reason: &str) -> Result<(), String> {
    record_deny(reason);
    respond(fd, REFUSED, format!("exec broker: {reason}\n").as_bytes())
}

/// A brokered refusal is evidence too (REQ-GGUARD-221). The operation is
/// already refused, so a sink failure cannot un-refuse it; it is surfaced.
fn record_deny(reason: &str) {
    let fields = format!(
        "argc=0|subcommand=|reason={}",
        crate::log::pct_encode(reason.as_bytes())
    );
    if let Err(e) = crate::log::audit_exec(&fields, false, 0) {
        eprintln!("FATAL: exec deny audit: {e}");
    }
}

/// Which repository a brokered request targets. Separated from the rev-parse
/// resolution so the decision is testable without the sealed real Git.
#[derive(Debug, PartialEq)]
enum GitDirSource {
    /// A location operand names the repo (transport helper directory, `-C`).
    Location(Vec<OsString>),
    /// The clone-destination helper keeps the parent's validated dir.
    Parent,
    /// Resolve from the request cwd.
    Cwd,
}

fn request_git_dir_source(argv: &[OsString]) -> GitDirSource {
    let normalized = crate::normalize_multicall(argv);
    if normalized.len() <= 1 {
        return GitDirSource::Cwd;
    }
    let bytes: Vec<&[u8]> = normalized.iter().map(|a| a.as_bytes()).collect();
    let Ok(state) = crate::args::parse_args(&bytes) else {
        return GitDirSource::Cwd;
    };
    let location = crate::args::repo_location_args(&state);
    if !location.is_empty() {
        return GitDirSource::Location(location.to_vec());
    }
    if matches!(
        state.subcommand.as_deref(),
        Some("index-pack") | Some("fetch-pack")
    ) {
        return GitDirSource::Parent;
    }
    GitDirSource::Cwd
}

/// Resolve the git dir for ONE brokered request, after the child has chdir'd to
/// the request cwd. A location operand (the transport helper's directory, or a
/// leading `-C`/`--git-dir`) names the repo directly. The clone-destination
/// helpers `index-pack` and `fetch-pack` keep the parent's validated dir because
/// their fresh repo cannot be resolved from the caller's cwd. Everything else
/// resolves from the request cwd, which upload-pack sets to the source before
/// forking pack-objects. The child engine validates the result.
fn request_git_dir(argv: &[OsString], parent: Option<&Path>) -> Option<PathBuf> {
    match request_git_dir_source(argv) {
        GitDirSource::Location(loc) => crate::gitdir::resolve_git_dir(&loc),
        GitDirSource::Parent => parent.map(Path::to_path_buf),
        GitDirSource::Cwd => {
            crate::gitdir::resolve_git_dir(&[]).or_else(|| parent.map(Path::to_path_buf))
        }
    }
}

/// Fork the policy child and return its pid without waiting. The guard is
/// single-threaded, so the fork sees a consistent address space with no lock
/// held and the child may run the full engine before execve. It installs the
/// received descriptors as 0, 1 and 2, so real Git writes its pack straight to
/// the transport Git opened. The parent reaps it later (`reap_pending`).
fn spawn_policy_child(
    req: &Request,
    fds: [OwnedFd; 3],
    git_dir: Option<&Path>,
    parent_op: Option<&str>,
) -> Option<Pid> {
    match crate::linux_ffi::fork() {
        Err(_) => None,
        Ok(Some(pid)) => {
            drop(fds);
            Some(Pid::from_raw(pid))
        }
        Ok(None) => {
            for (target, fd) in fds.iter().enumerate() {
                let raw = fd.as_raw_fd();
                if raw != target as i32 && dup2(raw, target as i32).is_err() {
                    crate::linux_ffi::exit_now(BROKER_FAIL as i32);
                }
            }
            for fd in &fds {
                if fd.as_raw_fd() > 2 {
                    let _ = nix::unistd::close(fd.as_raw_fd());
                }
            }
            if chdir(req.cwd.as_str()).is_err() {
                crate::linux_ffi::exit_now(BROKER_FAIL as i32);
            }
            // A file:// clone serves TWO repositories on one channel: the
            // source (upload-pack, pack-objects) and the destination being
            // created (index-pack). Handing every child the parent's git dir
            // aimed the source-side helpers at the destination store, so
            // pack-objects reported "bad object" for the source's commit.
            // Resolve each request from its own location operand or cwd. The
            // clone-destination helpers cannot resolve their own fresh repo
            // (Git runs index-pack from the caller's cwd and names the new repo
            // through GIT_DIR, which is dropped from the forwarded set), so they
            // keep the parent's validated dir. The child engine still
            // scope-checks and locks whatever repo results, so a caller cannot
            // aim the brokered Git at an unchecked repository. Set only in this
            // forked child, which is single-threaded and about to exec.
            //
            // REQ-GGUARD-241: a `worktree add` child names its worktree only
            // through GIT_DIR. Enter the validated new worktree, so the child
            // can never touch the checkout Git was called from.
            let new_wt = git_dir
                .filter(|_| parent_op == Some("worktree"))
                .and_then(|gd| crate::worktree_add::resolve_target(&req.argv, &req.env, gd));
            let (request_gd, parent) = if let Some(wt) = new_wt {
                if chdir(&wt.root).is_err() {
                    crate::linux_ffi::exit_now(BROKER_FAIL as i32);
                }
                let parent = crate::lineage::SealedParent::new_worktree();
                (Some(wt.git_dir), Some(parent))
            } else {
                // REQ-GGUARD-239: the parent's authorization is bound to the
                // repository its command was validated for. A request aimed at
                // any other repository carries no parent.
                let request_gd = request_git_dir(&req.argv, git_dir);
                let parent = parent_op.and_then(|op| {
                    crate::lineage::SealedParent::attest(op, request_gd.as_deref(), git_dir)
                });
                (request_gd, parent)
            };
            if let Some(gd) = request_gd {
                std::env::set_var("GIT_DIR", gd);
            }
            let brokered = crate::exec_env::BrokeredExec {
                env: &req.env,
                client: req.client,
                parent,
            };
            let result = crate::run(&req.argv, Some(&brokered));
            if let Err(crate::GuardError::Blocked { .. }) = &result {
                let fields = crate::log::audit_argv_fields("", &req.argv);
                if let Err(e) = crate::log::audit_exec(&fields, false, req.client) {
                    eprintln!("FATAL: exec deny audit: {e}");
                }
            }
            crate::exit_class::terminate(result, &req.argv)
        }
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[cfg(test)]
#[path = "sender_tests.rs"]
mod sender_tests;

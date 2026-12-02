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

use std::ffi::CString;
use std::io::IoSliceMut;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::path::Path;

use nix::fcntl::{fcntl, FcntlArg, FdFlag};
use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
use nix::sys::socket::{
    getsockopt, recvmsg, socketpair, sockopt, AddressFamily, ControlMessageOwned, MsgFlags,
    SockFlag, SockType,
};
use nix::sys::stat::{fchmod, Mode};
use nix::sys::wait::{waitpid, WaitStatus};
use nix::unistd::{chdir, dup2, read, write, Pid};

use crate::linux_ffi::adopt_fd;

/// The Git exec path. Every `git-*` helper here is a symlink to `git`, which the
/// installer fills with the capless client rather than the guarded binary.
pub const GIT_CORE_PATH: &str = "/usr/lib/git-core";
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
}

impl ExecChannel {
    pub fn new() -> Result<Self, String> {
        let (server, client) = socketpair(
            AddressFamily::Unix,
            SockType::Stream,
            None,
            SockFlag::empty(),
        )
        .map_err(|e| format!("exec channel socketpair: {e}"))?;
        for fd in [&server, &client] {
            fcntl(fd.as_raw_fd(), FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))
                .map_err(|e| format!("exec channel cloexec: {e}"))?;
        }
        let client_fd_num = client.as_raw_fd();
        // The confined Git child is a different uid and non-dumpable after
        // setresuid, so reopening its inherited descriptor through
        // /proc/self/fd fails the inode permission check with EACCES. Widen the
        // child-facing end. The socket is anonymous: it has no filesystem path,
        // and reaching another process's descriptor still requires ptrace
        // access to that process, so this grants nothing beyond inheritance.
        fchmod(client_fd_num, Mode::from_bits_truncate(0o666))
            .map_err(|e| format!("exec channel mode: {e}"))?;
        Ok(Self {
            server,
            client,
            client_fd_num,
            served: 0,
        })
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
    pub fn serve_ready(&mut self) -> bool {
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
        let (req, fds) = match recv_request(&self.server) {
            Ok(v) => v,
            Err(e) => {
                let _ = refuse(&self.server, &e);
                return false;
            }
        };
        self.served += 1;
        let code = run_policy_child(&req, fds);
        respond(&self.server, code, b"").is_ok()
    }
}

#[derive(Debug)]
struct Request {
    cwd: String,
    argv: Vec<std::ffi::OsString>,
    env: Vec<(String, String)>,
    client: i32,
}

fn unpct(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated percent escape".into());
            }
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            match (hi, lo) {
                (Some(h), Some(l)) => out.push((h * 16 + l) as u8),
                _ => return Err("bad percent escape".into()),
            }
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "non-UTF-8 field".to_string())
}

fn field(line: &str, prefix: &str) -> Result<String, String> {
    line.strip_prefix(prefix)
        .map(str::to_owned)
        .ok_or_else(|| format!("expected {prefix:?}, got {line:?}"))
}

fn count(line: &str, prefix: &str, cap: usize) -> Result<usize, String> {
    let n: usize = field(line, prefix)?
        .parse()
        .map_err(|_| format!("{prefix} is not a number"))?;
    if n > cap {
        return Err(format!("{prefix} exceeds {cap}"));
    }
    Ok(n)
}

/// Line reader over the socket, seeded with the bytes that arrived alongside
/// the control message.
struct SockReader<'a> {
    fd: &'a OwnedFd,
    buf: Vec<u8>,
    pos: usize,
}

impl<'a> SockReader<'a> {
    fn line(&mut self) -> Result<String, String> {
        loop {
            if let Some(idx) = self.buf[self.pos..].iter().position(|&b| b == b'\n') {
                let end = self.pos + idx;
                let text = std::str::from_utf8(&self.buf[self.pos..end])
                    .map_err(|_| "non-UTF-8 header".to_string())?
                    .to_string();
                self.pos = end + 1;
                if text.len() > MAX_TEXT {
                    return Err("header line overlong".into());
                }
                return Ok(text);
            }
            if self.buf.len() > MAX_TEXT * (MAX_ARGS + MAX_ENV + 8) {
                return Err("request header block overlong".into());
            }
            let mut chunk = [0u8; 8192];
            let n =
                read(self.fd.as_raw_fd(), &mut chunk).map_err(|e| format!("request read: {e}"))?;
            if n == 0 {
                return Err("channel closed mid-header".into());
            }
            if self.pos == self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }
}

/// Receive the header together with the three descriptors. `SCM_RIGHTS` rides
/// on the first byte of the message, so one `recvmsg` carries both.
fn recv_request(server: &OwnedFd) -> Result<(Request, [OwnedFd; 3]), String> {
    let mut buf = vec![0u8; RECV_BUF];
    let mut cmsg = nix::cmsg_space!([std::os::fd::RawFd; 3]);
    let mut rights: Vec<i32> = Vec::new();
    let nbytes = {
        let mut iov = [IoSliceMut::new(&mut buf)];
        let msg = recvmsg::<()>(
            server.as_raw_fd(),
            &mut iov,
            Some(&mut cmsg),
            MsgFlags::empty(),
        )
        .map_err(|e| format!("exec request recv: {e}"))?;
        if msg.bytes == 0 {
            return Err("exec channel closed".into());
        }
        for c in msg.cmsgs().map_err(|e| format!("exec cmsg: {e}"))? {
            match c {
                ControlMessageOwned::ScmRights(fds) => rights.extend_from_slice(&fds),
                _ => return Err("unexpected control message on the exec channel".into()),
            }
        }
        msg.bytes
    };
    if rights.len() != 3 {
        let got = rights.len();
        for fd in &rights {
            let _ = nix::unistd::close(*fd);
        }
        return Err(format!("expected 3 descriptors, got {got}"));
    }
    let fds = [
        adopt_fd(rights[0]),
        adopt_fd(rights[1]),
        adopt_fd(rights[2]),
    ];
    let peer = getsockopt(&server, sockopt::PeerCredentials)
        .map_err(|e| format!("exec peer credentials: {e}"))?;
    buf.truncate(nbytes);
    let mut reader = SockReader {
        fd: server,
        buf,
        pos: 0,
    };
    if reader.line()? != MAGIC {
        return Err("request version mismatch".into());
    }
    let cwd = unpct(&field(&reader.line()?, "CWD ")?)?;
    let argc = count(&reader.line()?, "ARGC ", MAX_ARGS)?;
    if argc == 0 {
        return Err("empty argv".into());
    }
    let mut argv = Vec::with_capacity(argc);
    for _ in 0..argc {
        argv.push(std::ffi::OsString::from_vec(
            unpct(&field(&reader.line()?, "ARG ")?)?.into_bytes(),
        ));
    }
    let envc = count(&reader.line()?, "ENVC ", MAX_ENV)?;
    let mut env = Vec::with_capacity(envc);
    for _ in 0..envc {
        let body = field(&reader.line()?, "ENV ")?;
        let (k, v) = body.split_once('=').ok_or("ENV missing separator")?;
        env.push((unpct(k)?, unpct(v)?));
    }
    if field(&reader.line()?, "FDS ")? != "3" {
        return Err("FDS must be 3".into());
    }
    Ok((
        Request {
            cwd,
            argv,
            env,
            client: peer.pid(),
        },
        fds,
    ))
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

/// Fork the policy child. The guard is single-threaded, so the fork sees a
/// consistent address space with no lock held and the child may run the full
/// engine before execve. It installs the received descriptors as 0, 1 and 2, so
/// real Git writes its pack straight to the transport Git opened.
fn run_policy_child(req: &Request, fds: [OwnedFd; 3]) -> u8 {
    match crate::linux_ffi::fork() {
        Err(_) => BROKER_FAIL,
        Ok(Some(pid)) => {
            drop(fds);
            match waitpid(Pid::from_raw(pid), None) {
                Ok(WaitStatus::Exited(_, code)) => u8::try_from(code).unwrap_or(BROKER_FAIL),
                Ok(WaitStatus::Signaled(_, sig, _)) => 128u8.saturating_add(sig as u8),
                _ => BROKER_FAIL,
            }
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
            let brokered = crate::exec_env::BrokeredExec {
                env: &req.env,
                client: req.client,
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

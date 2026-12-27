//! Real-Git execution: argv conversion, the transport channels, the fork and
//! execve, and the post-exec relock. Responsibility is split three ways:
//! `privilege` owns the capability transition and resource limits, `contract`
//! owns target-repo resolution and the WORKSPACE-CI check, and this module owns
//! the exec itself. Callers keep one import site through the re-exports below.

mod contract;
#[cfg(feature = "capability-mode")]
mod mountns;
mod privilege;

pub use contract::check_workspace_ci_contract;
#[cfg(test)]
pub use contract::resolve_toplevel;
pub(crate) use privilege::clear_child_inheritable;
#[cfg(feature = "capability-mode")]
pub(crate) use privilege::post_exec_reconcile;
pub use privilege::{raise_ambient_caps, set_resource_limits};

use std::ffi::{CStr, CString, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use nix::fcntl::OFlag;
use nix::sys::wait::{waitpid, WaitStatus};
use nix::unistd::Pid;

use crate::child_env::collect_sudo_gated_env_warnings;
pub(crate) use crate::child_env::is_nested_session;
use crate::child_status::{
    read_child_status, ChildStatus, CHILD_SETUP_CAP_FAIL, CHILD_SETUP_EXEC_FAIL, CHILD_SETUP_EXIT,
};
use crate::{args::ArgState, GuardError, GIT_ORIGINAL};

#[cfg(test)]
use crate::child_env::should_drop_child_env;
#[cfg(test)]
use crate::{ALLOWED_VARS, CONTRACT_SCRIPT};

// Re-exported so callers keep one import site for the real-Git
// verification contract (REQ-GGUARD-006); the inode probe is test-only.
#[cfg(test)]
pub(crate) use crate::git_binary::is_guard_binary;
pub(crate) use crate::git_binary::verify_git_original;

/// Convert caller arguments into NUL-terminated C strings, preserving every
/// byte (including non-UTF-8) and the argument order.
///
/// An embedded NUL cannot cross `execve` at all, so it is a typed caller
/// error (exit 2) rather than a substituted or truncated argument. This is
/// the single owner of the argv-conversion invariant (REQ-GGUARD-014).
pub(crate) fn argv_to_cstrings(argv_os: &[OsString]) -> Result<Vec<CString>, GuardError> {
    argv_os
        .iter()
        .enumerate()
        .map(|(i, arg)| {
            CString::new(arg.as_bytes()).map_err(|_| {
                GuardError::InvalidInvocation(format!(
                    "argv[{i}] contains an embedded NUL byte; refusing to invoke real git"
                ))
            })
        })
        .collect()
}

pub fn execve_real_git(
    argv_os: &[OsString],
    state: Option<&ArgState>,
    git_dir: Option<&Path>,
    brokered: crate::Brokered<'_>,
) -> Result<(), GuardError> {
    #[cfg(not(feature = "capability-mode"))]
    let _ = git_dir;
    #[cfg(not(feature = "capability-mode"))]
    let _ = state;
    #[cfg(not(feature = "capability-mode"))]
    let _ = brokered;
    // Dangerous `-c` config decisions happen in the engine (step 3,
    // sanitize::decide) before this point; argv arriving here is either
    // clean or the invocation was blocked (SPEC-GIT-GUARD section 4).
    // euid==0, not AT_SECURE: the kernel also sets AT_SECURE for
    // file-capability binaries run by non-root, so is_sudo() is true for
    // every agent git invocation. Gating the drop on AT_SECURE would keep
    // GIT_AUTHOR_*/GIT_COMMITTER_* and forge authorship (REQ-GGUARD-073).
    let privileged = crate::is_config_privileged();
    let nested = is_nested_session();

    verify_git_original()?;

    // REQ-GGUARD-021a: record every allowed root-privileged sudo-gated
    // operation before real git runs. Fail closed: a privileged destructive
    // operation must not proceed without its evidence.
    if let Some(sub) = state.and_then(|s| s.subcommand.as_deref()) {
        if crate::block::should_audit_allowed(sub, privileged) {
            let fields = crate::log::audit_argv_fields(sub, argv_os);
            crate::log::audit_allowed(&fields)
                .map_err(|e| GuardError::GuardUnavailable(format!("allow audit: {}", e)))?;
        }
    }

    // REQ-GGUARD-221: a brokered exec is approved by the guard, not typed by the
    // user, so it is recorded whatever the caller's privilege. Fail closed.
    #[cfg(feature = "capability-mode")]
    if let Some(b) = brokered {
        crate::execbroker::audit_allow(
            state.and_then(|s| s.subcommand.as_deref()),
            argv_os,
            b.client,
        )?;
    }

    for msg in collect_sudo_gated_env_warnings(privileged) {
        if nested {
            crate::log::warn_audit_only(&msg);
        } else {
            crate::log::warn(&msg);
        }
    }

    let git_path = CStr::from_bytes_with_nul(GIT_ORIGINAL.as_bytes())
        .map_err(|_| GuardError::GitOriginalMissing)?;

    // Real Git is invoked via the fixed pathname; argv[0] is replaced but
    // every other argument is forwarded byte-for-byte.
    let mut argv_c = argv_to_cstrings(argv_os)?;
    let fixed_argv0 = CString::new(crate::GIT_ORIGINAL_PATH).expect("static path has no NUL");
    match argv_c.first_mut() {
        Some(slot) => *slot = fixed_argv0,
        None => argv_c.push(fixed_argv0),
    }

    // REQ-GGUARD-187: real Git runs as the dedicated unprivileged identity
    // where the guard owns a root-owned policy tree to protect. A privileged
    // operator caller keeps its own uid so root-run maintenance still writes
    // root-owned policy paths directly.
    //
    // REQ-GGUARD-213 (S4): an out-of-scope repo has no policy tree to protect.
    // Real Git runs there as the calling uid with an empty capability set and
    // no ACL grant, so the guard never writes access to a caller-chosen path.
    #[cfg(feature = "capability-mode")]
    let in_scope = {
        let scope_root = crate::exec_scope::init_clone_target(argv_os, state)
            .or_else(|| git_dir.and_then(|g| g.parent()).map(|p| p.to_path_buf()));
        scope_root
            .map(|p| crate::gitdir::lock_in_scope(&p))
            .unwrap_or(false)
    };
    #[cfg(feature = "capability-mode")]
    let wsgit_target = if privileged || crate::wsgit::is_wsgit_caller() || !in_scope {
        None
    } else {
        Some(crate::wsgit::require_wsgit_ids()?)
    };
    #[cfg(not(feature = "capability-mode"))]
    let wsgit_target: Option<(nix::unistd::Uid, nix::unistd::Gid)> = None;

    // Hook execution channel (SPEC-GIT-WSGIT section 7). Real Git runs confined
    // with an empty bounding set, so it can never exec the guarded shell. Git
    // keeps its own hook dispatch; each hook forwards to this caller-domain
    // parent over inherited pipes, and the parent runs it through the guarded
    // shell where it is scanned and audited. A privileged operator in a
    // policy-protected repo is brokered too: Git prepends its built-in exec path
    // to a hook's PATH, where `git` is the capless exec client, and a hook
    // subprocess closes the descriptor that client demands (REQ-GGUARD-233).
    #[cfg(feature = "capability-mode")]
    let mut hook_channel = match (wsgit_target, git_dir) {
        (Some(_), Some(_)) => {
            Some(crate::hookbroker::HookChannel::new().map_err(GuardError::GuardUnavailable)?)
        }
        (None, Some(_)) if privileged && in_scope => {
            Some(crate::hookbroker::HookChannel::new().map_err(GuardError::GuardUnavailable)?)
        }
        _ => None,
    };
    #[cfg(feature = "capability-mode")]
    let hook_brokered = hook_channel.is_some();
    #[cfg(not(feature = "capability-mode"))]
    let hook_brokered = false;

    // REQ-GGUARD-193 (S7): the provisioned agent socket is forwarded only for
    // the subcommands that talk to a remote. Every other subcommand gets no
    // SSH_AUTH_SOCK, so a hook or pager payload cannot reuse the agent for
    // lateral movement.
    let sub = state.and_then(|s| s.subcommand.as_deref());
    let ssh_forward = matches!(sub, Some("fetch") | Some("push") | Some("ls-remote"));
    let envp = crate::exec_env::build_envp(
        privileged,
        wsgit_target.is_some(),
        hook_brokered,
        ssh_forward,
        crate::exec_env::needs_display(sub),
    );
    #[cfg(feature = "capability-mode")]
    let mut envp = envp;

    #[cfg(feature = "capability-mode")]
    if let Some(ch) = hook_channel.as_ref() {
        envp.extend(ch.env_entries());
    }

    // Exec-path channel (SPEC-GIT-WSGIT 7.2). The exec path holds a capless
    // client, so every caller's Git subcommands reach this parent over it.
    #[cfg(feature = "capability-mode")]
    let mut exec_channel = crate::execbroker::prepare(&mut envp, brokered, git_dir)?;

    #[cfg(feature = "capability-mode")]
    let mutating = state
        .and_then(|s| s.subcommand.as_deref())
        .map(crate::reconcile::is_mutating)
        .unwrap_or(false);
    // The child reports setup/exec failure over a close-on-exec pipe
    // (REQ-GGUARD-121): one fixed status byte on failure, EOF once execve
    // succeeds and the kernel closes the CLOEXEC write end. The child writes
    // no diagnostic text and picks no public exit code; the parent owns all
    // visible diagnostics and maps the typed status to a GuardError.

    let (status_read, status_write) = nix::unistd::pipe2(OFlag::O_CLOEXEC).map_err(|_| {
        GuardError::GuardUnavailable("failed to create the child status pipe".to_string())
    })?;
    // The confined child cannot exec the capability-bearing shell that Git's
    // local transport spawns by absolute path. Validate the bind here, in the
    // parent, and let the child create its own private mount view after fork.
    // The parent keeps the real shell: it runs brokered hooks through /bin/bash,
    // and a hook reaching for `sh` must find a working shell.
    #[cfg(feature = "capability-mode")]
    let shell_view = if wsgit_target.is_some() {
        Some(mountns::prepare()?)
    } else {
        None
    };

    // Post-fork child work uses only async-signal-safe primitives: fork and
    // _exit come from linux_ffi; the fixed status write and execve go through
    // nix's safe API. Nothing in the child allocates, formats, locks, or
    // unwinds.
    match crate::linux_ffi::fork() {
        Err(_) => Err(GuardError::GitOriginalMissing),
        Ok(None) => {
            drop(status_read);
            // Before the capability drop: unshare needs CAP_SYS_ADMIN, and the
            // drop empties the bounding set and sets no_new_privs.
            #[cfg(feature = "capability-mode")]
            if let Some(view) = shell_view.as_ref() {
                if mountns::apply(view).is_err() {
                    let _ = nix::unistd::write(&status_write, &[CHILD_SETUP_CAP_FAIL]);
                    crate::linux_ffi::exit_now(CHILD_SETUP_EXIT);
                }
            }
            let setup = match wsgit_target {
                Some((uid, gid)) => crate::wsgit::drop_to_wsgit(uid, gid),
                None => clear_child_inheritable(),
            };
            if setup.is_err() {
                let _ = nix::unistd::write(&status_write, &[CHILD_SETUP_CAP_FAIL]);
                crate::linux_ffi::exit_now(CHILD_SETUP_EXIT);
            }
            #[cfg(feature = "capability-mode")]
            if exec_channel.pass_to_child().is_err() {
                let _ = nix::unistd::write(&status_write, &[CHILD_SETUP_CAP_FAIL]);
                crate::linux_ffi::exit_now(CHILD_SETUP_EXIT);
            }
            let _ = nix::unistd::execve(git_path, &argv_c, &envp);
            let _ = nix::unistd::write(&status_write, &[CHILD_SETUP_EXEC_FAIL]);
            crate::linux_ffi::exit_now(CHILD_SETUP_EXIT);
        }
        Ok(Some(pid)) => {
            drop(status_write);
            let child_pid = Pid::from_raw(pid);
            // REQ-GGUARD-239: this guard forked that Git and validated its
            // subcommand, so it can vouch for the Git's direct children. Only
            // a Git the requester cannot control is bound: confined `wsgit`,
            // or operator root. Out of scope it runs as the caller's own uid,
            // where a caller-written hook is a direct child, so nothing binds.
            #[cfg(feature = "capability-mode")]
            if privileged || wsgit_target.is_some() {
                exec_channel.bind_launched(pid, sub);
            }
            match read_child_status(&status_read) {
                ChildStatus::CapFailed => {
                    let _ = waitpid(child_pid, None);
                    return Err(GuardError::MissingCap);
                }
                ChildStatus::ExecFailed => {
                    let _ = waitpid(child_pid, None);
                    return Err(GuardError::GitOriginalMissing);
                }
                ChildStatus::Executed => {}
            }
            // Post-exec relock: reclaim files sealed/git created back to
            // root:root. Reuses the git dir resolved once in main.rs; when
            // no git dir was resolved (no subcommand, or not a repo) the
            // relock is skipped entirely instead of spawning a rev-parse.
            #[cfg(feature = "capability-mode")]
            let relock = |git_dir: Option<&Path>| {
                if crate::wsgit::is_wsgit_caller() {
                    return;
                }
                if let Some(gd) = git_dir {
                    if let Err(e) = crate::gitdir::lock(gd) {
                        eprintln!("guard: post-exec relock drift: {e}");
                    }
                }
            };
            // Serve hook and exec requests for the whole life of the Git child
            // so its dispatch ordering, message file and abort semantics stay
            // intact. The service loop reaps the child with WNOHANG, so the
            // status it hands back is the authoritative one. Waiting again
            // would return ECHILD and turn every successful Git run into
            // exit 1.
            #[cfg(feature = "capability-mode")]
            let waited = {
                if let Some(ch) = hook_channel.as_mut() {
                    ch.close_child_ends();
                }
                let t = crate::trace_start("sealed/git exec+wait");
                let served = crate::hookbroker::service(
                    hook_channel.as_mut(),
                    Some(&mut exec_channel),
                    child_pid,
                    git_dir,
                );
                let status = match served {
                    Some(status) => Ok(status),
                    None => waitpid(child_pid, None),
                };
                crate::trace_end(t, "sealed/git exec+wait");
                status
            };
            #[cfg(not(feature = "capability-mode"))]
            let waited = {
                let t = crate::trace_start("sealed/git exec+wait");
                let status = waitpid(child_pid, None);
                crate::trace_end(t, "sealed/git exec+wait");
                status
            };
            match waited {
                Ok(WaitStatus::Exited(_, code)) => {
                    #[cfg(feature = "capability-mode")]
                    {
                        relock(git_dir);
                        post_exec_reconcile(git_dir, mutating, code);
                    }
                    std::process::exit(code);
                }
                Ok(WaitStatus::Signaled(_, sig, _)) => {
                    #[cfg(feature = "capability-mode")]
                    {
                        relock(git_dir);
                        post_exec_reconcile(git_dir, mutating, 128 + sig as i32);
                    }
                    std::process::exit(128 + sig as i32);
                }
                _ => {
                    #[cfg(feature = "capability-mode")]
                    {
                        relock(git_dir);
                        post_exec_reconcile(git_dir, mutating, 1);
                    }
                    std::process::exit(1);
                }
            }
        }
    }
}

/// True when `path` is a regular, non-symlink file owned by uid 0.
/// Runtime trust gate for files the guard honors but an agent could
/// otherwise rewrite (mirrors verify_git_original's ownership rule).
// Raw libc::fork/_exit test fixtures are confined to this one module and
// carry the same async-signal-safe contract as production (REQ-GGUARD-121).
#[cfg(test)]
#[allow(unsafe_code)]
#[path = "exec_tests.rs"]
mod tests;

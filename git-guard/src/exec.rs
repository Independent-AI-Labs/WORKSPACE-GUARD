use std::ffi::{CStr, CString, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use nix::fcntl::OFlag;
use nix::sys::resource::{setrlimit, Resource};
use nix::sys::signal::{kill, Signal};
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::Pid;

use crate::child_env::collect_sudo_gated_env_warnings;
pub(crate) use crate::child_env::is_nested_session;
use crate::child_status::{
    read_child_status, ChildStatus, CHILD_SETUP_CAP_FAIL, CHILD_SETUP_EXEC_FAIL, CHILD_SETUP_EXIT,
};
use crate::{
    args::ArgState,
    remote::repo_targets_provisioned_host,
    wsroot::{classify_workspace_root, WorkspaceRoot},
    GuardError, CONTRACT_POLL_MS, CONTRACT_SCRIPT, CONTRACT_TIMEOUT_MS, CORE_LIMIT, GIT_ORIGINAL,
    NOFILE_LIMIT,
};

#[cfg(test)]
use crate::child_env::should_drop_child_env;
#[cfg(test)]
use crate::ALLOWED_VARS;

// Re-exported so callers keep one import site for the real-Git
// verification contract (REQ-GGUARD-006); the inode probe is test-only.
#[cfg(test)]
pub(crate) use crate::git_binary::is_guard_binary;
pub(crate) use crate::git_binary::verify_git_original;
#[cfg(feature = "capability-mode")]
pub fn raise_ambient_caps() -> Result<(), GuardError> {
    // sealed/git receives CAP_DAC_OVERRIDE from its own file capability.
    // No capability is loaned through Inheritable or Ambient state.
    caps::clear(None, caps::CapSet::Inheritable).map_err(|_| GuardError::MissingCap)?;
    caps::clear(None, caps::CapSet::Ambient).map_err(|_| GuardError::MissingCap)
}

/// Called in the child process after fork, just before execve(sealed/git).
/// Real Git carries no file capability and runs as the dedicated `wsgit`
/// identity (REQ-GGUARD-187). Clearing inheritable and ambient state is the
/// first step of that transition; `wsgit::drop_to_wsgit` performs the rest.
#[cfg(feature = "capability-mode")]
pub(crate) fn clear_child_inheritable() -> Result<(), GuardError> {
    caps::clear(None, caps::CapSet::Inheritable).map_err(|_| GuardError::MissingCap)?;
    caps::clear(None, caps::CapSet::Ambient).map_err(|_| GuardError::MissingCap)
}

#[cfg(not(feature = "capability-mode"))]
pub fn raise_ambient_caps() -> Result<(), GuardError> {
    Ok(())
}

#[cfg(not(feature = "capability-mode"))]
pub(crate) fn clear_child_inheritable() -> Result<(), GuardError> {
    Ok(())
}

/// Post-exec policy reconcile (REQ-GGUARD-176, SPEC-GIT-GUARD section
/// 8). Runs only for mutating porcelains and only when a git dir was
/// resolved. Drift is fatal to the guard invocation (EX_IOERR 74):
/// the git result stands, the invariant does not. Root-only builds
/// pass no git dir, so reconcile stays inert there.
#[cfg(feature = "capability-mode")]
fn post_exec_reconcile(git_dir: Option<&Path>, mutating: bool, git_code: i32) {
    if !mutating || crate::wsgit::is_wsgit_caller() {
        return;
    }
    let gd = match git_dir {
        Some(g) => g,
        None => return,
    };
    let drift = crate::reconcile::run(gd);
    if !drift.is_empty() {
        eprintln!(
            "FATAL: guard policy reconcile failed after git exited {}; \
             the git operation stands but the policy-file invariant is broken. \
             Repair via the operator relock path (see AGENTS.md):",
            git_code
        );
        for d in &drift {
            eprintln!("  {}", d);
        }
        std::process::exit(74);
    }
}

pub fn set_resource_limits() {
    let _ = setrlimit(Resource::RLIMIT_NOFILE, NOFILE_LIMIT, NOFILE_LIMIT);
    let _ = setrlimit(Resource::RLIMIT_CORE, CORE_LIMIT, CORE_LIMIT);
}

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
) -> Result<(), GuardError> {
    #[cfg(not(feature = "capability-mode"))]
    let _ = git_dir;
    #[cfg(not(feature = "capability-mode"))]
    let _ = state;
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
    let wsgit_target = if privileged || crate::wsgit::is_wsgit_caller() {
        None
    } else {
        let scope_root = crate::exec_scope::init_clone_target(argv_os, state)
            .or_else(|| git_dir.and_then(|g| g.parent()).map(|p| p.to_path_buf()));
        let in_scope = scope_root
            .map(|p| crate::gitdir::lock_in_scope(&p))
            .unwrap_or(false);
        if in_scope {
            Some(crate::wsgit::require_wsgit_ids()?)
        } else {
            None
        }
    };
    #[cfg(not(feature = "capability-mode"))]
    let wsgit_target: Option<(nix::unistd::Uid, nix::unistd::Gid)> = None;

    // REQ-GGUARD-193 (S7): the provisioned agent socket is forwarded only for
    // the subcommands that talk to a remote. Every other subcommand gets no
    // SSH_AUTH_SOCK, so a hook or pager payload cannot reuse the agent for
    // lateral movement.
    let sub = state.and_then(|s| s.subcommand.as_deref());
    let ssh_forward = matches!(sub, Some("fetch") | Some("push") | Some("ls-remote"));
    let envp = crate::exec_env::build_envp(
        privileged,
        wsgit_target.is_some(),
        ssh_forward,
        crate::exec_env::needs_display(sub),
    );
    #[cfg(feature = "capability-mode")]
    let mut envp = envp;

    // Hook execution channel (SPEC-GIT-WSGIT section 7). Real Git runs confined
    // with an empty bounding set, so it can never exec the guarded shell. Git
    // keeps its own hook dispatch; each hook forwards to this caller-domain
    // parent over inherited pipes, and the parent runs it through the guarded
    // shell where it is scanned and audited. Only created when Git will actually
    // run as the confined identity inside a policy-protected repo.
    #[cfg(feature = "capability-mode")]
    let mut hook_channel = match (wsgit_target, git_dir) {
        (Some(_), Some(_)) => {
            Some(crate::hookbroker::HookChannel::new().map_err(GuardError::GuardUnavailable)?)
        }
        _ => None,
    };
    #[cfg(feature = "capability-mode")]
    if let Some(ch) = hook_channel.as_ref() {
        envp.extend(ch.env_entries());
    }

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
    // Post-fork child work uses only async-signal-safe primitives: fork and
    // _exit come from linux_ffi; the fixed status write and execve go through
    // nix's safe API. Nothing in the child allocates, formats, locks, or
    // unwinds.
    match crate::linux_ffi::fork() {
        Err(_) => Err(GuardError::GitOriginalMissing),
        Ok(None) => {
            drop(status_read);
            let setup = match wsgit_target {
                Some((uid, gid)) => crate::wsgit::drop_to_wsgit(uid, gid),
                None => clear_child_inheritable(),
            };
            if setup.is_err() {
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
            // Serve hook requests for the whole life of the Git child so its
            // dispatch ordering, message file and abort semantics are intact.
            #[cfg(feature = "capability-mode")]
            if let Some(ch) = hook_channel.as_mut() {
                ch.close_child_ends();
                if let Some(gd) = git_dir {
                    crate::hookbroker::service(ch, child_pid, gd);
                }
            }
            let t = crate::trace_start("sealed/git exec+wait");
            let waited = waitpid(child_pid, None);
            crate::trace_end(t, "sealed/git exec+wait");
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

/// Resolve the toplevel of the repo this invocation actually targets.
/// Mirrors exactly what the exec'd sealed/git will see: -C,
/// --git-dir/--work-tree argv pass through to it verbatim, so they are
/// honored here; GIT_DIR/GIT_WORK_TREE are NOT in ALLOWED_VARS and are
/// stripped by execve_real_git, so they must NOT be honored here (doing
/// so would re-open a dodge: env points the check at an innocent repo
/// while the real commit lands in the workspace repo).
/// The guard's own cwd is intentionally irrelevant, so running from a
/// directory outside any repo cannot dodge the contract check.
/// Bounded by a timeout so a wedged resolver can never stall a commit.
pub fn resolve_toplevel(location: &[OsString], git_bin: &str) -> Option<String> {
    let mut cmd = std::process::Command::new(git_bin);
    cmd.args(location);
    crate::apply_safe_directory(&mut cmd);
    cmd.args(["rev-parse", "--show-toplevel"]);
    match crate::child::run_with_timeout(&mut cmd, None, std::time::Duration::from_secs(20)) {
        Ok(o) if o.success() => {
            let t = o.stdout_string();
            if t.is_empty() {
                None
            } else {
                Some(t)
            }
        }
        _ => None,
    }
}

pub fn check_workspace_ci_contract(
    subcommand: &str,
    location: &[OsString],
) -> Result<(), GuardError> {
    // Fail closed: if the target repo cannot be resolved we cannot know
    // whether this commit/push is subject to the workspace contract, so
    // the safe default is to block. (git would reject the operation
    // outside a work tree anyway.)
    let toplevel = match resolve_toplevel(location, crate::GIT_ORIGINAL_PATH) {
        Some(t) => t,
        None => {
            return Err(GuardError::ContractFailed(format!(
                "could not resolve the target repository for '{subcommand}'; \
                 failing closed (cannot verify the workspace CI contract). \
                 Run inside a valid work tree."
            )))
        }
    };

    let wsroot = match classify_workspace_root(&toplevel) {
        WorkspaceRoot::Full(w) => w,
        WorkspaceRoot::None => {
            if repo_targets_provisioned_host(&toplevel) {
                return Err(GuardError::ContractFailed(format!(
                    "{} is a clone of a provisioned remote but sits outside the workspace: \
                     committing or pushing here bypasses every quality gate (H4). \
                     Work inside the workspace tree instead.",
                    toplevel
                )));
            }
            return Ok(());
        }
    };

    if crate::vendored::check_vendored_tier_bypass(&wsroot, &toplevel) {
        return Err(GuardError::ContractFailed(
            "Project tier is set to 'vendored' in project_enforcement.yaml: \
             quality gates are disabled. Restore 'strict' tier before committing."
                .into(),
        ));
    }

    // REQ-GGUARD-179/180/181: verified exempt path skips the CI hook/contract layer.
    if crate::exempt::honor(&toplevel)? {
        return Ok(());
    }

    crate::ci_integrity::check_ci_integrity(&toplevel, &wsroot)?;

    let ci_script = CONTRACT_SCRIPT;
    if !Path::new(ci_script).exists() {
        return Err(GuardError::ContractFailed(format!(
            "WORKSPACE-CI contract check script not found at {}: \
             failing closed (contract cannot be verified)",
            ci_script
        )));
    }

    let child = std::process::Command::new("/bin/bash")
        .arg(ci_script)
        .env("WORKSPACE_GGUARD_CMD", subcommand)
        .env("WORKSPACE_GGUARD_REPO_ROOT", &toplevel)
        .env("WORKSPACE_GGUARD_WORKSPACE_ROOT", &wsroot)
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| GuardError::ContractFailed(format!("Failed to run contract check: {}", e)))?;

    let pid = Pid::from_raw(child.id() as i32);
    let mut stderr_pipe = child.stderr;

    let mut final_status: WaitStatus = WaitStatus::StillAlive;
    let timeout_ms = CONTRACT_TIMEOUT_MS;
    {
        let mut elapsed: u64 = 0;
        loop {
            match waitpid(Some(pid), Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::StillAlive) => {}
                Ok(s) => {
                    final_status = s;
                    break;
                }
                Err(_) => break,
            }
            if elapsed >= timeout_ms {
                let _ = kill(pid, Some(Signal::SIGKILL));
                let _ = waitpid(Some(pid), None);
                return Err(GuardError::ContractFailed(format!(
                    "WORKSPACE-CI contract check timed out after {}ms: \
                     failing closed (contract cannot be verified)",
                    timeout_ms
                )));
            }
            std::thread::sleep(std::time::Duration::from_millis(CONTRACT_POLL_MS));
            elapsed += CONTRACT_POLL_MS;
        }
    }

    if let WaitStatus::Exited(_, 0) = final_status {
        return Ok(());
    }

    let stderr_msg = if let Some(mut pipe) = stderr_pipe.take() {
        use std::io::Read;
        let mut buf = String::new();
        let _ = pipe.read_to_string(&mut buf);
        buf
    } else {
        String::new()
    };

    Err(GuardError::ContractFailed(format!(
        "WORKSPACE-CI contract violation:\n{}",
        stderr_msg
    )))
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

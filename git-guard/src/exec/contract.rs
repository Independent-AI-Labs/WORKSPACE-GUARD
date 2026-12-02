//! WORKSPACE-CI contract verification for a git invocation.
//!
//! Split out of `exec.rs` by responsibility: this module owns target-repo
//! resolution and the contract check. It knows nothing about the capability
//! transition, argv conversion or the transport channels.

use std::ffi::OsString;
use std::path::Path;

use nix::sys::signal::{kill, Signal};
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::Pid;

use crate::{
    remote::repo_targets_provisioned_host,
    wsroot::{classify_workspace_root, WorkspaceRoot},
    GuardError, CONTRACT_POLL_MS, CONTRACT_SCRIPT, CONTRACT_TIMEOUT_MS,
};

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

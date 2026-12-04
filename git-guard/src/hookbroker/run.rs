//! Hook execution in the caller domain.
//!
//! Split from the channel and protocol code so each stays within the file-length
//! guardrail. The broker's job here is to run the verified hook as the original
//! caller with a guard-owned environment, and to let its output reach the caller
//! directly.

use std::path::Path;
use std::process::Command;

use super::{Request, BROKER_FAIL, HOOK_PATH, HOOK_TIMEOUT};

/// Execute the verified hook as the original caller through the guarded shell.
///
/// The hook inherits this process's stdout and stderr, so its report reaches the
/// caller in the order it was written and on the stream it was written to. Git
/// does not capture hook output, and real Git is exec'd with inherited stdio, so
/// this is exactly what an unbrokered hook does.
pub(super) fn execute(path: &Path, req: &Request) -> u8 {
    let mut cmd = Command::new("/bin/bash");
    cmd.arg(path);
    cmd.args(&req.args);
    cmd.current_dir(&req.cwd);
    cmd.env_clear();
    for (k, v) in &req.env {
        if k.starts_with("GIT_") {
            cmd.env(k, v);
        }
    }
    cmd.env("PATH", HOOK_PATH);
    // The guard's own canonical session marker, injected here for the same
    // reason exec_env::build_envp injects it for the Git child: this hook is a
    // nested part of a guard-managed Git operation. Git exports GIT_AUTHOR_*
    // into the hook, so every `git` the hook runs would otherwise re-report the
    // guard's own canonical identity to stderr and /dev/tty. The value is never
    // taken from the request: the client forwards only GIT_* names and the loop
    // above drops everything else, so a caller cannot smuggle the marker in.
    // This grants no bypass. is_wsgit_caller() also requires the wsgit uid, and
    // the broker runs the hook as the original caller, never as wsgit.
    cmd.env(crate::SESSION_ENV, "1");
    let home = match crate::exec_env::hook_home() {
        Ok(h) => h,
        Err(e) => return broker_fail(&crate::exec_env::broker_err(&e)),
    };
    cmd.env("HOME", home);
    match crate::child::run_passthrough(&mut cmd, Some(req.stdin.clone()), HOOK_TIMEOUT) {
        Ok(status) => {
            let code = status.code().unwrap_or(BROKER_FAIL as i32);
            u8::try_from(code).unwrap_or(BROKER_FAIL)
        }
        Err(e) => broker_fail(&crate::exec_env::broker_err(&format!(
            "execution failed: {e}"
        ))),
    }
}

/// Report a broker failure on the caller's stderr and return the failing code.
fn broker_fail(payload: &[u8]) -> u8 {
    let _ = std::io::Write::write_all(&mut std::io::stderr(), payload);
    BROKER_FAIL
}

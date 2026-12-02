//! Capability transition and resource limits for the real-Git exec.
//!
//! Split out of `exec.rs` by responsibility: this module owns the privilege
//! state the child crosses into, and the post-exec policy reconcile. It knows
//! nothing about argv, the transport channels or the CI contract.

#[cfg(feature = "capability-mode")]
use std::path::Path;

use nix::sys::resource::{setrlimit, Resource};

use crate::{GuardError, CORE_LIMIT, NOFILE_LIMIT};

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
pub(crate) fn post_exec_reconcile(git_dir: Option<&Path>, mutating: bool, git_code: i32) {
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

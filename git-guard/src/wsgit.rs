//! Dedicated unprivileged Git execution identity (REQ-GGUARD-185..187,
//! SPEC-GIT-WSGIT). Real Git runs as `wsgit` with an empty capability set.

use nix::unistd::{Gid, Uid, User};

use crate::GuardError;

pub const WSGIT_USER: &str = "wsgit";

/// Persistent Git-identity state: host-key trust. Survives reboot, so SSH
/// pinning is not reset (REQ-GGUARD-193, surface S14). `wsgit:wsgit 0o700`.
#[cfg(feature = "capability-mode")]
pub const WSGIT_STATE_DIR: &str = "/var/lib/workspace-guard-wsgit";

/// Resolve the provisioned `wsgit` uid and gid. Production caches the result
/// for the process lifetime; the guard is short-lived per invocation. Test
/// builds bypass the cache so fixtures can vary the account state.
#[cfg(not(test))]
pub fn wsgit_ids() -> Option<(Uid, Gid)> {
    static IDS: std::sync::OnceLock<Option<(Uid, Gid)>> = std::sync::OnceLock::new();
    *IDS.get_or_init(lookup_wsgit_ids)
}

#[cfg(test)]
pub fn wsgit_ids() -> Option<(Uid, Gid)> {
    lookup_wsgit_ids()
}

fn lookup_wsgit_ids() -> Option<(Uid, Gid)> {
    let user = User::from_name(WSGIT_USER).ok().flatten()?;
    Some((user.uid, user.gid))
}

/// True when this guard invocation is a nested call from a hook or another
/// Git child: it already runs as the Git identity **and** carries the guard
/// session marker injected by the parent. The uid alone is not sufficient
/// (REQ-GGUARD-192, surface S10); without the marker the caller is treated as
/// ordinary and gets no bypass.
pub fn is_wsgit_caller() -> bool {
    let uid_matches = match wsgit_ids() {
        Some((uid, _)) => nix::unistd::geteuid() == uid,
        None => false,
    };
    uid_matches && crate::child_env::is_nested_session()
}

/// Resolve the identity or fail closed with a remediation hint.
#[cfg(feature = "capability-mode")]
pub fn require_wsgit_ids() -> Result<(Uid, Gid), GuardError> {
    wsgit_ids().ok_or_else(|| {
        GuardError::MissingCapabilities(format!(
            "FATAL: the dedicated Git identity '{WSGIT_USER}' is not provisioned; \
             real Git cannot run without a capability. Run sudo make deploy-guard"
        ))
    })
}

/// Child-side transition to the capability-free Git identity.
///
/// Order is mandatory (SPEC-GIT-WSGIT 3.1): the bounding drop needs
/// `CAP_SETPCAP` in the effective set, which is lost once the uid becomes
/// non-root. Every call is async-signal-safe; nothing here allocates, formats,
/// locks, or unwinds.
#[cfg(feature = "capability-mode")]
pub fn drop_to_wsgit(uid: Uid, gid: Gid) -> Result<(), GuardError> {
    caps::clear(None, caps::CapSet::Inheritable).map_err(|_| GuardError::MissingCap)?;
    caps::clear(None, caps::CapSet::Ambient).map_err(|_| GuardError::MissingCap)?;
    crate::linux_ffi::drop_bounding_set().map_err(|_| GuardError::MissingCap)?;
    nix::unistd::setgroups(&[gid]).map_err(|_| GuardError::MissingCap)?;
    nix::unistd::setresgid(gid, gid, gid).map_err(|_| GuardError::MissingCap)?;
    nix::unistd::setresuid(uid, uid, uid).map_err(|_| GuardError::MissingCap)?;
    crate::linux_ffi::set_umask(0o002);
    nix::sys::prctl::set_no_new_privs().map_err(|_| GuardError::MissingCap)
}

#[cfg(not(feature = "capability-mode"))]
pub fn drop_to_wsgit(_uid: Uid, _gid: Gid) -> Result<(), GuardError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use nix::unistd::{Gid, Uid, User};

    use crate::wsgit::{self, WSGIT_USER};

    #[test]
    fn ids_agree_with_passwd() {
        let direct = User::from_name(WSGIT_USER).ok().flatten();
        let resolved = wsgit::wsgit_ids();
        match direct {
            Some(u) => assert_eq!(resolved, Some((u.uid, u.gid))),
            None => assert_eq!(resolved, None),
        }
    }

    #[test]
    fn is_wsgit_caller_requires_uid_and_session_marker() {
        let uid_matches = match wsgit::wsgit_ids() {
            Some((uid, _)) => nix::unistd::geteuid() == uid,
            None => false,
        };
        let expected = uid_matches && crate::child_env::is_nested_session();
        assert_eq!(wsgit::is_wsgit_caller(), expected);
        // The uid alone must never be sufficient (REQ-GGUARD-192, S10).
        if !crate::child_env::is_nested_session() {
            assert!(!wsgit::is_wsgit_caller());
        }
    }

    #[cfg(feature = "capability-mode")]
    #[test]
    fn state_dir_is_persistent_not_tmpfs() {
        assert!(wsgit::WSGIT_STATE_DIR.starts_with("/var/lib/"));
        assert!(!wsgit::WSGIT_STATE_DIR.starts_with("/run/"));
    }

    #[cfg(feature = "capability-mode")]
    #[test]
    fn require_wsgit_ids_is_ok_exactly_when_account_exists() {
        let present = User::from_name(WSGIT_USER).ok().flatten().is_some();
        assert_eq!(wsgit::require_wsgit_ids().is_ok(), present);
    }

    #[cfg(feature = "capability-mode")]
    #[test]
    fn missing_identity_error_names_the_remediation() {
        if wsgit::wsgit_ids().is_none() {
            let err = wsgit::require_wsgit_ids().unwrap_err();
            let msg = format!("{err}");
            assert!(msg.contains(WSGIT_USER), "unexpected: {msg}");
            assert!(msg.contains("deploy-guard"), "unexpected: {msg}");
        }
    }

    #[test]
    fn gid_type_is_used_for_group_resolution() {
        if let Some((uid, gid)) = wsgit::wsgit_ids() {
            assert_eq!(uid, Uid::from_raw(uid.as_raw()));
            assert_eq!(gid, Gid::from_raw(gid.as_raw()));
        }
    }
}

//! Child environment construction for the real-Git exec (REQ-GGUARD-070).
//!
//! The caller environment is an ALLOWLIST, not a drop-list. Guard-injected
//! pairs are added after the filter and are not subject to it.

use std::collections::HashMap;
use std::ffi::{CString, OsString};
use std::os::unix::ffi::OsStringExt;

use crate::child_env::should_drop_child_env;
use crate::ALLOWED_VARS;

/// Subcommands that legitimately open a GUI or a browser and therefore need
/// the caller's display. Everything else gets no DISPLAY/WAYLAND_DISPLAY
/// (REQ-GGUARD-216, S17): a display socket is a lateral-movement channel into
/// the caller's session (keystroke injection and screen capture), and a
/// non-interactive Git command has no use for one.
const DISPLAY_SUBCOMMANDS: &[&str] = &[
    "mergetool",
    "difftool",
    "gui",
    "citool",
    "gitk",
    "web--browse",
    "instaweb",
    "help",
];

pub(crate) fn needs_display(subcommand: Option<&str>) -> bool {
    subcommand.is_some_and(|s| DISPLAY_SUBCOMMANDS.contains(&s))
}

/// Context for a brokered exec (SPEC-GIT-WSGIT 7.2). Carries the client's
/// forwarded Git variables and the requesting client pid, so the allow record
/// written before real Git runs names the process that asked for it. `parent`
/// is the guard's own attestation of the sealed real Git that forked the
/// client (REQ-GGUARD-239); `None` authorizes nothing.
/// Root-only builds have no broker, so the type does not exist there.
#[cfg(feature = "capability-mode")]
pub(crate) struct BrokeredExec<'a> {
    pub env: &'a [(String, String)],
    pub client: i32,
    pub parent: Option<crate::lineage::SealedParent>,
}

/// HOME for a broker-run hook. The client forwards only Git's own variables, so
/// a hook would otherwise see no HOME and `set -u` scripts die before running.
/// Derived from the caller's passwd entry, never from the request payload.
#[cfg(feature = "capability-mode")]
pub(crate) fn hook_home() -> Result<std::path::PathBuf, String> {
    match crate::agent_identity::resolve_unix_user() {
        Some((_, dir)) => Ok(dir),
        None => Err("cannot resolve the caller home directory".into()),
    }
}

/// stderr payload for a broker failure. Every refusal is reported to Git.
#[cfg(feature = "capability-mode")]
pub(crate) fn broker_err(reason: &str) -> Vec<u8> {
    format!("hook broker: {reason}\n").into_bytes()
}

/// Build the `execve` environment for `sealed/git`.
///
/// `wsgit_drop` is true when real Git will run as the dedicated Git identity.
/// A caller-set `HOME` must then be overridden, not merely stripped
/// (REQ-GGUARD-214, S15): it is on the allowlist and caller-controlled, so it
/// would both attempt a cross-uid read and let the caller choose which global
/// state Git consults. A privileged root operator keeps its own `HOME`.
pub(crate) fn build_envp(
    privileged: bool,
    wsgit_drop: bool,
    hook_brokered: bool,
    ssh_forward: bool,
    display: bool,
) -> Vec<CString> {
    envp_from(
        std::env::vars_os(),
        privileged,
        wsgit_drop,
        hook_brokered,
        ssh_forward,
        display,
    )
}

/// Same construction over an explicit caller environment, so the allowlist is
/// testable without mutating process env (which is unsafe in Rust 2024 tests).
fn envp_from<I>(
    caller: I,
    privileged: bool,
    wsgit_drop: bool,
    hook_brokered: bool,
    ssh_forward: bool,
    display: bool,
) -> Vec<CString>
where
    I: Iterator<Item = (OsString, OsString)>,
{
    // Filtering only by should_drop_child_env let LD_PRELOAD, LD_LIBRARY_PATH,
    // PATH and XDG_CONFIG_HOME through to real Git. Removing the file
    // capability from sealed/git also removed the AT_SECURE side effect that
    // used to make the loader ignore LD_PRELOAD, so the allowlist is now the
    // only loader-injection control (SPEC-GIT-WSGIT 3.3).
    let mut env_map: HashMap<OsString, OsString> = caller
        .filter(|(key, _)| {
            let name = key.to_string_lossy();
            if name == "SSH_AUTH_SOCK" && !ssh_forward {
                return false;
            }
            if !display && (name == "DISPLAY" || name == "WAYLAND_DISPLAY") {
                return false;
            }
            ALLOWED_VARS.contains(&name.as_ref()) && !should_drop_child_env(&name, privileged)
        })
        .collect();

    for (key, value) in crate::agent_identity::hardened_git_env_pairs(privileged, wsgit_drop) {
        env_map.insert(OsString::from(key), OsString::from(value));
    }

    if privileged {
        for &var in crate::SUDO_GATED_IDENTITY_ENV_VARS
            .iter()
            .chain(crate::SUDO_GATED_EDITOR_ENV_VARS.iter())
        {
            if let Some(val) = std::env::var_os(var) {
                env_map.insert(OsString::from(var), val);
            }
        }
    }

    // One canonical guard-owned session value, after the caller's copy (if
    // any) was dropped above, so nested guard calls are distinguishable.
    env_map.insert(OsString::from(crate::SESSION_ENV), OsString::from("1"));

    // Guard-owned PATH, not the caller's. The confined identity has an empty
    // capability bounding set, so the kernel refuses execve of the guarded
    // shell (capabilities(7), capability-dumb safety check). Hook shebangs
    // say `#!/usr/bin/env bash`; putting the capless hook client first makes
    // that resolve to the broker client, which forwards to the caller-domain
    // parent. The client is not a shell and executes nothing itself. A
    // privileged caller can exec the guarded shell, but Git prepends its
    // built-in exec path to a hook's PATH, where `git` is the capless exec
    // client demanding an inherited descriptor that a hook subprocess closes.
    // Brokering its hooks gives them the caller-domain HOOK_PATH, where `git`
    // resolves to the guard (REQ-GGUARD-233). The confined child additionally
    // needs the capless exec path ahead of /usr/bin, because Git resolves some
    // helpers by PATH and /usr/bin/git-upload-pack symlinks to the guard.
    #[cfg(feature = "capability-mode")]
    if wsgit_drop {
        env_map.insert(
            OsString::from("PATH"),
            OsString::from(crate::execbroker::CONFINED_PATH),
        );
    } else if hook_brokered {
        env_map.insert(
            OsString::from("PATH"),
            OsString::from(crate::hookbroker::HOOK_CLIENT_PATH),
        );
    }
    #[cfg(feature = "capability-mode")]
    if !privileged && wsgit_drop {
        env_map.insert(
            OsString::from("HOME"),
            OsString::from(crate::wsgit::WSGIT_STATE_DIR),
        );
        // Guard-owned exec path. The caller's GIT_EXEC_PATH is dropped above
        // because it selects a program directory; this value is the guard's own,
        // so Git dispatches its subcommands through the capless exec-path client
        // instead of deriving a path from the sealed binary's own directory.
        env_map.insert(
            OsString::from("GIT_EXEC_PATH"),
            OsString::from(crate::execbroker::GIT_CORE_PATH),
        );
    }
    #[cfg(not(feature = "capability-mode"))]
    let _ = (wsgit_drop, hook_brokered);

    env_map
        .into_iter()
        .filter_map(|(key, value)| {
            let mut entry = key.into_vec();
            entry.push(b'=');
            entry.extend_from_slice(&value.into_vec());
            CString::new(entry).ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(envp: &[CString]) -> Vec<String> {
        envp.iter()
            .map(|e| {
                let s = e.to_string_lossy();
                s.split('=').next().unwrap_or("").to_string()
            })
            .collect()
    }

    #[test]
    fn loader_and_path_injection_never_reach_real_git() {
        let caller = [
            ("LD_PRELOAD", "/tmp/evil.so"),
            ("LD_LIBRARY_PATH", "/tmp"),
            ("LD_AUDIT", "/tmp/evil.so"),
            ("PATH", "/tmp/evil-bin"),
            ("XDG_CONFIG_HOME", "/tmp/evil-config"),
            ("HOME", "/tmp/evil-home"),
        ]
        .into_iter()
        .map(|(k, v)| (OsString::from(k), OsString::from(v)));
        let got = names(&envp_from(caller, false, false, false, true, true));
        for bad in [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "LD_AUDIT",
            "PATH",
            "XDG_CONFIG_HOME",
        ] {
            assert!(!got.contains(&bad.to_string()), "{bad} reached real Git");
        }
        assert!(got.contains(&"HOME".to_string()));
    }

    #[test]
    fn agent_socket_forwarded_only_for_remote_subcommands() {
        let caller = || {
            [(
                "SSH_AUTH_SOCK",
                "/run/workspace-guard-agents/agent/agent.sock",
            )]
            .into_iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
        };
        // fetch/push/ls-remote talk to a remote and need the agent.
        assert!(names(&envp_from(caller(), false, true, false, true, true))
            .contains(&"SSH_AUTH_SOCK".to_string()));
        // Every other subcommand gets no socket, so a hook or pager payload
        // cannot reuse the agent for lateral movement (S7).
        assert!(
            !names(&envp_from(caller(), false, true, false, false, true))
                .contains(&"SSH_AUTH_SOCK".to_string())
        );
    }

    #[test]
    fn display_vars_only_reach_gui_subcommands() {
        let caller = || {
            [("DISPLAY", ":0"), ("WAYLAND_DISPLAY", "wayland-0")]
                .into_iter()
                .map(|(k, v)| (OsString::from(k), OsString::from(v)))
        };
        for var in ["DISPLAY", "WAYLAND_DISPLAY"] {
            assert!(
                !names(&envp_from(caller(), false, true, false, false, false))
                    .contains(&var.to_string()),
                "{var} reached a non-interactive subcommand"
            );
            assert!(
                names(&envp_from(caller(), false, true, false, false, true))
                    .contains(&var.to_string()),
                "{var} was stripped from a GUI subcommand"
            );
        }
        for sub in ["mergetool", "difftool", "gui", "citool", "gitk", "help"] {
            assert!(needs_display(Some(sub)), "{sub} needs a display");
        }
        for sub in ["status", "commit", "fetch", "push", "log", "diff"] {
            assert!(!needs_display(Some(sub)), "{sub} must not get a display");
        }
        assert!(!needs_display(None));
    }

    #[cfg(feature = "capability-mode")]
    #[test]
    fn confined_git_gets_the_guard_owned_hook_path() {
        let caller = || {
            [("PATH", "/tmp/evil-bin")]
                .into_iter()
                .map(|(k, v)| (OsString::from(k), OsString::from(v)))
        };
        let value = |envp: &[CString], name: &str| -> Option<String> {
            envp.iter().find_map(|e| {
                let s = e.to_string_lossy();
                s.strip_prefix(&format!("{name}=")).map(str::to_owned)
            })
        };
        let want = crate::hookbroker::HOOK_CLIENT_PATH;
        // Confined drop: the guard-owned PATH replaces the caller's, so hook
        // shebangs resolve to the capless broker client.
        let got = envp_from(caller(), false, true, false, false, false);
        assert_eq!(
            value(&got, "PATH").as_deref(),
            Some(crate::execbroker::CONFINED_PATH)
        );
        // A privileged operator whose hooks are brokered gets the hook PATH, so
        // a hook's `git` is the guard rather than the capless exec client.
        let root = envp_from(caller(), true, false, true, false, false);
        assert_eq!(value(&root, "PATH").as_deref(), Some(want));
        // The exec path stays confined-only: root keeps Git's built-in dispatch.
        assert!(value(&root, "GIT_EXEC_PATH").is_none());
        assert_eq!(
            value(&got, "GIT_EXEC_PATH").as_deref(),
            Some(crate::execbroker::GIT_CORE_PATH)
        );
        // An unbrokered privileged invocation gets no injected PATH at all.
        let plain_root = envp_from(caller(), true, false, false, false, false);
        assert!(value(&plain_root, "PATH").is_none());
        // Without the confined drop there is no injected PATH at all.
        let plain = envp_from(caller(), false, false, false, false, false);
        assert!(value(&plain, "PATH").is_none());
    }

    #[cfg(feature = "capability-mode")]
    #[test]
    fn confined_path_reaches_the_capless_exec_path_before_usr_bin() {
        // Git spawns `git-upload-pack` for the local transport by PATH lookup.
        // /usr/bin/git-upload-pack symlinks to the capability-bearing guard,
        // which a confined identity cannot execve (EPERM). The PATH this code
        // actually injects must therefore reach GIT_CORE_PATH first.
        let caller = || {
            [("PATH", "/tmp/evil-bin")]
                .into_iter()
                .map(|(k, v)| (OsString::from(k), OsString::from(v)))
        };
        let got = envp_from(caller(), false, true, false, false, false);
        let path = got
            .iter()
            .find_map(|e| e.to_string_lossy().strip_prefix("PATH=").map(str::to_owned))
            .expect("confined child gets a PATH");
        let components: Vec<&str> = path.split(':').collect();
        let exec_at = components
            .iter()
            .position(|c| *c == crate::execbroker::GIT_CORE_PATH)
            .expect("the capless exec path is on the confined PATH");
        let usr_bin_at = components
            .iter()
            .position(|c| *c == "/usr/bin")
            .expect("/usr/bin is on the confined PATH");
        assert!(
            exec_at < usr_bin_at,
            "the exec path must precede /usr/bin so git-upload-pack resolves to \
             the capless client, not the guard: {path}"
        );
    }

    #[cfg(feature = "capability-mode")]
    #[test]
    fn broker_hook_home_matches_the_caller_passwd_entry() {
        let (name, dir) = crate::agent_identity::resolve_unix_user().expect("caller user");
        let got = super::hook_home().expect("hook home");
        assert_eq!(got, dir);
        assert!(got.is_absolute());
        assert!(!name.is_empty());
    }
}

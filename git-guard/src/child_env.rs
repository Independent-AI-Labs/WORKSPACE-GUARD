//! Child environment policy for the real-Git exec (REQ-GGUARD-070).

/// Caller-supplied names that select a program, path, or config source for
/// real Git or its children. Dropped for every caller.
const CHILD_EXEC_CHANNELS: &[&str] = &[
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "PAGER",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "WORKSPACE_GUARD_ORIGIN_USER",
    "GIT_PROXY_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    "GIT_CONFIG",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_CONFIG_COUNT",
    "GIT_ATTR_NOSYSTEM",
    "GIT_OPTIONAL_LOCKS",
    "GIT_FLUSH",
    "GIT_TRACE",
    "GIT_TRACE_PACK_ACCESS",
    "GIT_TRACE_PACKET",
    "GIT_TRACE_PERFORMANCE",
    "GIT_TRACE_SETUP",
    "GIT_TRACE_SHALLOW",
    "GIT_TRACE_CURL",
    "GIT_TRACE_CURL_NO_DATA",
    "GIT_TRACE2",
    "GIT_TRACE2_EVENT",
    "GIT_TRACE2_PERF",
    "GIT_REDACT_COOKIES",
];

pub(crate) fn collect_sudo_gated_env_warnings(privileged: bool) -> Vec<String> {
    let mut warnings = Vec::new();
    if privileged {
        return warnings;
    }
    for &var in crate::SUDO_GATED_IDENTITY_ENV_VARS {
        if let Some(val) = std::env::var_os(var) {
            if !val.is_empty() {
                warnings.push(format!(
                    "[{}] NON-ROOT USER HAS SET CUSTOM GIT CONFIG COMMITTER DATA - IGNORING.",
                    var
                ));
            }
        }
    }
    for &var in crate::SUDO_GATED_EDITOR_ENV_VARS {
        if let Some(val) = std::env::var_os(var) {
            if !val.is_empty() {
                warnings.push(format!(
                    "[{}] NON-ROOT USER HAS SET CUSTOM GIT EDITOR - IGNORING.",
                    var
                ));
            }
        }
    }
    warnings
}

/// True when a caller-provided environment variable must not reach real Git.
/// Hook-bypass names are always dropped. For non-root callers the cataloged
/// identity and editor names are dropped too: the "IGNORING" warning in
/// `collect_sudo_gated_env_warnings` is only truthful if this filter actually
/// removes the variable, otherwise `GIT_AUTHOR_*`/`GIT_COMMITTER_*` override
/// the guard-injected identity and forge commit authorship.
/// Caller-supplied guard-owned names are discarded before the one
/// canonical guard value is injected (REQ-GGUARD-070).
pub(crate) fn should_drop_child_env(key: &str, privileged: bool) -> bool {
    // REQ-GGUARD-192: a caller that already runs as the Git identity is a
    // nested guard invocation from a hook. Its GIT_AUTHOR_*/GIT_COMMITTER_*
    // values originate from the guard-injected parent environment, so they
    // are preserved. The uid is the gate; an agent cannot become wsgit.
    let keep_nested_identity = !privileged
        && crate::wsgit::is_wsgit_caller()
        && crate::SUDO_GATED_IDENTITY_ENV_VARS.contains(&key);
    key == crate::SESSION_ENV
        || crate::BLOCKED_BYPASS_VARS.contains(&key)
        || CHILD_EXEC_CHANNELS.contains(&key)
        || key.starts_with("GIT_CONFIG_KEY_")
        || key.starts_with("GIT_CONFIG_VALUE_")
        || (!privileged
            && !keep_nested_identity
            && (crate::SUDO_GATED_IDENTITY_ENV_VARS.contains(&key)
                || crate::SUDO_GATED_EDITOR_ENV_VARS.contains(&key)))
}

/// True when this guard invocation is nested inside a guard-managed git
/// operation. Git exports `GIT_AUTHOR_*`/`GIT_EDITOR` into its own hooks, so a
/// nested call sees the guard's canonical identity, not a caller override.
/// Its evidence is written to the audit sink without echoing to stderr and
/// `/dev/tty`, which keeps one commit from flooding the caller on every
/// nested `git` invocation. Stripping and the evidence record are unchanged.
///
/// The marker is always injected by the guard, never forwarded from a caller:
/// `exec_env::build_envp` sets it for the Git child, and `hookbroker::execute`
/// sets it for a brokered hook. The hook path needs its own injection because
/// the broker clears the environment and forwards only `GIT_*`, so a marker
/// inherited from Git would not survive into the hook.
pub(crate) fn is_nested_session() -> bool {
    std::env::var_os(crate::SESSION_ENV).is_some_and(|v| v == "1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_channels_are_dropped_for_every_caller() {
        // HG-07: these select programs or paths for Git's children.
        for var in [
            "GIT_EXTERNAL_DIFF",
            "GIT_PAGER",
            "PAGER",
            "GIT_ASKPASS",
            "SSH_ASKPASS",
            "GIT_SSH",
            "GIT_SSH_COMMAND",
            "GIT_PROXY_COMMAND",
            "GIT_EXEC_PATH",
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_COUNT",
            "GIT_TRACE",
            "GIT_TRACE2_EVENT",
        ] {
            assert!(should_drop_child_env(var, false), "non-root drops {var}");
            assert!(should_drop_child_env(var, true), "root drops {var}");
        }
    }

    #[test]
    fn indexed_config_env_is_dropped() {
        for var in [
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_VALUE_0",
            "GIT_CONFIG_KEY_17",
        ] {
            assert!(should_drop_child_env(var, false));
            assert!(should_drop_child_env(var, true));
        }
    }

    #[test]
    fn near_miss_names_pass() {
        for var in ["GIT_PAGER_X", "XPAGER", "GIT_CONFIG_KEYS", "LANG", "TERM"] {
            assert!(!should_drop_child_env(var, false), "{var} must pass");
        }
    }
}

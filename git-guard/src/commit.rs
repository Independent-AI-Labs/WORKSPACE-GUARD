//! Commit-specific policy: amendment and authorship/attribution overrides.
//!
//! Extracted from `args`/`block` so those modules stay focused and within
//! the 512-line cap. REQ-GGUARD-054 gates `--amend`; REQ-GGUARD-056 gates
//! argument-level authorship and author-date overrides for non-root.

use crate::args::ArgState;
use crate::GuardError;

/// Scan the tokens following a `commit` subcommand and record amendment
/// (`REQ-GGUARD-054`) and attribution overrides (`REQ-GGUARD-056`).
///
/// Commit-local `-c`/`-C` are the authorship-reuse options; the global
/// forms precede the subcommand and never reach this scanner, so position
/// disambiguates them byte-exactly.
pub fn scan_commit_args(tokens: &[&[u8]], state: &mut ArgState) {
    // REQ-GGUARD-030: consume the separate operands of value-taking options
    // (`-m`, `-c`, `--author`, ...) so a message value such as `--amend` is
    // not misread as a policy flag.
    for token in crate::args::scan::scan_tokens("commit", tokens) {
        let s = std::str::from_utf8(token).unwrap_or("");
        if s.starts_with("--amend") {
            state.has_amend = true;
        }
        if matches!(
            s,
            "--author" | "--reset-author" | "-C" | "-c" | "--reuse-message" | "--reedit-message"
        ) || s.starts_with("--author=")
            || s.starts_with("--reuse-message=")
            || s.starts_with("--reedit-message=")
        {
            state.has_author_override = true;
        }
        if s == "--date" || s.starts_with("--date=") {
            state.has_author_date_override = true;
        }
    }
}

/// Non-root commits may not amend, override/reuse authorship, or backdate
/// the author. Root proceeds through the normal contract checks.
pub fn check_commit_attribution(state: &ArgState, operator_root: bool) -> Result<(), GuardError> {
    if operator_root {
        return Ok(());
    }
    if state.has_amend {
        return Err(GuardError::Blocked {
            reason: "git commit --amend".into(),
            hint: "Amends rewrite history: agent commits are forward-only. Operators may amend via sudo.".into(),
        });
    }
    if state.has_author_override {
        return Err(GuardError::Blocked {
            reason: "git commit author override (--author/--reset-author/-C/-c/--reuse-message/--reedit-message)".into(),
            hint: "Commit authorship is fixed per user by the guard; do not override or reuse another author. Operators may use sudo.".into(),
        });
    }
    if state.has_author_date_override {
        return Err(GuardError::Blocked {
            reason: "git commit --date (author date override)".into(),
            hint: "Backdating commits is forbidden for non-root; omit --date or let the guard timestamp it. Operators may use sudo.".into(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{check_commit_attribution, scan_commit_args};
    use crate::args::{parse_args, ArgState};
    use crate::GuardError;

    fn empty_state() -> ArgState {
        ArgState {
            subcommand: Some("commit".to_string()),
            subcommand_raw: Some("commit".to_string()),
            has_amend: false,
            has_author_override: false,
            has_author_date_override: false,
            has_force_flag: false,
            has_force_with_lease_flag: false,
            has_branch_d: false,
            has_branch_force_rename: false,
            pull_ff_only: false,
            pull_rebase: false,
            merge_ff_only: false,
            merge_abort: false,
            has_rebase_safe_flag: false,
            has_cached: false,
            has_delete_flag: false,
            dangerous_config_keys: Vec::new(),
            config_spans: Vec::new(),
            no_verify_short_idxs: Vec::new(),
            location_args: Vec::new(),
        }
    }

    fn scan(tokens: &[&str]) -> ArgState {
        let bytes: Vec<&[u8]> = tokens.iter().map(|s| s.as_bytes()).collect();
        let mut state = empty_state();
        scan_commit_args(&bytes, &mut state);
        state
    }

    fn parse(args: &[&str]) -> ArgState {
        let bytes: Vec<&[u8]> = args.iter().map(|s| s.as_bytes()).collect();
        parse_args(&bytes).unwrap()
    }

    #[test]
    fn scan_flags_every_author_override_form() {
        for tokens in [
            &["--author", "X <x@y>"][..],
            &["--author=X <x@y>"],
            &["--reset-author"],
            &["-C", "HEAD"],
            &["-c", "HEAD"],
            &["--reuse-message=HEAD"],
            &["--reedit-message", "HEAD"],
        ] {
            assert!(scan(tokens).has_author_override, "not flagged: {tokens:?}");
        }
    }

    #[test]
    fn scan_flags_author_date_forms_without_author_override() {
        for tokens in [
            &["--date=2000-01-01T00:00:00Z"][..],
            &["--date", "2000-01-01T00:00:00Z"],
        ] {
            let state = scan(tokens);
            assert!(state.has_author_date_override, "not flagged: {tokens:?}");
            assert!(!state.has_author_override, "date set author: {tokens:?}");
        }
    }

    #[test]
    fn scan_ignores_plain_and_post_separator_tokens() {
        assert!(!scan(&["-m", "x", "--", "-C", "HEAD"]).has_author_override);
        assert!(!scan(&["-m", "x"]).has_author_override);
        assert!(!scan(&["-m", "x"]).has_author_date_override);
    }

    #[test]
    fn scan_message_operand_is_not_amend() {
        // REQ-GGUARD-030: a message value must not be read as a policy flag.
        for tokens in [
            &["-m", "--amend"][..],
            &["-am", "--amend"],
            &["--message", "--amend"],
            &["--message=--amend"],
        ] {
            assert!(!scan(tokens).has_amend, "message value flagged: {tokens:?}");
        }
        assert!(scan(&["--amend"]).has_amend);
    }

    #[test]
    fn parse_args_flags_commit_author_override_but_not_global_dash_c() {
        assert!(parse(&["git", "commit", "--author=X <x@y>"]).has_author_override);
        assert!(parse(&["git", "commit", "-C", "HEAD"]).has_author_override);
        // A global `-c key=value` precedes the subcommand and is not a commit
        // authorship reuse.
        assert!(!parse(&["git", "-c", "core.pager=cat", "commit", "-m", "x"]).has_author_override);
    }

    #[test]
    fn check_blocks_non_root_and_allows_root() {
        for (label, state) in [
            ("amend", {
                let mut s = empty_state();
                s.has_amend = true;
                s
            }),
            ("author", {
                let mut s = empty_state();
                s.has_author_override = true;
                s
            }),
            ("date", {
                let mut s = empty_state();
                s.has_author_date_override = true;
                s
            }),
        ] {
            let non_root = check_commit_attribution(&state, false);
            assert!(
                matches!(non_root, Err(GuardError::Blocked { .. })),
                "{label} must block non-root"
            );
            assert!(
                check_commit_attribution(&state, true).is_ok(),
                "{label} must allow root"
            );
        }
        assert!(check_commit_attribution(&empty_state(), false).is_ok());
    }

    #[test]
    fn block_engine_wires_commit_attribution_rules() {
        use crate::block::check_blocked;
        use std::ffi::OsString;
        let _env_guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for &var in crate::BLOCKED_BYPASS_VARS {
            std::env::remove_var(var);
        }
        let argv: Vec<OsString> = ["git", "commit", "--author=X <x@y>"]
            .iter()
            .map(OsString::from)
            .collect();
        let mut state = empty_state();
        state.has_author_override = true;
        let result = check_blocked(&state, "commit", &argv, "/nonexistent-git", None);
        if crate::is_config_privileged() {
            assert!(result.is_ok(), "root allowed: {result:?}");
        } else {
            assert!(matches!(result, Err(GuardError::Blocked { .. })));
        }
    }
}

use std::ffi::OsString;

use super::*;
use crate::{BLOCKED_BYPASS_VARS, BLOCKED_SUBCOMMANDS, SUDO_GATED_SUBCOMMANDS};

const RULE_HINTS: &[&str] = &[
    SUBCOMMAND_FALLBACK,
    DISCARD,
    RM,
    BRANCH_DELETE,
    BRANCH_FORCE,
    BRANCH_RENAME,
    TAG,
    PUSH_FORCE,
    PUSH_DELETE,
    PUSH_UNVERIFIED,
    PUSH_BACKGROUND,
    WORKTREE_ADD_FORCE,
    WORKTREE_REMOVE,
    WORKTREE_VERB,
    PULL,
    MERGE,
    REBASE,
    REBASE_EXEC,
    NO_VERIFY,
    EXEC_FLAG,
    CONFIG_FLAG,
    CONFIG_KEY,
    CONFIG_KEY_GATED,
    TEMPLATE,
    AMEND,
    AUTHOR,
    DATE,
    FETCH_REFSPEC,
    NO_INDEX,
    OUTPUT,
    SEALED,
];

fn listed() -> impl Iterator<Item = &'static str> {
    BLOCKED_SUBCOMMANDS
        .iter()
        .chain(SUDO_GATED_SUBCOMMANDS)
        .copied()
}

/// Backticked `git ...` commands on the non-operator lines of a hint,
/// with the angle brackets removed and any shell redirection dropped.
fn suggested(hint: &str) -> Vec<Vec<OsString>> {
    hint.lines()
        .filter(|l| !l.starts_with(OPERATOR))
        .flat_map(|l| l.split('`').skip(1).step_by(2))
        .filter(|c| c.starts_with("git "))
        .map(|c| {
            c.split(" > ")
                .next()
                .unwrap_or(c)
                .split_whitespace()
                .map(|w| OsString::from(w.replace(['<', '>'], "")))
                .collect()
        })
        .collect()
}

fn verdict(argv: &[OsString]) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    let bytes: Vec<&[u8]> = argv.iter().map(|a| a.as_bytes()).collect();
    let state = crate::args::parse_args(&bytes).map_err(|e| format!("{e:?}"))?;
    let sub = state.subcommand.clone().ok_or("no subcommand")?;
    match crate::block::check_blocked(&state, &sub, argv, "/nonexistent-git", None) {
        // Depends on how the test runner was started, not on the wording.
        Err(crate::GuardError::Blocked { reason, .. }) if reason.contains("background") => Ok(()),
        other => other.map_err(|e| format!("{e:?}")),
    }
}

#[test]
fn every_listed_subcommand_has_guidance() {
    for name in listed() {
        assert!(subcommand(name).is_some(), "no guidance for git {name}");
    }
}

#[test]
fn every_suggested_command_passes_the_guard() {
    let _env = crate::TEST_ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let hints = listed()
        .filter_map(|n| subcommand(n).map(|g| g.hint))
        .chain(RULE_HINTS.iter().copied());
    let mut checked = 0;
    for hint in hints {
        for argv in suggested(hint) {
            if let Err(e) = verdict(&argv) {
                panic!("hint suggests a blocked command {argv:?}: {e}");
            }
            checked += 1;
        }
    }
    assert!(checked > 40, "command extraction broke: {checked}");
}

#[test]
fn sudo_appears_only_on_operator_lines() {
    let hints = listed()
        .filter_map(|n| subcommand(n).map(|g| g.hint))
        .chain(RULE_HINTS.iter().copied());
    for line in hints.flat_map(str::lines) {
        assert!(
            line.starts_with(OPERATOR) || !line.contains("sudo"),
            "agent guidance mentions sudo: {line}"
        );
    }
}

#[test]
fn sudo_gated_subcommands_name_the_operator_route() {
    for name in SUDO_GATED_SUBCOMMANDS {
        let hint = subcommand(name).expect("guidance").hint;
        assert!(hint.contains("\nOperator: sudo git "), "git {name}");
    }
    for name in BLOCKED_SUBCOMMANDS {
        let hint = subcommand(name).expect("guidance").hint;
        assert!(!hint.contains(OPERATOR), "git {name} is blocked for root");
    }
}

#[test]
fn bypass_guidance_names_the_variable() {
    for var in BLOCKED_BYPASS_VARS {
        assert!(bypass_var(var).contains(&format!("`unset {var}`")));
    }
}

#[test]
fn report_layout_is_stable() {
    assert_eq!(
        render("git x", "T", "why", "one.\ntwo.\nOperator: sudo git x"),
        "BLOCKED: git x (T)\n  -> Reason: why\n  -> Instead: one.\n              two.\n  -> Operator only: sudo git x"
    );
}

#[test]
fn caller_text_cannot_forge_lines_or_escapes() {
    let out = render("git a\nBLOCKED: b\x1b[2J", "T", "bad\rverb", "go.");
    assert_eq!(out.lines().count(), 3);
    assert!(out.contains("git a\\nBLOCKED: b\\u{1b}[2J"));
    assert!(out.contains("bad\\rverb"));
}

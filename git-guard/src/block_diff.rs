//! Diff-family output rules (HG-03).
//!
//! Git's parse-options accepts any unambiguous prefix of a long option, so
//! `--outp=/x` is `--output=/x`. Exact-string matching is not enough.

use std::ffi::OsString;

use crate::GuardError;

/// Subcommands whose diff options accept `--output=<file>`.
const OUTPUT_SUBCOMMANDS: &[&str] = &[
    "diff",
    "diff-files",
    "diff-index",
    "diff-tree",
    "log",
    "show",
    "format-patch",
];

/// True when `arg` is `--<p>` or `--<p>=...` and `<p>` is a prefix of `full`
/// at least `min` bytes long.
fn is_long_abbrev(arg: &str, full: &str, min: usize) -> bool {
    let Some(body) = arg.strip_prefix("--") else {
        return false;
    };
    let name = body.split_once('=').map_or(body, |(n, _)| n);
    name.len() >= min && full.starts_with(name)
}

pub(crate) fn check(subcommand: &str, argv_os: &[OsString]) -> Result<(), GuardError> {
    let output = OUTPUT_SUBCOMMANDS.contains(&subcommand);
    let no_index = subcommand == "diff";
    if !output && !no_index {
        return Ok(());
    }
    for arg in argv_os.iter().skip(1) {
        let s = arg.to_string_lossy();
        if s == "--" {
            break;
        }
        if no_index && is_long_abbrev(&s, "no-index", 4) {
            return Err(GuardError::Blocked {
                reason: "git diff --no-index (reads paths outside the repository)".into(),
                hint: "Diff tracked paths only; --no-index bypasses repository scope".into(),
            });
        }
        if output && is_long_abbrev(&s, "output", 2) {
            return Err(GuardError::Blocked {
                reason: format!("git {} --output (writes an arbitrary path)", subcommand),
                hint: "Use ordinary stdout redirection to an agent-owned path".into(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(parts: &[&str]) -> Vec<OsString> {
        parts.iter().map(OsString::from).collect()
    }

    fn blocked(sub: &str, parts: &[&str]) -> bool {
        check(sub, &argv(parts)).is_err()
    }

    #[test]
    fn output_and_abbreviations_are_blocked() {
        for sub in OUTPUT_SUBCOMMANDS {
            for a in ["--output=/x", "--output", "--outp=/x", "--ou=/x", "--out"] {
                assert!(blocked(sub, &[sub, a]), "git {sub} {a} must block");
            }
        }
    }

    #[test]
    fn output_indicator_options_pass() {
        for a in ["--output-indicator-new=+", "--output-indicator-old=-"] {
            assert!(!blocked("diff", &["diff", a]), "{a} must pass");
        }
        assert!(!blocked("log", &["log", "--oneline"]));
        assert!(!blocked("diff", &["diff", "--o"]));
    }

    #[test]
    fn no_index_and_abbreviations_are_blocked() {
        for a in ["--no-index", "--no-index=x", "--no-inde", "--no-i"] {
            assert!(blocked("diff", &["diff", a]), "{a} must block");
        }
        assert!(!blocked("diff", &["diff", "--no-color"]));
        assert!(!blocked("log", &["log", "--no-index"]));
    }

    #[test]
    fn paths_after_double_dash_are_not_options() {
        assert!(!blocked("diff", &["diff", "--", "--output=x"]));
        assert!(!blocked("show", &["show", "HEAD", "--", "--ou"]));
    }

    #[test]
    fn other_subcommands_are_untouched() {
        assert!(!blocked("status", &["status", "--output=/x"]));
    }
}

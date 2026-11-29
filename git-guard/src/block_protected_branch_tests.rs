//! Protected-branch policy tests using a real git repository fixture.
//!
//! The fixture must build on every host these tests run on: stock git, and a
//! guarded host where `/usr/bin/git` is the guard itself. It therefore runs no
//! command the guard gates (`git config user.*`, `checkout`, `branch -M`) and
//! sets no gated identity variable. A fixture step that fails panics: a test
//! that cannot build its repository must fail, never pass unexercised.

use super::*;
use crate::args;
use std::path::Path;

fn find_git() -> String {
    for candidate in ["/usr/bin/git", "/usr/local/bin/git"] {
        if Path::new(candidate).is_file() {
            return candidate.to_string();
        }
    }
    let probe = crate::test_git_command("git").arg("--version").output();
    assert!(
        matches!(&probe, Ok(o) if o.status.success()),
        "protected-branch tests need git (/usr/bin/git, /usr/local/bin/git or PATH): {probe:?}"
    );
    "git".to_string()
}

/// One-commit repository whose current branch is `branch`.
struct Fixture {
    _tmp: tempfile::TempDir,
    git: String,
    cwd: String,
}

/// Commit identity comes from the fixture's own global config file. Stock git
/// reads it. A guarded git ignores the caller's global config and injects the
/// provisioned agent identity, so the same steps succeed on both.
fn fixture(branch: &str) -> Fixture {
    let git = find_git();
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let global = tmp.path().join("gitconfig");
    std::fs::create_dir(&repo).expect("create fixture repo dir");
    std::fs::write(
        &global,
        "[user]\n\tname = Protected Branch Test\n\temail = protected@test.local\n",
    )
    .expect("write fixture gitconfig");
    let run = |args: &[&str]| {
        let out = crate::test_git_command(&git)
            .args(args)
            .current_dir(&repo)
            .env("GIT_CONFIG_GLOBAL", &global)
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap_or_else(|e| panic!("fixture: cannot run {git} {args:?}: {e}"));
        assert!(
            out.status.success(),
            "fixture step `{git} {}` failed ({}): {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let initial_branch = format!("--initial-branch={branch}");
    run(&["init", "-q", &initial_branch]);
    std::fs::write(repo.join("file.txt"), b"x").expect("write fixture file");
    run(&["add", "file.txt"]);
    run(&["commit", "-q", "-m", "init"]);
    let cwd = repo.to_string_lossy().to_string();
    assert_eq!(
        get_current_branch(&git, Some(&cwd)).as_deref(),
        Ok(branch),
        "fixture repo must be on {branch}"
    );
    Fixture {
        _tmp: tmp,
        git,
        cwd,
    }
}

fn evaluate(argv: &[&str], git: &str, cwd: &str) -> Result<(), GuardError> {
    let bytes: Vec<&[u8]> = argv.iter().map(|s| s.as_bytes()).collect();
    let state = args::parse_args(&bytes)?;
    let sub = state.subcommand.as_deref().unwrap_or("");
    let os: Vec<OsString> = argv.iter().map(OsString::from).collect();
    check_blocked(&state, sub, &os, git, Some(cwd))
}

/// The fixture spawns real git and `check_blocked` resolves the current branch
/// through it, both of which read the process environment. The bypass-env tests
/// mutate that environment (SKIP, PRE_COMMIT_ALLOW_NO_CONFIG) under this same
/// lock, so every test here must hold it for its whole body: a leaked SKIP made
/// the guard block the fixture's branch probe, which then read as "unprotected"
/// and turned a required block into an allow.
fn env_guard() -> std::sync::MutexGuard<'static, ()> {
    crate::TEST_ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

#[test]
fn every_catalog_entry_classifies_as_protected() {
    for name in PROTECTED_BRANCHES {
        assert!(
            is_protected_branch_name(name),
            "exact catalog entry {name:?} must classify protected"
        );
    }
    for prefix in PROTECTED_BRANCH_PREFIXES {
        let sample = format!("{prefix}1.0");
        assert!(
            is_protected_branch_name(&sample),
            "prefix catalog entry {prefix:?} must classify protected"
        );
    }
}

#[test]
fn classification_is_ascii_case_insensitive() {
    for name in PROTECTED_BRANCHES {
        assert!(is_protected_branch_name(&name.to_ascii_uppercase()));
    }
    for prefix in PROTECTED_BRANCH_PREFIXES {
        let sample = format!("{prefix}x").to_ascii_uppercase();
        assert!(is_protected_branch_name(&sample));
    }
}

#[test]
fn non_ascii_branch_never_matches_ascii_catalog() {
    // U+017F (long s) lowercases to ASCII 's' under Unicode folding, so a
    // naive to_lowercase() would match "release/". ASCII-exact must not.
    assert!(!is_protected_branch_name("relea\u{017f}e/1.0"));
    assert!(!is_protected_branch_name("ma\u{0131}n"));
    assert!(!is_protected_branch_name("\u{212a}ain"));
}

#[test]
fn near_miss_names_do_not_overmatch() {
    for name in [
        "mainline",
        "maintenance",
        "developing",
        "staging2",
        "released",
        "release-1",
        "feature/main",
        "somebranch",
    ] {
        assert!(
            !is_protected_branch_name(name),
            "{name:?} must not be treated as protected"
        );
    }
}

#[test]
fn fixture_branch_detection_separates_protected_from_unprotected() {
    // Guards the fixture itself: an unprotected branch must not block, so a
    // "blocked" verdict below is caused by the branch, not by the fixture.
    let _env_guard = env_guard();
    let fx = fixture("feature/topic");
    let result = evaluate(&["git", "pull"], &fx.git, &fx.cwd);
    assert!(
        result.is_ok(),
        "pull on an unprotected branch should be allowed: {:?}",
        result
    );
}

#[test]
fn protected_branch_pull_without_safe_flag_blocked() {
    let _env_guard = env_guard();
    let fx = fixture("main");
    let result = evaluate(&["git", "pull"], &fx.git, &fx.cwd);
    assert!(
        matches!(result, Err(GuardError::Blocked { .. })),
        "pull on main without --ff-only/--rebase should block: {:?}",
        result
    );
}

#[test]
fn protected_branch_pull_ff_only_allowed() {
    let _env_guard = env_guard();
    let fx = fixture("main");
    let result = evaluate(&["git", "pull", "--ff-only"], &fx.git, &fx.cwd);
    assert!(
        result.is_ok(),
        "pull --ff-only on main should be allowed: {:?}",
        result
    );
}

#[test]
fn protected_branch_merge_without_ff_only_blocked_for_non_root() {
    let _env_guard = env_guard();
    if crate::is_config_privileged() {
        return;
    }
    let fx = fixture("main");
    let result = evaluate(&["git", "merge", "feature"], &fx.git, &fx.cwd);
    assert!(
        matches!(result, Err(GuardError::Blocked { .. })),
        "merge on main without --ff-only should block for non-root: {:?}",
        result
    );
}

#[test]
fn protected_branch_merge_ff_only_allowed() {
    let _env_guard = env_guard();
    let fx = fixture("main");
    let result = evaluate(&["git", "merge", "--ff-only", "feature"], &fx.git, &fx.cwd);
    assert!(
        result.is_ok(),
        "merge --ff-only on main should be allowed: {:?}",
        result
    );
}

#[test]
fn protected_branch_pull_rebase_allowed() {
    let _env_guard = env_guard();
    let fx = fixture("main");
    let result = evaluate(&["git", "pull", "--rebase"], &fx.git, &fx.cwd);
    assert!(
        result.is_ok(),
        "pull --rebase on main should be allowed: {:?}",
        result
    );
}

#[test]
fn protected_branch_pull_rebase_false_blocked() {
    // REQ-GGUARD-061: `--rebase=false` disables rebase and is not safe.
    let _env_guard = env_guard();
    let fx = fixture("main");
    let result = evaluate(&["git", "pull", "--rebase=false"], &fx.git, &fx.cwd);
    assert!(
        matches!(result, Err(GuardError::Blocked { .. })),
        "pull --rebase=false on main should block: {:?}",
        result
    );
}

#[test]
fn protected_branch_pull_ordered_override_blocked() {
    // REQ-GGUARD-061: a later `--no-ff`/`--ff` overrides `--ff-only`.
    let _env_guard = env_guard();
    let fx = fixture("main");
    for argv in [
        &["git", "pull", "--ff-only", "--no-ff"][..],
        &["git", "pull", "--ff-only", "--ff"][..],
        &["git", "pull", "--rebase", "--no-rebase"][..],
    ] {
        let result = evaluate(argv, &fx.git, &fx.cwd);
        assert!(
            matches!(result, Err(GuardError::Blocked { .. })),
            "{argv:?} on main should block: {:?}",
            result
        );
    }
}

#[test]
fn protected_branch_merge_ordered_override_blocked_for_non_root() {
    let _env_guard = env_guard();
    if crate::is_config_privileged() {
        return;
    }
    // REQ-GGUARD-062: a later `--ff`/`--no-ff` overrides `--ff-only`.
    let fx = fixture("main");
    for argv in [
        &["git", "merge", "--ff-only", "--ff", "topic"][..],
        &["git", "merge", "--ff-only", "--no-ff", "topic"][..],
    ] {
        let result = evaluate(argv, &fx.git, &fx.cwd);
        assert!(
            matches!(result, Err(GuardError::Blocked { .. })),
            "{argv:?} on main should block for non-root: {:?}",
            result
        );
    }
}

#[test]
fn protected_branch_release_prefix_pull_blocked() {
    let _env_guard = env_guard();
    let fx = fixture("release/1.0");
    let result = evaluate(&["git", "pull"], &fx.git, &fx.cwd);
    assert!(
        matches!(result, Err(GuardError::Blocked { .. })),
        "pull on release/* without safe flags should block: {:?}",
        result
    );
}

use super::*;

#[test]
fn mutating_subcommands_are_classified() {
    for sub in [
        "am",
        "apply",
        "cherry-pick",
        "checkout",
        "clean",
        "merge",
        "pull",
        "rebase",
        "reset",
        "restore",
        "revert",
        "stash",
        "submodule",
        "switch",
    ] {
        assert!(is_mutating(sub), "{sub} must be classified mutating");
    }
}

#[test]
fn non_mutating_subcommands_are_classified() {
    for sub in [
        "commit", "status", "log", "diff", "fetch", "push", "show", "branch", "tag",
    ] {
        assert!(!is_mutating(sub), "{sub} must not be classified mutating");
    }
}

#[test]
fn immutable_flag_unknown_for_missing_path() {
    assert_eq!(
        immutable_flag(Path::new("/nonexistent-guard-test-path")),
        None
    );
}

#[test]
fn immutable_flag_reads_real_file() {
    let dir = std::env::temp_dir().join(format!("guard-reconcile-test-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let f = dir.join("plain.txt");
    fs::write(&f, b"x").unwrap();
    // A freshly created temp file is never immutable; the ioctl must
    // succeed and report Some(false) on any filesystem that supports
    // inode flags, and None where unsupported. Both are acceptable,
    // but Some(true) is impossible here.
    assert_ne!(immutable_flag(&f), Some(true));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn write_locked_unknown_for_missing_path() {
    assert_eq!(
        write_locked(Path::new("/nonexistent-guard-test-path")),
        None
    );
}

#[test]
fn write_locked_reads_real_file_and_directory() {
    let dir = std::env::temp_dir().join(format!("guard-reconcile-wlock-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let f = dir.join("plain.txt");
    fs::write(&f, b"x").unwrap();
    // Neither a fresh file nor its parent directory carries +i or +a,
    // so the reader must not report a lock. None is acceptable where
    // the filesystem exposes no inode flags.
    assert_ne!(write_locked(&f), Some(true));
    assert_ne!(write_locked(&dir), Some(true));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn run_out_of_scope_repo_yields_no_drift() {
    let dir = std::env::temp_dir().join(format!("guard-reconcile-scope-{}", std::process::id()));
    let git_dir = dir.join(".git");
    fs::create_dir_all(&git_dir).unwrap();
    fs::create_dir_all(dir.join("config")).unwrap();
    fs::write(dir.join("config/policy.yaml"), b"k: v\n").unwrap();
    // /tmp is outside the workspace and not a provisioned remote:
    // reconcile must not touch it and must report no drift.
    let drift = run(&git_dir);
    assert!(drift.is_empty(), "unexpected drift: {:?}", drift);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn root_created_git_dir_is_not_ownership_drift() {
    use std::os::unix::fs::PermissionsExt;
    // lock_at exempts root from the ownership split, so a git dir root
    // creates (clone, init) is never locked. run() must use the same rule
    // or every root clone dies with exit 74 on a fresh 0755 git dir.
    let base = match crate::wsroot::classify_workspace_root(env!("CARGO_MANIFEST_DIR")) {
        crate::wsroot::WorkspaceRoot::Full(r) => std::path::PathBuf::from(r),
        crate::wsroot::WorkspaceRoot::None => std::env::temp_dir(),
    };
    let dir = base.join(format!("guard-reconcile-root-{}", std::process::id()));
    let git_dir = dir.join(".git");
    fs::create_dir_all(&git_dir).unwrap();
    fs::set_permissions(&git_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let drift = run(&git_dir);
    let ownership: Vec<&String> = drift
        .iter()
        .filter(|d| d.contains("git dir mode is") || d.contains("git-dir ACL absent"))
        .collect();
    if nix::unistd::geteuid().as_raw() == 0 {
        assert!(ownership.is_empty(), "root is exempt: {:?}", drift);
    } else if crate::wsroot::is_workspace_path(&dir.to_string_lossy()) {
        assert!(!ownership.is_empty(), "non-root drift must be reported");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn glob_match_semantics() {
    assert!(glob_match("*_exceptions.yaml", "quality_exceptions.yaml"));
    assert!(glob_match("*_exceptions.yaml", "_exceptions.yaml"));
    assert!(!glob_match("*_exceptions.yaml", "exceptions.yaml"));
    assert!(!glob_match("*_exceptions.yaml", "quality_exceptions.yml"));
    assert!(glob_match("exemption_files.yaml", "exemption_files.yaml"));
    assert!(!glob_match("exemption_files.yaml", "other.yaml"));
    assert!(glob_match("*", "anything"));
}

#[test]
fn missing_git_dir_parent_yields_no_drift() {
    let drift = run(Path::new("/"));
    assert!(drift.is_empty());
}

/// Every template Git ships in /usr/share/git-core/templates/hooks/. These are
/// the exact names that produced 14 warnings per mutating operation.
const GIT_SAMPLE_TEMPLATES: [&str; 14] = [
    "applypatch-msg.sample",
    "commit-msg.sample",
    "fsmonitor-watchman.sample",
    "post-update.sample",
    "pre-applypatch.sample",
    "pre-commit.sample",
    "pre-merge-commit.sample",
    "prepare-commit-msg.sample",
    "pre-push.sample",
    "pre-rebase.sample",
    "pre-receive.sample",
    "push-to-checkout.sample",
    "sendemail-validate.sample",
    "update.sample",
];

#[test]
fn every_git_sample_template_is_recognised() {
    for name in GIT_SAMPLE_TEMPLATES {
        assert!(
            is_sample_template(Path::new("/repo/.git/hooks").join(name).as_path()),
            "{name} must be recognised as an inert template"
        );
    }
}

#[test]
fn installed_hook_stages_are_not_templates() {
    // The stages the installer actually seals must stay covered.
    for name in ["pre-commit", "commit-msg", "pre-push", "post-checkout"] {
        assert!(
            !is_sample_template(Path::new("/repo/.git/hooks").join(name).as_path()),
            "{name} is an installed hook, not a template"
        );
    }
}

#[test]
fn hook_policy_paths_keeps_installed_hooks_and_drops_templates() {
    let dir = std::env::temp_dir().join(format!("guard-reconcile-hooks-{}", std::process::id()));
    let git_dir = dir.join(".git");
    let hooks = git_dir.join("hooks");
    fs::create_dir_all(&hooks).unwrap();
    for name in GIT_SAMPLE_TEMPLATES {
        fs::write(hooks.join(name), b"#!/bin/sh\nexit 0\n").unwrap();
    }
    fs::write(hooks.join("pre-commit"), b"#!/bin/sh\nexit 0\n").unwrap();

    let got = hook_policy_paths(&git_dir);

    // The directory itself is always covered, the installed hook is covered,
    // and none of Git's inert templates are.
    assert!(got.contains(&hooks), "hooks dir must stay covered: {got:?}");
    assert!(
        got.contains(&hooks.join("pre-commit")),
        "installed hook must stay covered: {got:?}"
    );
    assert_eq!(got.len(), 2, "templates must be excluded: {got:?}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hook_policy_paths_still_covers_the_directory_when_empty() {
    let dir = std::env::temp_dir().join(format!("guard-reconcile-empty-{}", std::process::id()));
    let git_dir = dir.join(".git");
    fs::create_dir_all(git_dir.join("hooks")).unwrap();
    let got = hook_policy_paths(&git_dir);
    assert_eq!(got, vec![git_dir.join("hooks")]);
    let _ = fs::remove_dir_all(&dir);
}

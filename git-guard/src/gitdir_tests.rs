use super::*;

#[test]
fn needs_lock_flags_non_root_owned() {
    assert!(chown::needs_lock(1000, 1000));
    assert!(chown::needs_lock(1000, 0));
    assert!(!chown::needs_lock(0, 0));
}

#[test]
fn lock_leaves_out_of_scope_git_dir_alone() {
    // REQ-GGUARD-213 (S4): an out-of-scope repo gets no grant and no lock.
    // Real Git runs there as the calling uid with no capability, so the guard
    // never writes access to a caller-chosen path.
    let result = lock(Path::new("/nonexistent-gitdir-1234"));
    assert!(
        result.is_ok(),
        "out-of-scope repo must not be granted: {result:?}"
    );
}

#[test]
#[cfg(feature = "capability-mode")]
fn lock_leaves_the_sealed_deployment_git_dir_alone() {
    use std::os::linux::fs::MetadataExt;
    use std::os::unix::fs::PermissionsExt;
    // The deployment mirror is sealed chattr +i. chown against it fails EPERM,
    // which aborted even a read-only ls-files with exit 3. Without the sealed
    // skip, lock() returns Err here, so this assertion is the regression.
    let sealed = Path::new("/opt/workspace-ci/.git");
    if crate::reconcile::immutable_flag(sealed) != Some(true) {
        return; // no sealed deployment on this host
    }
    let before = std::fs::metadata(sealed).expect("sealed git dir");
    let result = lock(sealed);
    assert!(
        result.is_ok(),
        "a sealed git dir must not be mutated: {result:?}"
    );
    let after = std::fs::metadata(sealed).expect("sealed git dir");
    assert_eq!(before.st_uid(), after.st_uid(), "owner changed");
    assert_eq!(
        before.permissions().mode(),
        after.permissions().mode(),
        "mode changed"
    );
}

#[test]
fn repo_location_args_extracts_c_and_git_dir() {
    use std::ffi::OsString;
    let argv: Vec<&[u8]> = vec![b"git", b"-C", b"/tmp/repo", b"--git-dir=/x/.git", b"status"];
    let state = crate::args::parse_args(&argv).expect("clean leading globals");
    assert_eq!(
        crate::args::repo_location_args(&state),
        &[
            OsString::from("-C"),
            OsString::from("/tmp/repo"),
            OsString::from("--git-dir=/x/.git"),
        ]
    );
    let plain: Vec<&[u8]> = vec![b"git", b"status"];
    assert!(crate::args::repo_location_args(&crate::args::parse_args(&plain).unwrap()).is_empty());
}

#[test]
fn repo_location_args_captures_attached_and_separate_work_tree() {
    use std::ffi::OsString;
    let attached: Vec<&[u8]> = vec![b"git", b"-C/tmp/repo", b"--work-tree=/w", b"status"];
    assert_eq!(
        crate::args::repo_location_args(&crate::args::parse_args(&attached).unwrap()),
        &[
            OsString::from("-C/tmp/repo"),
            OsString::from("--work-tree=/w")
        ]
    );
    let separate: Vec<&[u8]> = vec![
        b"git",
        b"--git-dir",
        b"/g",
        b"--work-tree",
        b"/w",
        b"status",
    ];
    assert_eq!(
        crate::args::repo_location_args(&crate::args::parse_args(&separate).unwrap()),
        &[
            OsString::from("--git-dir"),
            OsString::from("/g"),
            OsString::from("--work-tree"),
            OsString::from("/w"),
        ]
    );
}

#[test]
fn repo_location_args_excludes_post_subcommand_dash_c() {
    // `git commit -C <sha>` reuses a commit message; the trailing -C is not
    // a repository-location option and must not relocate the lock/contract
    // check (REQ-GGUARD-011).
    let argv: Vec<&[u8]> = vec![b"git", b"commit", b"-C", b"HEAD"];
    let state = crate::args::parse_args(&argv).expect("clean commit reuse");
    assert!(crate::args::repo_location_args(&state).is_empty());
}

#[test]
fn cpath_rejects_nul_byte() {
    use std::os::unix::ffi::OsStringExt;
    let bad = std::ffi::OsString::from_vec(vec![b'a', 0, b'b']);
    let p = PathBuf::from(bad);
    let res = chown::cpath(&p);
    assert!(res.is_err());
}

#[test]
fn hardened_git_env_contains_key_overrides() {
    let env = crate::agent_identity::hardened_git_env_pairs(false, false);
    assert!(env.iter().any(|(k, _)| k == "GIT_CONFIG_NOSYSTEM"));
    assert!(env
        .iter()
        .any(|(k, v)| k == "GIT_CONFIG_KEY_1" && v == "core.fsmonitor"));
    assert!(env
        .iter()
        .any(|(k, v)| k == "GIT_CONFIG_VALUE_1" && v.is_empty()));
}

#[test]
fn is_hook_file_detects_hooks() {
    let git_dir = PathBuf::from("/repo/.git");
    assert!(is_hook_file(
        &PathBuf::from("/repo/.git/hooks/pre-commit"),
        &git_dir
    ));
    assert!(is_hook_file(
        &PathBuf::from("/repo/.git/hooks/commit-msg"),
        &git_dir
    ));
    assert!(!is_hook_file(&PathBuf::from("/repo/.git/config"), &git_dir));
    assert!(!is_hook_file(&PathBuf::from("/repo/.git/HEAD"), &git_dir));
    assert!(!is_hook_file(&PathBuf::from("/repo/.git/index"), &git_dir));
}

// --- lock_worktree_globs file-pattern tests ---

#[test]
fn glob_files_no_crash_on_various_inputs() {
    let mut drift = Vec::new();
    lock_worktree_globs(Path::new("/nonexistent-path-1234"), &mut drift);
    assert_eq!(drift.len(), 1, "an unreadable root must be reported");
    let dir = tempfile::tempdir().unwrap();
    let mut clean = Vec::new();
    lock_worktree_globs(dir.path(), &mut clean);
    assert!(clean.is_empty(), "an empty readable root reports nothing");
}

#[test]
fn glob_files_finds_nested_exceptions() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    fs::write(root.join("quality_exceptions.yaml"), b"x").unwrap();
    fs::write(root.join("other.txt"), b"x").unwrap();

    let config_dir = root.join("config");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(config_dir.join("guard_x_exceptions.yaml"), b"x").unwrap();
    fs::write(config_dir.join("normal.yaml"), b"x").unwrap();

    let sub = root.join("vendor").join("sub");
    fs::create_dir_all(&sub).unwrap();
    fs::write(sub.join("deep_exceptions.yaml"), b"x").unwrap();

    lock_worktree_globs(root, &mut Vec::new());

    assert!(root.join("quality_exceptions.yaml").exists());
    assert!(root.join("other.txt").exists());
    assert!(config_dir.join("guard_x_exceptions.yaml").exists());
    assert!(config_dir.join("normal.yaml").exists());
    assert!(sub.join("deep_exceptions.yaml").exists());
}

#[test]
fn glob_files_skips_dotgit() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let git_dir = root.join(".git");
    fs::create_dir_all(&git_dir).unwrap();
    fs::write(git_dir.join("config"), b"[core]").unwrap();
    fs::write(git_dir.join("pre_exceptions.yaml"), b"x").unwrap();
    let exc = root.join("quality_exceptions.yaml");
    fs::write(&exc, b"x").unwrap();

    lock_worktree_globs(root, &mut Vec::new());
    assert!(exc.exists());
}

#[test]
fn glob_files_handles_symlink_exceptions_file() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let real_file = root.join("actual.txt");
    fs::write(&real_file, b"hello").unwrap();
    let link = root.join("link_exceptions.yaml");
    std::os::unix::fs::symlink(&real_file, &link).unwrap();

    lock_worktree_globs(root, &mut Vec::new());

    assert!(real_file.exists());
    assert!(link.exists());
}

#[test]
fn glob_files_handles_broken_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let link = root.join("broken_exceptions.yaml");
    std::os::unix::fs::symlink("/nonexistent", &link).unwrap();

    lock_worktree_globs(root, &mut Vec::new());
}

#[test]
fn glob_files_multiple_patterns_independent() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    fs::write(root.join("foo_exceptions.yaml"), b"x").unwrap();
    fs::write(root.join("bar_exceptions.yaml"), b"x").unwrap();
    fs::write(root.join("other.txt"), b"x").unwrap();

    lock_worktree_globs(root, &mut Vec::new());

    assert!(root.join("foo_exceptions.yaml").exists());
    assert!(root.join("bar_exceptions.yaml").exists());
    assert!(root.join("other.txt").exists());
}

#[test]
fn glob_files_deeply_nested() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let mut cur = root.to_path_buf();
    for i in 0..32 {
        cur = cur.join(format!("depth{}", i));
        fs::create_dir_all(&cur).unwrap();
    }
    let deep_file = cur.join("deep_exceptions.yaml");
    fs::write(&deep_file, b"x").unwrap();

    lock_worktree_globs(root, &mut Vec::new());
    assert!(deep_file.exists());
}

#[test]
fn glob_trees_no_crash_on_nonexistent() {
    let mut drift = Vec::new();
    lock_worktree_globs(Path::new("/nonexistent-path-1234"), &mut drift);
    assert_eq!(drift.len(), 1, "an unreadable root must be reported");
    let dir = tempfile::tempdir().unwrap();
    let mut clean = Vec::new();
    lock_worktree_globs(dir.path(), &mut clean);
    assert!(clean.is_empty(), "an empty readable root reports nothing");
}

#[test]
fn glob_trees_skips_dotgit() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let git_dir = root.join(".git");
    fs::create_dir_all(&git_dir).unwrap();
    fs::write(git_dir.join("config"), b"[core]").unwrap();

    lock_worktree_globs(root, &mut Vec::new());

    assert!(git_dir.join("config").exists());
}

#[test]
fn glob_trees_does_not_lock_plain_dirs() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let normal = root.join("src");
    fs::create_dir_all(&normal).unwrap();
    fs::write(normal.join("main.rs"), b"fn main() {}").unwrap();

    lock_worktree_globs(root, &mut Vec::new());

    assert!(normal.join("main.rs").exists());
}

// --- glob_match tests ---

#[test]
fn glob_match_exact() {
    assert!(glob_match("foo.yaml", "foo.yaml"));
    assert!(!glob_match("foo.yaml", "bar.yaml"));
}

#[test]
fn glob_match_suffix_wildcard() {
    assert!(glob_match("*_exceptions.yaml", "foo_exceptions.yaml"));
    assert!(glob_match("*_exceptions.yaml", "x_exceptions.yaml"));
    assert!(!glob_match("*_exceptions.yaml", "exceptions.yaml"));
    assert!(!glob_match("*_exceptions.yaml", "foo_exceptions.txt"));
}

#[test]
fn glob_match_prefix_wildcard() {
    assert!(glob_match("guard_*", "guard_paths.yaml"));
    assert!(glob_match("guard_*", "guard_"));
    assert!(!glob_match("guard_*", "myguard_foo"));
    assert!(!glob_match("guard_*", "guard"));
}

#[test]
fn glob_match_middle_wildcard() {
    assert!(glob_match("a*c", "abc"));
    assert!(glob_match("a*c", "abbc"));
    assert!(glob_match("a*c", "ac"));
    assert!(!glob_match("a*c", "ab"));
    assert!(!glob_match("a*c", "bc"));
}

#[test]
fn glob_match_multiple_wildcards() {
    assert!(glob_match("a*b*c", "abc"));
    assert!(glob_match("a*b*c", "aXbYc"));
    assert!(glob_match("a*b*c", "aXbYcZc"));
    assert!(!glob_match("a*b*c", "aXbY"));
}

#[test]
fn glob_match_wildcard_only() {
    assert!(glob_match("*", "anything"));
    assert!(glob_match("*", ""));
}

#[test]
fn glob_match_empty_pattern() {
    assert!(glob_match("", ""));
    assert!(!glob_match("", "x"));
}

// --- file_lock_mode tests ---

#[test]
fn file_lock_mode_preserves_user_exec() {
    assert_eq!(file_lock_mode(0o744), 0o744);
}

#[test]
fn file_lock_mode_preserves_group_exec() {
    assert_eq!(file_lock_mode(0o654), 0o654);
}

#[test]
fn file_lock_mode_preserves_other_exec() {
    assert_eq!(file_lock_mode(0o647), 0o645);
}

#[test]
fn file_lock_mode_preserves_all_exec() {
    assert_eq!(file_lock_mode(0o755), 0o755);
}

#[test]
fn file_lock_mode_strips_write_bits_from_group_other() {
    let mode = file_lock_mode(0o777);
    assert_eq!(mode & 0o022, 0);
    assert_eq!(mode & 0o111, 0o111);
    assert_eq!(mode & 0o644, 0o644);
}

#[test]
fn file_lock_mode_no_exec_stays_644() {
    assert_eq!(file_lock_mode(0o644), 0o644);
    assert_eq!(file_lock_mode(0o600), 0o644);
}

#[test]
fn file_lock_mode_zero_mode_becomes_644() {
    assert_eq!(file_lock_mode(0o000), 0o644);
}

#[test]
fn file_lock_mode_preserves_only_exec_ignores_setuid_setgid_sticky() {
    let mode = file_lock_mode(0o4755);
    assert_eq!(mode, 0o755);
    let mode = file_lock_mode(0o2755);
    assert_eq!(mode, 0o755);
    let mode = file_lock_mode(0o1755);
    assert_eq!(mode, 0o755);
}

#[test]
fn file_lock_mode_user_exec_only() {
    assert_eq!(file_lock_mode(0o700), 0o744);
}

#[test]
fn file_lock_mode_group_exec_only() {
    assert_eq!(file_lock_mode(0o070), 0o654);
}

#[test]
fn file_lock_mode_other_exec_only() {
    assert_eq!(file_lock_mode(0o007), 0o645);
}

// --- lock_glob_trees exec-bit structure tests ---

// --- lock_in_scope tests ---

#[test]
fn lock_scope_skips_unrelated_tmp_repo() {
    let dir = tempfile::tempdir().unwrap();
    assert!(!lock_in_scope(dir.path()));
}

// The positive lock-scope cases (a path under the recorded workspace
// root) are covered by the classify_against tests in exec_tests.rs.

#[test]
fn glob_trees_does_not_crash_on_large_dir_hierarchy() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    for i in 0..10 {
        let sub = root.join(format!("depth{}", i));
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("file.txt"), b"x").unwrap();
    }

    lock_worktree_globs(root, &mut Vec::new());
}

#[test]
fn glob_trees_handles_empty_root() {
    let dir = tempfile::tempdir().unwrap();
    let mut drift = Vec::new();
    lock_worktree_globs(dir.path(), &mut drift);
    assert!(drift.is_empty());
}

#[test]
fn glob_trees_handles_root_is_file() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("not_a_dir");
    fs::write(&f, b"x").unwrap();
    let mut drift = Vec::new();
    lock_worktree_globs(&f, &mut drift);
    assert!(drift.is_empty(), "a non-directory root is skipped");
}

#[test]
fn lock_policy_dirs_claims_the_directory_and_its_yaml_children() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let config = root.join("config");
    fs::create_dir_all(&config).unwrap();
    let policy = config.join("shell_guard_policy.yaml");
    fs::write(&policy, b"x").unwrap();
    let template = config.join("agent-git-identity.example");
    fs::write(&template, b"x").unwrap();
    let nested = root.join("src").join("config");
    fs::create_dir_all(&nested).unwrap();
    let nested_file = nested.join("app.yaml");
    fs::write(&nested_file, b"x").unwrap();

    let mut drift = Vec::new();
    chown::lock_policy_dirs(root, &mut drift);

    if nix::unistd::geteuid().as_raw() == 0 {
        assert!(drift.is_empty(), "unexpected drift: {drift:?}");
        let d = fs::symlink_metadata(&config).unwrap();
        assert_eq!(
            (d.st_uid(), d.st_gid()),
            (0, 0),
            "the directory is the control"
        );
        assert_eq!(d.st_mode() & 0o777, 0o755);
        let p = fs::symlink_metadata(&policy).unwrap();
        assert_eq!((p.st_uid(), p.st_gid()), (0, 0));
        assert_eq!(p.st_mode() & 0o777, 0o644);
        let t = fs::symlink_metadata(&template).unwrap();
        assert_ne!(t.st_uid(), 0, "a non-policy child keeps its own owner");
        let n = fs::symlink_metadata(&nested_file).unwrap();
        assert_ne!(
            n.st_uid(),
            0,
            "the declaration is repository-root-relative: src/config is ordinary worktree"
        );
    } else {
        assert!(
            drift.iter().any(|d| d.contains("policy dir lock failed")),
            "an unprivileged lock must surface the ownership failure: {drift:?}"
        );
    }
}

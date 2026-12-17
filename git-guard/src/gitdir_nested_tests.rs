use std::fs;

use super::{is_nested_repo, lock_worktree_globs};

#[test]
fn nested_repo_detected_by_dotgit_dir_or_file() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("plain");
    fs::create_dir_all(&plain).unwrap();
    assert!(!is_nested_repo(&plain));

    let repo = dir.path().join("repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    assert!(is_nested_repo(&repo));

    let worktree = dir.path().join("worktree");
    fs::create_dir_all(&worktree).unwrap();
    fs::write(
        worktree.join(".git"),
        b"gitdir: /tmp/repo/.git/worktrees/wt",
    )
    .unwrap();
    assert!(is_nested_repo(&worktree));
}

#[test]
fn glob_files_skips_nested_repo_tree() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let nested = root.join("projects").join("child");
    fs::create_dir_all(nested.join(".git")).unwrap();
    fs::write(nested.join("quality_exceptions.yaml"), b"x").unwrap();

    let mut drift = Vec::new();
    lock_worktree_globs(root, &mut drift);
    assert!(
        drift.is_empty(),
        "nested repo must not be walked: {drift:?}"
    );
    assert!(nested.join("quality_exceptions.yaml").exists());
}

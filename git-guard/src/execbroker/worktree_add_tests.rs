//! REQ-GGUARD-241/242: only Git's own `worktree add` children, only in a new
//! and empty worktree of the same repository.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use super::{
    child_approved, child_shape, is_linked_git_dir, resolve_target, worktree_root, GIT_DIR_HINT,
};
use crate::lineage::{Issuer, ParentScope, SealedParent};

const OID: &str = "0123456789abcdef0123456789abcdef01234567";
const RESET: &[&str] = &["git", "reset", "--hard", "--no-recurse-submodules"];

fn argv(parts: &[&str]) -> Vec<OsString> {
    parts.iter().map(OsString::from).collect()
}

struct Fixture {
    _dir: tempfile::TempDir,
    main: PathBuf,
    linked: PathBuf,
    root: PathBuf,
}

/// The on-disk state Git leaves just before it forks its first child.
fn fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let base = fs::canonicalize(dir.path()).expect("canonical tempdir");
    let main = base.join("repo/.git");
    let linked = main.join("worktrees/wt");
    let root = base.join("wt");
    fs::create_dir_all(&linked).expect("linked git dir");
    fs::create_dir(&root).expect("worktree root");
    let gitfile = root.join(".git");
    fs::write(&gitfile, format!("gitdir: {}\n", linked.display())).expect("gitfile");
    fs::write(linked.join("gitdir"), format!("{}\n", gitfile.display())).expect("gitdir");
    fs::write(linked.join("commondir"), "../..\n").expect("commondir");
    fs::write(linked.join("locked"), "initializing").expect("locked");
    Fixture {
        _dir: dir,
        main,
        linked,
        root,
    }
}

fn resolve(f: &Fixture, args: &[&str], parent: &Path) -> Option<super::NewWorktree> {
    let hint = f.root.join(".git").display().to_string();
    resolve_target(&argv(args), &[(GIT_DIR_HINT.to_string(), hint)], parent)
}

#[test]
fn only_the_shapes_git_generates_match() {
    for ok in [
        vec!["git", "update-ref", "HEAD", OID],
        vec!["git", "symbolic-ref", "HEAD", "refs/heads/a/b"],
        vec!["git", "symbolic-ref", "HEAD", "refs/heads/a", "--quiet"],
        RESET.to_vec(),
        vec![
            "git",
            "reset",
            "--hard",
            "--no-recurse-submodules",
            "--quiet",
        ],
    ] {
        assert!(child_shape(&argv(&ok)), "{ok:?}");
    }
    for bad in [
        vec!["git", "update-ref", "HEAD", "main"],
        vec!["git", "update-ref", "refs/heads/main", OID],
        vec!["git", "update-ref", "-d", "HEAD"],
        vec!["git", "symbolic-ref", "HEAD", "refs/tags/v1"],
        vec!["git", "symbolic-ref", "HEAD", "refs/heads/"],
        vec!["git", "reset", "--hard"],
        vec![
            "git",
            "reset",
            "--hard",
            "--no-recurse-submodules",
            "HEAD~1",
        ],
        vec![
            "git",
            "-C",
            "/x",
            "reset",
            "--hard",
            "--no-recurse-submodules",
        ],
        vec!["git", "clean", "-fdx"],
        vec!["git"],
    ] {
        assert!(!child_shape(&argv(&bad)), "{bad:?}");
    }
}

#[test]
fn approval_needs_both_the_shape_and_the_attested_scope() {
    let attested = Issuer::Brokered(Some(SealedParent::new_worktree()));
    assert!(child_approved(&argv(RESET), attested));
    assert!(!child_approved(
        &argv(&["git", "reset", "--hard"]),
        attested
    ));
    assert!(!child_approved(&argv(RESET), Issuer::Typed));
    assert!(!child_approved(&argv(RESET), Issuer::Brokered(None)));
    for (op, scope) in [
        ("merge", ParentScope::SameRepo),
        ("worktree", ParentScope::SameRepo),
        ("submodule", ParentScope::NestedRepo),
    ] {
        let other = Issuer::Brokered(Some(SealedParent { op, scope }));
        assert!(!child_approved(&argv(RESET), other), "{op} {scope:?}");
    }
}

#[test]
fn the_engine_allows_the_child_and_still_blocks_the_typed_verb() {
    let attested = Issuer::Brokered(Some(SealedParent::new_worktree()));
    let run = |args: &[&str], issuer| {
        crate::block::check_categories(args[1], &argv(args), None, issuer).is_ok()
    };
    for args in [
        RESET,
        &["git", "update-ref", "HEAD", OID],
        &["git", "symbolic-ref", "HEAD", "refs/heads/a"],
    ] {
        assert!(run(args, attested), "{args:?}");
        assert!(!run(args, Issuer::Typed), "typed {args:?}");
        assert!(!run(args, Issuer::Brokered(None)), "unattested {args:?}");
    }
}

#[test]
fn a_new_worktree_resolves_to_itself_and_not_the_main_checkout() {
    let f = fixture();
    let got = resolve(&f, RESET, &f.main).expect("new worktree");
    assert_eq!(got.git_dir, f.linked);
    assert_eq!(got.root, f.root);
    // `worktree add` may itself run from a linked worktree.
    let other = f.main.join("worktrees/other");
    fs::create_dir(&other).expect("other linked git dir");
    fs::write(other.join("commondir"), "../..\n").expect("commondir");
    assert!(resolve(&f, RESET, &other).is_some());
}

#[test]
fn a_worktree_with_any_content_is_refused() {
    let f = fixture();
    fs::write(f.root.join("work.txt"), "unsaved").expect("file");
    assert_eq!(resolve(&f, RESET, &f.main), None);

    let f = fixture();
    fs::write(f.linked.join("index"), "").expect("index");
    assert_eq!(resolve(&f, RESET, &f.main), None);

    let f = fixture();
    fs::remove_file(f.linked.join("locked")).expect("remove the lock file");
    assert_eq!(resolve(&f, RESET, &f.main), None);
}

#[test]
fn a_forged_hint_is_refused() {
    let f = fixture();
    let g = fixture();
    // Another repository's worktree.
    assert_eq!(resolve(&g, RESET, &f.main), None);
    // The main checkout, a missing hint, and a symlinked gitfile.
    let main_hint = [(GIT_DIR_HINT.to_string(), f.main.display().to_string())];
    assert_eq!(resolve_target(&argv(RESET), &main_hint, &f.main), None);
    assert_eq!(resolve_target(&argv(RESET), &[], &f.main), None);
    let alias = f.root.parent().expect("base").join("alias");
    fs::create_dir(&alias).expect("alias dir");
    std::os::unix::fs::symlink(f.root.join(".git"), alias.join(".git")).expect("symlink");
    let link = alias.join(".git").display().to_string();
    let hint = [(GIT_DIR_HINT.to_string(), link)];
    assert_eq!(resolve_target(&argv(RESET), &hint, &f.main), None);
    // A gitfile the linked git dir does not point back to.
    fs::write(f.linked.join("gitdir"), "/elsewhere/.git\n").expect("gitdir");
    assert_eq!(resolve(&f, RESET, &f.main), None);
}

#[test]
fn a_linked_git_dir_maps_to_its_own_checkout() {
    let f = fixture();
    assert!(is_linked_git_dir(&f.linked));
    assert!(!is_linked_git_dir(&f.main));
    assert_eq!(worktree_root(&f.linked), Some(f.root.clone()));
    assert_eq!(
        worktree_root(&f.main).as_deref(),
        f.main.parent(),
        "an ordinary repository is unchanged"
    );
    fs::remove_file(f.linked.join("gitdir")).expect("remove record");
    assert_eq!(worktree_root(&f.linked), None, "no record, no guess");
}

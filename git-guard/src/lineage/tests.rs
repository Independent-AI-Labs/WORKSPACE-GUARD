//! REQ-GGUARD-239: the guard's own attestation is the only thing that
//! authorizes a brokered child, and it is bound to the parent's repository.

use std::ffi::OsString;
use std::path::Path;

use super::{repo_scope, Issuer, ParentScope, SealedParent};
use crate::child::{
    internal_plumbing_approved, internal_stash_approved, parent_is_pull_rebase,
    submodule_pin_checkout_allowed, submodule_pin_fetch_allowed,
};

const OID: &str = "0123456789abcdef0123456789abcdef01234567";

fn argv(parts: &[&str]) -> Vec<OsString> {
    parts.iter().map(OsString::from).collect()
}

fn parent(op: &'static str, scope: ParentScope) -> Issuer {
    Issuer::Brokered(Some(SealedParent { op, scope }))
}

fn same(op: &'static str) -> Issuer {
    parent(op, ParentScope::SameRepo)
}

/// A worktree with a `.git` directory. Returns the tempdir and the git dir.
fn repo() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let git_dir = dir.path().join(".git");
    std::fs::create_dir(&git_dir).expect("git dir");
    (dir, git_dir)
}

#[test]
fn merge_parent_authorizes_the_internal_stash_snapshot() {
    // The reported failure: a non-root `git merge --no-ff` forks
    // `git stash create`, which must pass when the guard attests the parent.
    for op in ["merge", "rebase", "am", "pull"] {
        for verb in ["create", "apply"] {
            assert!(
                internal_stash_approved("stash", &argv(&["git", "stash", verb]), same(op)),
                "stash {verb} under a sealed {op} must be authorized"
            );
        }
    }
    let result = crate::block::check_categories(
        "stash",
        &argv(&["git", "stash", "create"]),
        None,
        same("merge"),
    );
    assert!(result.is_ok(), "engine must allow the snapshot: {result:?}");
}

#[test]
fn an_unattested_brokered_request_authorizes_nothing() {
    // No parent means no authorization. It never falls back to the typed
    // `/proc` probe, so a brokered request cannot borrow the guard's lineage.
    let none = Issuer::Brokered(None);
    assert!(!internal_stash_approved(
        "stash",
        &argv(&["git", "stash", "create"]),
        none
    ));
    assert!(!internal_plumbing_approved(
        "update-index",
        &argv(&["git", "update-index"]),
        none
    ));
    assert!(!parent_is_pull_rebase(none));
    assert!(!submodule_pin_checkout_allowed(
        &argv(&["git", "checkout", "-q", "-f", OID]),
        none
    ));
    assert!(!submodule_pin_fetch_allowed(
        &argv(&["git", "fetch", "origin", OID]),
        none
    ));
    if crate::is_config_privileged() {
        return;
    }
    let result =
        crate::block::check_categories("stash", &argv(&["git", "stash", "create"]), None, none);
    assert!(
        matches!(result, Err(crate::GuardError::Blocked { .. })),
        "an unattested stash create must stay blocked: {result:?}"
    );
}

#[test]
fn a_merge_parent_does_not_widen_the_stash_verbs() {
    // Only Git's own snapshot and restore verbs. Everything a caller would
    // type stays sudo-gated even under an attested merge.
    for verb in ["push", "pop", "save", "drop", "clear", "list", "show"] {
        assert!(
            !internal_stash_approved("stash", &argv(&["git", "stash", verb]), same("merge")),
            "stash {verb} must never be an internal snapshot"
        );
    }
    assert!(!internal_stash_approved(
        "stash",
        &argv(&["git", "stash"]),
        same("merge")
    ));
}

#[test]
fn the_parent_op_must_match_the_exemption() {
    // A sealed `stash` parent is reachable only by root, and it does not
    // authorize a nested stash. Unrelated parents authorize nothing.
    for op in ["stash", "submodule", "submodule--helper"] {
        assert!(!internal_stash_approved(
            "stash",
            &argv(&["git", "stash", "create"]),
            same(op)
        ));
    }
    assert!(parent_is_pull_rebase(same("pull")));
    for op in ["merge", "rebase", "am", "stash", "submodule"] {
        assert!(!parent_is_pull_rebase(same(op)), "{op} is not a pull");
    }
}

#[test]
fn plumbing_is_authorized_only_for_index_and_object_verbs() {
    for op in ["stash", "merge", "rebase", "am", "pull"] {
        assert!(internal_plumbing_approved(
            "update-index",
            &argv(&["git", "update-index"]),
            same(op)
        ));
    }
    for sub in ["reset", "clean", "gc", "prune", "reflog", "filter-branch"] {
        assert!(
            !internal_plumbing_approved(sub, &argv(&["git", sub]), same("merge")),
            "{sub} must never be plumbing-exempt"
        );
        if crate::is_config_privileged() {
            continue;
        }
        let result = crate::block::check_categories(sub, &argv(&["git", sub]), None, same("merge"));
        assert!(
            matches!(result, Err(crate::GuardError::Blocked { .. })),
            "{sub} must stay blocked under an attested merge: {result:?}"
        );
    }
    assert!(!internal_plumbing_approved(
        "update-index",
        &argv(&["git", "update-index"]),
        same("submodule")
    ));
}

#[test]
fn a_nested_repository_parent_authorizes_only_the_submodule_pin() {
    let nested = |op| parent(op, ParentScope::NestedRepo);
    assert!(submodule_pin_checkout_allowed(
        &argv(&["git", "checkout", "-q", "-f", OID]),
        nested("submodule")
    ));
    assert!(submodule_pin_fetch_allowed(
        &argv(&["git", "fetch", "origin", OID]),
        nested("submodule--helper")
    ));
    // The same nested scope never carries the same-repository exemptions.
    assert!(!internal_stash_approved(
        "stash",
        &argv(&["git", "stash", "create"]),
        nested("merge")
    ));
    assert!(!internal_plumbing_approved(
        "update-index",
        &argv(&["git", "update-index"]),
        nested("merge")
    ));
    assert!(!parent_is_pull_rebase(nested("pull")));
}

#[test]
fn repo_scope_binds_the_request_to_the_parent_repository() {
    let (_a, git_a) = repo();
    let (_b, git_b) = repo();
    for privileged in [false, true] {
        assert_eq!(
            repo_scope(&git_a, &git_a, privileged),
            Some(ParentScope::SameRepo)
        );
        // The cross-repository case: a child of a Git running in one repo
        // aims its request at another. No parent, for anyone.
        assert_eq!(repo_scope(&git_b, &git_a, privileged), None);
        assert_eq!(repo_scope(&git_a, &git_b, privileged), None);
        // An unresolvable path denies.
        assert_eq!(
            repo_scope(Path::new("/nonexistent/x/.git"), &git_a, privileged),
            None
        );
        assert_eq!(
            repo_scope(&git_a, Path::new("/nonexistent/x/.git"), privileged),
            None
        );
    }
}

#[test]
fn repo_scope_sees_through_a_symlinked_spelling() {
    let (dir, git_dir) = repo();
    let link = dir.path().join("alias");
    std::os::unix::fs::symlink(&git_dir, &link).expect("symlink");
    assert_eq!(
        repo_scope(&link, &git_dir, false),
        Some(ParentScope::SameRepo)
    );
}

#[test]
fn a_nested_repository_counts_only_for_operator_root() {
    let (dir, git_dir) = repo();
    // A submodule's git dir under the superproject's `.git/modules`, and a
    // repository nested in the worktree.
    let module = git_dir.join("modules").join("sub");
    std::fs::create_dir_all(&module).expect("module dir");
    let inner = dir.path().join("vendor").join(".git");
    std::fs::create_dir_all(&inner).expect("inner git dir");
    for nested in [&module, &inner] {
        assert_eq!(repo_scope(nested, &git_dir, false), None);
        assert_eq!(
            repo_scope(nested, &git_dir, true),
            Some(ParentScope::NestedRepo)
        );
    }
    // The reverse direction is never nested: the parent is not inside the
    // request.
    assert_eq!(repo_scope(&git_dir, &inner, true), None);
}

#[test]
fn attest_requires_a_known_op_and_both_repositories() {
    let (_a, git_a) = repo();
    let (_b, git_b) = repo();
    let got = SealedParent::attest("merge", Some(&git_a), Some(&git_a));
    assert_eq!(
        got,
        Some(SealedParent {
            op: "merge",
            scope: ParentScope::SameRepo
        })
    );
    // Verbs that never fork an authorized child are never parents.
    for op in ["commit", "reset", "clean", "checkout", "fetch", "push", ""] {
        assert_eq!(
            SealedParent::attest(op, Some(&git_a), Some(&git_a)),
            None,
            "{op:?} must not be a parent"
        );
    }
    assert_eq!(SealedParent::attest("merge", None, Some(&git_a)), None);
    assert_eq!(SealedParent::attest("merge", Some(&git_a), None), None);
    assert_eq!(
        SealedParent::attest("merge", Some(&git_b), Some(&git_a)),
        None
    );
}

#[test]
fn a_typed_issuer_under_the_test_harness_is_never_a_git_child() {
    // The harness parent is cargo, not the sealed real Git.
    assert!(!Issuer::Typed.parent_runs(&["merge", "rebase", "am", "pull", "stash"], true));
    assert_eq!(Issuer::of(None), Issuer::Typed);
}

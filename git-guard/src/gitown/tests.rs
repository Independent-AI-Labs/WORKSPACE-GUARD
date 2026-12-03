use super::*;
use std::fs;

fn caller_uid() -> Uid {
    Uid::from_raw(nix::unistd::geteuid().as_raw())
}

fn make_git_dir(dir: &Path) -> std::path::PathBuf {
    let git_dir = dir.join(".git");
    fs::create_dir_all(git_dir.join("hooks")).expect("hooks");
    fs::create_dir_all(git_dir.join("objects")).expect("objects");
    fs::create_dir_all(git_dir.join("refs")).expect("refs");
    fs::write(git_dir.join("config"), "[core]\n").expect("config");
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").expect("HEAD");
    fs::write(git_dir.join("hooks").join("pre-commit"), "#!/bin/sh\n").expect("hook");
    fs::write(git_dir.join("objects").join("aa"), "x").expect("object");
    git_dir
}

fn acl_of(path: &Path) -> Vec<u8> {
    gitacl::read_acl(path, &gitacl::access_attr())
        .expect("acl read")
        .expect("acl present")
}

#[test]
fn policy_names_are_an_allowlist() {
    for name in [
        "config",
        "config.worktree",
        "hooks",
        "info",
        "commondir",
        "gitdir",
    ] {
        assert!(is_policy_name(name), "{name} must be policy");
    }
    for name in [
        "objects",
        "refs",
        "logs",
        "index",
        "HEAD",
        "packed-refs",
        "COMMIT_EDITMSG",
    ] {
        assert!(!is_policy_name(name), "{name} must be mutable");
    }
}

#[test]
fn git_dir_mode_is_root_owned_and_not_sticky() {
    assert_eq!(GIT_DIR_MODE, 0o775);
    assert_eq!(
        GIT_DIR_MODE & 0o1000,
        0,
        "sticky would refuse the confined rename of a root-owned index"
    );
    assert_eq!(
        GIT_DIR_MODE & 0o022,
        0o020,
        "group write comes from the ACL mask"
    );
}

/// Mutable state shares the git dir owner by design (SPEC-GIT-WSGIT 4): the
/// guard reconciles root ownership on every invocation and `wsgit` reaches the
/// content through the named ACL grant.
#[test]
fn mutable_file_owner_equals_the_git_dir_owner() {
    let dir = tempfile::tempdir().expect("tempdir");
    let git_dir = make_git_dir(dir.path());
    let wsgit = caller_uid();
    apply(&git_dir, wsgit, wsgit);
    if nix::unistd::geteuid().as_raw() != 0 {
        return;
    }
    let dir_uid = fs::metadata(&git_dir).expect("git dir").st_uid();
    for name in ["HEAD", "objects", "refs", "objects/aa"] {
        let meta = fs::metadata(git_dir.join(name)).expect(name);
        assert_eq!(
            meta.st_uid(),
            dir_uid,
            "{name} must share the git dir owner"
        );
    }
}

#[test]
fn apply_root_owns_mutable_state_and_grants_wsgit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let git_dir = make_git_dir(dir.path());
    let wsgit = caller_uid();
    apply(&git_dir, wsgit, wsgit);
    if nix::unistd::geteuid().as_raw() != 0 {
        return;
    }

    let head = fs::metadata(git_dir.join("HEAD")).expect("HEAD");
    assert_eq!(head.st_uid(), 0);
    assert_eq!(head.st_gid(), 0);
    assert_eq!(head.st_mode() & 0o777, MUTABLE_FILE_MODE);
    assert!(gitacl::grants_named_user(
        &acl_of(&git_dir.join("HEAD")),
        wsgit,
        gitacl::PERM_READ | gitacl::PERM_WRITE
    ));

    let refs = fs::metadata(git_dir.join("refs")).expect("refs");
    assert_eq!(refs.st_uid(), 0);
    assert_eq!(refs.st_mode() & 0o777, MUTABLE_DIR_MODE);
    assert!(gitacl::grants_named_user(
        &acl_of(&git_dir.join("refs")),
        wsgit,
        gitacl::PERM_RWX
    ));

    assert!(gitacl::grants_named_user(
        &acl_of(&git_dir),
        wsgit,
        gitacl::PERM_RWX
    ));
}

/// A file is data, never a program: the Git identity gets rw, not rwx.
#[test]
fn mutable_file_acl_does_not_grant_execute() {
    let entries = gitacl::mutable_file_entries(Uid::from_raw(997));
    let named = entries
        .iter()
        .find(|e| e.tag == gitacl::TAG_USER && e.id == 997)
        .expect("named wsgit entry");
    assert_eq!(named.perm & gitacl::PERM_EXEC, 0);
    assert_eq!(named.perm & gitacl::PERM_WRITE, gitacl::PERM_WRITE);
}

#[test]
fn apply_reports_drift_when_root_ownership_is_not_permitted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let git_dir = make_git_dir(dir.path());
    let wsgit = caller_uid();
    let drift = apply(&git_dir, wsgit, wsgit);
    if nix::unistd::geteuid().as_raw() == 0 {
        assert!(drift.is_empty(), "unexpected drift: {drift:?}");
        let meta = fs::metadata(&git_dir).expect("git dir");
        assert_eq!(meta.st_uid(), 0);
        assert_eq!(meta.st_mode() & 0o7777, GIT_DIR_MODE);
        let config = fs::metadata(git_dir.join("config")).expect("config");
        assert_eq!(config.st_uid(), 0);
    } else {
        assert!(
            drift.iter().any(|d| d.contains("root ownership failed")),
            "an unprivileged apply must surface the ownership failure: {drift:?}"
        );
    }
}

#[test]
fn check_reports_a_missing_acl_and_wrong_mode() {
    let dir = tempfile::tempdir().expect("tempdir");
    let git_dir = dir.path().join(".git");
    fs::create_dir_all(&git_dir).expect("git dir");
    // The create mode depends on the caller's umask and any inherited default
    // ACL, so pin a mode that is wrong under every GIT_DIR_MODE.
    fs::set_permissions(&git_dir, fs::Permissions::from_mode(0o700)).expect("chmod");
    let drift = check(&git_dir, caller_uid());
    assert!(
        drift.iter().any(|d| d.contains("ACL absent")),
        "unexpected: {drift:?}"
    );
    assert!(
        drift.iter().any(|d| d.contains("mode")),
        "unexpected: {drift:?}"
    );
}

#[test]
fn check_accepts_the_git_dir_acl_and_mutable_state() {
    let dir = tempfile::tempdir().expect("tempdir");
    let git_dir = make_git_dir(dir.path());
    let wsgit = caller_uid();
    apply(&git_dir, wsgit, wsgit);
    let drift = check(&git_dir, wsgit);
    if nix::unistd::geteuid().as_raw() != 0 {
        assert!(
            drift.iter().any(|d| d.contains("expected root:root")),
            "an unprivileged apply cannot reach the invariant: {drift:?}"
        );
        return;
    }
    // A fixture cannot be sealed: setting the immutable flag needs
    // CAP_LINUX_IMMUTABLE, which the guard deliberately does not hold. Every
    // remaining drift must be that one, so the ownership split itself is clean.
    assert!(!drift.is_empty(), "unsealed policy must be reported");
    assert!(
        drift.iter().all(|d| d.contains("not sealed immutable")),
        "unexpected drift: {drift:?}"
    );
}

/// Without a sticky bit the immutable seal is the only thing protecting a
/// root-owned policy entry from the confined identity's rename. The check must
/// name every unsealed policy path and the repair that seals it.
#[test]
fn check_reports_unsealed_policy_paths() {
    let dir = tempfile::tempdir().expect("tempdir");
    let git_dir = make_git_dir(dir.path());
    let drift = check(&git_dir, caller_uid());
    for name in ["config", "hooks"] {
        assert!(
            drift
                .iter()
                .any(|d| d.contains(name) && d.contains("not sealed immutable")),
            "{name} must be reported unsealed: {drift:?}"
        );
    }
    assert!(
        drift.iter().any(|d| d.contains("sudo make deploy-guard")),
        "the repair must be named: {drift:?}"
    );
    assert!(
        !drift
            .iter()
            .any(|d| d.contains("not sealed immutable") && d.contains("HEAD")),
        "mutable state is never sealed: {drift:?}"
    );
}

/// Root ownership without the named grant locks the Git identity out. The
/// check must see the missing ACL, not just the owner.
#[test]
fn check_reports_mutable_state_without_the_wsgit_grant() {
    let dir = tempfile::tempdir().expect("tempdir");
    let git_dir = make_git_dir(dir.path());
    let drift = check(&git_dir, Uid::from_raw(u32::MAX));
    assert!(
        drift
            .iter()
            .any(|d| d.contains("HEAD") && d.contains("mutable ACL")),
        "a missing mutable ACL must be reported: {drift:?}"
    );
}

#[test]
fn check_reports_mutable_state_that_is_not_root_owned() {
    let dir = tempfile::tempdir().expect("tempdir");
    let git_dir = make_git_dir(dir.path());
    let drift = check(&git_dir, caller_uid());
    if nix::unistd::geteuid().as_raw() == 0 {
        assert!(
            drift.iter().any(|d| d.contains("mutable ACL")),
            "root-owned state still needs the grant: {drift:?}"
        );
    } else {
        assert!(
            drift.iter().any(|d| d.contains("expected root:root")),
            "agent-owned mutable state must be reported: {drift:?}"
        );
    }
}

#[test]
fn apply_owns_object_store_descendants_not_just_the_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let git_dir = make_git_dir(dir.path());
    let fanout = git_dir.join("objects").join("bb");
    fs::create_dir_all(&fanout).expect("fanout");
    let object = fanout.join("cc");
    fs::write(&object, "x").expect("object");
    fs::set_permissions(&fanout, fs::Permissions::from_mode(0o700)).expect("fanout mode");
    fs::set_permissions(&object, fs::Permissions::from_mode(0o600)).expect("object mode");
    let wsgit = caller_uid();
    let drift = apply(&git_dir, wsgit, wsgit);
    if nix::unistd::geteuid().as_raw() != 0 {
        assert!(
            drift.iter().any(|d| d.contains("/objects:")),
            "the walk must enter the object store even when chown is refused: {drift:?}"
        );
        return;
    }
    assert!(drift.is_empty(), "unexpected drift: {drift:?}");
    assert_eq!(
        fs::metadata(&fanout).expect("fanout").st_uid(),
        0,
        "a pre-existing fan-out dir keeps its old owner unless the walk reaches it"
    );
    assert_eq!(fs::metadata(&object).expect("object").st_uid(), 0);
    assert_eq!(
        fs::metadata(&fanout).expect("fanout").st_mode() & 0o777,
        MUTABLE_DIR_MODE,
        "a pruned object store leaves fan-out dirs unwritable by the Git identity"
    );
    assert_eq!(
        fs::metadata(&object).expect("object").st_mode() & 0o777,
        MUTABLE_FILE_MODE
    );
    assert!(gitacl::grants_named_user(
        &acl_of(&object),
        wsgit,
        gitacl::PERM_READ | gitacl::PERM_WRITE
    ));
}

#[test]
fn check_descends_into_the_object_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let git_dir = make_git_dir(dir.path());
    let fanout = git_dir.join("objects").join("bb");
    fs::create_dir_all(&fanout).expect("fanout");
    let object = fanout.join("cc");
    fs::write(&object, "x").expect("object");
    let drift = check(&git_dir, Uid::from_raw(u32::MAX));
    assert!(
        drift.iter().any(|d| d.contains("objects/bb/cc")),
        "a top-level-only check cannot see a nested object: {drift:?}"
    );
}

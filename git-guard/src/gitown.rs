//! Git-dir ownership split (REQ-GGUARD-188/189/190, SPEC-GIT-WSGIT 4).
//!
//! Root owns the policy-bearing paths. The dedicated `wsgit` identity owns
//! mutable Git state. `.git` itself stays root-owned and sticky with an ACL
//! granting `wsgit` write, so `wsgit` can create its own entries but cannot
//! unlink root-owned policy files or remove the sticky bit.

use std::fs;
use std::os::linux::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use nix::unistd::{Gid, Uid};

use crate::gitacl;

/// `.git` directory mode: root-owned, sticky, group bits equal to the ACL mask.
pub const GIT_DIR_MODE: u32 = 0o1775;
const MUTABLE_FILE_MODE: u32 = 0o664;
const MUTABLE_DIR_MODE: u32 = 0o775;
/// A gitfile (`.git` as a regular file) is a policy file, never a directory.
const POLICY_FILE_MODE: u32 = 0o644;

/// Allowlist of policy names directly under the git dir. Everything else is
/// mutable state owned by `wsgit`.
const POLICY_NAMES: &[&str] = &[
    "config",
    "config.worktree",
    "hooks",
    "info",
    "commondir",
    "gitdir",
];

pub fn is_policy_name(name: &str) -> bool {
    POLICY_NAMES.contains(&name)
}

/// Apply the ownership split and the ACLs. Returns drift descriptions; an
/// empty vector means the invariant holds.
///
/// A symlink at the git dir is refused: the guard holds `CAP_CHOWN` and
/// `CAP_FOWNER`, so following it would aim the split at an arbitrary target
/// (REQ-GGUARD-210, S1/S2). A regular file is a gitfile (submodule or linked
/// worktree): it is locked as a root-owned policy file and the real gitdir is
/// resolved from its pointer (REQ-GGUARD-212, S3).
pub fn apply(git_dir: &Path, wsgit: Uid, gid: Gid, agent: Uid) -> Vec<String> {
    let mut drift = Vec::new();
    let meta = match fs::symlink_metadata(git_dir) {
        Ok(m) => m,
        Err(e) => {
            drift.push(format!("{}: stat failed: {e}", git_dir.display()));
            return drift;
        }
    };
    if meta.is_symlink() {
        drift.push(format!(
            "{}: git dir is a symlink; refused",
            git_dir.display()
        ));
        return drift;
    }
    if meta.is_file() {
        if let Err(e) = own_root_file(git_dir, POLICY_FILE_MODE) {
            drift.push(format!(
                "{}: gitfile ownership failed: {e}",
                git_dir.display()
            ));
        }
        match resolve_gitfile(git_dir) {
            Some(real) => apply_dir(&real, git_dir.parent(), wsgit, gid, agent, &mut drift),
            None => drift.push(format!("{}: gitfile pointer unreadable", git_dir.display())),
        }
        return drift;
    }
    let worktree = if git_dir.file_name().and_then(|n| n.to_str()) == Some(".git") {
        git_dir.parent()
    } else {
        None
    };
    apply_dir(git_dir, worktree, wsgit, gid, agent, &mut drift);
    drift
}

/// Read the `gitdir: <path>` pointer from a gitfile, resolved relative to the
/// gitfile's own directory. Returns None when the pointer is absent or malformed.
fn resolve_gitfile(gitfile: &Path) -> Option<std::path::PathBuf> {
    let text = fs::read_to_string(gitfile).ok()?;
    let line = text.lines().next()?;
    let target = line.strip_prefix("gitdir:")?.trim();
    if target.is_empty() {
        return None;
    }
    let path = std::path::Path::new(target);
    Some(if path.is_absolute() {
        path.to_path_buf()
    } else {
        gitfile.parent()?.join(path)
    })
}

fn apply_dir(
    git_dir: &Path,
    worktree: Option<&Path>,
    wsgit: Uid,
    gid: Gid,
    agent: Uid,
    drift: &mut Vec<String>,
) {
    if let Err(e) = own_root_dir(git_dir, GIT_DIR_MODE) {
        drift.push(format!("{}: root ownership failed: {e}", git_dir.display()));
    }
    if let Err(e) = gitacl::ensure_git_dir_acl(git_dir, wsgit) {
        drift.push(format!("{}: git-dir ACL failed: {e}", git_dir.display()));
    }
    if let Ok(entries) = fs::read_dir(git_dir) {
        for ent in entries.flatten() {
            let path = ent.path();
            let name = match path.file_name().and_then(|n| n.to_str()) {
                Some(n) => n.to_owned(),
                None => continue,
            };
            if is_policy_name(&name) {
                crate::gitdir::lock_root_tree(&path, git_dir);
            } else {
                own_wsgit_tree(&path, wsgit, gid, drift);
            }
        }
    }
    if let Some(worktree) = worktree {
        gitacl::own_worktree_acls(worktree, wsgit, agent, drift);
    }
}

/// Verify the split without writing. Checks the git dir itself, its ACL, and
/// the ownership class of every top-level entry.
pub fn check(git_dir: &Path, wsgit: Uid, gid: Gid) -> Vec<String> {
    let mut drift = Vec::new();
    match fs::symlink_metadata(git_dir) {
        Ok(meta) => {
            if meta.st_uid() != 0 || meta.st_gid() != 0 {
                drift.push(format!(
                    "{}: git dir is not root-owned ({}:{})",
                    git_dir.display(),
                    meta.st_uid(),
                    meta.st_gid()
                ));
            }
            if meta.st_mode() & 0o7777 != GIT_DIR_MODE {
                drift.push(format!(
                    "{}: git dir mode is {:o}, expected {:o}",
                    git_dir.display(),
                    meta.st_mode() & 0o7777,
                    GIT_DIR_MODE
                ));
            }
        }
        Err(e) => drift.push(format!("{}: stat failed: {e}", git_dir.display())),
    }
    match gitacl::read_acl(git_dir, &gitacl::access_attr()) {
        Ok(Some(raw)) => {
            if !gitacl::grants_named_user(&raw, wsgit, gitacl::PERM_RWX) {
                drift.push(format!(
                    "{}: git-dir ACL does not grant wsgit rwx",
                    git_dir.display()
                ));
            }
        }
        Ok(None) => drift.push(format!("{}: git-dir ACL absent", git_dir.display())),
        Err(e) => drift.push(format!("{}: ACL read failed: {e}", git_dir.display())),
    }
    if let Ok(entries) = fs::read_dir(git_dir) {
        for ent in entries.flatten() {
            let path = ent.path();
            let name = match path.file_name().and_then(|n| n.to_str()) {
                Some(n) => n.to_owned(),
                None => continue,
            };
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if is_policy_name(&name) {
                if meta.st_uid() != 0 {
                    drift.push(format!("{}: policy path is not root-owned", path.display()));
                }
                continue;
            }
            check_mutable_tree(&path, wsgit, gid, &mut drift);
        }
    }
    drift
}

/// Verify a whole mutable subtree, not just its top level. A top-level-only
/// check reported healthy while every object fan-out dir beneath it was still
/// agent-owned, which left the confined identity unable to write a single
/// pre-existing object. Root ownership stays tolerated, as before.
fn check_mutable_tree(path: &Path, wsgit: Uid, gid: Gid, drift: &mut Vec<String>) {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return,
    };
    if meta.is_symlink() {
        return;
    }
    let uid = meta.st_uid();
    if uid != wsgit.as_raw() && uid != 0 {
        drift.push(format!(
            "{}: mutable path is owned by uid {}, expected wsgit",
            path.display(),
            uid
        ));
    } else if uid == wsgit.as_raw() && meta.st_gid() != gid.as_raw() {
        drift.push(format!(
            "{}: mutable path gid is {}, expected wsgit gid {}",
            path.display(),
            meta.st_gid(),
            gid.as_raw()
        ));
    }
    if meta.is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            for ent in entries.flatten() {
                check_mutable_tree(&ent.path(), wsgit, gid, drift);
            }
        }
    }
}

/// Root-own a directory. No-follow ownership; a symlink is an error, not a
/// quiet skip, so the caller cannot aim the split at an arbitrary target.
fn own_root_dir(path: &Path, mode: u32) -> std::io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "git dir is a symlink; refused",
        ));
    }
    if !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "git dir is not a directory",
        ));
    }
    if meta.st_uid() != 0 || meta.st_gid() != 0 {
        crate::linux_ffi::lchown(path, 0, 0)?;
    }
    if meta.st_mode() & 0o7777 != mode {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

/// Root-own a regular policy file (a gitfile). Never applies a directory mode.
fn own_root_file(path: &Path, mode: u32) -> std::io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_symlink() || !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "gitfile is not a regular file",
        ));
    }
    if meta.st_uid() != 0 || meta.st_gid() != 0 {
        crate::linux_ffi::lchown(path, 0, 0)?;
    }
    if meta.st_mode() & 0o7777 != mode {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

fn own_wsgit_tree(path: &Path, wsgit: Uid, gid: Gid, drift: &mut Vec<String>) {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return,
    };
    // A symlink is never chowned. `chown(2)` follows the link, which would hand
    // ownership of an arbitrary target to the Git identity (REQ-GGUARD-210, S1).
    if meta.is_symlink() {
        return;
    }
    if meta.st_uid() != wsgit.as_raw() || meta.st_gid() != gid.as_raw() {
        if let Err(e) = crate::linux_ffi::lchown(path, wsgit.as_raw(), gid.as_raw()) {
            drift.push(format!("{}: wsgit ownership failed: {}", path.display(), e));
            return;
        }
    }
    if meta.is_dir() {
        if meta.st_mode() & 0o777 != MUTABLE_DIR_MODE {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(MUTABLE_DIR_MODE));
        }
        // Every descendant is owned too. A content-addressed store cannot be
        // owned at the directory level only: pre-existing fan-out dirs keep
        // their old owner, and MUTABLE_DIR_MODE gives "other" no write, so the
        // confined identity could not write a single pre-existing object.
        if let Ok(entries) = fs::read_dir(path) {
            for ent in entries.flatten() {
                own_wsgit_tree(&ent.path(), wsgit, gid, drift);
            }
        }
    } else if meta.st_mode() & 0o777 != MUTABLE_FILE_MODE {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(MUTABLE_FILE_MODE));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn caller_uid() -> Uid {
        Uid::from_raw(nix::unistd::geteuid().as_raw())
    }

    fn caller_gid() -> Gid {
        Gid::from_raw(nix::unistd::getegid().as_raw())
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
    fn git_dir_mode_is_root_owned_and_sticky() {
        assert_eq!(GIT_DIR_MODE, 0o1775);
        assert_ne!(GIT_DIR_MODE & 0o1000, 0, "sticky bit must be set");
        assert_eq!(
            GIT_DIR_MODE & 0o022,
            0o020,
            "group write comes from the ACL mask"
        );
    }

    #[test]
    fn apply_owns_mutable_state_as_the_git_identity() {
        let dir = tempfile::tempdir().expect("tempdir");
        let git_dir = make_git_dir(dir.path());
        let wsgit = caller_uid();
        apply(&git_dir, wsgit, caller_gid(), wsgit);

        let head = fs::metadata(git_dir.join("HEAD")).expect("HEAD");
        assert_eq!(head.st_uid(), wsgit.as_raw());
        assert_eq!(head.st_mode() & 0o777, 0o664);
        let refs = fs::metadata(git_dir.join("refs")).expect("refs");
        assert_eq!(refs.st_uid(), wsgit.as_raw());
        assert_eq!(refs.st_mode() & 0o777, 0o775);
        let objects = fs::metadata(git_dir.join("objects")).expect("objects");
        assert_eq!(objects.st_uid(), wsgit.as_raw());
        let raw = gitacl::read_acl(&git_dir, &gitacl::access_attr())
            .expect("acl read")
            .expect("acl present");
        assert!(gitacl::grants_named_user(&raw, wsgit, gitacl::PERM_RWX));
    }

    #[test]
    fn apply_reports_drift_when_root_ownership_is_not_permitted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let git_dir = make_git_dir(dir.path());
        let wsgit = caller_uid();
        let drift = apply(&git_dir, wsgit, caller_gid(), wsgit);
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
        let drift = check(&git_dir, caller_uid(), caller_gid());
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
    fn check_accepts_the_git_dir_acl_and_mutable_ownership() {
        let dir = tempfile::tempdir().expect("tempdir");
        let git_dir = make_git_dir(dir.path());
        let wsgit = caller_uid();
        apply(&git_dir, wsgit, caller_gid(), wsgit);
        let drift = check(&git_dir, wsgit, caller_gid());
        assert!(
            !drift.iter().any(|d| d.contains("ACL")),
            "unexpected ACL drift: {drift:?}"
        );
        assert!(
            !drift.iter().any(|d| d.contains("mutable path")),
            "unexpected mutable drift: {drift:?}"
        );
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
        apply(&git_dir, wsgit, caller_gid(), wsgit);
        assert_eq!(
            fs::metadata(&fanout).expect("fanout").st_mode() & 0o777,
            MUTABLE_DIR_MODE,
            "a pruned object store leaves fan-out dirs unwritable by the Git identity"
        );
        assert_eq!(
            fs::metadata(&object).expect("object").st_mode() & 0o777,
            MUTABLE_FILE_MODE
        );
    }

    #[test]
    fn check_descends_into_the_object_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let git_dir = make_git_dir(dir.path());
        let fanout = git_dir.join("objects").join("bb");
        fs::create_dir_all(&fanout).expect("fanout");
        let object = fanout.join("cc");
        fs::write(&object, "x").expect("object");
        let drift = check(&git_dir, Uid::from_raw(u32::MAX), caller_gid());
        assert!(
            drift.iter().any(|d| d.contains("objects/bb/cc")),
            "a top-level-only check cannot see a nested object: {drift:?}"
        );
    }

    #[test]
    fn check_reports_a_gid_that_is_not_the_provisioned_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let git_dir = make_git_dir(dir.path());
        let wsgit = caller_uid();
        apply(&git_dir, wsgit, caller_gid(), wsgit);
        let wrong = Gid::from_raw(caller_gid().as_raw().wrapping_add(1));
        let drift = check(&git_dir, wsgit, wrong);
        assert!(
            drift.iter().any(|d| d.contains("gid")),
            "the wsgit gid must be verified, never derived from the uid: {drift:?}"
        );
    }
}

//! Git-dir ownership split (REQ-GGUARD-188/189/190/234, SPEC-GIT-WSGIT 4).
//!
//! Root owns every path under the git dir. Mutable Git state carries a named
//! ACL granting `wsgit` write instead of `wsgit` ownership. `.git` itself is
//! root-owned and group-writable, with an ACL granting `wsgit` write.
//!
//! The directory carries no sticky bit. With `fs.protected_regular=2` a sticky
//! group-writable `.git` forces mutable state to be root-owned, because
//! `may_create_in_sticky` refuses `O_CREAT` on an existing file whose owner
//! differs from both the directory owner and the caller. The kernel's
//! `check_sticky` then refuses `wsgit`'s rename of that root-owned entry: its
//! exemptions are caller-owns-directory, caller-owns-victim and `CAP_FOWNER`,
//! and it has no directory-owner-equals-victim-owner exemption. Git writes the
//! index by renaming `index.lock` over `index`, so a sticky `.git` made every
//! confined commit fail with `unable to write new index file`.
//!
//! Policy paths are sealed immutable instead. Immutability blocks unlink and
//! rename per entry, so it protects `config`, `hooks` and `info` without
//! restricting the mutable state beside them. The guard reads the flag but
//! never sets it: `CAP_LINUX_IMMUTABLE` would also let it clear the audit
//! sink's append-only flag (REQ-GGUARD-222). Sealing belongs to the installer.

use std::fs;
use std::os::linux::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use nix::unistd::Uid;

use crate::gitacl;

/// `.git` directory mode: root-owned, group bits equal to the ACL mask.
pub const GIT_DIR_MODE: u32 = 0o775;
const MUTABLE_FILE_MODE: u32 = 0o664;
const MUTABLE_DIR_MODE: u32 = 0o775;
/// A gitfile (`.git` as a regular file) is a policy file, never a directory.
const POLICY_FILE_MODE: u32 = 0o644;

/// Allowlist of policy names directly under the git dir: root-owned and sealed
/// immutable by the installer. Everything else is mutable state: root-owned,
/// unlocked, with a named `wsgit` ACL grant.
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
pub fn apply(git_dir: &Path, wsgit: Uid, agent: Uid) -> Vec<String> {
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
            Some(real) => apply_dir(&real, git_dir.parent(), wsgit, agent, &mut drift),
            None => drift.push(format!("{}: gitfile pointer unreadable", git_dir.display())),
        }
        return drift;
    }
    let worktree = if git_dir.file_name().and_then(|n| n.to_str()) == Some(".git") {
        git_dir.parent()
    } else {
        None
    };
    apply_dir(git_dir, worktree, wsgit, agent, &mut drift);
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
                crate::gitdir::lock_root_tree(&path, git_dir, drift);
            } else {
                own_mutable_tree(&path, wsgit, drift);
            }
        }
    }
    if let Some(worktree) = worktree {
        gitacl::own_worktree_acls(worktree, wsgit, agent, drift);
    }
}

/// Verify the split without writing. Checks the git dir itself, its ACL, and
/// the ownership class of every top-level entry.
pub fn check(git_dir: &Path, wsgit: Uid) -> Vec<String> {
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
                // REQ-GGUARD-242: Git creates a linked worktree's pointers at
                // run time, after the installer sealed the repository. They
                // stay root-owned; only the seal is not required.
                let pointer = matches!(name.as_str(), "commondir" | "gitdir")
                    && crate::worktree_add::is_linked_git_dir(git_dir);
                if !pointer && crate::reconcile::immutable_flag(&path) != Some(true) {
                    drift.push(format!(
                        "{}: policy path is not sealed immutable; repair: sudo make deploy-guard",
                        path.display()
                    ));
                }
                continue;
            }
            check_mutable_tree(&path, wsgit, &mut drift);
        }
    }
    drift
}

/// Verify a whole mutable subtree, not just its top level. A top-level-only
/// check reported healthy while every object fan-out dir beneath it was still
/// agent-owned, which left the confined identity unable to write a single
/// pre-existing object. Mutable state must be root-owned AND carry the named
/// `wsgit` grant: ownership alone would lock the Git identity out, and the ACL
/// alone would leave the tree outside the recorded root-owned design.
fn check_mutable_tree(path: &Path, wsgit: Uid, drift: &mut Vec<String>) {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return,
    };
    if meta.is_symlink() {
        return;
    }
    if meta.st_uid() != 0 || meta.st_gid() != 0 {
        drift.push(format!(
            "{}: mutable path is {}:{}, expected root:root",
            path.display(),
            meta.st_uid(),
            meta.st_gid()
        ));
    }
    let (want_perm, want_mode) = if meta.is_dir() {
        (gitacl::PERM_RWX, MUTABLE_DIR_MODE)
    } else {
        (gitacl::PERM_READ | gitacl::PERM_WRITE, MUTABLE_FILE_MODE)
    };
    if meta.st_mode() & 0o777 != want_mode {
        drift.push(format!(
            "{}: mutable mode is {:o}, expected {:o}",
            path.display(),
            meta.st_mode() & 0o777,
            want_mode
        ));
    }
    match gitacl::read_acl(path, &gitacl::access_attr()) {
        Ok(Some(raw)) if gitacl::grants_named_user(&raw, wsgit, want_perm) => {}
        Ok(_) => drift.push(format!(
            "{}: mutable ACL does not grant wsgit the required access",
            path.display()
        )),
        Err(e) => drift.push(format!("{}: mutable ACL unreadable: {e}", path.display())),
    }
    if meta.is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            for ent in entries.flatten() {
                check_mutable_tree(&ent.path(), wsgit, drift);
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

/// Root-own a mutable subtree and grant `wsgit` access through a named ACL.
///
/// Root ownership is the recorded design for git-dir metadata (SPEC-GIT-WSGIT
/// 4): the guard reconciles it on every invocation, and `wsgit` reaches the
/// content through the named grant rather than through ownership. The group
/// bits carry the ACL mask, so the mode stays group-writable.
fn own_mutable_tree(path: &Path, wsgit: Uid, drift: &mut Vec<String>) {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return,
    };
    // A symlink is never chowned. `chown(2)` follows the link, which would hand
    // ownership of an arbitrary target to the Git identity (REQ-GGUARD-210, S1).
    if meta.is_symlink() {
        return;
    }
    if meta.st_uid() != 0 || meta.st_gid() != 0 {
        if let Err(e) = crate::linux_ffi::lchown(path, 0, 0) {
            drift.push(format!("{}: root ownership failed: {}", path.display(), e));
            return;
        }
    }
    let (mode, entries) = if meta.is_dir() {
        (MUTABLE_DIR_MODE, gitacl::mutable_dir_entries(wsgit))
    } else {
        (MUTABLE_FILE_MODE, gitacl::mutable_file_entries(wsgit))
    };
    if meta.st_mode() & 0o777 != mode {
        if let Err(e) = fs::set_permissions(path, fs::Permissions::from_mode(mode)) {
            drift.push(format!("{}: mutable mode failed: {}", path.display(), e));
        }
    }
    if let Err(e) = gitacl::ensure_acl(path, &gitacl::access_attr(), &entries) {
        drift.push(format!("{}: mutable ACL failed: {}", path.display(), e));
    }
    if meta.is_dir() {
        // Every descendant is owned too. A content-addressed store cannot be
        // owned at the directory level only: pre-existing fan-out dirs keep
        // their old owner, and MUTABLE_DIR_MODE gives "other" no write, so the
        // confined identity could not write a single pre-existing object.
        if let Ok(entries) = fs::read_dir(path) {
            for ent in entries.flatten() {
                own_mutable_tree(&ent.path(), wsgit, drift);
            }
        }
    }
}

#[cfg(test)]
mod tests;

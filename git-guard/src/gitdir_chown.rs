//! Ownership primitives for the capability-mode lock (REQ-GGUARD-121).
//!
//! Every call is a safe nix or std wrapper: no pointer juggling, no raw
//! errno, no unsafe block. Symlink handling is explicit at each call site.

use std::ffi::CString;
use std::fs;
use std::os::linux::fs::MetadataExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use nix::fcntl::AtFlags;
use nix::unistd::{chown, fchownat, Gid, Uid};

/// True when an entry is not yet root-owned and must be claimed.
pub(crate) fn needs_lock(uid: u32, gid: u32) -> bool {
    uid != 0 || gid != 0
}

pub(crate) fn cpath(path: &Path) -> std::io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "nul byte in path"))
}

/// chown(2) following symlinks, used only on paths already verified
/// non-symlink by the caller (lock_dir/lock_file check `meta.is_symlink()`
/// first and divert symlinks to lchown_root).
pub(crate) fn chown_root(path: &Path) -> std::io::Result<()> {
    chown(path, Some(Uid::from_raw(0)), Some(Gid::from_raw(0)))
        .map_err(|e| std::io::Error::from_raw_os_error(e as i32))
}

/// lchown(2) semantics without following symlinks: required for symlinks so
/// the link itself is claimed rather than its target. `fchownat(2)` with
/// `AT_SYMLINK_NOFOLLOW` is exactly `lchown`; nix exposes this safely. The
/// path is passed as a `CStr`, so non-UTF-8 bytes survive unchanged.
pub(crate) fn lchown_root(path: &Path) -> std::io::Result<()> {
    let c = cpath(path)?;
    fchownat(
        None,
        c.as_c_str(),
        Some(Uid::from_raw(0)),
        Some(Gid::from_raw(0)),
        AtFlags::AT_SYMLINK_NOFOLLOW,
    )
    .map_err(|e| std::io::Error::from_raw_os_error(e as i32))
}

/// chmod(2) via std::fs::set_permissions, which is symlink-following. Callers
/// check `meta.is_symlink()` before calling, so this never operates on a link.
pub(crate) fn chmod(path: &Path, mode: u32) -> std::io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

/// Claim one entry as root:root at `mode`, preserving nothing else.
///
/// A failure is returned, never discarded: a policy path left agent-owned
/// while the guard reports success is the defect this signature exists to
/// prevent (Rule 13, REQ-GGUARD-198).
pub(crate) fn claim(path: &Path, meta: &fs::Metadata, mode: u32) -> std::io::Result<()> {
    if meta.is_symlink() {
        return lchown_root(path);
    }
    if needs_lock(meta.st_uid(), meta.st_gid()) {
        chown_root(path)?;
        return chmod(path, mode);
    }
    if meta.st_uid() == 0 && meta.st_gid() == 0 && (meta.st_mode() & 0o777) != mode {
        return chmod(path, mode);
    }
    Ok(())
}

/// Claim the declared policy directories (SPEC-GIT-WSGIT 4.4.2,
/// REQ-GGUARD-238). The directory itself is the control: POSIX unlink
/// permission comes from the parent, so a root-owned policy file inside an
/// agent-writable directory can be removed and recreated agent-owned without
/// a write ever touching the original inode.
///
/// Non-recursive, and only at the repository root. The directory and its
/// direct children ending in `POLICY_DIR_CHILD_SUFFIX` are claimed; every
/// other child keeps its own owner, so `*.example`, `*.toml`, `*.bak.*` and
/// subdirectories stay agent-editable.
pub(crate) fn lock_policy_dirs(root: &Path, drift: &mut Vec<String>) {
    for entry in crate::POLICY_DIR_PATHS {
        let dir = root.join(entry);
        let meta = match fs::symlink_metadata(&dir) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.is_symlink() || !meta.is_dir() {
            continue;
        }
        if let Err(e) = claim(&dir, &meta, super::DIR_MODE) {
            drift.push(format!("{}: policy dir lock failed: {e}", dir.display()));
        }
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => {
                drift.push(format!("{}: policy dir read failed: {e}", dir.display()));
                continue;
            }
        };
        for ent in entries.flatten() {
            let path = ent.path();
            let name = match path.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => continue,
            };
            if !name.ends_with(crate::reconcile::POLICY_DIR_CHILD_SUFFIX) {
                continue;
            }
            let ent_meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    drift.push(format!("{}: policy stat failed: {e}", path.display()));
                    continue;
                }
            };
            if ent_meta.is_symlink() || !ent_meta.is_file() {
                continue;
            }
            if let Err(e) = claim(&path, &ent_meta, super::FILE_MODE) {
                drift.push(format!("{}: policy lock failed: {e}", path.display()));
            }
        }
    }
}

//! POSIX ACL maintenance for the Git ownership split (REQ-GGUARD-189..191,
//! SPEC-GIT-WSGIT 4.3/4.4/4.5).
//!
//! ACLs are read and written through the `system.posix_acl_access` and
//! `system.posix_acl_default` extended attributes. The binary format is a
//! little-endian u32 version (2) followed by 8-byte entries: u16 tag, u16
//! permission, u32 id (0xffffffff when the entry is not named).

use std::ffi::CString;
use std::fs;
use std::os::linux::fs::MetadataExt;
use std::path::Path;

use nix::unistd::Uid;

use crate::linux_ffi;

pub const TAG_USER_OBJ: u16 = 0x01;
pub const TAG_USER: u16 = 0x02;
pub const TAG_GROUP_OBJ: u16 = 0x04;
pub const TAG_GROUP: u16 = 0x08;
pub const TAG_MASK: u16 = 0x10;
pub const TAG_OTHER: u16 = 0x20;

pub const PERM_READ: u16 = 4;
pub const PERM_WRITE: u16 = 2;
pub const PERM_EXEC: u16 = 1;
pub const PERM_RWX: u16 = PERM_READ | PERM_WRITE | PERM_EXEC;
pub const PERM_RX: u16 = PERM_READ | PERM_EXEC;

const NO_ID: u32 = u32::MAX;
const ACL_VERSION: u32 = 2;
const ENTRY_LEN: usize = 8;
const MAX_ACL_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AclEntry {
    pub tag: u16,
    pub perm: u16,
    pub id: u32,
}

impl AclEntry {
    pub fn new(tag: u16, perm: u16, id: u32) -> Self {
        Self { tag, perm, id }
    }
}

pub fn access_attr() -> CString {
    CString::new("system.posix_acl_access").expect("static attribute name")
}

pub fn default_attr() -> CString {
    CString::new("system.posix_acl_default").expect("static attribute name")
}

pub fn encode(entries: &[AclEntry]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + entries.len() * ENTRY_LEN);
    out.extend_from_slice(&ACL_VERSION.to_le_bytes());
    for e in entries {
        out.extend_from_slice(&e.tag.to_le_bytes());
        out.extend_from_slice(&e.perm.to_le_bytes());
        out.extend_from_slice(&e.id.to_le_bytes());
    }
    out
}

/// Decode a raw ACL attribute, rejecting any structurally invalid encoding.
///
/// Version and length alone are not enough: a duplicate named entry or an
/// unknown tag would let a malformed grant pass for a valid one, and the
/// kernel's own parser is not the only consumer of this buffer. The base
/// entries must appear exactly once, a mask is required whenever a named
/// entry exists, and a named id must be unique within its tag.
pub fn decode(buf: &[u8]) -> Option<Vec<AclEntry>> {
    if buf.len() < 4 || buf.len() % ENTRY_LEN != 4 % ENTRY_LEN {
        return None;
    }
    let version = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if version != ACL_VERSION {
        return None;
    }
    let mut out = Vec::new();
    let mut rest = &buf[4..];
    while rest.len() >= ENTRY_LEN {
        let tag = u16::from_le_bytes([rest[0], rest[1]]);
        let perm = u16::from_le_bytes([rest[2], rest[3]]);
        let id = u32::from_le_bytes([rest[4], rest[5], rest[6], rest[7]]);
        if perm & !7 != 0 {
            return None;
        }
        match tag {
            TAG_USER_OBJ | TAG_GROUP_OBJ | TAG_MASK | TAG_OTHER => {
                if id != NO_ID || out.iter().any(|e: &AclEntry| e.tag == tag) {
                    return None;
                }
            }
            TAG_USER | TAG_GROUP => {
                if id == NO_ID || out.iter().any(|e: &AclEntry| e.tag == tag && e.id == id) {
                    return None;
                }
            }
            _ => return None,
        }
        out.push(AclEntry::new(tag, perm, id));
        rest = &rest[ENTRY_LEN..];
    }
    let named = out.iter().any(|e| e.tag == TAG_USER || e.tag == TAG_GROUP);
    let has = |tag: u16| out.iter().any(|e| e.tag == tag);
    if !has(TAG_USER_OBJ) || !has(TAG_GROUP_OBJ) || !has(TAG_OTHER) {
        return None;
    }
    if named && !has(TAG_MASK) {
        return None;
    }
    Some(out)
}

/// True when the encoded ACL grants `uid` the named-user entry with `perm`.
pub fn grants_named_user(buf: &[u8], uid: Uid, perm: u16) -> bool {
    match decode(buf) {
        Some(entries) => entries
            .iter()
            .any(|e| e.tag == TAG_USER && e.id == uid.as_raw() && e.perm & perm == perm),
        None => false,
    }
}

/// `.git` access ACL: root owns the directory and `wsgit` may create, rename and
/// remove its own entries. Policy paths are sealed immutable by the installer,
/// which protects them per entry without a sticky bit on the directory
/// (REQ-GGUARD-234).
pub fn git_dir_entries(wsgit: Uid) -> Vec<AclEntry> {
    vec![
        AclEntry::new(TAG_USER_OBJ, PERM_RWX, NO_ID),
        AclEntry::new(TAG_USER, PERM_RWX, wsgit.as_raw()),
        AclEntry::new(TAG_GROUP_OBJ, PERM_RX, NO_ID),
        AclEntry::new(TAG_MASK, PERM_RWX, NO_ID),
        AclEntry::new(TAG_OTHER, PERM_RX, NO_ID),
    ]
}

/// Access ACL for a mutable git-state FILE: root owns it and `wsgit` may write.
///
/// The group bits carry the ACL mask, so the mode stays group-writable. The
/// directory is not sticky: the kernel's `check_sticky` would refuse `wsgit`'s
/// rename of a root-owned entry, and Git writes the index by renaming
/// `index.lock` over it (REQ-GGUARD-234). `wsgit` reaches the content through
/// the named entry, bounded by the mask.
pub fn mutable_file_entries(wsgit: Uid) -> Vec<AclEntry> {
    vec![
        AclEntry::new(TAG_USER_OBJ, PERM_READ | PERM_WRITE, NO_ID),
        AclEntry::new(TAG_USER, PERM_READ | PERM_WRITE, wsgit.as_raw()),
        AclEntry::new(TAG_GROUP_OBJ, PERM_READ | PERM_WRITE, NO_ID),
        AclEntry::new(TAG_MASK, PERM_READ | PERM_WRITE, NO_ID),
        AclEntry::new(TAG_OTHER, PERM_READ, NO_ID),
    ]
}

/// Access ACL for a mutable git-state DIRECTORY: root owns it, `wsgit` may
/// create and remove its own entries. Same reasoning as
/// [`mutable_file_entries`].
pub fn mutable_dir_entries(wsgit: Uid) -> Vec<AclEntry> {
    vec![
        AclEntry::new(TAG_USER_OBJ, PERM_RWX, NO_ID),
        AclEntry::new(TAG_USER, PERM_RWX, wsgit.as_raw()),
        AclEntry::new(TAG_GROUP_OBJ, PERM_RWX, NO_ID),
        AclEntry::new(TAG_MASK, PERM_RWX, NO_ID),
        AclEntry::new(TAG_OTHER, PERM_RX, NO_ID),
    ]
}

/// Access ACL that adds `wsgit` and the owning agent while preserving the
/// existing owner, group and other permission bits. Used for worktree entries
/// the guard does not own.
///
/// Both principals are named. A clone runs real Git as `wsgit`, so every file
/// it writes is `wsgit`-owned; naming only `wsgit` left the agent with the
/// `other` bits and made the whole cloned worktree read-only.
pub fn access_entries_preserving(mode: u32, wsgit: Uid, agent: Uid) -> Vec<AclEntry> {
    vec![
        AclEntry::new(TAG_USER_OBJ, ((mode >> 6) & 7) as u16, NO_ID),
        AclEntry::new(TAG_USER, PERM_RWX, wsgit.as_raw()),
        AclEntry::new(TAG_USER, PERM_RWX, agent.as_raw()),
        AclEntry::new(TAG_GROUP_OBJ, ((mode >> 3) & 7) as u16, NO_ID),
        AclEntry::new(TAG_MASK, PERM_RWX, NO_ID),
        AclEntry::new(TAG_OTHER, (mode & 7) as u16, NO_ID),
    ]
}

/// Access ACL for a locked worktree policy entry: no named principal at all.
///
/// The mask equals the existing group bits, so removing a named grant cannot
/// widen the mode. This is what takes the `wsgit` write grant away from
/// exemption registries and thresholds: the Git identity must not be able to
/// rewrite the policy that judges it.
pub fn policy_entries_preserving(mode: u32) -> Vec<AclEntry> {
    let group = ((mode >> 3) & 7) as u16;
    vec![
        AclEntry::new(TAG_USER_OBJ, ((mode >> 6) & 7) as u16, NO_ID),
        AclEntry::new(TAG_GROUP_OBJ, group, NO_ID),
        AclEntry::new(TAG_MASK, group, NO_ID),
        AclEntry::new(TAG_OTHER, (mode & 7) as u16, NO_ID),
    ]
}

/// Default ACL matching `access_entries_preserving`, plus the owning agent so
/// a restrictive create mode cannot remove either identity's access.
pub fn default_entries_preserving(mode: u32, wsgit: Uid, agent: Uid) -> Vec<AclEntry> {
    vec![
        AclEntry::new(TAG_USER_OBJ, ((mode >> 6) & 7) as u16, NO_ID),
        AclEntry::new(TAG_USER, PERM_RWX, wsgit.as_raw()),
        AclEntry::new(TAG_USER, PERM_RWX, agent.as_raw()),
        AclEntry::new(TAG_GROUP_OBJ, ((mode >> 3) & 7) as u16, NO_ID),
        AclEntry::new(TAG_MASK, PERM_RWX, NO_ID),
        AclEntry::new(TAG_OTHER, (mode & 7) as u16, NO_ID),
    ]
}

/// Read the raw ACL attribute. `Ok(None)` means the attribute is absent.
pub fn read_acl(path: &Path, attr: &CString) -> std::io::Result<Option<Vec<u8>>> {
    let mut buf = [0u8; MAX_ACL_BYTES];
    match linux_ffi::get_xattr(path, attr, &mut buf) {
        Ok(n) => Ok(Some(buf[..n].to_vec())),
        Err(e) if e.raw_os_error() == Some(libc::ENODATA) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Write the ACL only when it differs from the desired encoding, then read it
/// back and require an exact match. A `setxattr` that returns success without
/// the intended bytes on disk is not a grant (REQ-GGUARD-191).
pub fn ensure_acl(path: &Path, attr: &CString, entries: &[AclEntry]) -> std::io::Result<()> {
    let want = encode(entries);
    if let Some(current) = read_acl(path, attr)? {
        if current == want {
            return Ok(());
        }
    }
    linux_ffi::set_xattr(path, attr, &want)?;
    match read_acl(path, attr)? {
        Some(got) if got == want => Ok(()),
        Some(_) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "{}: ACL read-back differs from the written encoding",
                path.display()
            ),
        )),
        None => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{}: ACL absent after a successful write", path.display()),
        )),
    }
}

/// Ensure the `.git` directory ACL (REQ-GGUARD-189).
pub fn ensure_git_dir_acl(git_dir: &Path, wsgit: Uid) -> std::io::Result<()> {
    ensure_acl(git_dir, &access_attr(), &git_dir_entries(wsgit))
}

/// Directory names the worktree ACL walk never descends into: the git dir is
/// handled by the ownership split, `.boot-linux`/`.boot-macos` are gitignored
/// dev-toolchain overlays holding no tracked file, and the rest are gitignored
/// build/dependency trees real Git never reads or writes.
const WORKTREE_PRUNE_NAMES: &[&str] = &[
    ".git",
    ".venv",
    "node_modules",
    "target",
    ".boot-linux",
    ".boot-macos",
];

/// True when a worktree entry is locked policy and must carry no named grant.
///
/// Two sources, both already declared: the path lists compiled from
/// `config/shared_locked_paths.yaml`, and root ownership of a directory.
/// Root ownership is the lock state `gitdir::lock_*` itself applies, so a
/// root-owned directory is a policy tree. Granting the agent write on such a
/// directory would let it unlink and recreate the root-owned policy files
/// inside, which ownership alone does not prevent.
fn is_locked_policy(name: &str, meta: &fs::Metadata) -> bool {
    // A root-owned directory is locked policy only when its name is declared
    // (config/, .git). An incidental root-owned ordinary directory, e.g. left
    // by a root-run build, is worktree content: locking it blanket-stripped the
    // agent grant from its whole subtree and broke editability (N10). Declared
    // policy is the single source of truth; ordinary entries get the access
    // grant instead.
    if meta.is_dir() && meta.st_uid() == 0 {
        return crate::POLICY_DIR_PATHS.contains(&name)
            || crate::LOCKED_RECURSIVE_TREE_PATHS.contains(&name);
    }
    if crate::LOCKED_RECURSIVE_TREE_PATHS.contains(&name) {
        return true;
    }
    if crate::LOCKED_INDIVIDUAL_FILE_PATHS
        .iter()
        .any(|(path, _)| *path == name)
    {
        return true;
    }
    crate::LOCKED_GLOB_PATTERNS
        .iter()
        .any(|(pattern, _)| crate::gitdir::glob_match(pattern, name))
}

/// Grant `wsgit` and the owning agent access to ordinary worktree entries,
/// preserving each entry's own permission bits. Locked policy entries are
/// stripped of every named grant instead. Ownership is never changed here.
///
/// A default ACL is set on the worktree root only. Spec 4.4 limits default
/// ACLs to the worktree root and the git dir: a default is a permanent
/// inherited grant, so setting one on every directory would hand `wsgit`
/// access to secrets the agent writes later anywhere in the tree (S8).
///
/// Symlinks are never granted: the write follows them, so a link into the
/// root-deployed trust boundary would be aimed at an arbitrary target.
/// Immutable and append-only entries are skipped: they are committed policy
/// and hook work that cannot carry an ACL write, and a write grant would
/// strip the control protecting guard policy. Mode 0644 already grants read.
pub fn own_worktree_acls(worktree: &Path, wsgit: Uid, agent: Uid, drift: &mut Vec<String>) {
    let meta = match fs::symlink_metadata(worktree) {
        Ok(m) => m,
        Err(e) => {
            drift.push(format!("{}: worktree stat failed: {e}", worktree.display()));
            return;
        }
    };
    if meta.is_symlink() || !meta.is_dir() {
        return;
    }
    if crate::reconcile::write_locked(worktree) == Some(true) {
        return;
    }
    let mode = meta.st_mode() & 0o777;
    if let Err(e) = ensure_acl(
        worktree,
        &access_attr(),
        &access_entries_preserving(mode, wsgit, agent),
    ) {
        drift.push(format!("{}: worktree ACL failed: {e}", worktree.display()));
    }
    if let Err(e) = ensure_acl(
        worktree,
        &default_attr(),
        &default_entries_preserving(mode, wsgit, agent),
    ) {
        drift.push(format!(
            "{}: worktree default ACL failed: {e}",
            worktree.display()
        ));
    }
    grant_entries(worktree, worktree, wsgit, agent, false, false, drift);
}

/// Access-ACL pass over the children of `dir`. `locked` propagates: once a
/// directory is policy, every entry below it is policy too.
///
/// `policy_dir` is the declared policy-directory state (SPEC-GIT-WSGIT 4.4.2,
/// REQ-GGUARD-238). It does NOT propagate to every child: only direct children
/// ending in `POLICY_DIR_CHILD_SUFFIX` are policy, so `*.example`, `*.toml`,
/// `*.bak.*` and subdirectories keep their grants. `root` is the worktree root,
/// because the declaration is repository-root-relative: a nested `src/config/`
/// is ordinary worktree.
fn grant_entries(
    dir: &Path,
    root: &Path,
    wsgit: Uid,
    agent: Uid,
    locked: bool,
    policy_dir: bool,
    drift: &mut Vec<String>,
) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            drift.push(format!("{}: worktree read failed: {e}", dir.display()));
            return;
        }
    };
    for ent in entries.flatten() {
        let path = ent.path();
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n,
            None => continue,
        };
        if WORKTREE_PRUNE_NAMES.contains(&name) {
            continue;
        }
        let ent_meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if ent_meta.is_symlink() {
            continue;
        }
        // A nested repository owns its own worktree, and its own guard
        // invocation runs the lock and the grant walk. Descending from the
        // parent classified the nested repo's root-owned config/ as policy
        // through the root-owned-directory rule and blanket-stripped every
        // child, undoing the nested repo's grants. Measured: a parent
        // `git status` re-locked a clone that its own `git status` had healed.
        if ent_meta.is_dir() && path.join(".git").exists() {
            continue;
        }
        if crate::reconcile::write_locked(&path) == Some(true) {
            continue;
        }
        let ent_mode = ent_meta.st_mode() & 0o777;
        let declared_dir =
            dir == root && ent_meta.is_dir() && crate::POLICY_DIR_PATHS.contains(&name);
        let policy_child = policy_dir
            && ent_meta.is_file()
            && name.ends_with(crate::reconcile::POLICY_DIR_CHILD_SUFFIX);
        let policy = locked || declared_dir || policy_child || is_locked_policy(name, &ent_meta);
        let entries = if policy {
            policy_entries_preserving(ent_mode)
        } else {
            access_entries_preserving(ent_mode, wsgit, agent)
        };
        if let Err(e) = ensure_acl(&path, &access_attr(), &entries) {
            drift.push(format!("{}: worktree ACL failed: {e}", path.display()));
        }
        if ent_meta.is_dir() {
            let child_locked = if declared_dir { false } else { policy };
            grant_entries(&path, root, wsgit, agent, child_locked, declared_dir, drift);
        }
    }
}

#[cfg(test)]
#[path = "gitacl_tests.rs"]
mod tests;

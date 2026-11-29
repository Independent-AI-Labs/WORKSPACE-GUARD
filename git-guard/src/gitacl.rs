//! POSIX ACL maintenance for the Git ownership split (REQ-GGUARD-189..191,
//! SPEC-GIT-WSGIT 4.3/4.4/4.5).
//!
//! ACLs are read and written through the `system.posix_acl_access` and
//! `system.posix_acl_default` extended attributes. The binary format is a
//! little-endian u32 version (2) followed by 8-byte entries: u16 tag, u16
//! permission, u32 id (0xffffffff when the entry is not named).

use std::ffi::CString;
use std::path::Path;

use nix::unistd::Uid;

use crate::linux_ffi;

pub const TAG_USER_OBJ: u16 = 0x01;
pub const TAG_USER: u16 = 0x02;
pub const TAG_GROUP_OBJ: u16 = 0x04;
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
        out.push(AclEntry::new(tag, perm, id));
        rest = &rest[ENTRY_LEN..];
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

/// `.git` access ACL: root owns the directory, `wsgit` may create its own
/// entries, and the sticky bit protects root-owned policy files.
pub fn git_dir_entries(wsgit: Uid) -> Vec<AclEntry> {
    vec![
        AclEntry::new(TAG_USER_OBJ, PERM_RWX, NO_ID),
        AclEntry::new(TAG_USER, PERM_RWX, wsgit.as_raw()),
        AclEntry::new(TAG_GROUP_OBJ, PERM_RX, NO_ID),
        AclEntry::new(TAG_MASK, PERM_RWX, NO_ID),
        AclEntry::new(TAG_OTHER, PERM_RX, NO_ID),
    ]
}

/// Access ACL that adds `wsgit` rwx while preserving the existing owner,
/// group and other permission bits. Used for trees the guard does not own.
pub fn access_entries_preserving(mode: u32, wsgit: Uid) -> Vec<AclEntry> {
    vec![
        AclEntry::new(TAG_USER_OBJ, ((mode >> 6) & 7) as u16, NO_ID),
        AclEntry::new(TAG_USER, PERM_RWX, wsgit.as_raw()),
        AclEntry::new(TAG_GROUP_OBJ, ((mode >> 3) & 7) as u16, NO_ID),
        AclEntry::new(TAG_MASK, PERM_RWX, NO_ID),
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

/// Write the ACL only when it differs from the desired encoding.
pub fn ensure_acl(path: &Path, attr: &CString, entries: &[AclEntry]) -> std::io::Result<()> {
    let want = encode(entries);
    if let Some(current) = read_acl(path, attr)? {
        if current == want {
            return Ok(());
        }
    }
    linux_ffi::set_xattr(path, attr, &want)
}

/// Ensure the `.git` directory ACL (REQ-GGUARD-189).
pub fn ensure_git_dir_acl(git_dir: &Path, wsgit: Uid) -> std::io::Result<()> {
    ensure_acl(git_dir, &access_attr(), &git_dir_entries(wsgit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_roundtrip() {
        let entries = git_dir_entries(Uid::from_raw(4242));
        let bytes = encode(&entries);
        assert_eq!(bytes.len(), 4 + entries.len() * ENTRY_LEN);
        assert_eq!(decode(&bytes), Some(entries));
    }

    #[test]
    fn decode_rejects_bad_version_and_truncation() {
        let entries = git_dir_entries(Uid::from_raw(4242));
        let mut bytes = encode(&entries);
        bytes[0] = 3;
        assert_eq!(decode(&bytes), None);
        let bytes = encode(&entries);
        assert_eq!(decode(&bytes[..bytes.len() - 1]), None);
        assert_eq!(decode(&[]), None);
    }

    #[test]
    fn grants_named_user_matches_only_the_named_uid() {
        let bytes = encode(&git_dir_entries(Uid::from_raw(4242)));
        assert!(grants_named_user(&bytes, Uid::from_raw(4242), PERM_RWX));
        assert!(!grants_named_user(&bytes, Uid::from_raw(4243), PERM_RWX));
        assert!(!grants_named_user(&[], Uid::from_raw(4242), PERM_RWX));
    }

    #[test]
    fn git_dir_acl_keeps_group_and_other_read_only() {
        let entries = git_dir_entries(Uid::from_raw(4242));
        let group = entries.iter().find(|e| e.tag == TAG_GROUP_OBJ).unwrap();
        let other = entries.iter().find(|e| e.tag == TAG_OTHER).unwrap();
        let mask = entries.iter().find(|e| e.tag == TAG_MASK).unwrap();
        assert_eq!(group.perm, PERM_RX);
        assert_eq!(other.perm, PERM_RX);
        assert_eq!(mask.perm, PERM_RWX);
    }

    #[test]
    fn worktree_default_acl_names_both_principals_and_an_explicit_mask() {
        let entries = default_entries_preserving(0o755, Uid::from_raw(4242), Uid::from_raw(1000));
        let named: Vec<u32> = entries
            .iter()
            .filter(|e| e.tag == TAG_USER)
            .map(|e| e.id)
            .collect();
        assert_eq!(named, vec![4242, 1000]);
        let mask = entries.iter().find(|e| e.tag == TAG_MASK).unwrap();
        assert_eq!(mask.perm, PERM_RWX);
    }

    #[test]
    fn preserving_acl_keeps_owner_group_and_other_bits() {
        let entries = access_entries_preserving(0o640, Uid::from_raw(4242));
        let owner = entries.iter().find(|e| e.tag == TAG_USER_OBJ).unwrap();
        let group = entries.iter().find(|e| e.tag == TAG_GROUP_OBJ).unwrap();
        let other = entries.iter().find(|e| e.tag == TAG_OTHER).unwrap();
        assert_eq!(owner.perm, 6);
        assert_eq!(group.perm, 4);
        assert_eq!(other.perm, 0);
        assert!(grants_named_user(
            &encode(&entries),
            Uid::from_raw(4242),
            PERM_RWX
        ));
    }

    #[test]
    fn ensure_acl_writes_then_is_idempotent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wsgit = Uid::from_raw(4242);
        let attr = access_attr();
        let entries = access_entries_preserving(0o755, wsgit);
        assert_eq!(read_acl(dir.path(), &attr).unwrap(), None);
        ensure_acl(dir.path(), &attr, &entries).expect("first write");
        let first = read_acl(dir.path(), &attr).unwrap().expect("acl present");
        assert!(grants_named_user(&first, wsgit, PERM_RWX));
        ensure_acl(dir.path(), &attr, &entries).expect("second write");
        let second = read_acl(dir.path(), &attr).unwrap().expect("acl present");
        assert_eq!(first, second);
    }

    #[test]
    fn preserving_default_acl_grants_both_identities() {
        let dir = tempfile::tempdir().expect("tempdir");
        let entries = default_entries_preserving(0o700, Uid::from_raw(4242), Uid::from_raw(1000));
        ensure_acl(dir.path(), &default_attr(), &entries).expect("default acl");
        let default = read_acl(dir.path(), &default_attr())
            .unwrap()
            .expect("default");
        assert!(grants_named_user(&default, Uid::from_raw(4242), PERM_RWX));
        assert!(grants_named_user(&default, Uid::from_raw(1000), PERM_RWX));
        let other = decode(&default)
            .unwrap()
            .into_iter()
            .find(|e| e.tag == TAG_OTHER)
            .unwrap();
        assert_eq!(other.perm, 0);
    }

    #[test]
    fn ensure_git_dir_acl_grants_wsgit_write() {
        let dir = tempfile::tempdir().expect("tempdir");
        ensure_git_dir_acl(dir.path(), Uid::from_raw(4242)).expect("git dir acl");
        let raw = read_acl(dir.path(), &access_attr()).unwrap().expect("acl");
        assert!(grants_named_user(&raw, Uid::from_raw(4242), PERM_RWX));
        assert!(!grants_named_user(&raw, Uid::from_raw(1000), PERM_WRITE));
    }
}

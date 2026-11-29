//! Verified root-owned audit sink (REQ-SHG-500, matching REQ-GGUARD-090).
//!
//! Audit evidence must never land in a user-writable directory. The sink is a
//! fixed root-owned directory verified through its parent chain, holding one
//! no-follow regular file per real UID, appended under an exclusive lock and
//! synced before close.
//!
//! Every operation uses safe `rustix` wrappers; this crate carries
//! `#![forbid(unsafe_code)]`, and `rustix::fs::openat` returns an `OwnedFd`, so
//! no descriptor adoption and no unsafe boundary is required.

use std::fs;
use std::io::{self, Write};
use std::os::linux::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rustix::fs::{
    fchmod, fchown, flock, fstat, open, openat, FlockOperation, Gid, Mode, OFlags, Uid,
};

/// Fixed sink directory. Never derived from environment HOME/USER.
///
/// Deliberately not under `/var/log`: that directory is `root:syslog 0775` on
/// Debian/Ubuntu, so it is group-writable and fails the parent-chain rule.
pub const SINK_DIR: &str = "/var/lib/workspace-guard/audit";
const DIR_MODE: u32 = 0o750;
const FILE_MODE: u32 = 0o600;
const S_IFMT: u32 = 0o170000;
const S_IFREG: u32 = 0o100000;

/// REQ-GGUARD-091 percent encoding: every byte outside printable ASCII, plus
/// `|` and `%`, becomes an uppercase two-digit hex escape. Byte-exact and
/// reversibly decodable, so argument boundaries survive.
pub fn pct_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        let printable = (0x21..=0x7e).contains(&b);
        if printable && b != b'|' && b != b'%' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn verify_component(component: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(component)
        .map_err(|e| io::Error::other(format!("audit sink parent {}: {e}", component.display())))?;
    if meta.is_symlink() {
        return Err(io::Error::other(format!(
            "audit sink parent {} is a symlink",
            component.display()
        )));
    }
    if !meta.is_dir() {
        return Err(io::Error::other(format!(
            "audit sink parent {} is not a directory",
            component.display()
        )));
    }
    if meta.st_uid() != 0 || meta.st_gid() != 0 {
        return Err(io::Error::other(format!(
            "audit sink parent {} is not root:root",
            component.display()
        )));
    }
    if meta.st_mode() & 0o022 != 0 {
        return Err(io::Error::other(format!(
            "audit sink parent {} is group/other-writable",
            component.display()
        )));
    }
    Ok(())
}

fn verify_parent_chain(dir: &Path) -> io::Result<()> {
    let mut chain: Vec<PathBuf> = Vec::new();
    let mut cur = Some(dir);
    while let Some(p) = cur {
        chain.push(p.to_path_buf());
        cur = p.parent();
    }
    chain.reverse();
    for component in chain {
        verify_component(&component)?;
    }
    Ok(())
}

/// An exclusively locked, verified sink file. Unlocks on drop; `File` closes
/// the descriptor, so no failure path can leak the lock or the descriptor.
pub struct SinkFile {
    file: fs::File,
}

impl SinkFile {
    /// Append one already-encoded record, then sync. Every step is verified.
    pub fn write_record(&mut self, record: &str) -> io::Result<()> {
        self.file.write_all(record.as_bytes())?;
        self.file.write_all(b"\n")?;
        self.file.sync_all()?;
        Ok(())
    }
}

impl Drop for SinkFile {
    fn drop(&mut self) {
        if let Err(e) = flock(&self.file, FlockOperation::Unlock) {
            eprintln!("shell guard: audit sink lock release failed: {e}");
        }
    }
}

/// Verify the sink and open `prefix-<real-uid>.log` append-only, no-follow,
/// locked. Fails closed: the caller surfaces the error and the block holds.
pub fn open_locked(prefix: &str) -> io::Result<SinkFile> {
    let uid = nix::unistd::getuid().as_raw();
    verify_parent_chain(Path::new(SINK_DIR))?;

    let dir = open(
        SINK_DIR,
        OFlags::NOFOLLOW | OFlags::DIRECTORY | OFlags::RDONLY,
        Mode::empty(),
    )
    .map_err(|e| io::Error::other(format!("audit sink dir open: {e}")))?;
    let dstat = fstat(&dir).map_err(|e| io::Error::other(format!("audit sink dir fstat: {e}")))?;
    if dstat.st_uid != 0 || dstat.st_gid != 0 {
        return Err(io::Error::other("audit sink dir is not root:root"));
    }
    if dstat.st_mode & 0o7777 != DIR_MODE {
        return Err(io::Error::other(format!(
            "audit sink dir mode is {:o}, expected {:o}",
            dstat.st_mode & 0o7777,
            DIR_MODE
        )));
    }

    // Decimal filename from the kernel real UID only.
    let name = format!("{}-{}.log", prefix, uid);
    let created = !Path::new(SINK_DIR).join(&name).exists();
    let fd = openat(
        &dir,
        name.as_str(),
        OFlags::NOFOLLOW | OFlags::APPEND | OFlags::CREATE | OFlags::WRONLY,
        Mode::from_bits_truncate(FILE_MODE),
    )
    .map_err(|e| io::Error::other(format!("audit sink file open: {e}")))?;

    let st = fstat(&fd).map_err(|e| io::Error::other(format!("audit sink fstat: {e}")))?;
    if st.st_mode & S_IFMT != S_IFREG {
        return Err(io::Error::other("audit sink target is not a regular file"));
    }
    // A newly created file is secured before use; an existing one must already
    // match. Either way the verified end state is root:root 0600.
    if st.st_uid != 0 || st.st_gid != 0 {
        if !created {
            return Err(io::Error::other("audit sink file is not root:root"));
        }
        fchown(&fd, Some(Uid::from_raw(0)), Some(Gid::from_raw(0)))
            .map_err(|e| io::Error::other(format!("audit sink fchown: {e}")))?;
    }
    if st.st_mode & 0o7777 != FILE_MODE {
        if !created {
            return Err(io::Error::other(format!(
                "audit sink file mode is {:o}, expected {:o}",
                st.st_mode & 0o7777,
                FILE_MODE
            )));
        }
        fchmod(&fd, Mode::from_bits_truncate(FILE_MODE))
            .map_err(|e| io::Error::other(format!("audit sink fchmod: {e}")))?;
    }

    flock(&fd, FlockOperation::LockExclusive)
        .map_err(|e| io::Error::other(format!("audit sink lock: {e}")))?;
    Ok(SinkFile {
        file: fs::File::from(fd),
    })
}

/// Append one already-encoded record to the verified per-UID sink.
pub fn append(prefix: &str, record: &str) -> io::Result<()> {
    let mut sink = open_locked(prefix)?;
    sink.write_record(record)
}

#[cfg(test)]
mod tests {
    use super::{open_locked, pct_encode, verify_component, verify_parent_chain, SINK_DIR};
    use std::os::linux::fs::MetadataExt;
    use std::path::Path;

    #[test]
    fn pct_encode_preserves_boundaries_and_escapes_separators() {
        assert_eq!(pct_encode(b"a|b%c"), "a%7Cb%25c");
        assert_eq!(pct_encode(b"a b\xff"), "a%20b%FF");
        assert_eq!(
            pct_encode(b"core.hooksPath=/evil-x_1"),
            "core.hooksPath=/evil-x_1"
        );
    }

    #[test]
    fn parent_chain_rejects_an_agent_writable_directory() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let result = verify_parent_chain(tmp.path());
        assert!(result.is_err(), "agent-owned chain must be rejected");
        let msg = result.expect_err("checked").to_string();
        assert!(
            msg.contains("root:root") || msg.contains("group/other-writable"),
            "unexpected rejection: {msg}"
        );
    }

    #[test]
    fn parent_chain_rejects_the_agent_owned_component_itself() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let meta = std::fs::symlink_metadata(tmp.path()).expect("stat");
        assert_ne!(meta.st_uid(), 0, "test fixture must not be root-owned");
        let result = verify_component(tmp.path());
        assert!(result.is_err(), "agent-owned leaf must be rejected");
        let msg = result.expect_err("checked").to_string();
        assert!(msg.contains("root:root"), "unexpected rejection: {msg}");
    }

    #[test]
    fn open_locked_fails_closed_without_a_verified_sink() {
        let result = open_locked("shell");
        assert!(result.is_err(), "sink must fail closed when unverifiable");
    }

    #[test]
    fn sink_dir_is_not_under_var_log() {
        assert_eq!(SINK_DIR, "/var/lib/workspace-guard/audit");
        assert!(Path::new(SINK_DIR).starts_with("/var/lib/workspace-guard"));
    }
}

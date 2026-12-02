//! Verified root-owned audit sink (REQ-GGUARD-090, REQ-SHG-500).
//!
//! Audit evidence must never land in a user-writable directory: an agent that
//! can delete, truncate or forge the log defeats the evidence-mandatory
//! fail-closed contract. The sink is therefore a fixed root-owned directory,
//! verified through its parent chain, holding one no-follow regular file per
//! real UID, appended under an exclusive lock and synced before close.
//!
//! The file is opened relative to the verified directory descriptor, so a
//! component swap between verification and open cannot redirect the append.
//! The only unsafe step is adopting the `openat` descriptor, which lives in the
//! reviewed boundary module `linux_ffi`.

use std::fs;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::linux::fs::MetadataExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use nix::fcntl::{openat, Flock, FlockArg, OFlag};
use nix::sys::stat::{fchmod, fstat, Mode, SFlag};
use nix::unistd::{fchown, fsync, getuid, write, Gid, Uid};

use crate::linux_ffi::adopt_fd;

/// Fixed sink directory. Never derived from environment HOME/USER.
///
/// Deliberately not under `/var/log`: that directory is `root:syslog 0775` on
/// Debian/Ubuntu, so it is group-writable and fails the REQ-GGUARD-090 parent
/// chain. `/var/lib/workspace-guard` is already the guard's root-owned trusted
/// state root, and every component of its chain is root:root and not
/// group/other-writable.
pub const SINK_DIR: &str = "/var/lib/workspace-guard/audit";
/// Required exact directory mode: root:root, no group/other write.
const DIR_MODE: u32 = 0o750;
/// Required exact file mode: root:root, no special bits.
const FILE_MODE: u32 = 0o600;
/// Linux inode flag: append-only (`chattr +a`). Same ABI as `linux/fs.h`.
/// The installer sets it; the guard only verifies it, because the guard is
/// deliberately not given `CAP_LINUX_IMMUTABLE` (REQ-GGUARD-222, SPEC-AUDIT 6.2).
#[cfg(feature = "capability-mode")]
const FS_APPEND_FL: u32 = 0x0000_0020;

fn err(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

/// Every ancestor of the sink, from `/` down, must be root-owned and not
/// group/other-writable, and must not be a symlink. A single agent-writable
/// component would let the agent replace the whole sink by unlink+recreate.
fn verify_component(component: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(component)
        .map_err(|e| err(format!("audit sink parent {}: {e}", component.display())))?;
    if meta.is_symlink() {
        return Err(err(format!(
            "audit sink parent {} is a symlink",
            component.display()
        )));
    }
    if !meta.is_dir() {
        return Err(err(format!(
            "audit sink parent {} is not a directory",
            component.display()
        )));
    }
    if meta.st_uid() != 0 || meta.st_gid() != 0 {
        return Err(err(format!(
            "audit sink parent {} is not root:root",
            component.display()
        )));
    }
    if meta.st_mode() & 0o022 != 0 {
        return Err(err(format!(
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

/// An exclusively locked, verified sink descriptor. `Flock` releases the lock
/// on drop and `OwnedFd` closes it, so no failure path can leak either.
pub struct SinkFile {
    lock: Flock<OwnedFd>,
}

impl SinkFile {
    /// Append one already-encoded record, then sync. Every step is verified.
    pub fn write_record(&mut self, record: &str) -> io::Result<()> {
        let mut bytes = record.as_bytes();
        while !bytes.is_empty() {
            let n = write(&*self.lock, bytes).map_err(|e| err(format!("audit sink write: {e}")))?;
            if n == 0 {
                return Err(err("audit sink write made no progress"));
            }
            bytes = &bytes[n..];
        }
        let newline = b"\n";
        let n = write(&*self.lock, newline).map_err(|e| err(format!("audit sink write: {e}")))?;
        if n != newline.len() {
            return Err(err("audit sink newline write was short"));
        }
        fsync(self.lock.as_raw_fd()).map_err(|e| err(format!("audit sink sync: {e}")))?;
        Ok(())
    }
}

/// Verify the sink and open `prefix-<real-uid>.log` append-only, no-follow,
/// locked. Fails closed: any verification, open, lock or mode failure is
/// returned so the caller can surface it and keep the block in force.
pub fn open_locked(prefix: &str) -> io::Result<SinkFile> {
    let uid = getuid();
    verify_parent_chain(Path::new(SINK_DIR))?;

    let dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(OFlag::O_NOFOLLOW.bits() | OFlag::O_DIRECTORY.bits())
        .open(SINK_DIR)
        .map_err(|e| err(format!("audit sink dir open: {e}")))?;
    let dstat = fstat(dir.as_raw_fd()).map_err(|e| err(format!("audit sink dir fstat: {e}")))?;
    if dstat.st_uid != 0 || dstat.st_gid != 0 {
        return Err(err("audit sink dir is not root:root"));
    }
    if dstat.st_mode & 0o7777 != DIR_MODE {
        return Err(err(format!(
            "audit sink dir mode is {:o}, expected {:o}",
            dstat.st_mode & 0o7777,
            DIR_MODE
        )));
    }

    // Decimal filename from the kernel real UID only.
    let name = format!("{}-{}.log", prefix, uid.as_raw());
    let created = !Path::new(SINK_DIR).join(&name).exists();
    let raw = openat(
        Some(dir.as_raw_fd()),
        name.as_str(),
        OFlag::O_NOFOLLOW | OFlag::O_APPEND | OFlag::O_CREAT | OFlag::O_WRONLY,
        Mode::from_bits_truncate(FILE_MODE),
    )
    .map_err(|e| err(format!("audit sink file open: {e}")))?;
    let fd = adopt_fd(raw);

    let st = fstat(fd.as_raw_fd()).map_err(|e| err(format!("audit sink fstat: {e}")))?;
    if !SFlag::from_bits_truncate(st.st_mode).contains(SFlag::S_IFREG) {
        return Err(err("audit sink target is not a regular file"));
    }
    // A newly created file is secured before use; an existing one must already
    // match. Either way the verified end state is root:root 0600.
    if st.st_uid != 0 || st.st_gid != 0 {
        if !created {
            return Err(err("audit sink file is not root:root"));
        }
        fchown(
            fd.as_raw_fd(),
            Some(Uid::from_raw(0)),
            Some(Gid::from_raw(0)),
        )
        .map_err(|e| err(format!("audit sink fchown: {e}")))?;
    }
    if st.st_mode & 0o7777 != FILE_MODE {
        if !created {
            return Err(err(format!(
                "audit sink file mode is {:o}, expected {:o}",
                st.st_mode & 0o7777,
                FILE_MODE
            )));
        }
        fchmod(fd.as_raw_fd(), Mode::from_bits_truncate(FILE_MODE))
            .map_err(|e| err(format!("audit sink fchmod: {e}")))?;
    }

    // REQ-GGUARD-222: the sink must be kernel append-only, so a privileged
    // process cannot truncate or rewrite existing records. The installer sets
    // the flag and pre-creates one file per uid; a file appearing without it is
    // drift, and the guard fails closed rather than write unprotected evidence.
    #[cfg(feature = "capability-mode")]
    {
        use std::os::fd::AsFd;
        let flags = crate::linux_ffi::immutable_flags(fd.as_fd())
            .map_err(|e| err(format!("audit sink flags: {e}")))?;
        if flags & FS_APPEND_FL == 0 {
            return Err(err(
                "audit sink file is not append-only; run sudo make deploy-guard",
            ));
        }
    }

    let lock = Flock::lock(fd, FlockArg::LockExclusive)
        .map_err(|(_, e)| err(format!("audit sink lock: {e}")))?;
    Ok(SinkFile { lock })
}

/// Append one already-encoded record to the verified per-UID sink.
pub fn append(prefix: &str, record: &str) -> io::Result<()> {
    let mut sink = open_locked(prefix)?;
    sink.write_record(record)
}

#[cfg(test)]
mod tests {
    use super::{open_locked, verify_component, verify_parent_chain, SINK_DIR};
    use std::os::linux::fs::MetadataExt;
    use std::path::Path;

    #[test]
    fn parent_chain_rejects_an_agent_writable_directory() {
        // A caller-created directory is agent-owned, and its /tmp ancestor is
        // world-writable. Either component must reject the chain: this is the
        // exact property that keeps the sink out of user space.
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
        // Isolate the leaf from its /tmp ancestor: the component check alone
        // must reject an agent-owned directory on ownership.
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
        // No root-owned sink exists in the test environment, so the open must
        // fail rather than quietly substitute a user-writable location.
        let result = open_locked("git");
        assert!(result.is_err(), "sink must fail closed when unverifiable");
    }

    #[test]
    fn sink_dir_is_not_under_var_log() {
        // /var/log is root:syslog 0775 on Debian/Ubuntu and cannot satisfy the
        // parent-chain rule; the sink must live under the guard state root.
        assert_eq!(SINK_DIR, "/var/lib/workspace-guard/audit");
        assert!(Path::new(SINK_DIR).starts_with("/var/lib/workspace-guard"));
    }
}

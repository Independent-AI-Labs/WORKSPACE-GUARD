//! The single reviewed unsafe boundary for the guard (REQ-GGUARD-121).
//!
//! Every production `unsafe` block in `workspace-guard` lives here. The crate
//! root carries `#![deny(unsafe_code)]`; only this module is exempted, via a
//! module-local `#[allow(unsafe_code)]` on its `mod` declaration, and only for
//! the approved operations below. Nothing else in the crate may call `libc`
//! directly. Each block documents its own `// SAFETY:` contract: pointer
//! validity, alignment, lifetime, accepted values, return/error
//! interpretation, and post-fork restrictions.

#[cfg(feature = "capability-mode")]
use std::ffi::{CStr, CString};
use std::io;
#[cfg(feature = "capability-mode")]
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

/// Linux `FS_IOC_GETFLAGS` reads the inode flags word as an `int` (`fs.h`).
/// Only the capability build reconciles inode flags.
#[cfg(feature = "capability-mode")]
pub fn immutable_flags(fd: BorrowedFd<'_>) -> io::Result<u32> {
    let mut flags: libc::c_int = 0;
    // SAFETY: FS_IOC_GETFLAGS requires an `int *` as its third argument.
    // `flags` is a live, properly aligned `c_int` whose address is passed by
    // mutable reference for the duration of the call; the kernel writes
    // exactly `sizeof(c_int)` bytes. `fd` is borrowed for the call and is only
    // read, never closed or transferred. No arbitrary ioctl command is
    // accepted by this wrapper.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::FS_IOC_GETFLAGS, &mut flags) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(flags as u32)
}

/// Read the AT_SECURE auxv flag set by the kernel at `exec(2)`.
///
/// Returns the raw value: non-zero means secure-execution mode (setuid or
/// setgid at exec). `nix 0.29` exposes no `getauxval` wrapper.
pub fn at_secure() -> usize {
    // SAFETY: getauxval(3) reads the process auxiliary vector, a
    // kernel-populated in-memory array that exists for the life of the process
    // and is never mutated by user code. `AT_SECURE` is a libc integer
    // constant naming a well-known key. No pointer is passed in or out; the
    // return is an unsigned long with no nullability or lifetime concern.
    unsafe { libc::getauxval(libc::AT_SECURE) as usize }
}

/// Fork the process, returning `Ok(None)` in the child and `Ok(Some(pid))` in
/// the parent. `Err` carries the OS error (e.g. `EAGAIN`).
///
/// The guard is single-threaded by construction. The child must obey the
/// post-fork contract: only async-signal-safe work before `execve`, and no
/// allocation, locks, formatting, unwinding, or destructors. The child path in
/// `exec.rs` calls only `raise_child_dac_override`, `nix::unistd::write`,
/// `nix::unistd::execve`, and [`exit_now`], all of which satisfy that rule.
pub fn fork() -> io::Result<Option<i32>> {
    // SAFETY: libc::fork has no safe nix substitute that preserves the exact
    // fork-without-atfork-handler semantics the guard depends on. The process
    // is single-threaded, so the child sees a consistent address space. The
    // child branch performs only the async-signal-safe calls listed above;
    // this is the contract the whole module exists to localise. The confined
    // child additionally calls unshare_mount_ns, mount_root_private and
    // bind_mount, which are equally allocation-free.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        Err(io::Error::last_os_error())
    } else if pid == 0 {
        Ok(None)
    } else {
        Ok(Some(pid))
    }
}

/// Highest capability number probed when emptying the bounding set. The
/// kernel rejects values above its own `CAP_LAST_CAP` with `EINVAL`, which is
/// not an error for this purpose; `EPERM` means `CAP_SETPCAP` is missing and
/// is fatal.
#[cfg(feature = "capability-mode")]
const BOUNDING_PROBE_LIMIT: libc::c_int = 64;

/// Remove every capability from the calling thread's bounding set.
///
/// Requires `CAP_SETPCAP` in the effective set, so it must run before the uid
/// switch. Async-signal-safe: a bounded loop of `prctl` calls, no allocation.
#[cfg(feature = "capability-mode")]
pub fn drop_bounding_set() -> io::Result<()> {
    for cap in 0..BOUNDING_PROBE_LIMIT {
        // SAFETY: PR_CAPBSET_DROP takes an integer capability number as its
        // second argument and no pointer. `cap` is a bounded non-negative
        // c_int. The kernel returns EINVAL for numbers above CAP_LAST_CAP
        // (ignored) and EPERM when CAP_SETPCAP is absent (propagated). No
        // memory is read or written through a pointer.
        let rc = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINVAL) {
                return Err(err);
            }
        }
    }
    Ok(())
}

/// Set the calling process umask. Async-signal-safe.
#[cfg(feature = "capability-mode")]
pub fn set_umask(mask: u32) {
    // SAFETY: umask(2) takes a mode_t value and returns the previous mask.
    // No pointer argument, no memory access, no allocation.
    unsafe {
        libc::umask(mask as libc::mode_t);
    }
}

/// Read an extended attribute into `buf`, returning the value length.
///
/// No-follow: `lgetxattr` operates on the link itself. The guard holds
/// `CAP_FOWNER`, so a following read would let a caller-planted symlink aim the
/// operation at an arbitrary target (REQ-GGUARD-210, surface S2).
#[cfg(feature = "capability-mode")]
pub fn get_xattr(path: &std::path::Path, name: &CStr, buf: &mut [u8]) -> io::Result<usize> {
    let c = cpath(path)?;
    // SAFETY: `c` is a live NUL-terminated path valid for the call. `name` is
    // a live NUL-terminated attribute name. `buf` is a valid mutable slice;
    // its pointer and length are passed together and the kernel writes at
    // most `buf.len()` bytes. The return is the value length, or -1 with
    // errno set. lgetxattr does not follow a final symlink.
    let rc = unsafe {
        libc::lgetxattr(
            c.as_ptr(),
            name.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len(),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(rc as usize)
}

/// Write an extended attribute, replacing any existing value.
///
/// No-follow: `lsetxattr` operates on the link itself. A following write would
/// let a caller-planted symlink grant an ACL on an arbitrary target
/// (REQ-GGUARD-210, surface S2).
#[cfg(feature = "capability-mode")]
pub fn set_xattr(path: &std::path::Path, name: &CStr, value: &[u8]) -> io::Result<()> {
    let c = cpath(path)?;
    // SAFETY: `c` and `name` are live NUL-terminated strings valid for the
    // call. `value` is a valid slice; its pointer and length are passed
    // together and the kernel reads exactly that many bytes. Flags are 0
    // (create or replace). lsetxattr does not follow a final symlink.
    let rc = unsafe {
        libc::lsetxattr(
            c.as_ptr(),
            name.as_ptr(),
            value.as_ptr().cast::<libc::c_void>(),
            value.len(),
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Change ownership without following a final symlink.
///
/// `chown(2)` follows, which turns a caller-planted symlink into an arbitrary
/// ownership grant when the caller holds `CAP_CHOWN` (REQ-GGUARD-210, S1).
#[cfg(feature = "capability-mode")]
pub fn lchown(path: &std::path::Path, uid: u32, gid: u32) -> io::Result<()> {
    let c = cpath(path)?;
    // SAFETY: `c` is a live NUL-terminated path valid for the call. `uid` and
    // `gid` are plain integers; -1 is not passed, so neither id is left
    // unchanged by accident. lchown does not follow a final symlink and
    // returns 0 or -1 with errno set.
    let rc = unsafe { libc::lchown(c.as_ptr(), uid, gid) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(feature = "capability-mode")]
fn cpath(path: &std::path::Path) -> io::Result<CString> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "nul byte in path"))
}

/// Create a new mount namespace for the calling process.
///
/// Requires `CAP_SYS_ADMIN`, so it must run before the capability drop.
/// Async-signal-safe: one syscall with an integer flags word, no allocation.
#[cfg(feature = "capability-mode")]
pub fn unshare_mount_ns() -> io::Result<()> {
    // SAFETY: unshare(2) takes an integer flags word and no pointer argument.
    // CLONE_NEWNS is a libc constant naming the mount-namespace flag. No memory
    // is read or written through a pointer; the return is 0 or -1 with errno.
    let rc = unsafe { libc::unshare(libc::CLONE_NEWNS) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Mark every mount in the calling namespace private, so a later bind cannot
/// propagate to the host peer group. Async-signal-safe: one syscall on a static
/// NUL-terminated target, no allocation.
#[cfg(feature = "capability-mode")]
pub fn mount_root_private() -> io::Result<()> {
    // SAFETY: mount(2) is called with a NULL source, the static NUL-terminated
    // literal "/" as target, a NULL filesystem type, MS_REC|MS_PRIVATE flags and
    // NULL data. The target pointer is valid for the call and is only read by
    // the kernel. For a propagation change the source, fstype and data arguments
    // are ignored, so NULL is the documented value. Return is 0 or -1/errno.
    let rc = unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Bind `source` over `target` in the calling mount namespace.
///
/// Async-signal-safe: one syscall on two caller-owned NUL-terminated strings, no
/// allocation. A nonzero return is a failure, never an unreported no-op.
#[cfg(feature = "capability-mode")]
pub fn bind_mount(source: &CStr, target: &CStr) -> io::Result<()> {
    // SAFETY: `source` and `target` are live NUL-terminated C strings valid for
    // the call, and the kernel only reads them. The filesystem type and data
    // arguments are NULL, which mount(2) documents as ignored for MS_BIND.
    // Flags are the constant MS_BIND. Return is 0 or -1 with errno set.
    let rc = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Terminate the calling process immediately, without running destructors,
/// `atexit` handlers, or buffered I/O. Only valid in a freshly forked child.
pub fn exit_now(code: i32) -> ! {
    // SAFETY: _exit(2) is async-signal-safe and never returns. It deliberately
    // skips Rust's exit machinery; std::process::exit and Drop are forbidden
    // after fork, so this is the only correct child exit path. nix exposes no
    // _exit wrapper.
    unsafe { libc::_exit(code) }
}

/// Adopt a freshly opened descriptor into an owned handle (REQ-GGUARD-090).
///
/// `nix::fcntl::openat` returns a bare `RawFd`; the audit sink needs an owned
/// handle so the descriptor is closed exactly once on every path, including
/// early-return verification failures. nix exposes no safe constructor.
pub fn adopt_fd(fd: RawFd) -> OwnedFd {
    // SAFETY: `fd` is a brand-new descriptor returned by a successful
    // `openat` in the caller, owned by that call and not aliased anywhere
    // else. Ownership is transferred exactly once; `OwnedFd` closes it on
    // drop. The caller must not close or adopt it again.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

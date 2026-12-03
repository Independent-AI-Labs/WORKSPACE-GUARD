//! Read/Write over an inherited raw descriptor.
//!
//! A socket inode has no filesystem path. `readlink /proc/self/fd/N` yields
//! `socket:[inode]`, and `open` of that path returns `ENXIO` (errno 6) for every
//! mode, including 0666. The exec channel is an `AF_UNIX` socket, so the client
//! must use the descriptor it inherited instead of reopening it. Pipes reopen
//! fine, which is why the hook client can adopt its ends through procfs and this
//! one cannot.
//!
//! `nix::unistd::read` and `nix::sys::socket::sendmsg` both take a raw
//! descriptor, so this adapter needs no `unsafe` and no ownership transfer: the
//! descriptor stays owned by the process that inherited it and is closed by
//! process exit.

use std::io::{self, IoSlice, Read, Write};

use nix::errno::Errno;
use nix::sys::socket::{sendmsg, MsgFlags};
use nix::sys::stat::{fstat, SFlag};
use nix::unistd;

/// An inherited descriptor used directly, without a procfs reopen.
pub struct RawFdIo {
    fd: i32,
}

impl RawFdIo {
    /// Adopt the descriptor only if it is a socket. The exec channel is always
    /// `AF_UNIX`; anything else means the descriptor was closed or the naming
    /// environment was forged, and the client refuses rather than speaking the
    /// protocol to an unrelated file.
    pub fn socket(fd: i32) -> Result<Self, String> {
        let st = fstat(fd).map_err(|e| format!("exec channel fstat: {e}"))?;
        let kind = SFlag::from_bits_truncate(st.st_mode & SFlag::S_IFMT.bits());
        if kind != SFlag::S_IFSOCK {
            return Err(format!(
                "exec channel descriptor {fd} is not a socket (mode {:o})",
                st.st_mode
            ));
        }
        Ok(Self { fd })
    }

    pub fn as_raw_fd(&self) -> i32 {
        self.fd
    }
}

/// A signal that interrupted a transfer is retried, never reported as a
/// protocol failure: Git's own children raise `SIGCHLD` constantly.
fn retry<T>(mut op: impl FnMut() -> nix::Result<T>) -> io::Result<T> {
    loop {
        match op() {
            Ok(v) => return Ok(v),
            Err(Errno::EINTR) => continue,
            Err(e) => return Err(io::Error::from_raw_os_error(e as i32)),
        }
    }
}

impl Read for RawFdIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        retry(|| unistd::read(self.fd, buf))
    }
}

impl Write for RawFdIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // `sendmsg` takes a raw descriptor; `unistd::write` would demand an
        // `AsFd`, which cannot be built from one without `unsafe`.
        retry(|| {
            let iov = [IoSlice::new(buf)];
            sendmsg::<()>(self.fd, &iov, &[], MsgFlags::empty(), None)
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::RawFdIo;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, OwnedFd};

    use nix::sys::socket::{socketpair, AddressFamily, SockFlag, SockType};

    fn pair() -> (OwnedFd, OwnedFd) {
        socketpair(
            AddressFamily::Unix,
            SockType::Stream,
            None,
            SockFlag::empty(),
        )
        .expect("socketpair")
    }

    #[test]
    fn a_socket_cannot_be_reopened_through_procfs_at_any_mode() {
        // This is the defect the adapter exists for: the kernel returns ENXIO
        // for a socket inode reached through /proc/self/fd, and widening the
        // inode mode does not change that.
        let (a, b) = pair();
        let path = format!("/proc/self/fd/{}", b.as_raw_fd());
        for mode in [0o600u32, 0o666] {
            nix::sys::stat::fchmod(
                b.as_raw_fd(),
                nix::sys::stat::Mode::from_bits_truncate(mode),
            )
            .expect("fchmod");
            let err = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .expect_err("a socket must not be reopenable through procfs");
            assert_eq!(
                err.raw_os_error(),
                Some(6),
                "expected ENXIO for mode {mode:o}, got {err}"
            );
        }
        drop(a);
    }

    #[test]
    fn the_adapter_carries_bytes_both_ways_over_the_inherited_descriptor() {
        let (a, b) = pair();
        let mut io = RawFdIo::socket(b.as_raw_fd()).expect("socket");
        assert_eq!(io.as_raw_fd(), b.as_raw_fd());
        io.write_all(b"WSGE1\n").expect("write");
        let mut got = [0u8; 6];
        nix::unistd::read(a.as_raw_fd(), &mut got).expect("peer read");
        assert_eq!(&got, b"WSGE1\n");
        nix::unistd::write(&a, b"EXIT 0\n").expect("peer write");
        let mut head = [0u8; 7];
        io.read_exact(&mut head).expect("read");
        assert_eq!(&head, b"EXIT 0\n");
    }

    #[test]
    fn the_adapter_refuses_a_descriptor_that_is_not_a_socket() {
        let (a, b) = pair();
        let ok = RawFdIo::socket(a.as_raw_fd()).expect("socket end");
        assert_eq!(ok.as_raw_fd(), a.as_raw_fd());
        drop(b);
        let file = std::fs::File::open("/dev/null").expect("open");
        let err = RawFdIo::socket(file.as_raw_fd())
            .err()
            .expect("must refuse a non-socket");
        assert!(err.contains("is not a socket"), "{err}");
    }

    #[test]
    fn the_adapter_reports_a_closed_descriptor_instead_of_hanging() {
        let (a, b) = pair();
        let mut io = RawFdIo::socket(b.as_raw_fd()).expect("socket");
        drop(a);
        let mut buf = [0u8; 1];
        assert_eq!(io.read(&mut buf).expect("read"), 0, "peer close is EOF");
    }
}

//! Exec request wire format: one SeqPacket message, four passed descriptors.
//!
//! Split from the channel lifecycle so the parser stays a pure function of one
//! received message. It never reads the socket again: a second read would
//! consume the NEXT client's request.

use std::io::IoSliceMut;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;

use nix::sys::socket::{recvmsg, ControlMessageOwned, MsgFlags, UnixCredentials};

use crate::linux_ffi::adopt_fd;

use super::{MAGIC, MAX_ARGS, MAX_ENV, MAX_TEXT, RECV_BUF};

#[derive(Debug)]
pub(super) struct Request {
    pub cwd: String,
    pub argv: Vec<std::ffi::OsString>,
    pub env: Vec<(String, String)>,
    pub client: i32,
}

pub(super) fn unpct(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated percent escape".into());
            }
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            match (hi, lo) {
                (Some(h), Some(l)) => out.push((h * 16 + l) as u8),
                _ => return Err("bad percent escape".into()),
            }
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "non-UTF-8 field".to_string())
}

fn field(line: &str, prefix: &str) -> Result<String, String> {
    line.strip_prefix(prefix)
        .map(str::to_owned)
        .ok_or_else(|| format!("expected {prefix:?}, got {line:?}"))
}

pub(super) fn count(line: &str, prefix: &str, cap: usize) -> Result<usize, String> {
    let n: usize = field(line, prefix)?
        .parse()
        .map_err(|_| format!("{prefix} is not a number"))?;
    if n > cap {
        return Err(format!("{prefix} exceeds {cap}"));
    }
    Ok(n)
}

/// Line cursor over one complete SeqPacket request.
struct Lines<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Lines<'a> {
    fn line(&mut self) -> Result<String, String> {
        let rest = &self.buf[self.pos..];
        let idx = rest
            .iter()
            .position(|&b| b == b'\n')
            .ok_or("request truncated mid-header")?;
        let text = std::str::from_utf8(&rest[..idx])
            .map_err(|_| "non-UTF-8 header".to_string())?
            .to_string();
        self.pos += idx + 1;
        if text.len() > MAX_TEXT {
            return Err("header line overlong".into());
        }
        Ok(text)
    }
}

/// Receive one SeqPacket message with its passed descriptors and the pid of the
/// process that SENT it (REQ-GGUARD-239). The kernel attaches the sender's
/// credentials to every message once the receiving socket has `SO_PASSCRED`,
/// and an unprivileged sender cannot name another pid. `SO_PEERCRED` is not
/// used: on a socketpair it names the process that created the pair, which is
/// this guard, for every message. Never reads the socket twice.
pub(super) fn recv_packet(server: &OwnedFd) -> Result<Packet, String> {
    let mut buf = vec![0u8; RECV_BUF];
    let mut cmsg = nix::cmsg_space!([std::os::fd::RawFd; 4], UnixCredentials);
    let mut rights: Vec<i32> = Vec::new();
    let mut senders: Vec<i32> = Vec::new();
    let nbytes = {
        let mut iov = [IoSliceMut::new(&mut buf)];
        let msg = recvmsg::<()>(
            server.as_raw_fd(),
            &mut iov,
            Some(&mut cmsg),
            MsgFlags::empty(),
        )
        .map_err(|e| format!("exec request recv: {e}"))?;
        if msg.bytes == 0 {
            return Err("exec channel closed".into());
        }
        for c in msg.cmsgs().map_err(|e| format!("exec cmsg: {e}"))? {
            match c {
                ControlMessageOwned::ScmRights(fds) => rights.extend_from_slice(&fds),
                ControlMessageOwned::ScmCredentials(cred) => senders.push(cred.pid()),
                _ => {
                    close_all(&rights);
                    return Err("unexpected control message on the exec channel".into());
                }
            }
        }
        msg.bytes
    };
    buf.truncate(nbytes);
    // Exactly one credential record with a real pid, or no sender at all.
    let sender = match senders.as_slice() {
        [pid] if *pid > 0 => Some(*pid),
        _ => None,
    };
    Ok(Packet {
        buf,
        rights,
        sender,
    })
}

/// One received message: payload, passed descriptors (not yet adopted), and
/// the kernel-named sender pid when exactly one credential record arrived.
pub(super) struct Packet {
    pub buf: Vec<u8>,
    pub rights: Vec<i32>,
    pub sender: Option<i32>,
}

fn close_all(fds: &[i32]) {
    for fd in fds {
        let _ = nix::unistd::close(*fd);
    }
}

/// Receive one complete request with its four descriptors: stdin, stdout,
/// stderr, and the client's PRIVATE reply socket. The reply socket is what
/// makes concurrent clients safe: a response written to the shared channel
/// could be read by any of them. A request without kernel-supplied sender
/// credentials is refused: an unidentified sender is never served.
pub(super) fn recv_request(server: &OwnedFd) -> Result<(Request, [OwnedFd; 3], OwnedFd), String> {
    let Packet {
        buf,
        rights,
        sender,
    } = recv_packet(server)?;
    if rights.len() != 4 {
        let got = rights.len();
        close_all(&rights);
        return Err(format!("expected 4 descriptors, got {got}"));
    }
    let fds = [
        adopt_fd(rights[0]),
        adopt_fd(rights[1]),
        adopt_fd(rights[2]),
    ];
    let reply = adopt_fd(rights[3]);
    let client = sender.ok_or("request carries no sender credentials")?;
    let mut reader = Lines { buf: &buf, pos: 0 };
    if reader.line()? != MAGIC {
        return Err("request version mismatch".into());
    }
    let cwd = unpct(&field(&reader.line()?, "CWD ")?)?;
    let argc = count(&reader.line()?, "ARGC ", MAX_ARGS)?;
    if argc == 0 {
        return Err("empty argv".into());
    }
    let mut argv = Vec::with_capacity(argc);
    for _ in 0..argc {
        argv.push(std::ffi::OsString::from_vec(
            unpct(&field(&reader.line()?, "ARG ")?)?.into_bytes(),
        ));
    }
    let envc = count(&reader.line()?, "ENVC ", MAX_ENV)?;
    let mut env = Vec::with_capacity(envc);
    for _ in 0..envc {
        let body = field(&reader.line()?, "ENV ")?;
        let (k, v) = body.split_once('=').ok_or("ENV missing separator")?;
        env.push((unpct(k)?, unpct(v)?));
    }
    if field(&reader.line()?, "FDS ")? != "4" {
        return Err("FDS must be 4".into());
    }
    Ok((
        Request {
            cwd,
            argv,
            env,
            client,
        },
        fds,
        reply,
    ))
}

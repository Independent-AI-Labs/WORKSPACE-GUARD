//! End-to-end protocol test: the capless exec client against a parent that
//! speaks the broker protocol over an inherited `AF_UNIX` socket.
//!
//! Exercises the real binary and the real descriptor inheritance. The channel
//! is a socket, and a socket inode cannot be reopened through `/proc/self/fd`
//! (ENXIO at every mode), so this test fails if the client ever returns to a
//! procfs reopen. The unit tests on the adapter alone would not catch that.

use std::io::{IoSlice, IoSliceMut};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::process::{Child, Command, Stdio};

use nix::fcntl::{fcntl, FcntlArg, FdFlag, OFlag};
use nix::sys::socket::{
    recvmsg, sendmsg, socketpair, AddressFamily, ControlMessageOwned, MsgFlags, SockFlag, SockType,
};
use nix::unistd::pipe2;

const MAGIC: &str = "WSGE1";

fn pair() -> (OwnedFd, OwnedFd) {
    socketpair(
        AddressFamily::Unix,
        SockType::Stream,
        None,
        SockFlag::empty(),
    )
    .expect("socketpair")
}

fn spawn_client(exec_fd: i32, args: &[&str]) -> Child {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_workspace-exec-client"));
    cmd.args(args);
    cmd.env("WORKSPACE_GUARD_EXEC_FD", exec_fd.to_string());
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd.spawn().expect("spawn exec client")
}

/// Receive the header together with the three descriptors the client passed.
fn recv_request(server: &OwnedFd) -> (String, Vec<RawFd>) {
    let mut buf = vec![0u8; 64 * 1024];
    let mut cmsg = nix::cmsg_space!([RawFd; 3]);
    let mut rights: Vec<RawFd> = Vec::new();
    let n = {
        let mut iov = [IoSliceMut::new(&mut buf)];
        let msg = recvmsg::<()>(
            server.as_raw_fd(),
            &mut iov,
            Some(&mut cmsg),
            MsgFlags::empty(),
        )
        .expect("recv request");
        assert!(msg.bytes > 0, "exec channel closed before the request");
        for c in msg.cmsgs().expect("cmsgs") {
            match c {
                ControlMessageOwned::ScmRights(fds) => rights.extend_from_slice(&fds),
                _ => panic!("unexpected control message on the exec channel"),
            }
        }
        msg.bytes
    };
    buf.truncate(n);
    (String::from_utf8_lossy(&buf).into_owned(), rights)
}

/// The received descriptors are duplicates of the child's 0, 1 and 2. Holding
/// them keeps the child's stdout and stderr write ends open, so waiting for the
/// child would block forever. They must be closed before the wait.
fn close_received(fds: &[RawFd]) {
    for fd in fds {
        nix::unistd::close(*fd).expect("close received descriptor");
    }
}

fn respond(server: &OwnedFd, code: u8, err: &[u8]) {
    let mut body = format!("{MAGIC}\nEXIT {code}\nERRLEN {}\n", err.len()).into_bytes();
    body.extend_from_slice(err);
    let mut sent = 0usize;
    while sent < body.len() {
        let iov = [IoSlice::new(&body[sent..])];
        let n = sendmsg::<()>(server.as_raw_fd(), &iov, &[], MsgFlags::empty(), None)
            .expect("send response");
        assert!(n > 0, "response write made no progress");
        sent += n;
    }
}

#[test]
fn client_completes_a_brokered_exec_over_the_inherited_socket() {
    let (server, client) = pair();
    fcntl(server.as_raw_fd(), FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).expect("cloexec server");
    let client_fd = client.as_raw_fd();
    let mut child = spawn_client(client_fd, &["upload-pack"]);
    drop(client);
    drop(child.stdin.take());

    let (req, rights) = recv_request(&server);
    assert_eq!(rights.len(), 3, "the client must pass 0, 1 and 2");
    for fd in &rights {
        assert!(*fd > 2, "a received descriptor must be a fresh one");
    }
    close_received(&rights);

    assert!(req.starts_with("WSGE1\n"), "{req}");
    assert!(req.contains("ARGC 2\n"), "argv0 must cross: {req}");
    assert!(req.contains("ARG upload-pack\n"), "{req}");
    assert!(req.contains("FDS 3\n"), "{req}");

    respond(&server, 7, b"broker-err");
    let out = child.wait_with_output().expect("wait client");
    assert_eq!(
        out.status.code(),
        Some(7),
        "the parent's exit code must relay"
    );
    assert_eq!(out.stderr, b"broker-err");
}

#[test]
fn client_relays_a_zero_exit_with_no_error_payload() {
    let (server, client) = pair();
    fcntl(server.as_raw_fd(), FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).expect("cloexec server");
    let client_fd = client.as_raw_fd();
    let mut child = spawn_client(client_fd, &["index-pack"]);
    drop(client);
    drop(child.stdin.take());
    let (_req, rights) = recv_request(&server);
    close_received(&rights);
    respond(&server, 0, b"");
    let out = child.wait_with_output().expect("wait client");
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
}

#[test]
fn client_refuses_a_version_mismatch() {
    let (server, client) = pair();
    fcntl(server.as_raw_fd(), FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).expect("cloexec server");
    let client_fd = client.as_raw_fd();
    let mut child = spawn_client(client_fd, &["upload-pack"]);
    drop(client);
    drop(child.stdin.take());
    let (_req, rights) = recv_request(&server);
    close_received(&rights);
    let bad = b"WSGX9\nEXIT 0\nERRLEN 0\n".to_vec();
    let mut sent = 0usize;
    while sent < bad.len() {
        let iov = [IoSlice::new(&bad[sent..])];
        let n = sendmsg::<()>(server.as_raw_fd(), &iov, &[], MsgFlags::empty(), None)
            .expect("send response");
        sent += n;
    }
    let out = child.wait_with_output().expect("wait client");
    assert_eq!(out.status.code(), Some(126));
}

#[test]
fn client_refuses_when_the_channel_env_is_absent() {
    let out = Command::new(env!("CARGO_BIN_EXE_workspace-exec-client"))
        .arg("upload-pack")
        .env_remove("WORKSPACE_GUARD_EXEC_FD")
        .output()
        .expect("spawn");
    assert_eq!(out.status.code(), Some(126));
    assert!(String::from_utf8_lossy(&out.stderr).contains("WORKSPACE_GUARD_EXEC_FD"));
}

#[test]
fn client_refuses_a_descriptor_that_is_not_a_socket() {
    // A pipe is the shape the hook client uses. Handing one to the exec client
    // must be refused explicitly rather than spoken to as if it were the broker.
    let (read_end, write_end) = pipe2(OFlag::empty()).expect("pipe");
    fcntl(read_end.as_raw_fd(), FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).expect("cloexec read");
    let mut child = spawn_client(write_end.as_raw_fd(), &["upload-pack"]);
    drop(write_end);
    drop(child.stdin.take());
    let out = child.wait_with_output().expect("wait client");
    assert_eq!(out.status.code(), Some(126));
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(err.contains("is not a socket"), "{err}");
    drop(read_end);
}

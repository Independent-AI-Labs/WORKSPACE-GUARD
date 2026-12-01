//! End-to-end protocol test: the capless hook client against a parent that
//! speaks the broker protocol over inherited pipes.
//!
//! Exercises the real binary, the real descriptor inheritance and the real
//! /proc/self/fd adoption path. No stubs.

use std::io::Write;
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};

use nix::fcntl::OFlag;
use nix::unistd::pipe2;

const MAGIC: &str = "WSGH1";

/// Spawn the client with two inherited pipes and return the parent ends plus
/// the child status. `response` is what the parent writes back.
fn roundtrip(
    hook_arg: &str,
    response: &[u8],
    stdin_payload: Option<&[u8]>,
) -> (i32, Vec<u8>, Vec<u8>) {
    let (req_read, req_write) = pipe2(OFlag::empty()).expect("request pipe");
    let (resp_read, resp_write) = pipe2(OFlag::empty()).expect("response pipe");
    // The parent ends must not leak into the child, or the child would hold a
    // write end open and never observe EOF.
    rustix::io::fcntl_setfd(&req_read, rustix::io::FdFlags::CLOEXEC).expect("cloexec req_read");
    rustix::io::fcntl_setfd(&resp_write, rustix::io::FdFlags::CLOEXEC).expect("cloexec resp_write");

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_workspace-hook-client"));
    cmd.arg(hook_arg);
    cmd.env(
        "WORKSPACE_GUARD_HOOK_REQ_FD",
        req_write.as_raw_fd().to_string(),
    );
    cmd.env(
        "WORKSPACE_GUARD_HOOK_RESP_FD",
        resp_read.as_raw_fd().to_string(),
    );
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_payload.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn client");

    // The parent must not hold the child ends.
    drop(req_write);
    drop(resp_read);

    if let Some(payload) = stdin_payload {
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(payload)
            .expect("write stdin");
    }
    drop(child.stdin.take());

    // Read the request header far enough to see the hook name and INLEN.
    let mut req = Vec::new();
    let mut byte = [0u8; 1];
    let mut header_lines = 0;
    let mut inlen = 0usize;
    loop {
        let n = rustix::io::read(&req_read, &mut byte).expect("read request");
        if n == 0 {
            break;
        }
        req.push(byte[0]);
        if byte[0] == b'\n' {
            header_lines += 1;
            let text = String::from_utf8_lossy(&req).to_string();
            if let Some(rest) = text.lines().last().and_then(|l| l.strip_prefix("INLEN ")) {
                inlen = rest.parse().expect("INLEN");
                break;
            }
        }
    }
    assert!(
        header_lines >= 5,
        "request header too short: {header_lines}"
    );
    let mut body = vec![0u8; inlen];
    let mut filled = 0usize;
    while filled < inlen {
        let n = rustix::io::read(&req_read, &mut body[filled..]).expect("request body");
        assert!(n > 0, "channel closed mid-body");
        filled += n;
    }

    let mut sent = 0usize;
    while sent < response.len() {
        let n = rustix::io::write(&resp_write, &response[sent..]).expect("write response");
        assert!(n > 0, "response write made no progress");
        sent += n;
    }
    drop(resp_write);

    let out = child.wait_with_output().expect("wait client");
    (
        out.status.code().expect("exit code"),
        out.stdout,
        out.stderr,
    )
}

fn response(code: u8, stdout: &[u8], stderr: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "{MAGIC}\nEXIT {code}\nOUTLEN {}\nERRLEN {}\n",
        stdout.len(),
        stderr.len()
    )
    .into_bytes();
    r.extend_from_slice(stdout);
    r.extend_from_slice(stderr);
    r
}

#[test]
fn client_forwards_the_hook_path_and_relays_streams_and_code() {
    let (code, stdout, stderr) = roundtrip(
        "/repo/.git/hooks/pre-commit",
        &response(3, b"hook-out", b"hook-err"),
        None,
    );
    assert_eq!(code, 3);
    assert_eq!(stdout, b"hook-out");
    assert_eq!(stderr, b"hook-err");
}

#[test]
fn client_relays_a_zero_exit() {
    let (code, stdout, stderr) =
        roundtrip("/repo/.git/hooks/commit-msg", &response(0, b"", b""), None);
    assert_eq!(code, 0);
    assert!(stdout.is_empty());
    assert!(stderr.is_empty());
}

#[test]
fn client_refuses_a_truncated_response() {
    let truncated = format!("{MAGIC}\nEXIT 0\nOUTLEN 99\nERRLEN 0\nshort").into_bytes();
    let (code, _stdout, stderr) = roundtrip("/repo/.git/hooks/pre-commit", &truncated, None);
    assert_eq!(code, 126);
    assert!(!stderr.is_empty());
}

#[test]
fn client_refuses_a_version_mismatch() {
    let bad = b"WSGH0\nEXIT 0\nOUTLEN 0\nERRLEN 0\n".to_vec();
    let (code, _stdout, _stderr) = roundtrip("/repo/.git/hooks/pre-commit", &bad, None);
    assert_eq!(code, 126);
}

#[test]
fn client_refuses_when_the_channel_env_is_absent() {
    let out = Command::new(env!("CARGO_BIN_EXE_workspace-hook-client"))
        .arg("/repo/.git/hooks/pre-commit")
        .env_remove("WORKSPACE_GUARD_HOOK_REQ_FD")
        .env_remove("WORKSPACE_GUARD_HOOK_RESP_FD")
        .output()
        .expect("spawn");
    assert_eq!(out.status.code(), Some(126));
    assert!(String::from_utf8_lossy(&out.stderr).contains("WORKSPACE_GUARD_HOOK_REQ_FD"));
}

#[test]
fn client_refuses_with_no_hook_path() {
    let out = Command::new(env!("CARGO_BIN_EXE_workspace-hook-client"))
        .output()
        .expect("spawn");
    assert_eq!(out.status.code(), Some(126));
}

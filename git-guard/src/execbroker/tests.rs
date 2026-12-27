use std::ffi::OsString;
use std::io::IoSlice;
use std::os::fd::{AsRawFd, OwnedFd};

use nix::sys::socket::{
    sendmsg, socketpair, AddressFamily, ControlMessage, MsgFlags, SockFlag, SockType,
};

use super::request::{count, unpct};
use super::{
    env_entries, request_git_dir_source, ExecChannel, GitDirSource, FORWARDED_VARS, GIT_CORE_PATH,
    MAX_ARGS,
};

/// A bare SeqPacket pair: the kernel attaches no sender credentials.
pub(super) fn bare_pair() -> (OwnedFd, OwnedFd) {
    socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::empty(),
    )
    .expect("socketpair")
}

/// The pair as `ExecChannel::new` configures it: the server end asks the
/// kernel for the sender's credentials on every message (REQ-GGUARD-239).
pub(super) fn pair() -> (OwnedFd, OwnedFd) {
    let (server, client) = bare_pair();
    nix::sys::socket::setsockopt(&server, nix::sys::socket::sockopt::PassCred, &true)
        .expect("passcred");
    (server, client)
}

fn send_with_fds(fd: &OwnedFd, head: &[u8], fds: &[i32]) {
    let iov = [IoSlice::new(head)];
    let cmsgs = [ControlMessage::ScmRights(fds)];
    sendmsg::<()>(fd.as_raw_fd(), &iov, &cmsgs, MsgFlags::empty(), None).expect("sendmsg");
}

/// A private reply socket the parent answers on, plus its peer for the test.
fn reply_pair() -> (OwnedFd, OwnedFd) {
    socketpair(
        AddressFamily::Unix,
        SockType::Stream,
        None,
        SockFlag::empty(),
    )
    .expect("reply socketpair")
}

const HEAD: &[u8] = b"WSGE1\nCWD %2Ftmp\nARGC 2\nARG git-commit\nARG --amend\nENVC 1\nENV GIT_PROTOCOL=version%3D2\nFDS 4\n";

#[test]
fn client_end_is_a_socket_and_cannot_be_reopened_through_procfs() {
    // The exec client must use the inherited descriptor directly. A socket
    // inode has no filesystem path, so /proc/self/fd/N returns ENXIO (errno 6)
    // whatever the inode mode is. Widening the mode is not a fix.
    let ch = ExecChannel::new().expect("channel");
    let fd = ch.client.as_raw_fd();
    let st = nix::sys::stat::fstat(fd).expect("fstat");
    assert_eq!(
        st.st_mode & 0o170000,
        0o140000,
        "the exec channel must be a socket"
    );
    let path = format!("/proc/self/fd/{fd}");
    for mode in [0o600u32, 0o666] {
        nix::sys::stat::fchmod(fd, nix::sys::stat::Mode::from_bits_truncate(mode)).expect("fchmod");
        let err = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect_err("a socket must not be reopenable through procfs");
        assert_eq!(err.raw_os_error(), Some(6), "mode {mode:o}: {err}");
    }
    // The inherited descriptor itself carries bytes in both directions.
    let head = b"WSGE1\n";
    let iov = [IoSlice::new(head)];
    sendmsg::<()>(fd, &iov, &[], MsgFlags::empty(), None).expect("sendmsg on the raw descriptor");
    let mut got = [0u8; 6];
    let n = nix::unistd::read(ch.server.as_raw_fd(), &mut got).expect("server read");
    assert_eq!(n, 6);
    assert_eq!(&got, head);
}

#[test]
fn both_ends_are_close_on_exec_in_the_parent() {
    use nix::fcntl::{fcntl, FcntlArg, FdFlag};
    let ch = ExecChannel::new().expect("channel");
    for fd in [ch.server.as_raw_fd(), ch.client.as_raw_fd()] {
        let flags = fcntl(fd, FcntlArg::F_GETFD).expect("getfd");
        assert!(
            FdFlag::from_bits_truncate(flags).contains(FdFlag::FD_CLOEXEC),
            "parent end {fd} must not leak into a hook shell"
        );
    }
}

#[test]
fn pass_to_child_clears_cloexec_on_the_client_end_only() {
    use nix::fcntl::{fcntl, FcntlArg, FdFlag};
    let ch = ExecChannel::new().expect("channel");
    ch.pass_to_child().expect("inherit");
    let client = fcntl(ch.client.as_raw_fd(), FcntlArg::F_GETFD).expect("getfd");
    assert!(!FdFlag::from_bits_truncate(client).contains(FdFlag::FD_CLOEXEC));
    let server = fcntl(ch.server.as_raw_fd(), FcntlArg::F_GETFD).expect("getfd");
    assert!(FdFlag::from_bits_truncate(server).contains(FdFlag::FD_CLOEXEC));
}

#[test]
fn env_entry_names_the_inherited_client_descriptor() {
    let ch = ExecChannel::new().expect("channel");
    let entries = ch.env_entries();
    assert_eq!(entries.len(), 1);
    let text = entries[0].to_string_lossy();
    assert_eq!(
        text,
        format!("{}={}", super::EXEC_FD_ENV, ch.client.as_raw_fd())
    );
}

#[test]
fn recv_request_parses_argv_env_and_adopts_four_descriptors() {
    let (server, client) = pair();
    let (reply_peer, reply_mine) = reply_pair();
    send_with_fds(&client, HEAD, &[0, 1, 2, reply_mine.as_raw_fd()]);
    drop(reply_mine);
    let (req, fds, reply) = super::recv_request(&server).expect("request");
    assert_eq!(req.cwd, "/tmp");
    assert_eq!(
        req.argv,
        vec![OsString::from("git-commit"), OsString::from("--amend")]
    );
    assert_eq!(
        req.env,
        vec![("GIT_PROTOCOL".to_string(), "version=2".to_string())]
    );
    // SO_PEERCRED names the requesting process, so the audit record can tie the
    // exec to its client.
    assert_eq!(req.client, std::process::id() as i32);
    for fd in &fds {
        assert!(
            fd.as_raw_fd() > 2,
            "received descriptor must be a fresh one"
        );
    }
    // The reply channel is the client's private socket, not the shared one.
    super::respond(&reply, 9, b"boom").expect("respond");
    let mut got = [0u8; 32];
    let n = nix::unistd::read(reply_peer.as_raw_fd(), &mut got).expect("reply read");
    let text = String::from_utf8_lossy(&got[..n]).into_owned();
    assert!(text.starts_with("WSGE1\nEXIT 9\nERRLEN 4\nboom"), "{text}");
}

#[test]
fn recv_request_refuses_a_wrong_descriptor_count() {
    let (server, client) = pair();
    send_with_fds(&client, HEAD, &[0, 1]);
    let err = super::recv_request(&server).expect_err("must refuse");
    assert!(err.contains("expected 4 descriptors"), "{err}");
}

#[test]
fn recv_request_refuses_a_version_mismatch() {
    let (server, client) = pair();
    let (reply_peer, reply_mine) = reply_pair();
    let bad = b"WSGX9\nCWD %2Ftmp\nARGC 1\nARG git\nENVC 0\nFDS 4\n";
    send_with_fds(&client, bad, &[0, 1, 2, reply_mine.as_raw_fd()]);
    drop(reply_mine);
    drop(reply_peer);
    let err = super::recv_request(&server).expect_err("must refuse");
    assert!(err.contains("version mismatch"), "{err}");
}

#[test]
fn recv_request_refuses_an_empty_argv() {
    let (server, client) = pair();
    let (reply_peer, reply_mine) = reply_pair();
    let bad = b"WSGE1\nCWD %2Ftmp\nARGC 0\nENVC 0\nFDS 4\n";
    send_with_fds(&client, bad, &[0, 1, 2, reply_mine.as_raw_fd()]);
    drop(reply_mine);
    drop(reply_peer);
    let err = super::recv_request(&server).expect_err("must refuse");
    assert!(err.contains("empty argv"), "{err}");
}

#[test]
fn two_concurrent_requests_keep_their_own_replies() {
    // Git runs helpers concurrently: clone keeps remote-https alive while
    // index-pack runs. Two requests arrive on one channel; each reply must go
    // only to the client that asked.
    let (server, client) = pair();
    let (peer_a, mine_a) = reply_pair();
    let (peer_b, mine_b) = reply_pair();
    send_with_fds(&client, HEAD, &[0, 1, 2, mine_a.as_raw_fd()]);
    send_with_fds(&client, HEAD, &[0, 1, 2, mine_b.as_raw_fd()]);
    drop(mine_a);
    drop(mine_b);

    let (_req_a, fds_a, reply_a) = super::recv_request(&server).expect("request a");
    let (_req_b, fds_b, reply_b) = super::recv_request(&server).expect("request b");
    drop(fds_a);
    drop(fds_b);
    super::respond(&reply_a, 1, b"").expect("respond a");
    super::respond(&reply_b, 2, b"").expect("respond b");
    drop(reply_a);
    drop(reply_b);

    let mut buf_a = [0u8; 32];
    let na = nix::unistd::read(peer_a.as_raw_fd(), &mut buf_a).expect("read a");
    let mut buf_b = [0u8; 32];
    let nb = nix::unistd::read(peer_b.as_raw_fd(), &mut buf_b).expect("read b");
    assert!(
        String::from_utf8_lossy(&buf_a[..na]).contains("EXIT 1"),
        "client a must see its own exit code"
    );
    assert!(
        String::from_utf8_lossy(&buf_b[..nb]).contains("EXIT 2"),
        "client b must see its own exit code"
    );
}

#[test]
fn seqpacket_keeps_two_requests_separate() {
    let (server, client) = pair();
    let (peer_a, mine_a) = reply_pair();
    let (peer_b, mine_b) = reply_pair();
    send_with_fds(&client, HEAD, &[0, 1, 2, mine_a.as_raw_fd()]);
    send_with_fds(&client, HEAD, &[0, 1, 2, mine_b.as_raw_fd()]);
    drop(mine_a);
    drop(mine_b);
    drop(peer_a);
    drop(peer_b);
    // One recvmsg must yield exactly one request, never both concatenated.
    let (_req, fds, reply) = super::recv_request(&server).expect("first");
    drop(fds);
    drop(reply);
    let (_req2, fds2, reply2) = super::recv_request(&server).expect("second");
    drop(fds2);
    drop(reply2);
}

#[test]
fn serve_ready_is_a_noop_when_nothing_is_pending() {
    let mut ch = ExecChannel::new().expect("channel");
    assert!(ch.serve_ready(None), "an idle channel must stay usable");
}

#[test]
fn unpct_roundtrips_escapes() {
    assert_eq!(unpct("a%3Db").expect("decode"), "a=b");
    assert_eq!(unpct("a%0Ab").expect("decode"), "a\nb");
    assert_eq!(unpct("plain").expect("decode"), "plain");
    assert!(unpct("%ZZ").is_err());
    assert!(unpct("%A").is_err());
}

#[test]
fn arg_count_is_bounded() {
    assert_eq!(count("ARGC 3", "ARGC ", MAX_ARGS).expect("count"), 3);
    assert!(count("ARGC 999", "ARGC ", MAX_ARGS).is_err());
    assert!(count("ARGC x", "ARGC ", MAX_ARGS).is_err());
}

#[test]
fn forwarded_vars_exclude_every_repo_selecting_name() {
    for name in [
        "GIT_DIR",
        "GIT_COMMON_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_NAMESPACE",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_EXEC_PATH",
        "GIT_CONFIG_PARAMETERS",
        "LD_PRELOAD",
        "SSH_AUTH_SOCK",
    ] {
        assert!(
            !FORWARDED_VARS.contains(&name),
            "{name} must not be re-injected from the request"
        );
    }
}

#[test]
fn env_entries_drops_a_forged_git_dir_and_injects_the_resolved_one() {
    let pairs = vec![
        ("GIT_DIR".to_string(), "/evil/repo/.git".to_string()),
        ("GIT_PROTOCOL".to_string(), "version=2".to_string()),
        ("LD_PRELOAD".to_string(), "/tmp/evil.so".to_string()),
    ];
    let resolved = std::path::Path::new("/repo/.git");
    let got = env_entries(&pairs, Some(resolved));
    let text: Vec<String> = got
        .iter()
        .map(|e| e.to_string_lossy().into_owned())
        .collect();
    assert!(text.contains(&"GIT_PROTOCOL=version=2".to_string()));
    assert!(text.contains(&"GIT_DIR=/repo/.git".to_string()));
    assert!(
        !text.iter().any(|t| t.contains("/evil/repo")),
        "a forged GIT_DIR must never reach real Git: {text:?}"
    );
    assert!(
        !text.iter().any(|t| t.starts_with("LD_PRELOAD")),
        "an unlisted name must never reach real Git: {text:?}"
    );
}

#[test]
fn env_entries_without_a_resolved_git_dir_injects_none() {
    let pairs = vec![("GIT_DIR".to_string(), "/evil".to_string())];
    let got = env_entries(&pairs, None);
    assert!(got.is_empty(), "no resolution means no GIT_DIR: {got:?}");
}

#[test]
fn exec_path_is_the_git_core_directory() {
    assert_eq!(GIT_CORE_PATH, "/usr/lib/git-core");
}

/// Read one reply off a peer socket and return its text.
fn read_reply(peer: &OwnedFd) -> String {
    let mut buf = [0u8; 64];
    let n = nix::unistd::read(peer.as_raw_fd(), &mut buf).expect("reply read");
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

#[test]
fn reap_pending_answers_an_exited_child_without_blocking() {
    let mut ch = ExecChannel::new().expect("channel");
    let (peer, mine) = reply_pair();
    // The parent records the child; it never waits for it inline.
    let pid = match crate::linux_ffi::fork() {
        Ok(Some(p)) => nix::unistd::Pid::from_raw(p),
        Ok(None) => crate::linux_ffi::exit_now(5),
        Err(_) => panic!("fork failed"),
    };
    ch.pending.push((pid, mine));
    // Give the child time to exit, then reap without blocking.
    std::thread::sleep(std::time::Duration::from_millis(200));
    ch.reap_pending();
    assert!(ch.pending.is_empty(), "an exited child must be reaped");
    let text = read_reply(&peer);
    assert!(text.contains("EXIT 5"), "{text}");
}

#[test]
fn reap_pending_keeps_a_running_child_pending() {
    // remote-https lives for the whole transfer. Reaping must not block on it,
    // or index-pack's request would never be served.
    let mut ch = ExecChannel::new().expect("channel");
    let (peer, mine) = reply_pair();
    let (gate_read, gate_write) = nix::unistd::pipe2(nix::fcntl::OFlag::empty()).expect("pipe");
    let pid = match crate::linux_ffi::fork() {
        Ok(Some(p)) => nix::unistd::Pid::from_raw(p),
        Ok(None) => {
            drop(gate_write);
            let mut b = [0u8; 1];
            let _ = nix::unistd::read(gate_read.as_raw_fd(), &mut b);
            crate::linux_ffi::exit_now(6);
        }
        Err(_) => panic!("fork failed"),
    };
    drop(gate_read);
    ch.pending.push((pid, mine));
    ch.reap_pending();
    assert_eq!(ch.pending.len(), 1, "a live child must stay pending");
    drop(gate_write);
    ch.drain_pending();
    assert!(ch.pending.is_empty());
    let text = read_reply(&peer);
    assert!(text.contains("EXIT 6"), "{text}");
}

#[test]
fn two_overlapping_children_are_both_answered() {
    let mut ch = ExecChannel::new().expect("channel");
    let (peer_a, mine_a) = reply_pair();
    let (peer_b, mine_b) = reply_pair();
    let mut pids = Vec::new();
    for code in [7i32, 9i32] {
        match crate::linux_ffi::fork() {
            Ok(Some(p)) => pids.push(nix::unistd::Pid::from_raw(p)),
            Ok(None) => crate::linux_ffi::exit_now(code),
            Err(_) => panic!("fork failed"),
        }
    }
    ch.pending.push((pids[0], mine_a));
    ch.pending.push((pids[1], mine_b));
    std::thread::sleep(std::time::Duration::from_millis(200));
    ch.reap_pending();
    assert!(ch.pending.is_empty());
    assert!(read_reply(&peer_a).contains("EXIT 7"));
    assert!(read_reply(&peer_b).contains("EXIT 9"));
}

fn os_argv(parts: &[&str]) -> Vec<OsString> {
    parts.iter().map(OsString::from).collect()
}

#[test]
fn transport_helper_targets_its_directory_operand_not_the_parent() {
    // A file:// clone serves the source through upload-pack while the parent
    // command (clone) resolved the destination. The source-side helper must
    // target its own operand, or pack-objects reads the destination store and
    // reports "bad object" for the source's commit.
    let got = request_git_dir_source(&os_argv(&["git-upload-pack", "/srv/source"]));
    assert_eq!(
        got,
        GitDirSource::Location(os_argv(&["-C", "/srv/source"])),
        "upload-pack must resolve the source operand"
    );
    let got = request_git_dir_source(&os_argv(&["git", "receive-pack", "/srv/source"]));
    assert_eq!(got, GitDirSource::Location(os_argv(&["-C", "/srv/source"])));
}

#[test]
fn clone_destination_helpers_keep_the_parent_git_dir() {
    // index-pack and fetch-pack write into the repo being created, which Git
    // names through a dropped GIT_DIR while running from the caller's cwd. They
    // keep the parent's validated destination dir.
    assert_eq!(
        request_git_dir_source(&os_argv(&["git", "index-pack", "--stdin"])),
        GitDirSource::Parent
    );
    assert_eq!(
        request_git_dir_source(&os_argv(&["git", "fetch-pack", "/srv/source"])),
        GitDirSource::Parent
    );
}

#[test]
fn a_brokered_guard_does_not_leak_its_git_dir_into_its_own_requests() {
    // pull -> fetch -> upload-pack: the broker names the clone to the fetch
    // guard through GIT_DIR. That guard then brokers upload-pack itself. An
    // ambient GIT_DIR beats `-C <source>` in rev-parse, so a leftover value
    // aims the source-side helpers at the clone: "bad object".
    let _guard = crate::TEST_ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let own = std::path::Path::new("/srv/clone/.git");
    let pairs: Vec<(String, String)> = Vec::new();
    let brokered = crate::exec_env::BrokeredExec {
        env: &pairs,
        client: 0,
        parent: None,
    };

    std::env::set_var("GIT_DIR", own);
    let mut envp = Vec::new();
    let made = super::prepare(&mut envp, Some(&brokered), Some(own));
    let after_brokered = std::env::var_os("GIT_DIR");

    // A typed invocation keeps the value its caller chose.
    std::env::set_var("GIT_DIR", own);
    let typed = super::prepare(&mut Vec::new(), None, Some(own));
    let after_typed = std::env::var_os("GIT_DIR");
    std::env::remove_var("GIT_DIR");

    assert!(made.is_ok() && typed.is_ok());
    assert_eq!(after_brokered, None, "nested requests must resolve afresh");
    assert_eq!(after_typed.as_deref(), Some(own.as_os_str()));
    assert!(
        envp.iter()
            .any(|e| e.as_bytes() == b"GIT_DIR=/srv/clone/.git"),
        "the launched Git still gets its validated git dir"
    );
}

#[test]
fn pack_objects_resolves_from_the_request_cwd() {
    // upload-pack chdirs to the source before forking pack-objects, so the
    // request cwd is the source. pack-objects carries no location operand.
    assert_eq!(
        request_git_dir_source(&os_argv(&["git", "pack-objects", "--revs"])),
        GitDirSource::Cwd
    );
    assert_eq!(
        request_git_dir_source(&os_argv(&["git"])),
        GitDirSource::Cwd
    );
}

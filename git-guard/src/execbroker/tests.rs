use std::ffi::OsString;
use std::io::IoSlice;
use std::os::fd::{AsRawFd, OwnedFd};

use nix::sys::socket::{
    sendmsg, socketpair, AddressFamily, ControlMessage, MsgFlags, SockFlag, SockType,
};

use super::{count, env_entries, unpct, ExecChannel, FORWARDED_VARS, GIT_CORE_PATH, MAX_ARGS};

fn pair() -> (OwnedFd, OwnedFd) {
    socketpair(
        AddressFamily::Unix,
        SockType::Stream,
        None,
        SockFlag::empty(),
    )
    .expect("socketpair")
}

fn send_with_fds(fd: &OwnedFd, head: &[u8], fds: &[i32]) {
    let iov = [IoSlice::new(head)];
    let cmsgs = [ControlMessage::ScmRights(fds)];
    sendmsg::<()>(fd.as_raw_fd(), &iov, &cmsgs, MsgFlags::empty(), None).expect("sendmsg");
}

const HEAD: &[u8] = b"WSGE1\nCWD %2Ftmp\nARGC 2\nARG git-commit\nARG --amend\nENVC 1\nENV GIT_PROTOCOL=version%3D2\nFDS 3\n";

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
fn recv_request_parses_argv_env_and_adopts_three_descriptors() {
    let (server, client) = pair();
    send_with_fds(&client, HEAD, &[0, 1, 2]);
    let (req, fds) = super::recv_request(&server).expect("request");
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
}

#[test]
fn recv_request_refuses_a_wrong_descriptor_count() {
    let (server, client) = pair();
    send_with_fds(&client, HEAD, &[0, 1]);
    let err = super::recv_request(&server).expect_err("must refuse");
    assert!(err.contains("expected 3 descriptors"), "{err}");
}

#[test]
fn recv_request_refuses_a_version_mismatch() {
    let (server, client) = pair();
    let bad = b"WSGX9\nCWD %2Ftmp\nARGC 1\nARG git\nENVC 0\nFDS 3\n";
    send_with_fds(&client, bad, &[0, 1, 2]);
    let err = super::recv_request(&server).expect_err("must refuse");
    assert!(err.contains("version mismatch"), "{err}");
}

#[test]
fn recv_request_refuses_an_empty_argv() {
    let (server, client) = pair();
    let bad = b"WSGE1\nCWD %2Ftmp\nARGC 0\nENVC 0\nFDS 3\n";
    send_with_fds(&client, bad, &[0, 1, 2]);
    let err = super::recv_request(&server).expect_err("must refuse");
    assert!(err.contains("empty argv"), "{err}");
}

#[test]
fn serve_ready_is_a_noop_when_nothing_is_pending() {
    let mut ch = ExecChannel::new().expect("channel");
    assert!(ch.serve_ready(), "an idle channel must stay usable");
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

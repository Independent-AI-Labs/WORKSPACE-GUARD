//! REQ-GGUARD-239: who sent a brokered request, and whether the guard may
//! vouch for its parent. Every test here uses a real second process.

use std::os::fd::{AsRawFd, OwnedFd};

use nix::sys::socket::{getsockopt, sockopt};
use nix::sys::wait::waitpid;
use nix::unistd::Pid;

use super::request::{recv_packet, recv_request};
use super::tests::{bare_pair, pair};
use super::ExecChannel;

fn my_pid() -> i32 {
    i32::try_from(std::process::id()).expect("pid fits i32")
}

/// Fork a sender that writes one byte on `client` and exits. The child uses
/// only async-signal-safe calls: no allocation, no formatting.
fn fork_one_byte_sender(client: &OwnedFd) -> i32 {
    match crate::linux_ffi::fork() {
        Ok(Some(pid)) => pid,
        Ok(None) => {
            let _ = nix::unistd::write(client, b"x");
            crate::linux_ffi::exit_now(0);
        }
        Err(_) => panic!("fork failed"),
    }
}

/// Fork a child that stays alive until `release` is dropped, so its `/proc`
/// entry can be read. Returns the child pid and the release handle.
fn fork_parked_child() -> (i32, OwnedFd) {
    let (gate_read, gate_write) = nix::unistd::pipe2(nix::fcntl::OFlag::empty()).expect("pipe");
    match crate::linux_ffi::fork() {
        Ok(Some(pid)) => {
            drop(gate_read);
            (pid, gate_write)
        }
        Ok(None) => {
            drop(gate_write);
            let mut b = [0u8; 1];
            let _ = nix::unistd::read(gate_read.as_raw_fd(), &mut b);
            crate::linux_ffi::exit_now(0);
        }
        Err(_) => panic!("fork failed"),
    }
}

fn reap(pid: i32) {
    let _ = waitpid(Pid::from_raw(pid), None);
}

#[test]
fn so_peercred_on_a_socketpair_names_the_creator_not_the_sender() {
    // Why the broker must not identify a requester with SO_PEERCRED: on a
    // socketpair the kernel records the credentials of the process that
    // CREATED the pair, on both ends. The guard creates the pair, so the
    // option always answers with the guard's own pid, whoever sends.
    let (server, client) = pair();
    let sender = fork_one_byte_sender(&client);
    let named = recv_packet(&server).expect("packet").sender;
    let peer = getsockopt(&server, sockopt::PeerCredentials).expect("peer credentials");
    reap(sender);
    assert_ne!(sender, my_pid());
    assert_eq!(
        peer.pid(),
        my_pid(),
        "SO_PEERCRED on a socketpair names the creating process"
    );
    assert_ne!(
        peer.pid(),
        sender,
        "SO_PEERCRED must not be mistaken for the sender"
    );
    // The same message, read through the broker's own receive path.
    assert_eq!(named, Some(sender));
}

#[test]
fn recv_packet_names_the_process_that_sent_the_message() {
    // Two different senders on one channel: each message carries its own
    // sender, never the channel creator and never the other sender.
    let (server, client) = pair();
    let first = fork_one_byte_sender(&client);
    let got = recv_packet(&server).expect("first packet");
    reap(first);
    assert_eq!(got.buf, b"x");
    assert!(got.rights.is_empty());
    assert_eq!(got.sender, Some(first));

    let second = fork_one_byte_sender(&client);
    let named = recv_packet(&server).expect("second packet").sender;
    reap(second);
    assert_ne!(first, second);
    assert_eq!(named, Some(second));
}

#[test]
fn a_message_without_kernel_credentials_names_no_sender() {
    // Without SO_PASSCRED the kernel attaches nothing. The broker must then
    // know no sender at all; it must never substitute a guess.
    let (server, client) = bare_pair();
    let sender = fork_one_byte_sender(&client);
    let named = recv_packet(&server).expect("packet").sender;
    reap(sender);
    assert_eq!(named, None);
}

#[test]
fn recv_request_refuses_a_request_without_sender_credentials() {
    use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags};
    let (server, client) = bare_pair();
    let (reply_peer, reply_mine) = nix::sys::socket::socketpair(
        nix::sys::socket::AddressFamily::Unix,
        nix::sys::socket::SockType::Stream,
        None,
        nix::sys::socket::SockFlag::empty(),
    )
    .expect("reply socketpair");
    let head = b"WSGE1\nCWD %2Ftmp\nARGC 1\nARG git\nENVC 0\nFDS 4\n";
    let iov = [std::io::IoSlice::new(head)];
    let fds = [0, 1, 2, reply_mine.as_raw_fd()];
    let cmsgs = [ControlMessage::ScmRights(&fds)];
    sendmsg::<()>(client.as_raw_fd(), &iov, &cmsgs, MsgFlags::empty(), None).expect("sendmsg");
    drop(reply_mine);
    drop(reply_peer);
    let err = recv_request(&server).expect_err("must refuse");
    assert!(err.contains("no sender credentials"), "{err}");
}

#[test]
fn the_exec_channel_asks_the_kernel_for_sender_credentials() {
    let ch = ExecChannel::new().expect("channel");
    assert!(
        getsockopt(&ch.server, sockopt::PassCred).expect("passcred"),
        "the server end must have SO_PASSCRED before any request arrives"
    );
    assert!(ch.launched.is_none(), "a new channel vouches for nothing");
}

#[test]
fn only_a_direct_child_of_the_launched_git_gets_its_parent_op() {
    // Stand-in lineage: this test process plays the sealed real Git, and a
    // forked child plays the exec client Git spawned.
    let mut ch = ExecChannel::new().expect("channel");
    let (child, release) = fork_parked_child();

    // Nothing bound: nobody is vouched for.
    assert_eq!(ch.sender_parent_op(child), None);

    ch.bind_launched(my_pid(), Some("merge"));
    assert_eq!(ch.sender_parent_op(child), Some("merge"));
    // This process is not its own child, and neither is init.
    assert_eq!(ch.sender_parent_op(my_pid()), None);
    assert_eq!(ch.sender_parent_op(1), None);
    // An unreadable sender denies; it never resolves to self.
    assert_eq!(ch.sender_parent_op(i32::MAX), None);

    // Bound to a different Git: the same child is no longer vouched for.
    ch.bind_launched(1, Some("merge"));
    assert_eq!(ch.sender_parent_op(child), None);

    // A Git launched without a validated subcommand vouches for nothing.
    ch.bind_launched(my_pid(), None);
    assert_eq!(ch.sender_parent_op(child), None);

    drop(release);
    reap(child);
}

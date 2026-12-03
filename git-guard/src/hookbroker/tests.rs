use super::{field, unpct, verify_hook, Request, ALLOWED_HOOKS, MAX_ARGS};

fn req(name: &str, path: &str) -> Request {
    Request {
        name: name.to_string(),
        path: path.to_string(),
        cwd: "/tmp".to_string(),
        args: Vec::new(),
        env: Vec::new(),
        stdin: Vec::new(),
    }
}

#[test]
fn child_channel_ends_are_reopenable_across_uids() {
    use std::os::fd::AsRawFd;
    // The confined Git child is a different uid and non-dumpable, so it can
    // only reopen its inherited descriptor through /proc/self/fd if the
    // pipe inode grants access. pipe2 creates that inode 0600 for the
    // creator, which denies the child.
    let ch = super::HookChannel::new().expect("channel");
    for fd in [
        ch.child_req_write.as_ref().expect("req end").as_raw_fd(),
        ch.child_resp_read.as_ref().expect("resp end").as_raw_fd(),
    ] {
        let st = nix::sys::stat::fstat(fd).expect("fstat");
        assert_eq!(st.st_mode & 0o666, 0o666, "child end must be reopenable");
    }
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
fn field_requires_the_exact_prefix() {
    assert_eq!(field("EXIT 3", "EXIT ").expect("field"), "3");
    assert!(field("OUTLEN 3", "EXIT ").is_err());
}

#[test]
fn only_known_hooks_are_dispatchable() {
    assert!(ALLOWED_HOOKS.contains(&"pre-commit"));
    assert!(ALLOWED_HOOKS.contains(&"commit-msg"));
    assert!(ALLOWED_HOOKS.contains(&"pre-push"));
    assert!(!ALLOWED_HOOKS.contains(&"post-commit"));
    let dir = std::path::Path::new("/nonexistent-git-dir");
    assert!(verify_hook(&req("post-commit", "/x"), dir).is_err());
}

#[test]
fn a_path_outside_the_verified_hooks_dir_is_refused() {
    let dir = std::path::Path::new("/nonexistent-git-dir");
    assert!(verify_hook(&req("pre-commit", "/tmp/evil"), dir).is_err());
    let inside = "/nonexistent-git-dir/hooks/pre-commit";
    assert!(verify_hook(&req("pre-commit", inside), dir).is_err());
}

#[test]
fn a_worktree_relative_hook_path_resolves_to_the_verified_file() {
    let mut r = req("pre-commit", ".git/hooks/pre-commit");
    r.cwd = "/repo".to_string();
    let want = std::path::PathBuf::from("/repo/.git/hooks/pre-commit");
    assert_eq!(super::resolved_hook_path(&r), want);
    r.cwd = "/elsewhere".to_string();
    assert_ne!(super::resolved_hook_path(&r), want);
}

#[test]
fn arg_count_is_bounded() {
    assert!(super::count("ARGC 3", "ARGC ", MAX_ARGS).expect("count") == 3);
    assert!(super::count("ARGC 999", "ARGC ", MAX_ARGS).is_err());
    assert!(super::count("ARGC x", "ARGC ", MAX_ARGS).is_err());
}

#[test]
fn hook_path_carries_the_deployed_ci_toolchain() {
    assert!(super::HOOK_PATH.starts_with("/opt/workspace-ci/.boot-linux/bin:"));
}

#[test]
fn service_hands_back_the_reaped_child_exit_code() {
    // The WNOHANG probe reaps the Git child. Discarding that status made the
    // caller's blocking waitpid return ECHILD, so every successful Git run
    // exited 1 and the host-exec delivery check failed on a correct version
    // string.
    use nix::sys::wait::WaitStatus;
    use nix::unistd::Pid;
    let mut child = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg("exit 7")
        .spawn()
        .expect("spawn child");
    let pid = Pid::from_raw(child.id() as i32);
    let mut exec = crate::execbroker::ExecChannel::new().expect("exec channel");
    let status = super::service(None, Some(&mut exec), pid, None);
    assert!(
        matches!(status, Some(WaitStatus::Exited(_, 7))),
        "service must return the child's own exit code, got {status:?}"
    );
    // service already reaped it, so std's own wait finds no child left. This is
    // the ECHILD the old code turned into exit 1.
    assert!(child.wait().is_err());
}

#[test]
fn service_without_channels_leaves_the_child_for_the_caller_to_reap() {
    use nix::sys::wait::{waitpid, WaitStatus};
    use nix::unistd::Pid;
    use std::io::Write;
    use std::process::Stdio;
    // The child must still be running when service probes with WNOHANG, so it
    // blocks on stdin until this test releases it. A child that exits at once
    // makes the probe a race between StillAlive and an already-reaped status.
    let mut child = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg("read x; exit 9")
        .stdin(Stdio::piped())
        .spawn()
        .expect("spawn child");
    let pid = Pid::from_raw(child.id() as i32);
    assert!(super::service(None, None, pid, None).is_none());
    let mut stdin = child.stdin.take().expect("child stdin");
    stdin.write_all(b"release\n").expect("release child");
    drop(stdin);
    let status = waitpid(pid, None).expect("caller reap");
    assert!(matches!(status, WaitStatus::Exited(_, 9)));
    assert!(child.wait().is_err());
}

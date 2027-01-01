use std::os::fd::AsRawFd;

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
fn a_linked_worktree_uses_the_hooks_of_its_main_repository() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let common = tmp.path().join("repo/.git");
    let linked = common.join("worktrees/wt");
    for dir in [common.join("hooks"), linked.join("hooks")] {
        std::fs::create_dir_all(&dir).expect("hooks dir");
        std::fs::write(dir.join("pre-commit"), "#!/bin/bash\n").expect("hook");
    }
    // A changed record must not select another repository's hooks.
    std::fs::write(linked.join("commondir"), "/elsewhere/.git\n").expect("commondir");
    let refusal = |path: std::path::PathBuf| {
        verify_hook(&req("pre-commit", path.to_str().expect("utf8")), &linked)
            .expect_err("an unsealed hook never verifies")
    };
    let wrong_path = "hook path is not the verified policy file";
    // The shared hook passes the path check and fails only on its seal.
    assert_ne!(refusal(common.join("hooks/pre-commit")), wrong_path);
    assert_eq!(refusal(linked.join("hooks/pre-commit")), wrong_path);
    let foreign = std::path::PathBuf::from("/elsewhere/.git/hooks/pre-commit");
    assert_eq!(refusal(foreign), wrong_path);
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

/// Serializes the tests that redirect this process's own descriptors. fd 1 and
/// 2 are process-global, so two such tests running in parallel would capture
/// each other's output.
static FD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn write_hook(dir: &std::path::Path, body: &str) -> std::path::PathBuf {
    let path = dir.join("pre-commit");
    std::fs::write(&path, format!("#!/bin/bash\n{body}\n")).expect("write hook");
    path
}

#[test]
fn execute_injects_the_guard_session_marker_and_ignores_a_caller_supplied_one() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let out = tmp.path().join("observed");
    // A caller-supplied marker must not survive: the client forwards only GIT_*
    // names and execute() drops everything else before injecting its own value.
    let hook = write_hook(
        tmp.path(),
        &format!(
            "printf 'marker=%s\\n' \"${{WORKSPACE_GUARD_SESSION:-absent}}\" > '{}'\n\
             printf 'author=%s\\n' \"${{GIT_AUTHOR_NAME:-absent}}\" >> '{}'",
            out.display(),
            out.display()
        ),
    );
    let mut r = req("pre-commit", hook.to_str().expect("hook path"));
    r.cwd = tmp.path().to_string_lossy().into_owned();
    r.env = vec![
        ("WORKSPACE_GUARD_SESSION".to_string(), "evil".to_string()),
        ("GIT_AUTHOR_NAME".to_string(), "canonical".to_string()),
    ];
    let code = super::execute(&hook, &r);
    assert_eq!(code, 0);
    let seen = std::fs::read_to_string(&out).expect("hook observation");
    assert!(
        seen.contains("marker=1\n"),
        "the guard must inject its own canonical marker, got: {seen}"
    );
    assert!(
        !seen.contains("marker=evil"),
        "a caller-supplied marker must never win, got: {seen}"
    );
    assert!(
        seen.contains("author=canonical\n"),
        "Git's own variables must still reach the hook, got: {seen}"
    );
}

#[test]
fn execute_returns_the_hooks_own_exit_code() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let hook = write_hook(tmp.path(), "exit 7");
    let mut r = req("pre-commit", hook.to_str().expect("hook path"));
    r.cwd = tmp.path().to_string_lossy().into_owned();
    assert_eq!(super::execute(&hook, &r), 7);
}

#[test]
fn hook_output_keeps_its_write_order_across_both_streams() {
    // The defect: capture drained stdout and stderr separately and the client
    // replayed all stdout then all stderr, so a report's header (stderr) landed
    // away from its details (stdout). Pass-through must reproduce the exact
    // interleaving the hook wrote. Both descriptors aim at one file so the
    // order is observable.
    //
    // fd 1 and 2 are process-global, so the harness's own progress output from
    // other parallel tests lands in the same file. The assertion is therefore on
    // the relative order of four unique tokens, not on the whole file. Under
    // capture none of them reach the file at all, so the test still fails.
    let _guard = FD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().expect("tempdir");
    let captured = tmp.path().join("captured");
    let hook = write_hook(
        tmp.path(),
        "printf 'WSORDER-ONE\\n'\nprintf 'WSORDER-TWO\\n' >&2\n\
         printf 'WSORDER-THREE\\n'\nprintf 'WSORDER-FOUR\\n' >&2",
    );
    let mut r = req("pre-commit", hook.to_str().expect("hook path"));
    r.cwd = tmp.path().to_string_lossy().into_owned();

    let file = std::fs::File::create(&captured).expect("create capture");
    let saved_out = nix::unistd::dup(1).expect("save stdout");
    let saved_err = nix::unistd::dup(2).expect("save stderr");
    nix::unistd::dup2(file.as_raw_fd(), 1).expect("redirect stdout");
    nix::unistd::dup2(file.as_raw_fd(), 2).expect("redirect stderr");
    let code = super::execute(&hook, &r);
    nix::unistd::dup2(saved_out, 1).expect("restore stdout");
    nix::unistd::dup2(saved_err, 2).expect("restore stderr");
    drop(file);
    nix::unistd::close(saved_out).expect("close saved stdout");
    nix::unistd::close(saved_err).expect("close saved stderr");

    assert_eq!(code, 0);
    let seen = std::fs::read_to_string(&captured).expect("read capture");
    let tokens = [
        "WSORDER-ONE",
        "WSORDER-TWO",
        "WSORDER-THREE",
        "WSORDER-FOUR",
    ];
    let mut last: Option<usize> = None;
    for t in tokens {
        let at = seen
            .find(t)
            .unwrap_or_else(|| panic!("hook output {t} never reached the caller: {seen}"));
        if let Some(prev) = last {
            assert!(
                at > prev,
                "hook output must keep its write order across both streams: {seen}"
            );
        }
        last = Some(at);
    }
}

#[test]
fn a_broker_refusal_reports_on_stderr_and_returns_the_refused_code() {
    let _guard = FD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().expect("tempdir");
    let captured = tmp.path().join("refusal");
    let (read_end, write_end) = nix::unistd::pipe2(nix::fcntl::OFlag::empty()).expect("pipe");
    let file = std::fs::File::create(&captured).expect("create capture");
    let saved_err = nix::unistd::dup(2).expect("save stderr");
    nix::unistd::dup2(file.as_raw_fd(), 2).expect("redirect stderr");
    super::refuse(&write_end, "unit-test refusal").expect("refuse");
    nix::unistd::dup2(saved_err, 2).expect("restore stderr");
    drop(file);
    nix::unistd::close(saved_err).expect("close saved stderr");
    drop(write_end);

    let seen = std::fs::read_to_string(&captured).expect("read capture");
    assert!(
        seen.contains("hook broker: unit-test refusal"),
        "the refusal reason must reach the caller, got: {seen}"
    );
    let mut buf = vec![0u8; 64];
    let n = nix::unistd::read(read_end.as_raw_fd(), &mut buf).expect("read response");
    let text = String::from_utf8(buf[..n].to_vec()).expect("utf8 response");
    assert_eq!(text, "WSGH2\nEXIT 126\n");
    drop(read_end);
}

#[test]
fn the_response_carries_only_the_exit_code() {
    let (read_end, write_end) = nix::unistd::pipe2(nix::fcntl::OFlag::empty()).expect("pipe");
    super::respond(&write_end, 9).expect("respond");
    drop(write_end);
    let mut buf = vec![0u8; 64];
    let n = nix::unistd::read(read_end.as_raw_fd(), &mut buf).expect("read response");
    let text = String::from_utf8(buf[..n].to_vec()).expect("utf8 response");
    assert_eq!(text, "WSGH2\nEXIT 9\n");
    assert!(!text.contains("OUTLEN"), "no output blob may remain");
    assert!(!text.contains("ERRLEN"), "no error blob may remain");
    drop(read_end);
}

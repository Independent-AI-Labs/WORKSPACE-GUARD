//! Hook execution broker (SPEC-GIT-WSGIT section 7).
//!
//! Real Git runs as the confined `wsgit` identity with an empty capability
//! bounding set. The kernel refuses execve of any capability-dumb binary
//! (capabilities(7), "Safety checking for capability-dumb binaries"), so a hook
//! can never reach the guarded shell from that domain.
//!
//! Git keeps its own dispatch: order, arguments, message file, stdin and abort
//! semantics are untouched. Each hook execs the capless client, which forwards
//! the invocation over two pipes this parent inherited into Git. The parent
//! executes the hook as the original caller through the guarded shell, where it
//! is scanned and audited, and returns the result.
//!
//! There is no rendezvous on the filesystem: the descriptors are inherited, so
//! the peer is provably a descendant of this invocation. Every refusal returns
//! a failing exit code so Git aborts. Nothing falls back to an unguarded shell.

use std::ffi::CString;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use nix::fcntl::OFlag;
use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
use nix::sys::stat::{fchmod, Mode};
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::{pipe2, read, write, Pid};

const MAGIC: &str = "WSGH1";
/// Guard-owned PATH for the confined Git child. The capless hook client is
/// installed as `hookbin/bash`, so a hook's `#!/usr/bin/env bash` resolves to it
/// without any hook being modified. The client is not a shell.
pub const HOOK_CLIENT_PATH: &str = "/usr/lib/workspace-guard/hookbin:/usr/bin:/bin";
/// PATH for hook execution in the caller domain. Hooks drive the deployed CI
/// toolchain (uv, cargo) from the provisioning-owned trust boundary; without it
/// the required-hooks gate dies with `uv: command not found`.
const HOOK_PATH: &str = "/opt/workspace-ci/.boot-linux/bin:/usr/bin:/bin";
pub const REQ_FD_ENV: &str = "WORKSPACE_GUARD_HOOK_REQ_FD";
pub const RESP_FD_ENV: &str = "WORKSPACE_GUARD_HOOK_RESP_FD";
/// Only hooks this guard knows how to verify are dispatched. An unknown name
/// is refused, never passed through.
const ALLOWED_HOOKS: [&str; 3] = ["pre-commit", "commit-msg", "pre-push"];
const MAX_ARGS: usize = 64;
const MAX_ENV: usize = 64;
const MAX_IO: usize = 1024 * 1024;
const MAX_TEXT: usize = 4096;
const MAX_REQUESTS: usize = 64;
const HOOK_TIMEOUT: Duration = Duration::from_secs(600);
const POLL_MS: i32 = 200;
const REFUSED: u8 = 126;
/// Exit code reported when the broker itself cannot serve a request.
const BROKER_FAIL: u8 = 125;

/// Two inherited pipes. The parent holds the request read end and the response
/// write end; Git and its hooks hold the other two.
pub struct HookChannel {
    req_read: OwnedFd,
    resp_write: OwnedFd,
    child_req_write: Option<OwnedFd>,
    child_resp_read: Option<OwnedFd>,
    req_fd_num: i32,
    resp_fd_num: i32,
}

impl HookChannel {
    /// Create both pipes without close-on-exec so they survive execve into Git.
    pub fn new() -> Result<Self, String> {
        let (req_read, req_write) =
            pipe2(OFlag::empty()).map_err(|e| format!("hook request pipe: {e}"))?;
        let (resp_read, resp_write) =
            pipe2(OFlag::empty()).map_err(|e| format!("hook response pipe: {e}"))?;
        // The parent ends must not leak into Git and its hooks: a leaked write
        // end would keep the response pipe open after the parent is done.
        for fd in [&req_read, &resp_write] {
            nix::fcntl::fcntl(
                fd.as_raw_fd(),
                nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
            )
            .map_err(|e| format!("hook channel cloexec: {e}"))?;
        }
        let req_fd_num = req_write.as_fd().as_raw_fd();
        let resp_fd_num = resp_read.as_fd().as_raw_fd();
        // pipe2 creates the inode 0600 owned by this caller. The confined Git
        // child runs as a different uid and is non-dumpable after setresuid, so
        // reopening its own inherited descriptor through /proc/self/fd fails
        // the inode permission check with EACCES. Widen the two child-facing
        // ends. The channel is anonymous: it has no filesystem path, and
        // reaching another process's descriptor still requires ptrace access
        // to that process, so this grants nothing beyond the inheritance.
        for fd in [&req_write, &resp_read] {
            fchmod(fd.as_raw_fd(), Mode::from_bits_truncate(0o666))
                .map_err(|e| format!("hook channel mode: {e}"))?;
        }
        Ok(Self {
            req_read,
            resp_write,
            child_req_write: Some(req_write),
            child_resp_read: Some(resp_read),
            req_fd_num,
            resp_fd_num,
        })
    }

    /// Guard-owned environment entries naming the inherited descriptors.
    pub fn env_entries(&self) -> Vec<CString> {
        vec![
            CString::new(format!("{REQ_FD_ENV}={}", self.req_fd_num))
                .expect("static env name has no NUL"),
            CString::new(format!("{RESP_FD_ENV}={}", self.resp_fd_num))
                .expect("static env name has no NUL"),
        ]
    }

    /// After fork the parent must not hold the child ends, or the child would
    /// never observe a closed peer.
    pub fn close_child_ends(&mut self) {
        self.child_req_write.take();
        self.child_resp_read.take();
    }
}

/// Buffered reader over the request pipe. Headers are line-delimited; the body
/// is length-prefixed, so no EOF dependence.
struct ChanReader {
    fd: OwnedFd,
    buf: Vec<u8>,
    pos: usize,
}

impl ChanReader {
    fn new(fd: OwnedFd) -> Self {
        Self {
            fd,
            buf: Vec::new(),
            pos: 0,
        }
    }

    fn fill(&mut self) -> Result<usize, String> {
        let mut chunk = [0u8; 8192];
        let n = read(self.fd.as_raw_fd(), &mut chunk).map_err(|e| format!("request read: {e}"))?;
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(n)
    }

    fn line(&mut self) -> Result<String, String> {
        loop {
            if let Some(idx) = self.buf[self.pos..].iter().position(|&b| b == b'\n') {
                let end = self.pos + idx;
                let text = std::str::from_utf8(&self.buf[self.pos..end])
                    .map_err(|_| "non-UTF-8 header".to_string())?
                    .to_string();
                self.pos = end + 1;
                if text.len() > MAX_TEXT {
                    return Err("header line overlong".into());
                }
                return Ok(text);
            }
            if self.buf.len() > MAX_TEXT * (MAX_ARGS + MAX_ENV + 8) {
                return Err("request header block overlong".into());
            }
            if self.fill()? == 0 {
                return Err("channel closed mid-header".into());
            }
        }
    }

    fn exact(&mut self, len: usize) -> Result<Vec<u8>, String> {
        if len > MAX_IO {
            return Err("body overlong".into());
        }
        while self.buf.len() - self.pos < len {
            if self.fill()? == 0 {
                return Err("channel closed mid-body".into());
            }
        }
        let out = self.buf[self.pos..self.pos + len].to_vec();
        self.pos += len;
        Ok(out)
    }
}

struct Request {
    name: String,
    path: String,
    cwd: String,
    args: Vec<String>,
    env: Vec<(String, String)>,
    stdin: Vec<u8>,
}

fn unpct(text: &str) -> Result<String, String> {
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

fn count(line: &str, prefix: &str, cap: usize) -> Result<usize, String> {
    let n: usize = field(line, prefix)?
        .parse()
        .map_err(|_| format!("{prefix} is not a number"))?;
    if n > cap {
        return Err(format!("{prefix} exceeds {cap}"));
    }
    Ok(n)
}

fn parse_request(reader: &mut ChanReader) -> Result<Request, String> {
    if reader.line()? != MAGIC {
        return Err("request version mismatch".into());
    }
    let name = unpct(&field(&reader.line()?, "HOOK ")?)?;
    let path = unpct(&field(&reader.line()?, "PATH ")?)?;
    let cwd = unpct(&field(&reader.line()?, "CWD ")?)?;
    let argc = count(&reader.line()?, "ARGC ", MAX_ARGS)?;
    let mut args = Vec::with_capacity(argc);
    for _ in 0..argc {
        args.push(unpct(&field(&reader.line()?, "ARG ")?)?);
    }
    let envc = count(&reader.line()?, "ENVC ", MAX_ENV)?;
    let mut env = Vec::with_capacity(envc);
    for _ in 0..envc {
        let line = reader.line()?;
        let body = field(&line, "ENV ")?;
        let (k, v) = body.split_once('=').ok_or("ENV missing separator")?;
        env.push((unpct(k)?, unpct(v)?));
    }
    let inlen = count(&reader.line()?, "INLEN ", MAX_IO)?;
    let stdin = reader.exact(inlen)?;
    Ok(Request {
        name,
        path,
        cwd,
        args,
        env,
        stdin,
    })
}

/// Git passes a worktree-relative hook path; the guard resolves the git dir
/// absolutely. Anchor a relative request at the client's real cwd and normalise.
fn resolved_hook_path(req: &Request) -> PathBuf {
    let joined = if Path::new(&req.path).is_absolute() {
        PathBuf::from(&req.path)
    } else {
        Path::new(&req.cwd).join(&req.path)
    };
    let mut out = PathBuf::new();
    for c in joined.components() {
        if c == Component::ParentDir {
            out.pop();
        } else {
            out.push(c.as_os_str());
        }
    }
    out
}

/// The hook must be exactly the verified root-owned immutable policy file in
/// this repository's git dir. Nothing else is ever executed.
fn verify_hook(req: &Request, git_dir: &Path) -> Result<PathBuf, String> {
    if !ALLOWED_HOOKS.contains(&req.name.as_str()) {
        return Err(format!("hook not dispatchable: {}", req.name));
    }
    let expected = git_dir.join("hooks").join(&req.name);
    if resolved_hook_path(req) != expected {
        return Err("hook path is not the verified policy file".into());
    }
    let meta = std::fs::symlink_metadata(&expected).map_err(|e| format!("hook stat: {e}"))?;
    if !meta.file_type().is_file() {
        return Err("hook is not a regular file".into());
    }
    use std::os::linux::fs::MetadataExt;
    if meta.st_uid() != 0 || meta.st_gid() != 0 {
        return Err("hook is not root:root".into());
    }
    if meta.st_mode() & 0o7777 != 0o755 {
        return Err("hook mode is not 0755".into());
    }
    match crate::reconcile::immutable_flag(&expected) {
        Some(true) => Ok(expected),
        Some(false) => Err("hook is not immutable".into()),
        None => Err("hook immutability unknown; failing closed".into()),
    }
}

fn write_all(fd: &OwnedFd, mut buf: &[u8]) -> Result<(), String> {
    while !buf.is_empty() {
        let n = write(fd.as_fd(), buf).map_err(|e| format!("response write: {e}"))?;
        if n == 0 {
            return Err("response write made no progress".into());
        }
        buf = &buf[n..];
    }
    Ok(())
}

fn respond(fd: &OwnedFd, code: u8, out: &[u8], err: &[u8]) -> Result<(), String> {
    let head = format!(
        "{MAGIC}\nEXIT {code}\nOUTLEN {}\nERRLEN {}\n",
        out.len(),
        err.len()
    );
    write_all(fd, head.as_bytes())?;
    write_all(fd, out)?;
    write_all(fd, err)
}

fn refuse(fd: &OwnedFd, reason: &str) -> Result<(), String> {
    respond(
        fd,
        REFUSED,
        b"",
        format!("hook broker: {reason}\n").as_bytes(),
    )
}

/// Execute the verified hook as the original caller through the guarded shell.
fn execute(path: &Path, req: &Request) -> (u8, Vec<u8>, Vec<u8>) {
    let mut cmd = Command::new("/bin/bash");
    cmd.arg(path);
    cmd.args(&req.args);
    cmd.current_dir(&req.cwd);
    cmd.env_clear();
    for (k, v) in &req.env {
        if k.starts_with("GIT_") {
            cmd.env(k, v);
        }
    }
    cmd.env("PATH", HOOK_PATH);
    match crate::child::run_with_timeout(&mut cmd, Some(req.stdin.clone()), HOOK_TIMEOUT) {
        Ok(o) => {
            let code = o.status.code().unwrap_or(BROKER_FAIL as i32);
            let code = u8::try_from(code).unwrap_or(BROKER_FAIL);
            (code, o.stdout, o.stderr)
        }
        Err(e) => (
            BROKER_FAIL,
            Vec::new(),
            format!("hook broker: execution failed: {e}\n").into_bytes(),
        ),
    }
}

/// Service hook requests until the Git child exits. The parent stays alive for
/// the whole operation so Git's own dispatch ordering is preserved.
pub fn service(channel: &mut HookChannel, child_pid: Pid, git_dir: &Path) {
    let reader_fd = match channel.req_read.try_clone() {
        Ok(fd) => fd,
        Err(_) => return,
    };
    let mut reader = ChanReader::new(reader_fd);
    let mut served = 0usize;
    loop {
        match waitpid(Some(child_pid), Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) => {}
            _ => return,
        }
        let mut fds = [PollFd::new(channel.req_read.as_fd(), PollFlags::POLLIN)];
        let timeout = PollTimeout::try_from(POLL_MS).expect("static poll timeout");
        match poll(&mut fds, timeout) {
            Ok(0) => continue,
            Ok(_) => {}
            Err(_) => return,
        }
        if served >= MAX_REQUESTS {
            let _ = refuse(&channel.resp_write, "too many hook requests");
            return;
        }
        let req = match parse_request(&mut reader) {
            Ok(r) => r,
            Err(e) => {
                let _ = refuse(&channel.resp_write, &e);
                return;
            }
        };
        served += 1;
        match verify_hook(&req, git_dir) {
            Ok(path) => {
                let (code, out, err) = execute(&path, &req);
                if respond(&channel.resp_write, code, &out, &err).is_err() {
                    return;
                }
            }
            Err(e) => {
                if refuse(&channel.resp_write, &e).is_err() {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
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
        assert!(verify_hook(
            &req("pre-commit", "/nonexistent-git-dir/hooks/pre-commit"),
            dir
        )
        .is_err());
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
}

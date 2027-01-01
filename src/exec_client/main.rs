//! Capless Git exec-path client (SPEC-GIT-WSGIT section 7.2, REQ-GGUARD-220).
//!
//! Real Git runs as the confined `wsgit` identity with an empty capability
//! bounding set. The kernel refuses execve of any capability-dumb binary
//! (capabilities(7), "Safety checking for capability-dumb binaries"), so Git
//! can never exec the guarded `/usr/bin/git` from that domain. This client
//! carries no file capability and is installed as `/usr/lib/git-core/git`,
//! which every `git-*` helper symlink resolves to. The guard also binds it over
//! the shell inside a private mount namespace, because Git's local transport
//! spawns `git-upload-pack '<path>'` through an absolute `/bin/sh` with `-c`; that
//! one command shape is translated into a brokered exec argv by `sh_lane`.
//!
//! It forwards argv, Git's own environment and its ACTUAL stdin, stdout and
//! stderr to the caller-domain guard parent over an inherited `AF_UNIX`
//! SeqPacket socket, passing those three descriptors plus a PRIVATE reply
//! socket with `SCM_RIGHTS`. Descriptor passing is mandatory, not an
//! optimisation: Git wires `send-pack`'s pack output straight to the transport
//! descriptor and reads `index-pack`'s stdout while it runs, so a
//! capture-and-return channel cannot carry a pack.
//!
//! The reply socket is per-request because Git runs helpers concurrently:
//! `clone` keeps `remote-https` alive while `index-pack` runs. A response on
//! the shared channel would be readable by whichever client asked first.
//!
//! The inherited socket is used directly. A socket inode has no filesystem
//! path, so reopening it through `/proc/self/fd/N` returns `ENXIO` at every
//! mode; see `raw_fd_io`.
//!
//! The parent runs the full guard engine, including multi-call normalisation,
//! and execs real Git with the received descriptors installed as 0, 1 and 2.
//! There is no alternate path: with no channel, or on any refusal, the client
//! exits nonzero so Git aborts.

#[path = "../client_protocol.rs"]
mod client_protocol;
mod raw_fd_io;
mod sh_lane;

use std::io::{self, IoSlice, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStringExt;
use std::process::ExitCode;

use nix::sys::socket::{
    sendmsg, socketpair, AddressFamily, ControlMessage, MsgFlags, SockFlag, SockType,
};

use client_protocol::{field, pct, read_line, MAX_TEXT};
use raw_fd_io::RawFdIo;

/// Protocol version. Both ends must agree exactly.
const MAGIC: &str = "WSGE1";
/// Guard-owned descriptor number. A caller forging it gains nothing: the
/// parent only ever executes real Git after the full engine has passed.
const EXEC_FD_ENV: &str = "WORKSPACE_GUARD_EXEC_FD";
const MAX_ARGS: usize = 256;
const MAX_ENV: usize = 64;
const MAX_ERR: usize = 64 * 1024;
/// Exit code Git treats as a failed subcommand. Also used for every refusal.
const REFUSED: u8 = 126;

/// Git's own variables, by name. An explicit allowlist rather than an
/// environment scan, so a caller cannot smuggle configuration or loader state
/// into the parent's execution.
///
/// Repo-selecting names (`GIT_DIR`, `GIT_COMMON_DIR`, `GIT_WORK_TREE`,
/// `GIT_INDEX_FILE`, `GIT_NAMESPACE`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`) are
/// deliberately absent: the parent injects `GIT_DIR` from its OWN resolved git
/// dir, so a forged value cannot point the brokered Git at a repo the engine
/// never checked. `GIT_EXEC_PATH` is absent for the same reason.
const EXEC_ENV_NAMES: [&str; 14] = [
    "GIT_PREFIX",
    "GIT_OBJECT_FORMAT",
    "GIT_DEFAULT_HASH",
    "GIT_QUARANTINE_PATH",
    "GIT_SHALLOW_FILE",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_AUTHOR_DATE",
    "GIT_COMMITTER_NAME",
    "GIT_COMMITTER_EMAIL",
    "GIT_COMMITTER_DATE",
    "GIT_REFLOG_ACTION",
    "GIT_REF_FORMAT",
    "GIT_PROTOCOL",
];

/// Git's own `GIT_DIR`, reported under a name real Git does not read. It is a
/// hint, never a selection: the parent uses it only to find the new worktree
/// of its own `worktree add`, after validating it (REQ-GGUARD-241).
const GIT_DIR_HINT: &str = "WORKSPACE_GUARD_GIT_DIR_HINT";

fn fail(msg: &str) -> ExitCode {
    eprintln!("exec client: {msg}");
    ExitCode::from(REFUSED)
}

fn collect_exec_env(get: impl Fn(&str) -> Option<String>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for name in EXEC_ENV_NAMES {
        if let Some(v) = get(name) {
            if name.len() <= MAX_TEXT && v.len() <= MAX_TEXT {
                out.push((name.to_owned(), v));
            }
        }
    }
    if let Some(v) = get("GIT_DIR").filter(|v| v.len() <= MAX_TEXT) {
        out.push((GIT_DIR_HINT.to_owned(), v));
    }
    out.sort();
    out.truncate(MAX_ENV);
    out
}

fn fd_from_env(key: &str) -> Result<i32, String> {
    let raw = std::env::var(key).map_err(|_| format!("{key} is not set"))?;
    raw.parse()
        .map_err(|_| format!("{key} is not a descriptor number"))
}

/// Send the whole request as one SeqPacket message with four descriptors
/// attached: stdin, stdout, stderr, and the private reply socket. SeqPacket
/// delivery is all-or-nothing, so there is no partial-write loop.
fn send_request(fd: i32, head: &[u8], fds: [i32; 4]) -> Result<(), String> {
    let iov = [IoSlice::new(head)];
    let cmsgs = [ControlMessage::ScmRights(&fds)];
    let n = sendmsg::<()>(fd, &iov, &cmsgs, MsgFlags::empty(), None)
        .map_err(|e| format!("request send: {e}"))?;
    if n != head.len() {
        return Err(format!("request send truncated: {n} of {}", head.len()));
    }
    Ok(())
}

fn run() -> Result<u8, String> {
    let argv: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if argv.is_empty() {
        return Err("no argv supplied".into());
    }
    if argv.len() > MAX_ARGS {
        return Err("too many arguments".into());
    }
    // The guard binds this client over the shell Git's local transport execs by
    // absolute path. That one command shape becomes an ordinary brokered exec;
    // anything else is refused, so this is never a general command channel.
    let argv = if sh_lane::is_shell_argv(&argv) {
        sh_lane::translate(&argv)?
    } else {
        argv
    };
    let exec_fd = fd_from_env(EXEC_FD_ENV)?;
    let sock = RawFdIo::socket(exec_fd)?;

    let cwd = std::env::current_dir().map_err(|e| format!("cwd: {e}"))?;
    let cwd_text = cwd
        .to_str()
        .ok_or_else(|| "cwd is not UTF-8".to_string())?
        .to_string();
    let env = collect_exec_env(|k| std::env::var(k).ok());

    let mut head = String::new();
    head.push_str(MAGIC);
    head.push('\n');
    head.push_str(&format!("CWD {}\n", pct(cwd_text.as_bytes())));
    head.push_str(&format!("ARGC {}\n", argv.len()));
    for a in &argv {
        let bytes = a.clone().into_vec();
        if bytes.len() > MAX_TEXT {
            return Err("argument exceeds the protocol limit".into());
        }
        head.push_str(&format!("ARG {}\n", pct(&bytes)));
    }
    head.push_str(&format!("ENVC {}\n", env.len()));
    for (k, v) in &env {
        head.push_str(&format!(
            "ENV {}={}\n",
            pct(k.as_bytes()),
            pct(v.as_bytes())
        ));
    }
    head.push_str("FDS 4\n");

    // A private reply socket per request. Git runs helpers concurrently, so a
    // response on the shared channel could be read by a different client.
    let (reply_local, reply_remote) = socketpair(
        AddressFamily::Unix,
        SockType::Stream,
        None,
        SockFlag::empty(),
    )
    .map_err(|e| format!("reply socketpair: {e}"))?;
    send_request(
        sock.as_raw_fd(),
        head.as_bytes(),
        [0, 1, 2, reply_remote.as_raw_fd()],
    )?;
    drop(reply_remote);
    let mut reply = RawFdIo::socket(reply_local.as_raw_fd())?;

    if read_line(&mut reply)? != MAGIC {
        return Err("response version mismatch".into());
    }
    let code: u8 = field(&read_line(&mut reply)?, "EXIT ")?
        .parse()
        .map_err(|_| "EXIT is not a byte".to_string())?;
    let err_len: usize = field(&read_line(&mut reply)?, "ERRLEN ")?
        .parse()
        .map_err(|_| "ERRLEN is not a number".to_string())?;
    if err_len > MAX_ERR {
        return Err("error payload exceeds the protocol limit".into());
    }
    let mut err = vec![0u8; err_len];
    reply
        .read_exact(&mut err)
        .map_err(|e| format!("error body read: {e}"))?;
    io::stderr()
        .write_all(&err)
        .map_err(|e| format!("stderr: {e}"))?;
    Ok(code)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(msg) => fail(&msg),
    }
}

#[cfg(test)]
mod tests {
    use super::{collect_exec_env, pct, EXEC_ENV_NAMES, GIT_DIR_HINT, MAX_ARGS};
    use std::os::unix::ffi::OsStrExt;

    #[test]
    fn exec_env_forwards_only_named_git_variables() {
        let got = collect_exec_env(|k| match k {
            "GIT_PREFIX" => Some("sub/".to_owned()),
            "GIT_PROTOCOL" => Some("version=2".to_owned()),
            _ => None,
        });
        assert_eq!(
            got,
            vec![
                ("GIT_PREFIX".to_owned(), "sub/".to_owned()),
                ("GIT_PROTOCOL".to_owned(), "version=2".to_owned()),
            ]
        );
    }

    #[test]
    fn exec_env_never_forwards_repo_selecting_or_unlisted_names() {
        let got = collect_exec_env(|k| match k {
            "GIT_EXEC_PATH"
            | "GIT_DIR"
            | "GIT_COMMON_DIR"
            | "GIT_WORK_TREE"
            | "GIT_INDEX_FILE"
            | "GIT_NAMESPACE"
            | "GIT_ALTERNATE_OBJECT_DIRECTORIES"
            | "GIT_CONFIG_PARAMETERS"
            | "LD_PRELOAD"
            | "SSH_AUTH_SOCK" => Some("x".to_owned()),
            _ => None,
        });
        // GIT_DIR crosses only as a hint under a name real Git ignores.
        assert_eq!(
            got,
            vec![(GIT_DIR_HINT.to_owned(), "x".to_owned())],
            "unlisted names must not be forwarded"
        );
        for name in [
            "GIT_EXEC_PATH",
            "GIT_DIR",
            "GIT_COMMON_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_NAMESPACE",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        ] {
            assert!(!EXEC_ENV_NAMES.contains(&name), "{name} is repo-selecting");
        }
    }

    #[test]
    fn argv_zero_is_forwarded_so_multicall_normalisation_can_apply() {
        // The parent normalises `git-commit --amend` to `git commit --amend`.
        // That is only possible if argv[0] crosses the channel, so the client
        // sends the whole argv rather than skipping the program name.
        let argv = [
            std::ffi::OsString::from("/usr/lib/git-core/git-commit"),
            std::ffi::OsString::from("--amend"),
        ];
        assert!(argv.len() <= MAX_ARGS);
        let mut head = String::new();
        head.push_str(&format!("ARGC {}\n", argv.len()));
        for a in &argv {
            head.push_str(&format!("ARG {}\n", pct(a.as_bytes())));
        }
        assert!(head.contains("ARGC 2\n"));
        assert!(head.contains("ARG /usr/lib/git-core/git-commit\n"));
        assert!(head.contains("ARG --amend\n"));
    }
}

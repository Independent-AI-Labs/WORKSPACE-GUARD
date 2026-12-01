//! Capless hook execution client (SPEC-GIT-WSGIT section 7).
//!
//! Real Git runs as the confined `wsgit` identity, whose capability bounding
//! set is empty. The kernel therefore refuses execve of any capability-dumb
//! binary (capabilities(7), "Safety checking for capability-dumb binaries"),
//! so a hook can never reach the guarded shell from that domain.
//!
//! This client carries no file capability. It forwards the hook invocation to
//! the guard parent over two pipes the parent inherited into Git, and the
//! parent executes the hook as the original caller through the guarded shell,
//! where it is scanned and audited. Git keeps its own dispatch order,
//! arguments, message file and abort semantics.
//!
//! The inherited descriptors are adopted by reopening /proc/self/fd/<n>, which
//! needs only safe std APIs. Both directions are length-prefixed, so neither
//! end depends on EOF and no descriptor has to be closed or shut down.
//!
//! There is no alternate path: with no channel, or on any refusal, the client
//! exits nonzero so Git aborts the operation.

use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::process::ExitCode;

/// Protocol version. Both ends must agree exactly.
const MAGIC: &str = "WSGH1";
/// Descriptor number env vars. Guard-owned; a caller forging them gains
/// nothing because the parent only ever executes verified root-owned hooks.
const REQ_FD_ENV: &str = "WORKSPACE_GUARD_HOOK_REQ_FD";
const RESP_FD_ENV: &str = "WORKSPACE_GUARD_HOOK_RESP_FD";
const MAX_ARGS: usize = 64;
const MAX_ENV: usize = 64;
const MAX_IO: usize = 1024 * 1024;
const MAX_TEXT: usize = 4096;
/// Exit code Git treats as hook failure. Also used for every refusal.
const REFUSED: u8 = 126;

/// Hooks whose stdin carries protocol data from Git. Everything else gets an
/// empty stdin, matching Git, so a hook never blocks reading a terminal.
const STDIN_HOOKS: [&str; 1] = ["pre-push"];

fn pct(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if (0x21..=0x7e).contains(&b) && b != b'%' && b != b'\n' && b != b'=' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn fail(msg: &str) -> ExitCode {
    eprintln!("hook client: {msg}");
    ExitCode::from(REFUSED)
}

/// Git's own hook variables, by name. An explicit allowlist rather than an
/// environment scan: only what Git sets for a hook is forwarded, so a caller
/// cannot smuggle configuration or loader state into the parent's execution.
const HOOK_ENV_NAMES: [&str; 24] = [
    "GIT_DIR",
    "GIT_COMMON_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_PREFIX",
    "GIT_EXEC_PATH",
    "GIT_OBJECT_FORMAT",
    "GIT_DEFAULT_HASH",
    "GIT_NAMESPACE",
    "GIT_QUARANTINE_PATH",
    "GIT_SHALLOW_FILE",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_AUTHOR_DATE",
    "GIT_COMMITTER_NAME",
    "GIT_COMMITTER_EMAIL",
    "GIT_COMMITTER_DATE",
    "GIT_REFLOG_ACTION",
    "GIT_REF_FORMAT",
    "GIT_PROTOCOL",
    "GIT_PUSH_CERT",
    "GIT_PUSH_CERT_STATUS",
    "GIT_PUSH_OPTION_COUNT",
];
/// Git numbers push options from zero.
const PUSH_OPTION_PREFIX: &str = "GIT_PUSH_OPTION_";

fn collect_hook_env(get: impl Fn(&str) -> Option<String>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut push = |key: String| {
        if let Some(v) = get(&key) {
            if key.len() <= MAX_TEXT && v.len() <= MAX_TEXT {
                out.push((key, v));
            }
        }
    };
    for name in HOOK_ENV_NAMES {
        push(name.to_owned());
    }
    for n in 0..MAX_ENV {
        push(format!("{PUSH_OPTION_PREFIX}{n}"));
    }
    out.sort();
    out.truncate(MAX_ENV);
    out
}

fn hook_env() -> Vec<(String, String)> {
    collect_hook_env(|k| std::env::var(k).ok())
}

fn read_stdin(name: &str) -> io::Result<Vec<u8>> {
    if !STDIN_HOOKS.contains(&name) {
        return Ok(Vec::new());
    }
    let mut buf = Vec::new();
    io::stdin().take(MAX_IO as u64 + 1).read_to_end(&mut buf)?;
    if buf.len() > MAX_IO {
        return Err(io::Error::other("hook stdin exceeds the protocol limit"));
    }
    Ok(buf)
}

fn fd_from_env(key: &str) -> Result<u32, String> {
    let raw = std::env::var(key).map_err(|_| format!("{key} is not set"))?;
    let n: u32 = raw
        .parse()
        .map_err(|_| format!("{key} is not a descriptor number"))?;
    Ok(n)
}

fn read_line<R: Read>(r: &mut R) -> Result<String, String> {
    let mut out = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = r.read(&mut byte).map_err(|e| format!("header read: {e}"))?;
        if n == 0 {
            return Err("channel closed mid-header".into());
        }
        if byte[0] == b'\n' {
            return String::from_utf8(out).map_err(|_| "non-UTF-8 header".to_string());
        }
        if out.len() >= MAX_TEXT {
            return Err("header line exceeds the protocol limit".into());
        }
        out.push(byte[0]);
    }
}

fn read_exact<R: Read>(r: &mut R, len: usize) -> Result<Vec<u8>, String> {
    if len > MAX_IO {
        return Err("blob exceeds the protocol limit".into());
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)
        .map_err(|e| format!("body read: {e}"))?;
    Ok(buf)
}

fn field(line: &str, prefix: &str) -> Result<String, String> {
    line.strip_prefix(prefix)
        .map(str::to_owned)
        .ok_or_else(|| format!("expected {prefix:?}, got {line:?}"))
}

fn run() -> Result<u8, String> {
    let argv: Vec<String> = std::env::args().collect();
    if argv.len() < 2 {
        return Err("no hook path supplied".into());
    }
    let hook_path = &argv[1];
    let name = hook_path
        .rsplit('/')
        .next()
        .ok_or_else(|| "empty hook path".to_string())?
        .to_string();
    if name.is_empty() || name.len() > MAX_TEXT {
        return Err("hook name is empty or overlong".into());
    }

    let req_fd = fd_from_env(REQ_FD_ENV)?;
    let resp_fd = fd_from_env(RESP_FD_ENV)?;
    let mut req = OpenOptions::new()
        .write(true)
        .open(format!("/proc/self/fd/{req_fd}"))
        .map_err(|e| format!("request channel: {e}"))?;
    let mut resp = OpenOptions::new()
        .read(true)
        .open(format!("/proc/self/fd/{resp_fd}"))
        .map_err(|e| format!("response channel: {e}"))?;

    let cwd = std::env::current_dir().map_err(|e| format!("cwd: {e}"))?;
    let cwd_text = cwd
        .to_str()
        .ok_or_else(|| "cwd is not UTF-8".to_string())?
        .to_string();
    let args: Vec<String> = argv.iter().skip(2).cloned().collect();
    if args.len() > MAX_ARGS {
        return Err("too many hook arguments".into());
    }
    let env = hook_env();
    let stdin_data = read_stdin(&name).map_err(|e| format!("stdin: {e}"))?;

    let mut head = String::new();
    head.push_str(MAGIC);
    head.push('\n');
    head.push_str(&format!("HOOK {}\n", pct(name.as_bytes())));
    head.push_str(&format!("PATH {}\n", pct(hook_path.as_bytes())));
    head.push_str(&format!("CWD {}\n", pct(cwd_text.as_bytes())));
    head.push_str(&format!("ARGC {}\n", args.len()));
    for a in &args {
        head.push_str(&format!("ARG {}\n", pct(a.as_bytes())));
    }
    head.push_str(&format!("ENVC {}\n", env.len()));
    for (k, v) in &env {
        head.push_str(&format!(
            "ENV {}={}\n",
            pct(k.as_bytes()),
            pct(v.as_bytes())
        ));
    }
    head.push_str(&format!("INLEN {}\n", stdin_data.len()));
    req.write_all(head.as_bytes())
        .map_err(|e| format!("request header: {e}"))?;
    req.write_all(&stdin_data)
        .map_err(|e| format!("request stdin: {e}"))?;
    req.flush().map_err(|e| format!("request flush: {e}"))?;

    if read_line(&mut resp)? != MAGIC {
        return Err("response version mismatch".into());
    }
    let code: u8 = field(&read_line(&mut resp)?, "EXIT ")?
        .parse()
        .map_err(|_| "EXIT is not a byte".to_string())?;
    let out_len: usize = field(&read_line(&mut resp)?, "OUTLEN ")?
        .parse()
        .map_err(|_| "OUTLEN is not a number".to_string())?;
    let err_len: usize = field(&read_line(&mut resp)?, "ERRLEN ")?
        .parse()
        .map_err(|_| "ERRLEN is not a number".to_string())?;
    let out = read_exact(&mut resp, out_len)?;
    let err = read_exact(&mut resp, err_len)?;
    io::stdout()
        .write_all(&out)
        .map_err(|e| format!("stdout: {e}"))?;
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
    use super::{collect_hook_env, field, pct, read_line, read_stdin, STDIN_HOOKS};
    use std::io;

    #[test]
    fn pct_escapes_separators_and_newlines() {
        assert_eq!(pct(b"a=b"), "a%3Db");
        assert_eq!(pct(b"a\nb"), "a%0Ab");
        assert_eq!(pct(b"a%b"), "a%25b");
        assert_eq!(pct(b"plain"), "plain");
    }

    #[test]
    fn field_strips_only_the_exact_prefix() {
        assert_eq!(field("EXIT 3", "EXIT ").expect("field"), "3");
        assert!(field("OUTLEN 3", "EXIT ").is_err());
    }

    #[test]
    fn read_line_stops_at_newline_and_keeps_the_rest() {
        let mut cur = io::Cursor::new(b"first\nsecond\n".to_vec());
        assert_eq!(read_line(&mut cur).expect("line"), "first");
        assert_eq!(read_line(&mut cur).expect("line"), "second");
        assert!(read_line(&mut cur).is_err());
    }

    #[test]
    fn read_line_rejects_an_unterminated_header() {
        let mut cur = io::Cursor::new(b"no-newline".to_vec());
        assert!(read_line(&mut cur).is_err());
    }

    #[test]
    fn only_pre_push_forwards_stdin() {
        assert!(STDIN_HOOKS.contains(&"pre-push"));
        assert!(!STDIN_HOOKS.contains(&"pre-commit"));
        assert!(!STDIN_HOOKS.contains(&"commit-msg"));
        assert!(read_stdin("pre-commit").expect("stdin").is_empty());
        assert!(read_stdin("commit-msg").expect("stdin").is_empty());
    }

    #[test]
    fn hook_env_forwards_only_named_git_variables() {
        let got = collect_hook_env(|k| match k {
            "GIT_DIR" => Some("/repo/.git".to_owned()),
            "GIT_PUSH_OPTION_0" => Some("opt".to_owned()),
            _ => None,
        });
        assert_eq!(
            got,
            vec![
                ("GIT_DIR".to_owned(), "/repo/.git".to_owned()),
                ("GIT_PUSH_OPTION_0".to_owned(), "opt".to_owned()),
            ]
        );
    }

    #[test]
    fn hook_env_never_forwards_unlisted_names() {
        let got = collect_hook_env(|k| match k {
            "GIT_CONFIG_PARAMETERS" | "LD_PRELOAD" | "GIT_AUTHOR_DATE_EXTRA" => {
                Some("x".to_owned())
            }
            _ => None,
        });
        assert!(
            got.is_empty(),
            "unlisted names must not be forwarded: {got:?}"
        );
    }
}

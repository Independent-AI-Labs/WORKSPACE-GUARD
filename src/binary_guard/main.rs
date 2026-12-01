#![deny(unsafe_code)]
// workspace-binary-guard: generic SUID/capability guard binary.
//
// One binary is built and copied to every contained path. At runtime the
// invoked basename (basename(argv[0])) selects a policy from the
// compile-time-baked BINARY_POLICIES table (see binary_policy_types.rs).
// The guard either rejects the invocation, sanitises the environment and
// execs the diverted real binary, or passes through.
//
// Build: cargo build --release --features binary-guard --bin workspace-binary-guard
// Install: see scripts/install-lock-runtime (copies this binary to <path>
// BEFORE dpkg-divert; the <path>.real target holds the original).

use std::env;
use std::ffi::{CString, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process;

use nix::unistd::{execve, getppid, getuid, User};

mod policy_types;

use policy_types::{find_policy, PolicyKind};

include!("../../sealed_paths.rs");

/// Exit codes. 126 = "found but not executable" (matches sh); we use it for
/// "blocked by policy". 127 = "not found" (matches sh); we use it for "no
/// policy for this basename" (fail-closed for binaries not in the catalog).
const EXIT_BLOCKED: i32 = 126;
const EXIT_NO_POLICY: i32 = 127;
const EXIT_INTERNAL: i32 = 70;

/// Installed SSH wrapper. The Git identity may reach ssh only through it.
const GIT_SSH_WRAPPER: &str = "/usr/lib/workspace-guard/git-ssh-wrapper";
/// Guard-owned session marker, injected after the caller's copy is dropped.
/// Must match `SESSION_ENV` in the git guard and the SSH wrapper.
const SESSION_ENV: &str = "WORKSPACE_GUARD_SESSION";
const WSGIT_USER: &str = "wsgit";

/// REQ-GGUARD-218 (SPEC-GIT-WSGIT S19): only the Git identity is constrained.
/// Root and every ordinary uid pass, because the provisioned agent runs as
/// `wsgit` and OpenSSH admits only its own uid or root as a peer, so no other
/// uid can connect to the socket and none holds a signing oracle to bypass.
///
/// Without this, a `wsgit` process could run `ssh -o IdentityAgent=<sock>`
/// directly and bypass the wrapper's argv and host allowlist.
fn check_git_identity() -> Option<String> {
    let wsgit = match User::from_name(WSGIT_USER) {
        Ok(Some(u)) => Some(u.uid),
        _ => None,
    };
    let marker = env::var_os(SESSION_ENV).as_deref() == Some(std::ffi::OsStr::new("1"));
    // The guard process is a descendant of the wrapper, so Yama permits reading
    // its executable link. A rogue wsgit process is not the wrapper.
    let parent = std::fs::read_link(format!("/proc/{}/exe", getppid().as_raw())).ok();
    git_identity_decision(getuid(), wsgit, marker, parent.as_deref())
}

/// Explicit-parameter form so every branch is testable without mutating the
/// process environment or becoming another uid.
fn git_identity_decision(
    uid: nix::unistd::Uid,
    wsgit: Option<nix::unistd::Uid>,
    marker: bool,
    parent_exe: Option<&Path>,
) -> Option<String> {
    if uid.is_root() {
        return None;
    }
    let Some(wsgit_uid) = wsgit else {
        return Some("git-identity-only: cannot resolve the wsgit account; failing closed".into());
    };
    if uid != wsgit_uid {
        return None;
    }
    if !marker {
        return Some("git-identity-only: wsgit without the guard session marker".into());
    }
    let Some(exe) = parent_exe else {
        return Some("git-identity-only: cannot read the parent executable".into());
    };
    if exe != Path::new(GIT_SSH_WRAPPER) {
        return Some(format!(
            "git-identity-only: wsgit parent is not the installed wrapper: {}",
            exe.display()
        ));
    }
    // The installer seals the wrapper root-owned and immutable. This crate is
    // deny(unsafe_code) and has no ioctl boundary, so immutability is enforced
    // at install time; here the ownership, type and mode are re-verified.
    match std::fs::symlink_metadata(GIT_SSH_WRAPPER) {
        Ok(m) => {
            use std::os::linux::fs::MetadataExt;
            if !m.file_type().is_file() || m.st_uid() != 0 || m.st_mode() & 0o022 != 0 {
                return Some(
                    "git-identity-only: the installed wrapper is not a root-owned locked regular file"
                        .into(),
                );
            }
        }
        Err(e) => {
            return Some(format!(
                "git-identity-only: cannot stat the installed wrapper: {e}"
            ))
        }
    }
    None
}

fn main() {
    let argv: Vec<OsString> = env::args_os().collect();
    let invoked_name = match argv.first() {
        Some(a) => Path::new(a)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        None => {
            log_block("?", "<no-argv0>", "no argv[0]");
            process::exit(EXIT_INTERNAL);
        }
    };

    let policy = match find_policy(&invoked_name) {
        Some(p) => p,
        None => {
            log_block(
                &invoked_name,
                "-",
                &format!("no policy for basename {:?}", invoked_name),
            );
            process::exit(EXIT_NO_POLICY);
        }
    };

    let argv_rest: Vec<OsString> = argv.iter().skip(1).cloned().collect();
    let is_root = getuid().is_root();
    let decision = decide(policy, &invoked_name, &argv_rest, is_root);

    match decision {
        Decision::Reject(reason) => {
            log_block(&invoked_name, "-", &reason);
            process::exit(EXIT_BLOCKED);
        }
        Decision::Allow {
            real_path,
            sanitized_env,
        } => {
            execve_real(&real_path, &argv, &sanitized_env);
        }
    }
}

#[derive(Debug)]
enum Decision {
    Reject(String),
    Allow {
        real_path: String,
        sanitized_env: Vec<(OsString, OsString)>,
    },
}

fn decide(
    policy: &policy_types::BinaryPolicy,
    invoked_name: &str,
    argv_rest: &[OsString],
    is_root: bool,
) -> Decision {
    match policy.policy {
        PolicyKind::DenyAllNonRoot => {
            if is_root {
                let real = real_binary_path(invoked_name);
                let env = build_sanitized_env(policy, is_root);
                Decision::Allow {
                    real_path: real,
                    sanitized_env: env,
                }
            } else {
                Decision::Reject("deny-all-non-root: invocation blocked (not root)".into())
            }
        }
        PolicyKind::DenyNonRoot => {
            if is_root {
                let real = real_binary_path(invoked_name);
                let env = build_sanitized_env(policy, is_root);
                Decision::Allow {
                    real_path: real,
                    sanitized_env: env,
                }
            } else {
                Decision::Reject("deny-non-root: invocation blocked (not root)".into())
            }
        }
        PolicyKind::ArgValidate => {
            if let Some(reason) = check_arg_validate(policy, invoked_name, argv_rest, is_root, true)
            {
                return Decision::Reject(reason);
            }
            let real = real_binary_path(invoked_name);
            let env = build_sanitized_env(policy, is_root);
            Decision::Allow {
                real_path: real,
                sanitized_env: env,
            }
        }
        PolicyKind::ArgValidateAllUsers => {
            if let Some(reason) =
                check_arg_validate(policy, invoked_name, argv_rest, is_root, false)
            {
                return Decision::Reject(reason);
            }
            let real = real_binary_path(invoked_name);
            let env = build_sanitized_env(policy, is_root);
            Decision::Allow {
                real_path: real,
                sanitized_env: env,
            }
        }
        PolicyKind::GitIdentityOnly => {
            if let Some(reason) = check_git_identity() {
                return Decision::Reject(reason);
            }
            let real = real_binary_path(invoked_name);
            let env = build_sanitized_env(policy, is_root);
            Decision::Allow {
                real_path: real,
                sanitized_env: env,
            }
        }
        PolicyKind::PassThrough => {
            let real = real_binary_path(invoked_name);
            let env = build_sanitized_env(policy, is_root);
            Decision::Allow {
                real_path: real,
                sanitized_env: env,
            }
        }
    }
}

fn check_arg_validate(
    policy: &policy_types::BinaryPolicy,
    invoked_name: &str,
    argv_rest: &[OsString],
    is_root: bool,
    require_root: bool,
) -> Option<String> {
    if require_root && !is_root {
        return Some("arg-validate: invocation blocked (not root)".into());
    }
    let joined = join_argv(argv_rest);
    let subcommand = argv_rest
        .first()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();

    for rp in policy.reject_patterns {
        match rp.kind {
            policy_types::RejectKind::Flag => {
                if let Some(flag) = rp.flag {
                    for a in argv_rest {
                        if a.to_string_lossy() == flag {
                            return Some(format!("reject flag {}: {}", flag, rp.reason));
                        }
                    }
                }
            }
            policy_types::RejectKind::Regex => {
                if let Some(pat) = rp.pattern {
                    let subcommand_ok = rp
                        .subcommand
                        .map(|s| s == subcommand || s == invoked_name)
                        .unwrap_or(true);
                    if !subcommand_ok {
                        continue;
                    }
                    let flags_ok = if rp.requires_flags.is_empty() {
                        true
                    } else {
                        rp.requires_flags
                            .iter()
                            .all(|rf| argv_rest.iter().any(|a| a.to_string_lossy() == *rf))
                    };
                    if !flags_ok {
                        continue;
                    }
                    if let Some(re) = compiled_reject_regex(pat) {
                        if re.is_match(&joined) {
                            return Some(format!("reject regex {:?}: {}", pat, rp.reason));
                        }
                    }
                }
            }
        }
    }
    None
}

/// Reject regexes come from the compile-time-baked policy table (or test
/// statics); each pattern is compiled at most once per process instead of
/// on every invocation of check_arg_validate (F14). An invalid pattern
/// caches None and is skipped (same fail-open-per-pattern behavior as
/// before; the table is build-time validated so this cannot happen in
/// production).
fn compiled_reject_regex(pat: &'static str) -> Option<&'static regex::Regex> {
    use std::collections::HashMap;
    use std::sync::OnceLock;
    static CACHE: OnceLock<std::sync::Mutex<HashMap<&'static str, Option<&'static regex::Regex>>>> =
        OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mut guard = cache.lock().ok()?;
    // Box::leak gives a truly 'static reference; the guard process is
    // short-lived (exec or exit), so the leak is bounded by the number of
    // baked reject patterns and never grows per-invocation.
    *guard.entry(pat).or_insert_with(|| {
        regex::Regex::new(pat)
            .ok()
            .map(|re| &*Box::leak(Box::new(re)))
    })
}

fn join_argv(argv_rest: &[OsString]) -> String {
    let mut s = String::new();
    for (i, a) in argv_rest.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(&a.to_string_lossy());
    }
    s
}

fn real_binary_path(invoked_name: &str) -> String {
    let candidate = sealed_path(invoked_name);
    if Path::new(&candidate).exists() {
        return candidate;
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(base) = exe.file_name().and_then(|b| b.to_str()) {
            let alt = sealed_path(base);
            if Path::new(&alt).exists() {
                return alt;
            }
        }
    }
    candidate
}

fn build_sanitized_env(
    policy: &policy_types::BinaryPolicy,
    _is_root: bool,
) -> Vec<(OsString, OsString)> {
    use std::collections::HashSet;
    let strip_set: HashSet<&'static str> = policy.env_sanitise.iter().copied().collect();
    let mut out: Vec<(OsString, OsString)> = Vec::new();
    for (k, v) in env::vars_os() {
        let key_str = k.to_string_lossy();
        if strip_set.contains(key_str.as_ref()) {
            continue;
        }
        out.push((k, v));
    }
    out
}

fn execve_real(real_path: &str, argv: &[OsString], env: &[(OsString, OsString)]) -> ! {
    let prog = match CString::new(real_path) {
        Ok(c) => c,
        Err(_) => {
            log_block("?", real_path, "CString::new failed on real_path");
            process::exit(EXIT_INTERNAL);
        }
    };
    let argv_c: Vec<CString> = argv
        .iter()
        .map(|a| CString::new(a.as_bytes()).unwrap_or_else(|_| CString::new("").unwrap()))
        .collect();
    let env_c: Vec<CString> = env
        .iter()
        .map(|(k, v)| {
            let mut buf = k.as_bytes().to_vec();
            buf.push(b'=');
            buf.extend_from_slice(v.as_bytes());
            CString::new(buf).unwrap_or_else(|_| CString::new("").unwrap())
        })
        .collect();
    match execve(&prog, &argv_c, &env_c) {
        Ok(inf) => match inf {},
        Err(errno) => {
            let err = std::io::Error::from_raw_os_error(errno as i32);
            log_block("?", real_path, &format!("execve failed: {}", err));
        }
    }
    process::exit(EXIT_INTERNAL);
}

fn log_block(invoked_name: &str, target: &str, reason: &str) {
    let line = format!(
        "BINARY-GUARD BLOCK name={:?} target={:?} reason={:?}\n",
        invoked_name, target, reason
    );
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("/var/log/workspace-guard.log")
    {
        use std::io::Write;
        let _ = f.write_all(line.as_bytes());
    }
    eprint!("{}", line);
}

#[cfg(test)]
mod tests;

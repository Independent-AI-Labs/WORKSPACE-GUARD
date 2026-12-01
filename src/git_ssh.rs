#![deny(unsafe_code)]
//! Git SSH wrapper: exec ssh authenticated through a provisioned ssh-agent
//! socket, without ever writing key material to agent-readable disk.
//! Installed as /usr/lib/workspace-guard/git-ssh-wrapper with NO file
//! capability (REQ-GGUARD-193). Inside the guarded child tree it runs as the
//! dedicated `wsgit` identity, which holds no capability and cannot read any
//! private key.
//!
//! Two controls (H3):
//!   1. Key isolation: the wrapper never reads private key material. As the
//!      Git identity it forwards the provisioned per-user agent socket
//!      (`-o IdentityAgent=`), so no key file is opened and no `-i` staging
//!      copy exists. A non-`wsgit` caller keeps the prior load-into-agent
//!      path for its own uid.
//!   2. Argv allowlist: the wrapper refuses any invocation that is not
//!      exactly git's transport form
//!      `ssh [-p port] [-o SendEnv=GIT_PROTOCOL] [-4|-6] user@host <cmd>`
//!      with user/host inside config/git_ssh_allowlist.yaml and <cmd> a
//!      quoted `git-upload-pack`/`git-receive-pack` with a safe path
//!      charset. No port forwards, no interactive sessions, no other hosts.
//!
//! The `--origin-user` flag names whose provisioned credentials to use. It is
//! honored ONLY when the wrapper's own uid is `wsgit`; an agent cannot become
//! `wsgit`, so the flag cannot select another user's key.
//!
//! Host-key trust lives in the persistent `wsgit`-owned state directory
//! `/var/lib/workspace-guard-wsgit`, not tmpfs `/run`, so pinning survives
//! reboot (REQ-GGUARD-193, surface S14).

use std::ffi::{CString, OsString};
use std::io::Write;
use std::os::linux::fs::MetadataExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::{self, Command, Stdio};

use nix::unistd::{chown, execv, getuid, Uid, User};

#[path = "git_ssh_args.rs"]
mod ssh_args;

const SSH_BIN: &str = "/usr/bin/ssh";
const SSH_AGENT_BIN: &str = "/usr/bin/ssh-agent";
const SSH_ADD_BIN: &str = "/usr/bin/ssh-add";
const KEY_ROOT: &str = "/usr/lib/workspace-guard/ssh-keys";
const AGENT_ROOT: &str = "/run/workspace-guard-agents";
const STAGE_DIR_NAME: &str = "workspace-guard";
const AGENT_SOCK_NAME: &str = "agent.sock";
const KNOWN_HOSTS_NAME: &str = "known_hosts";
const WSGIT_USER: &str = "wsgit";
const WSGIT_RUNTIME: &str = "/run/workspace-guard-wsgit";
const WSGIT_STATE_DIR: &str = "/var/lib/workspace-guard-wsgit";
const ORIGIN_USER_FLAG: &str = "--origin-user";
/// Guard-owned origin-user name for the GIT_SSH path, where no argv flag exists.
/// The guard drops any caller copy before injecting its own value.
pub const ORIGIN_USER_ENV: &str = "WORKSPACE_GUARD_ORIGIN_USER";
/// Guard-owned session marker. Must match `SESSION_ENV` in the guard binary
/// (git-guard/src/main.rs); the two are separate crate roots.
const SESSION_ENV: &str = "WORKSPACE_GUARD_SESSION";

#[derive(Debug, PartialEq)]
enum AgentState {
    HasKeys,
    Empty,
    Dead,
}

fn valid_username(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn wsgit_uid() -> Option<Uid> {
    User::from_name(WSGIT_USER).ok().flatten().map(|u| u.uid)
}

/// REQ-GGUARD-216 (S18): the Git identity is recognised by uid **and** the
/// guard-owned session marker, never by uid alone. The marker is injected by
/// the guard after the caller's copy is dropped, so a caller cannot forge it.
/// Mirrors `wsgit::is_wsgit_caller()` in the guard binary.
fn is_wsgit() -> bool {
    let uid_matches = match wsgit_uid() {
        Some(uid) => getuid() == uid,
        None => false,
    };
    uid_matches && std::env::var_os(SESSION_ENV).is_some_and(|v| v == "1")
}

/// Remove the origin-user flag from the incoming argv and return its value.
/// The flag is rejected for every caller that is not the Git identity.
fn take_origin_user(args: &mut Vec<OsString>) -> Result<Option<String>, String> {
    let pos = args
        .iter()
        .position(|a| a.to_string_lossy() == ORIGIN_USER_FLAG);
    let Some(i) = pos else {
        return Ok(None);
    };
    if !is_wsgit() {
        return Err(format!(
            "{ORIGIN_USER_FLAG} is only valid inside the guarded Git identity"
        ));
    }
    let name = args
        .get(i + 1)
        .map(|s| s.to_string_lossy().to_string())
        .ok_or_else(|| format!("missing value after {ORIGIN_USER_FLAG}"))?;
    if !valid_username(&name) {
        return Err(format!("bad origin user: {name}"));
    }
    args.drain(i..i + 2);
    Ok(Some(name))
}

fn provisioned_key_path(username: &str) -> Option<PathBuf> {
    if !valid_username(username) {
        return None;
    }
    let key = PathBuf::from(KEY_ROOT).join(username).join("id_ed25519");
    let parent = key.parent()?;
    let parent = fs_canonicalize(parent).ok()?;
    let key = parent.join("id_ed25519");
    if !key.is_file() {
        return None;
    }
    let key_str = key.to_string_lossy();
    if !key_str.starts_with(&format!("{}/", KEY_ROOT)) {
        return None;
    }
    Some(key)
}

fn fs_canonicalize(path: &Path) -> std::io::Result<PathBuf> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::Prefix(_) => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(c) => out.push(c),
        }
    }
    if out.is_absolute() && out.is_dir() {
        Ok(out)
    } else {
        std::fs::canonicalize(path)
    }
}

fn runtime_base(uid: Uid) -> PathBuf {
    runtime_base_from(std::env::var_os("XDG_RUNTIME_DIR"), uid)
}

/// Explicit-parameter form so the preference is testable without mutating
/// process env.
fn runtime_base_from(xdg: Option<OsString>, uid: Uid) -> PathBuf {
    xdg.map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{}", uid.as_raw())))
}

/// The Git identity uses a provisioned, private runtime directory. It is
/// created by systemd-tmpfiles as `wsgit:wsgit 0700`; the wrapper never
/// creates it, so a missing directory is a provisioning failure, not a
/// world-writable substitute.
fn runtime_dir(uid: Uid) -> Result<PathBuf, std::io::Error> {
    if is_wsgit() {
        let dir = PathBuf::from(WSGIT_RUNTIME);
        let meta = std::fs::metadata(&dir)?;
        if !meta.is_dir()
            || meta.st_uid() != uid.as_raw()
            || meta.permissions().mode() & 0o777 != 0o700
        {
            return Err(std::io::Error::other(
                "wsgit runtime dir must be wsgit-owned 0700; run sudo make deploy-guard",
            ));
        }
        return Ok(dir);
    }
    let dir = runtime_base(uid).join(STAGE_DIR_NAME);
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let _ = chown(&dir, Some(uid), None);
    Ok(dir)
}

/// The persistent Git-identity state directory holds host-key trust. It is
/// provisioned `wsgit:wsgit 0700` and survives reboot, unlike tmpfs `/run`.
/// The wrapper never creates it: a missing directory is a provisioning
/// failure, not a world-writable substitute.
fn state_dir(uid: Uid) -> Result<PathBuf, std::io::Error> {
    let dir = PathBuf::from(WSGIT_STATE_DIR);
    let meta = std::fs::metadata(&dir)?;
    if !meta.is_dir() || meta.st_uid() != uid.as_raw() || meta.permissions().mode() & 0o777 != 0o700
    {
        return Err(std::io::Error::other(
            "wsgit state dir must be wsgit-owned 0700; run sudo make deploy-guard",
        ));
    }
    Ok(dir)
}

/// The Git identity reaches only the root-provisioned per-user agent socket
/// (SPEC-GIT-WSGIT 6.1 step 3): provisioning grants `wsgit` traverse on its
/// directory and connect on the socket. The caller's own `SSH_AUTH_SOCK` lives
/// in a `0700` per-user runtime directory that `wsgit` cannot traverse, so it
/// is never a usable source. It never reads key material and never spawns its
/// own agent: an uncapped `wsgit` process cannot read a root-owned `0600` key
/// (REQ-GGUARD-193, S6).
fn provisioned_socket_path(username: &str) -> Result<PathBuf, String> {
    if !valid_username(username) {
        return Err(format!("bad origin user: {username}"));
    }
    Ok(PathBuf::from(AGENT_ROOT)
        .join(username)
        .join(AGENT_SOCK_NAME))
}

fn provisioned_agent_socket(username: &str) -> Result<PathBuf, String> {
    let path = provisioned_socket_path(username)?;
    let meta = std::fs::metadata(&path).map_err(|e| {
        format!(
            "provisioned agent socket unreachable: {e}; \
             sudo systemctl restart workspace-guard-ssh-agent@{username}.service"
        )
    })?;
    use std::os::unix::fs::FileTypeExt;
    if !meta.file_type().is_socket() {
        return Err("provisioned agent path does not name a socket".into());
    }
    if ssh_add_probe(&path) == AgentState::Dead {
        return Err("provisioned agent socket is not responsive".into());
    }
    Ok(path)
}

fn ssh_add_probe(sock: &Path) -> AgentState {
    let out = Command::new(SSH_ADD_BIN)
        .arg("-l")
        .env("SSH_AUTH_SOCK", sock)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match out {
        Ok(s) if s.success() => AgentState::HasKeys,
        Ok(s) if s.code() == Some(1) => AgentState::Empty,
        _ => AgentState::Dead,
    }
}

fn spawn_agent(sock: &Path) -> Result<(), std::io::Error> {
    let _ = std::fs::remove_file(sock);
    let status = Command::new(SSH_AGENT_BIN)
        .arg("-a")
        .arg(sock)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other("ssh-agent exited non-zero"))
    }
}

fn load_key_into_agent(sock: &Path, material: &[u8]) -> Result<(), std::io::Error> {
    let mut child = Command::new(SSH_ADD_BIN)
        .arg("-")
        .env("SSH_AUTH_SOCK", sock)
        .env("SSH_ASKPASS", "/bin/false")
        .env("SSH_ASKPASS_REQUIRE", "never")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let write_result = stdin.write_all(material);
        drop(stdin);
        write_result?;
    }
    let status = child.wait()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other("ssh-add exited non-zero"))
    }
}

fn ensure_agent_with_key(uid: Uid, key: &Path) -> Result<PathBuf, String> {
    let material = std::fs::read(key).map_err(|e| format!("cannot read provisioned key: {e}"))?;
    let dir = runtime_dir(uid).map_err(|e| format!("cannot prepare runtime dir: {e}"))?;
    let sock = dir.join(AGENT_SOCK_NAME);
    if ssh_add_probe(&sock) == AgentState::Dead {
        spawn_agent(&sock).map_err(|e| format!("cannot spawn ssh-agent: {e}"))?;
    }
    if ssh_add_probe(&sock) == AgentState::Dead {
        return Err("ssh-agent socket not responsive after spawn".into());
    }
    if load_key_into_agent(&sock, &material).is_err() && ssh_add_probe(&sock) != AgentState::HasKeys
    {
        return Err("cannot load provisioned key into ssh-agent".into());
    }
    Ok(sock)
}

fn cstring_arg(arg: &OsString) -> CString {
    CString::new(arg.as_bytes()).unwrap_or_else(|_| CString::new("ssh").unwrap())
}

/// Build the ssh argv. IdentityFile names the provisioned key pair: ssh reads
/// the adjacent world-readable `.pub` and takes the private operation from the
/// agent, so the `0600` root-owned private key is never opened. Without an
/// IdentityFile, IdentitiesOnly=yes offers zero keys and the server rejects
/// with publickey-denied. Naming the `.pub` itself instead makes ssh parse it
/// as a private key and fail in libcrypto.
/// UserKnownHostsFile is pinned into the private state directory so ssh never
/// writes into the agent's root-owned `~/.ssh`.
fn build_ssh_argv(
    sock: &Path,
    identity: &Path,
    known_hosts: &Path,
    incoming: &[OsString],
) -> Vec<CString> {
    let mut argv: Vec<CString> = vec![
        CString::new("ssh").expect("argv0"),
        CString::new("-F").expect("-F"),
        CString::new("/dev/null").expect("ssh config"),
        CString::new("-o").expect("-o flag"),
        CString::new("IdentitiesOnly=yes").expect("IdentitiesOnly"),
        CString::new("-o").expect("-o flag"),
        CString::new(format!("IdentityFile={}", identity.to_string_lossy())).expect("IdentityFile"),
        CString::new("-o").expect("-o flag"),
        CString::new(format!("IdentityAgent={}", sock.to_string_lossy())).expect("IdentityAgent"),
        CString::new("-o").expect("-o flag"),
        CString::new("StrictHostKeyChecking=accept-new").expect("StrictHostKeyChecking"),
        CString::new("-o").expect("-o flag"),
        CString::new(format!(
            "UserKnownHostsFile={}",
            known_hosts.to_string_lossy()
        ))
        .expect("UserKnownHostsFile"),
    ];
    for arg in incoming {
        argv.push(cstring_arg(arg));
    }
    argv
}

fn main() {
    let mut incoming: Vec<OsString> = std::env::args_os().skip(1).collect();
    let origin = match take_origin_user(&mut incoming) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("git-ssh-wrapper: refused: {e}");
            process::exit(2);
        }
    };
    if let Err(e) = ssh_args::validate_ssh_args(&incoming) {
        eprintln!("git-ssh-wrapper: refused: {e}");
        process::exit(2);
    }

    let caller = match User::from_uid(getuid()) {
        Ok(Some(u)) => u,
        _ => {
            eprintln!("git-ssh-wrapper: cannot resolve user");
            process::exit(2);
        }
    };
    let username = match origin {
        Some(name) => name,
        None => {
            if is_wsgit() {
                // GIT_SSH is exec'd directly; GIT_SSH_COMMAND would be passed
                // through a shell, and the confined identity cannot exec the
                // capability-bearing guarded shell. With GIT_SSH there is no
                // argv flag, so the guard names the origin user in a guard-owned
                // variable instead. A caller copy is dropped before injection.
                match std::env::var(ORIGIN_USER_ENV) {
                    Ok(name) if valid_username(&name) => name,
                    _ => {
                        eprintln!(
                            "git-ssh-wrapper: {ORIGIN_USER_FLAG} or {ORIGIN_USER_ENV} is required for the Git identity"
                        );
                        process::exit(2);
                    }
                }
            } else {
                caller.name.clone()
            }
        }
    };
    let source_key = match provisioned_key_path(&username) {
        Some(k) => k,
        None => {
            eprintln!("git-ssh-wrapper: no provisioned key for user {username}");
            process::exit(2);
        }
    };

    // The Git identity holds no capability and no key ACL: it uses the
    // root-provisioned per-user agent socket and never opens key material
    // (REQ-GGUARD-193). Host-key trust lives in the persistent state dir so
    // pinning survives reboot. A non-wsgit caller keeps the load-into-agent path.
    let wsgit = is_wsgit();
    let sock = if wsgit {
        match provisioned_agent_socket(&username) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("git-ssh-wrapper: {e}");
                process::exit(2);
            }
        }
    } else {
        match ensure_agent_with_key(caller.uid, &source_key) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("git-ssh-wrapper: {e}");
                process::exit(2);
            }
        }
    };
    let trust_dir = if wsgit {
        match state_dir(caller.uid) {
            Ok(dir) => dir,
            Err(e) => {
                eprintln!("git-ssh-wrapper: cannot prepare state dir: {e}");
                process::exit(2);
            }
        }
    } else {
        match runtime_dir(caller.uid) {
            Ok(dir) => dir,
            Err(e) => {
                eprintln!("git-ssh-wrapper: cannot prepare runtime dir: {e}");
                process::exit(2);
            }
        }
    };
    let known_hosts = trust_dir.join(KNOWN_HOSTS_NAME);

    let ssh = CString::new(SSH_BIN).expect("ssh path");
    let argv = build_ssh_argv(&sock, &source_key, &known_hosts, &incoming);

    if execv(&ssh, &argv).is_err() {
        eprintln!("git-ssh-wrapper: execv {} failed", SSH_BIN);
        process::exit(3);
    }
}

#[cfg(test)]
#[path = "git_ssh_tests.rs"]
mod tests;

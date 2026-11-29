//! Root-provisioned per-user git identity for non-privileged guard exec.
//!
//! Agents never run `git config` for `user.*`. Identity is read from
//! root-owned `$HOME/.gitconfig` (preferred), then fleet fallbacks, and
//! injected into `sealed/git` via `GIT_CONFIG_*` overrides. SSH transport
//! uses guard-injected `GIT_SSH_COMMAND` → `git-ssh-wrapper`.

#[cfg(test)]
use std::ffi::CString;
use std::fs;
use std::os::linux::fs::MetadataExt;
use std::path::{Path, PathBuf};

use nix::unistd::{getuid, User};

pub const DEFAULT_IDENTITY_PATH: &str = "/usr/lib/workspace-guard/agent-git-identity";
pub const IDENTITIES_DIR: &str = "/usr/lib/workspace-guard/identities";
pub const GIT_SSH_WRAPPER_PATH: &str = "/usr/lib/workspace-guard/git-ssh-wrapper";

const ALLOWED_KEYS: &[&str] = &["user.email", "user.name"];

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AgentGitIdentity {
    pub email: Option<String>,
    pub name: Option<String>,
}

pub fn identity_path() -> PathBuf {
    if let Ok(p) = std::env::var("WORKSPACE_GUARD_AGENT_IDENTITY_FILE") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    PathBuf::from(DEFAULT_IDENTITY_PATH)
}

/// Parse `key=value` lines (`user.email`, `user.name` only).
pub fn parse_agent_git_identity(content: &str) -> AgentGitIdentity {
    let mut identity = AgentGitIdentity::default();
    for line in content.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if !ALLOWED_KEYS.contains(&key) {
            continue;
        }
        if value.is_empty() {
            continue;
        }
        match key {
            "user.email" => identity.email = Some(value.to_string()),
            "user.name" => identity.name = Some(value.to_string()),
            _ => {}
        }
    }
    identity
}

/// Parse `[user]` section of a gitconfig ini file (`name` / `email` keys).
pub fn parse_gitconfig_user_section(content: &str) -> AgentGitIdentity {
    let mut identity = AgentGitIdentity::default();
    let mut in_user = false;
    for line in content.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = line[1..line.len() - 1].trim();
            in_user = section.eq_ignore_ascii_case("user");
            continue;
        }
        if !in_user {
            continue;
        }
        let Some((key, value)) = parse_ini_kv(line) else {
            continue;
        };
        match key.as_str() {
            "email" => identity.email = Some(value),
            "name" => identity.name = Some(value),
            _ => {}
        }
    }
    identity
}

fn parse_ini_kv(line: &str) -> Option<(String, String)> {
    let (key, value) = line.split_once('=')?;
    let key = key.trim().to_lowercase();
    let mut value = value.trim().to_string();
    if value.len() >= 2 {
        let bytes = value.as_bytes();
        if (bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'')
        {
            value = value[1..value.len() - 1].to_string();
        }
    }
    if value.is_empty() {
        return None;
    }
    Some((key, value))
}

fn is_root_owned(path: &Path) -> bool {
    fs::metadata(path).map(|m| m.st_uid() == 0).unwrap_or(false)
}

pub fn load_agent_git_identity_from(path: &Path) -> AgentGitIdentity {
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return AgentGitIdentity::default(),
    };
    if path.extension().is_none() && path.file_name().is_some_and(|n| n == ".gitconfig") {
        return parse_gitconfig_user_section(&content);
    }
    let ini = parse_gitconfig_user_section(&content);
    if ini.email.is_some() || ini.name.is_some() {
        return ini;
    }
    parse_agent_git_identity(&content)
}

pub fn load_identity_from_home_gitconfig(home: &Path) -> AgentGitIdentity {
    let path = home.join(".gitconfig");
    if !path.is_file() || !is_root_owned(&path) {
        return AgentGitIdentity::default();
    }
    load_agent_git_identity_from(&path)
}

pub fn load_identity_from_fleet_file(username: &str) -> AgentGitIdentity {
    if !username
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return AgentGitIdentity::default();
    }
    let path = PathBuf::from(IDENTITIES_DIR).join(username);
    if !path.is_file() || !is_root_owned(&path) {
        return AgentGitIdentity::default();
    }
    load_agent_git_identity_from(&path)
}

pub fn resolve_unix_user() -> Option<(String, PathBuf)> {
    let uid = getuid();
    let user = User::from_uid(uid).ok().flatten()?;
    let name = user.name;
    if name.is_empty() {
        return None;
    }
    Some((name, user.dir))
}

fn load_identity_uncached() -> AgentGitIdentity {
    if let Ok(p) = std::env::var("WORKSPACE_GUARD_AGENT_IDENTITY_FILE") {
        if !p.is_empty() {
            return load_agent_git_identity_from(Path::new(&p));
        }
    }
    if let Some((username, home)) = resolve_unix_user() {
        let from_home = load_identity_from_home_gitconfig(&home);
        if from_home.email.is_some() || from_home.name.is_some() {
            return from_home;
        }
        let from_fleet = load_identity_from_fleet_file(&username);
        if from_fleet.email.is_some() || from_fleet.name.is_some() {
            return from_fleet;
        }
    }
    load_agent_git_identity_from(&identity_path())
}

/// Identity for the current user. Production builds cache it for the
/// process lifetime: the guard is a short-lived per-invocation process
/// and the identity feeds every hardened-env construction in that
/// invocation (gitdir resolve, policy subcalls, exec env). Test builds
/// bypass the cache because tests swap WORKSPACE_GUARD_AGENT_IDENTITY_FILE
/// between assertions.
#[cfg(not(test))]
pub fn load_identity_for_current_user() -> AgentGitIdentity {
    static IDENTITY: std::sync::OnceLock<AgentGitIdentity> = std::sync::OnceLock::new();
    IDENTITY.get_or_init(load_identity_uncached).clone()
}

#[cfg(test)]
pub fn load_identity_for_current_user() -> AgentGitIdentity {
    load_identity_uncached()
}

pub fn base_hardened_entries(identity: &AgentGitIdentity) -> Vec<(String, String)> {
    let mut entries = vec![
        ("safe.directory".to_string(), "*".to_string()),
        ("core.fsmonitor".to_string(), String::new()),
    ];
    if let Some(ref email) = identity.email {
        entries.push(("user.email".to_string(), email.clone()));
    }
    if let Some(ref name) = identity.name {
        entries.push(("user.name".to_string(), name.clone()));
    }
    entries
}

#[cfg(test)]
fn push_git_config_count_env(envp: &mut Vec<CString>, entries: &[(String, String)]) {
    envp.push(
        CString::new(format!("GIT_CONFIG_COUNT={}", entries.len())).expect("GIT_CONFIG_COUNT"),
    );
    for (i, (key, val)) in entries.iter().enumerate() {
        envp.push(CString::new(format!("GIT_CONFIG_KEY_{}={}", i, key)).expect("GIT_CONFIG_KEY"));
        envp.push(
            CString::new(format!("GIT_CONFIG_VALUE_{}={}", i, val)).expect("GIT_CONFIG_VALUE"),
        );
    }
}

#[cfg(test)]
fn push_ssh_wrapper_env(envp: &mut Vec<CString>) {
    if !Path::new(GIT_SSH_WRAPPER_PATH).is_file() {
        return;
    }
    envp.push(
        CString::new(format!("GIT_SSH_COMMAND={}", GIT_SSH_WRAPPER_PATH)).expect("GIT_SSH_COMMAND"),
    );
    envp.push(CString::new(format!("GIT_SSH={}", GIT_SSH_WRAPPER_PATH)).expect("GIT_SSH"));
}

fn ssh_wrapper_env_pairs() -> Vec<(String, String)> {
    if !Path::new(GIT_SSH_WRAPPER_PATH).is_file() {
        return Vec::new();
    }
    vec![
        ("GIT_SSH_COMMAND".to_string(), ssh_wrapper_command()),
        ("GIT_SSH".to_string(), GIT_SSH_WRAPPER_PATH.to_string()),
    ]
}

pub const ORIGIN_USER_FLAG: &str = "--origin-user";

/// The wrapper command carries the origin user so a `wsgit`-run wrapper knows
/// whose provisioned key to load (REQ-GGUARD-193). For a nested `wsgit` caller
/// the value is taken from the guard-injected parent command, never from a
/// caller-supplied name.
fn ssh_wrapper_command() -> String {
    match origin_user_name() {
        Some(name) => format!("{GIT_SSH_WRAPPER_PATH} {ORIGIN_USER_FLAG} {name}"),
        None => GIT_SSH_WRAPPER_PATH.to_string(),
    }
}

fn origin_user_name() -> Option<String> {
    if crate::wsgit::is_wsgit_caller() {
        let incoming = std::env::var("GIT_SSH_COMMAND").ok()?;
        parse_origin_user(&incoming)
    } else {
        resolve_unix_user().map(|(name, _)| name)
    }
}

pub fn parse_origin_user(command: &str) -> Option<String> {
    let mut tokens = command.split_whitespace();
    while let Some(token) = tokens.next() {
        if token == ORIGIN_USER_FLAG {
            let name = tokens.next()?;
            if valid_username(name) {
                return Some(name.to_string());
            }
            return None;
        }
    }
    None
}

fn valid_username(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Push git env overrides for `sealed/git` child exec.
///
/// Privileged (`euid == 0`) callers keep normal global/system config so
/// operators may use `sudo git config`. Non-privileged agents get nulled
/// global/system config plus per-user injected identity and SSH wrapper.
#[cfg(test)]
pub fn push_agent_hardened_git_env(envp: &mut Vec<CString>, privileged: bool) {
    if privileged {
        crate::push_safe_directory_env(envp);
        return;
    }
    envp.push(CString::new("GIT_CONFIG_NOSYSTEM=1").expect("GIT_CONFIG_NOSYSTEM"));
    envp.push(CString::new("GIT_CONFIG_GLOBAL=/dev/null").expect("GIT_CONFIG_GLOBAL"));
    envp.push(CString::new("GIT_CONFIG_SYSTEM=/dev/null").expect("GIT_CONFIG_SYSTEM"));
    let identity = load_identity_for_current_user();
    let entries = base_hardened_entries(&identity);
    push_git_config_count_env(envp, &entries);
    push_ssh_wrapper_env(envp);
}

/// Flat key/value pairs for `std::process::Command::env` (policy subcalls).
pub fn hardened_git_env_pairs(privileged: bool) -> Vec<(String, String)> {
    if privileged {
        return vec![
            ("GIT_CONFIG_COUNT".to_string(), "1".to_string()),
            ("GIT_CONFIG_KEY_0".to_string(), "safe.directory".to_string()),
            ("GIT_CONFIG_VALUE_0".to_string(), "*".to_string()),
        ];
    }
    let mut pairs = vec![
        ("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string()),
        ("GIT_CONFIG_GLOBAL".to_string(), "/dev/null".to_string()),
        ("GIT_CONFIG_SYSTEM".to_string(), "/dev/null".to_string()),
    ];
    let identity = load_identity_for_current_user();
    let entries = base_hardened_entries(&identity);
    pairs.push(("GIT_CONFIG_COUNT".to_string(), entries.len().to_string()));
    for (i, (key, val)) in entries.iter().enumerate() {
        pairs.push((format!("GIT_CONFIG_KEY_{}", i), key.clone()));
        pairs.push((format!("GIT_CONFIG_VALUE_{}", i), val.clone()));
    }
    pairs.extend(ssh_wrapper_env_pairs());
    pairs
}

pub fn apply_agent_hardened_git_env(cmd: &mut std::process::Command, privileged: bool) {
    for (k, v) in hardened_git_env_pairs(privileged) {
        cmd.env(k, v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn parse_agent_git_identity_accepts_allowed_keys() {
        let content = r#"
# comment
user.email=agent@test.local
user.name=Test Agent
core.editor=vim
"#;
        let id = parse_agent_git_identity(content);
        assert_eq!(
            id,
            AgentGitIdentity {
                email: Some("agent@test.local".into()),
                name: Some("Test Agent".into()),
            }
        );
    }

    #[test]
    fn parse_gitconfig_user_section_reads_ini_block() {
        let content = r#"
[core]
    editor = vim
[user]
    name = Ini Agent
    email = ini@test.local
"#;
        let id = parse_gitconfig_user_section(content);
        assert_eq!(
            id,
            AgentGitIdentity {
                email: Some("ini@test.local".into()),
                name: Some("Ini Agent".into()),
            }
        );
    }

    #[test]
    fn parse_agent_git_identity_ignores_empty_values() {
        let id = parse_agent_git_identity("user.email=\nuser.name=  \n");
        assert_eq!(id, AgentGitIdentity::default());
    }

    #[test]
    fn base_hardened_entries_includes_identity_when_present() {
        let id = AgentGitIdentity {
            email: Some("a@b.c".into()),
            name: Some("N".into()),
        };
        let entries = base_hardened_entries(&id);
        assert!(entries
            .iter()
            .any(|(k, v)| k == "user.email" && v == "a@b.c"));
        assert!(entries.iter().any(|(k, v)| k == "user.name" && v == "N"));
        assert!(entries
            .iter()
            .any(|(k, v)| k == "safe.directory" && v == "*"));
        assert_eq!(entries.len(), 4);
        assert!(!entries.iter().any(|(k, _)| k == "core.hooksPath"));
    }

    #[test]
    fn hardened_git_env_pairs_non_privileged_nulls_global_and_injects_identity() {
        let _env_guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("identity");
        std::fs::write(&path, "user.email=e@test.local\nuser.name=E Test\n").expect("write");
        std::env::set_var(
            "WORKSPACE_GUARD_AGENT_IDENTITY_FILE",
            path.to_string_lossy().as_ref(),
        );

        let pairs = hardened_git_env_pairs(false);
        std::env::remove_var("WORKSPACE_GUARD_AGENT_IDENTITY_FILE");

        assert!(pairs
            .iter()
            .any(|(k, v)| k == "GIT_CONFIG_GLOBAL" && v == "/dev/null"));
        assert!(pairs
            .iter()
            .any(|(k, v)| k == "GIT_CONFIG_NOSYSTEM" && v == "1"));
        assert!(pairs
            .iter()
            .any(|(k, v)| k == "GIT_CONFIG_KEY_2" && v == "user.email"));
        assert!(pairs
            .iter()
            .any(|(k, v)| k == "GIT_CONFIG_VALUE_2" && v == "e@test.local"));
        assert!(pairs
            .iter()
            .any(|(k, v)| k == "GIT_CONFIG_COUNT" && v == "4"));
        assert!(!pairs
            .iter()
            .any(|(k, v)| k == "GIT_CONFIG_KEY_2" && v == "core.hooksPath"));
    }

    #[test]
    fn hardened_git_env_pairs_privileged_only_safe_directory() {
        let pairs = hardened_git_env_pairs(true);
        assert_eq!(pairs.len(), 3);
        assert!(pairs
            .iter()
            .any(|(k, v)| k == "GIT_CONFIG_KEY_0" && v == "safe.directory"));
        assert!(!pairs.iter().any(|(k, _)| k == "GIT_CONFIG_GLOBAL"));
    }

    #[test]
    fn push_agent_hardened_git_env_non_privileged_builds_cstrings() {
        let _env_guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("identity");
        std::fs::write(&path, "user.email=x@y.z\n").expect("write");
        std::env::set_var(
            "WORKSPACE_GUARD_AGENT_IDENTITY_FILE",
            path.to_string_lossy().as_ref(),
        );

        let mut envp: Vec<CString> = Vec::new();
        push_agent_hardened_git_env(&mut envp, false);
        std::env::remove_var("WORKSPACE_GUARD_AGENT_IDENTITY_FILE");

        let flat: Vec<String> = envp
            .iter()
            .map(|c| c.to_string_lossy().into_owned())
            .collect();
        assert!(flat.iter().any(|e| e == "GIT_CONFIG_GLOBAL=/dev/null"));
        assert!(flat.iter().any(|e| e.starts_with("GIT_CONFIG_COUNT=")));
        assert!(flat.iter().any(|e| e == "GIT_CONFIG_KEY_2=user.email"));
        assert!(!flat.iter().any(|e| e.contains("core.hooksPath")));
    }

    #[test]
    fn load_identity_from_home_gitconfig_requires_root_owned_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let gitconfig = dir.path().join(".gitconfig");
        std::fs::write(
            &gitconfig,
            "[user]\nname = Local\nemail = local@test.local\n",
        )
        .expect("write");
        let id = load_identity_from_home_gitconfig(dir.path());
        assert_eq!(id, AgentGitIdentity::default());
    }
}

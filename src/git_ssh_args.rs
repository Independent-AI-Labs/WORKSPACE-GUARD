//! SSH argv allowlist for the Git transport wrapper (REQ-GGUARD-160..163).
//! Separated from the wrapper so each file stays inside the length gate.

include!(concat!(env!("OUT_DIR"), "/git_ssh_config.rs"));

pub fn is_safe_repo_path(inner: &str) -> bool {
    !inner.is_empty()
        && inner.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || c == '.'
                || c == '_'
                || c == '/'
                || c == '-'
                || c == '~'
                || c == '+'
        })
}

pub fn valid_git_command(cmd: &str) -> bool {
    for prefix in ["git-upload-pack '", "git-receive-pack '"] {
        if let Some(rest) = cmd.strip_prefix(prefix) {
            if let Some(inner) = rest.strip_suffix('\'') {
                return is_safe_repo_path(inner);
            }
        }
    }
    false
}

pub fn valid_host_token(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
}

pub fn validate_ssh_args(args: &[std::ffi::OsString]) -> Result<(), String> {
    let mut positionals: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let s = args[i].to_string_lossy().to_string();
        match s.as_str() {
            "-p" => {
                let port = args
                    .get(i + 1)
                    .map(|p| p.to_string_lossy().to_string())
                    .ok_or("missing port after -p")?;
                if port.is_empty() || port.len() > 5 || !port.chars().all(|c| c.is_ascii_digit()) {
                    return Err(format!("bad -p port: {port}"));
                }
                i += 2;
            }
            "-o" => {
                let opt = args
                    .get(i + 1)
                    .map(|o| o.to_string_lossy().to_string())
                    .ok_or("missing value after -o")?;
                if opt != "SendEnv=GIT_PROTOCOL" {
                    return Err(format!("-o option not allowed: {opt}"));
                }
                i += 2;
            }
            "-4" | "-6" => i += 1,
            _ if s.starts_with('-') => return Err(format!("ssh option not allowed: {s}")),
            _ => {
                positionals.push(s);
                i += 1;
            }
        }
    }
    if positionals.len() != 2 {
        return Err(format!(
            "expected user@host and command, got {} positional(s)",
            positionals.len()
        ));
    }
    let dest = &positionals[0];
    let (user, host) = dest
        .split_once('@')
        .ok_or_else(|| format!("destination not user@host: {dest}"))?;
    if !valid_host_token(user) || !valid_host_token(host) {
        return Err(format!("bad destination charset: {dest}"));
    }
    if !GIT_SSH_ALLOWED_USERS.contains(&user) {
        return Err(format!("ssh user not allowed: {user}"));
    }
    if !GIT_SSH_ALLOWED_HOSTS.contains(&host) {
        return Err(format!("ssh host not allowed: {host}"));
    }
    let cmd = &positionals[1];
    if !valid_git_command(cmd) {
        return Err(format!("remote command not allowed: {cmd}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn validate_accepts_git_upload_pack() {
        let args = os(&[
            "git@github.com",
            "git-upload-pack '/Independent-AI-Labs/WORKSPACE-GUARD.git'",
        ]);
        assert!(validate_ssh_args(&args).is_ok());
    }

    #[test]
    fn validate_accepts_git_protocol_and_port() {
        let args = os(&[
            "-p",
            "22",
            "-o",
            "SendEnv=GIT_PROTOCOL",
            "-4",
            "git@github.com",
            "git-receive-pack '/org/repo.git'",
        ]);
        assert!(validate_ssh_args(&args).is_ok());
    }

    #[test]
    fn validate_rejects_unknown_host() {
        let args = os(&["git@evil.example.com", "git-upload-pack '/org/repo.git'"]);
        let err = validate_ssh_args(&args).unwrap_err();
        assert!(err.contains("host not allowed"), "unexpected: {err}");
    }

    #[test]
    fn validate_rejects_unknown_user() {
        let args = os(&["root@github.com", "git-upload-pack '/org/repo.git'"]);
        let err = validate_ssh_args(&args).unwrap_err();
        assert!(err.contains("user not allowed"), "unexpected: {err}");
    }

    #[test]
    fn validate_rejects_interactive_session() {
        let args = os(&["git@github.com"]);
        assert!(validate_ssh_args(&args).is_err());
    }

    #[test]
    fn validate_rejects_port_forward() {
        let args = os(&[
            "-L",
            "8080:localhost:80",
            "git@github.com",
            "git-upload-pack '/org/repo.git'",
        ]);
        assert!(validate_ssh_args(&args).is_err());
    }

    #[test]
    fn validate_rejects_option_injection() {
        let args = os(&[
            "-o",
            "ProxyCommand=/tmp/x",
            "git@github.com",
            "git-upload-pack '/org/repo.git'",
        ]);
        assert!(validate_ssh_args(&args).is_err());
    }

    #[test]
    fn validate_rejects_shell_injection_in_command() {
        let args = os(&[
            "git@github.com",
            "git-upload-pack '/org/repo.git'; rm -rf /; '",
        ]);
        assert!(validate_ssh_args(&args).is_err());
        let args2 = os(&["git@github.com", "git-upload-pack '/org/repo.git' extra"]);
        assert!(validate_ssh_args(&args2).is_err());
    }

    #[test]
    fn validate_rejects_bad_port() {
        let args = os(&[
            "-p",
            "22;id",
            "git@github.com",
            "git-upload-pack '/org/repo.git'",
        ]);
        assert!(validate_ssh_args(&args).is_err());
    }
}

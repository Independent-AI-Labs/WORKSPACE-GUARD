use super::*;

fn os(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

#[test]
fn origin_user_env_name_is_pinned() {
    // git-guard/src/agent_identity.rs carries the same literal; both tests pin it.
    assert_eq!(ORIGIN_USER_ENV, "WORKSPACE_GUARD_ORIGIN_USER");
}

#[test]
fn valid_username_accepts_agent() {
    assert!(valid_username("agent"));
    assert!(valid_username("builder-1"));
}

#[test]
fn valid_username_rejects_empty_and_slash() {
    assert!(!valid_username(""));
    assert!(!valid_username("../root"));
    assert!(!valid_username("a/b"));
}

#[test]
fn provisioned_key_path_rejects_bad_username() {
    assert!(provisioned_key_path("").is_none());
    assert!(provisioned_key_path("bad/name").is_none());
}

#[test]
fn runtime_base_prefers_xdg_runtime_dir() {
    // Explicit-parameter form: no process-env mutation (Rule 8).
    assert_eq!(
        runtime_base_from(Some(OsString::from("/run/user/1000")), Uid::from_raw(1000)),
        PathBuf::from("/run/user/1000")
    );
    assert_eq!(
        runtime_base_from(None, Uid::from_raw(1000)),
        PathBuf::from("/run/user/1000")
    );
    assert_eq!(
        runtime_base_from(None, Uid::from_raw(0)),
        PathBuf::from("/run/user/0")
    );
}

#[test]
fn origin_user_flag_is_rejected_for_a_non_wsgit_caller() {
    if is_wsgit() {
        return;
    }
    let mut args = os(&[
        "--origin-user",
        "agent",
        "git@github.com",
        "git-upload-pack '/org/repo.git'",
    ]);
    let err = take_origin_user(&mut args).unwrap_err();
    assert!(err.contains("only valid"), "unexpected: {err}");
    assert_eq!(args.len(), 4, "argv must stay untouched on rejection");
}

#[test]
fn origin_user_flag_requires_a_value_and_a_valid_name() {
    if !is_wsgit() {
        return;
    }
    let mut missing = os(&["--origin-user"]);
    assert!(take_origin_user(&mut missing).is_err());
    let mut bad = os(&["--origin-user", "../root"]);
    assert!(take_origin_user(&mut bad).is_err());
    let mut good = os(&["--origin-user", "agent", "git@github.com"]);
    assert_eq!(take_origin_user(&mut good).unwrap(), Some("agent".into()));
    assert_eq!(good.len(), 1);
}

#[test]
fn absent_origin_flag_is_none() {
    let mut args = os(&["git@github.com", "git-upload-pack '/org/repo.git'"]);
    assert_eq!(take_origin_user(&mut args).unwrap(), None);
    assert_eq!(args.len(), 2);
}

#[test]
fn git_identity_requires_uid_and_session_marker() {
    // S18: uid alone is never sufficient. The marker is guard-injected after
    // the caller's copy is dropped, so a caller cannot forge it. Assert the
    // conjunction against the same two inputs the production path reads.
    let uid_matches = match wsgit_uid() {
        Some(uid) => getuid() == uid,
        None => false,
    };
    let marker = std::env::var_os(SESSION_ENV).is_some_and(|v| v == "1");
    assert_eq!(is_wsgit(), uid_matches && marker);
    if !marker {
        assert!(
            !is_wsgit(),
            "marker absent must never yield the Git identity"
        );
    }
}

#[test]
fn git_identity_uses_the_provisioned_socket_not_the_caller_env() {
    // The caller's SSH_AUTH_SOCK lives in a 0700 per-user runtime directory
    // that wsgit cannot traverse, so it is never a usable source. The
    // root-provisioned socket is the one explicit source (SPEC-GIT-WSGIT 6.1).
    assert_eq!(AGENT_ROOT, "/run/workspace-guard-agents");
    assert_eq!(
        provisioned_socket_path("agent").unwrap(),
        PathBuf::from("/run/workspace-guard-agents/agent/agent.sock")
    );
    assert!(provisioned_socket_path("../root").is_err());
    assert!(provisioned_socket_path("").is_err());
}

#[test]
fn argv_pins_identity_file_and_known_hosts() {
    let args = os(&["git@github.com", "git-upload-pack '/org/repo.git'"]);
    let argv = build_ssh_argv(
        Path::new("/run/workspace-guard-agents/agent/agent.sock"),
        Path::new("/usr/lib/workspace-guard/ssh-keys/agent/id_ed25519"),
        Path::new("/var/lib/workspace-guard-wsgit/known_hosts"),
        &args,
    );
    let joined: Vec<String> = argv
        .iter()
        .map(|c| c.to_string_lossy().into_owned())
        .collect();
    assert!(joined.iter().any(|a| a == "IdentitiesOnly=yes"));
    // IdentityFile names the key pair, not the .pub: ssh reads the adjacent
    // public half and takes the private operation from the agent. Naming the
    // .pub makes ssh parse it as a private key and fail in libcrypto.
    assert!(joined
        .iter()
        .any(|a| a == "IdentityFile=/usr/lib/workspace-guard/ssh-keys/agent/id_ed25519"));
    assert!(
        !joined.iter().any(|a| a.ends_with("id_ed25519.pub")),
        "the public half must not be offered as a private key"
    );
    assert!(joined
        .iter()
        .any(|a| a == "IdentityAgent=/run/workspace-guard-agents/agent/agent.sock"));
    assert!(joined
        .iter()
        .any(|a| a == "UserKnownHostsFile=/var/lib/workspace-guard-wsgit/known_hosts"));
    assert_eq!(
        joined.last().map(String::as_str),
        Some("git-upload-pack '/org/repo.git'")
    );
}

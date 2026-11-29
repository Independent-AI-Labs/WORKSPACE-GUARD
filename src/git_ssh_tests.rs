use super::*;

fn os(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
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
fn argv_pins_identity_file_and_known_hosts() {
    let args = os(&["git@github.com", "git-upload-pack '/org/repo.git'"]);
    let argv = build_ssh_argv(
        Path::new("/run/workspace-guard-wsgit/agent.sock"),
        Path::new("/usr/lib/workspace-guard/ssh-keys/agent/id_ed25519.pub"),
        Path::new("/run/workspace-guard-wsgit/known_hosts"),
        &args,
    );
    let joined: Vec<String> = argv
        .iter()
        .map(|c| c.to_string_lossy().into_owned())
        .collect();
    assert!(joined.iter().any(|a| a == "IdentitiesOnly=yes"));
    assert!(joined
        .iter()
        .any(|a| a == "IdentityFile=/usr/lib/workspace-guard/ssh-keys/agent/id_ed25519.pub"));
    assert!(joined
        .iter()
        .any(|a| a == "IdentityAgent=/run/workspace-guard-wsgit/agent.sock"));
    assert!(joined
        .iter()
        .any(|a| a == "UserKnownHostsFile=/run/workspace-guard-wsgit/known_hosts"));
    assert_eq!(
        joined.last().map(String::as_str),
        Some("git-upload-pack '/org/repo.git'")
    );
}

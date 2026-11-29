//! Remote-URL inspection for the H4 fail-closed check: a repo that has
//! no workspace markers but points at a provisioned host is a workspace
//! clone living outside the gated tree and must not commit or push.

use crate::GIT_SSH_ALLOWED_HOSTS;

#[cfg(not(test))]
const REMOTE_GIT_BIN: &str = crate::GIT_ORIGINAL_PATH;
#[cfg(test)]
const REMOTE_GIT_BIN: &str = "git";

/// Host part of a git remote URL: scp-like `user@host:path` or
/// `scheme://[user@]host[:port]/path`.
pub fn remote_url_host(url: &str) -> Option<String> {
    let rest = match url.split_once("://") {
        Some((_, after)) => after,
        None => url,
    };
    let rest = rest.rsplit('@').next()?;
    if rest.is_empty() || rest.starts_with('/') {
        return None;
    }
    let host: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .collect();
    if host.is_empty() || !host.contains('.') {
        return None;
    }
    Some(host)
}

fn remote_urls(toplevel: &str) -> Vec<String> {
    let mut cmd = std::process::Command::new(REMOTE_GIT_BIN);
    cmd.args([
        "-C",
        toplevel,
        "config",
        "--get-regexp",
        "^remote\\..*\\.url$",
    ]);
    crate::apply_safe_directory(&mut cmd);
    let out = match cmd.output() {
        Ok(o) if o.status.success() => o.stdout,
        _ => return Vec::new(),
    };
    String::from_utf8_lossy(&out)
        .lines()
        .filter_map(|l| l.split_whitespace().nth(1).map(str::to_string))
        .collect()
}

/// True when any remote of the repo points at a provisioned SSH host
/// (config/git_ssh_allowlist.yaml): a workspace clone living outside the
/// workspace, which must not commit/push without the contract (H4).
///
/// Production builds cache the verdict per toplevel for the process
/// lifetime: the guard is a short-lived per-invocation process and this
/// check fires twice on the commit/push path (gitdir lock scope and the
/// exec contract check), each spawning `git config --get-regexp`.
/// Test builds bypass the cache because tests mutate repo config.
#[cfg(not(test))]
pub fn repo_targets_provisioned_host(toplevel: &str) -> bool {
    use std::cell::RefCell;
    use std::collections::HashMap;
    thread_local! {
        static CACHE: RefCell<HashMap<String, bool>> = RefCell::new(HashMap::new());
    }
    CACHE.with(|c| {
        if let Some(v) = c.borrow().get(toplevel) {
            return *v;
        }
        let v = repo_targets_provisioned_host_uncached(toplevel);
        c.borrow_mut().insert(toplevel.to_string(), v);
        v
    })
}

#[cfg(test)]
pub fn repo_targets_provisioned_host(toplevel: &str) -> bool {
    repo_targets_provisioned_host_uncached(toplevel)
}

fn repo_targets_provisioned_host_uncached(toplevel: &str) -> bool {
    remote_urls(toplevel)
        .iter()
        .filter_map(|u| remote_url_host(u))
        .any(|h| GIT_SSH_ALLOWED_HOSTS.contains(&h.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_url_host_parses_scp_and_scheme_forms() {
        assert_eq!(
            remote_url_host("git@github.com:Independent-AI-Labs/WORKSPACE-GUARD.git"),
            Some("github.com".to_string())
        );
        assert_eq!(
            remote_url_host("ssh://git@github.com:22/org/repo.git"),
            Some("github.com".to_string())
        );
        assert_eq!(
            remote_url_host("https://github.com/org/repo.git"),
            Some("github.com".to_string())
        );
        assert_eq!(remote_url_host("/local/path/repo"), None);
        assert_eq!(remote_url_host("file:///srv/repo.git"), None);
    }

    #[test]
    fn repo_with_provisioned_remote_is_flagged() {
        let dir = tempfile::tempdir().unwrap();
        let top = dir.path().to_string_lossy().to_string();
        let run = |args: &[&str]| {
            crate::test_git_command("git")
                .arg("-C")
                .arg(&top)
                .args(args)
                .env("GIT_CONFIG_COUNT", "1")
                .env("GIT_CONFIG_KEY_0", "safe.directory")
                .env("GIT_CONFIG_VALUE_0", "*")
                // Hook contexts (pre-push) export repo env that overrides -C
                // and would redirect these calls at the enclosing repository.
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .env_remove("GIT_INDEX_FILE")
                .output()
                .unwrap()
        };
        let run_ok = |args: &[&str]| {
            let out = run(args);
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let write_remote =
            |url: &str| {
                std::fs::write(
            format!("{top}/.git/config"),
            format!("[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = {url}\n"),
        )
        .unwrap();
            };
        run_ok(&["init", "-q"]);
        assert!(!repo_targets_provisioned_host(&top));
        write_remote("https://example.com/x/y.git");
        assert!(!repo_targets_provisioned_host(&top));
        // Mutate the config via fs, not `git remote`: once the remote points
        // at a provisioned host the guard treats the repo as a workspace
        // clone and root-locks its .git, so capability-scrubbed contexts
        // (pre-push hooks) can no longer write it via git. The lock also
        // means the tempdir may survive cleanup in such contexts.
        write_remote("git@github.com:Independent-AI-Labs/WORKSPACE-GUARD.git");
        assert!(repo_targets_provisioned_host(&top));
        let _ = std::fs::remove_dir_all(dir.path());
        std::mem::forget(dir);
    }
}

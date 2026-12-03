//! Pathspec and worktree-verb classification for the block engine.
//!
//! These helpers decide whether a checkout operand names a path rather than a
//! branch, and which verb a `git worktree` invocation actually carries. They
//! are pure argv/filesystem shape checks, separate from the subcommand policy
//! in `block.rs`.

use std::ffi::OsString;

/// Heuristic for checkout case (2): single pathspec without `--`.
/// Branch names like `feature/foo` are allowed; `README.md` and `HEAD:path` are not.
pub(crate) fn looks_like_pathspec(s: &str) -> bool {
    if s == "." || s == "*" {
        return true;
    }
    if s.contains(':') {
        return true;
    }
    if s.starts_with('.') && s != ".." {
        return true;
    }
    let last = s.rsplit('/').next().unwrap_or(s);
    if let Some(dot) = last.find('.') {
        if dot > 0 && dot < last.len() - 1 {
            return true;
        }
    }
    false
}

/// True when `s` names a file that exists relative to `cwd` (where git
/// resolves pathspecs). `cwd == None` means the process working directory.
/// symlink_metadata so dangling symlinks still count.
pub(crate) fn path_exists_on_disk(s: &str, cwd: Option<&str>) -> bool {
    match cwd {
        Some(base) => std::path::Path::new(base)
            .join(s)
            .symlink_metadata()
            .is_ok(),
        None => std::fs::symlink_metadata(s).is_ok(),
    }
}

/// First positional after `worktree` (the verb), skipping global git
/// options. `git worktree` with no verb is `list`, which is read-only.
pub(crate) fn extract_worktree_verb(argv_os: &[OsString]) -> String {
    // The verb is the first non-flag token AFTER `worktree`. Scanning from the
    // front returns the operand of a leading global flag instead: for
    // `git -C <path> worktree add <target>` the first non-flag token is <path>,
    // which misclassified a allowed `add` as an unknown verb.
    let mut seen_worktree = false;
    for arg in argv_os.iter().skip(1) {
        let s = arg.to_string_lossy();
        if !seen_worktree {
            if s == "worktree" {
                seen_worktree = true;
            }
            continue;
        }
        if !s.starts_with('-') {
            return s.to_string();
        }
    }
    String::new()
}

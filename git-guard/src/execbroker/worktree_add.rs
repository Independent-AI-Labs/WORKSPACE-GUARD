//! Linked worktrees: the children `git worktree add` forks (REQ-GGUARD-241)
//! and the worktree root that belongs to a linked git dir (REQ-GGUARD-242).
//!
//! `worktree add` forks `update-ref` or `symbolic-ref` to set the new HEAD and
//! `reset --hard` to write the files. It names the new worktree only through
//! `GIT_DIR`, and runs the children from the caller's directory. Serving them
//! like any other request would aim `reset --hard` at the caller's checkout.
//! So the client reports `GIT_DIR` as an untrusted hint, and this module
//! accepts it only when it names a worktree of the parent's own repository
//! that is still empty. An empty worktree has nothing the reset can discard.

use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::lineage::Issuer;

/// Request key carrying Git's own `GIT_DIR`. Never injected into real Git.
pub(crate) const GIT_DIR_HINT: &str = "WORKSPACE_GUARD_GIT_DIR_HINT";

/// A new, still empty linked worktree.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct NewWorktree {
    pub git_dir: PathBuf,
    pub root: PathBuf,
}

fn is_full_oid(s: &[u8]) -> bool {
    matches!(s.len(), 40 | 64) && s.iter().all(u8::is_ascii_hexdigit)
}

/// The exact argv shapes `builtin/worktree.c` generates. Anything else denies.
pub(crate) fn child_shape(argv: &[OsString]) -> bool {
    let tail: Vec<&[u8]> = argv.iter().skip(1).map(|a| a.as_bytes()).collect();
    match tail.as_slice() {
        [b"update-ref", b"HEAD", oid] => is_full_oid(oid),
        [b"symbolic-ref", b"HEAD", name] | [b"symbolic-ref", b"HEAD", name, b"--quiet"] => name
            .strip_prefix(b"refs/heads/")
            .is_some_and(|branch| !branch.is_empty()),
        [b"reset", b"--hard", b"--no-recurse-submodules"]
        | [b"reset", b"--hard", b"--no-recurse-submodules", b"--quiet"] => true,
        _ => false,
    }
}

/// Engine gate: the guard attested this request as a child of its own
/// `worktree add`, aimed at a new worktree, and the argv is Git's own.
pub(crate) fn child_approved(argv: &[OsString], issuer: Issuer) -> bool {
    child_shape(argv) && issuer.creates_worktree()
}

/// Validate the hint for one request. `parent` is the git dir the outer
/// `worktree add` was validated for. Called after chdir to the request cwd,
/// because Git may spell the hint relative to it.
pub(crate) fn resolve_target(
    argv: &[OsString],
    env: &[(String, String)],
    parent: &Path,
) -> Option<NewWorktree> {
    if !child_shape(argv) {
        return None;
    }
    let hint = env.iter().find(|(k, _)| k == GIT_DIR_HINT)?;
    new_worktree(Path::new(&hint.1), parent)
}

fn new_worktree(gitfile: &Path, parent: &Path) -> Option<NewWorktree> {
    if gitfile.file_name()? != ".git" || !fs::symlink_metadata(gitfile).ok()?.is_file() {
        return None;
    }
    let gitfile = fs::canonicalize(gitfile).ok()?;
    let root = gitfile.parent()?.to_path_buf();
    let pointer = fs::read_to_string(&gitfile).ok()?;
    let git_dir = fs::canonicalize(pointer.strip_prefix("gitdir: ")?.trim_end()).ok()?;
    // Same repository, and both sides name each other.
    if git_dir.parent()? != common_dir(parent)?.join("worktrees") {
        return None;
    }
    if fs::canonicalize(linked_gitfile(&git_dir)?).ok()? != gitfile {
        return None;
    }
    // Git holds `locked` while it prepares the worktree and writes `index`
    // only in the reset. Nothing but the gitfile may exist yet.
    if !git_dir.join("locked").exists() || fs::symlink_metadata(git_dir.join("index")).is_ok() {
        return None;
    }
    for entry in fs::read_dir(&root).ok()? {
        if entry.ok()?.file_name() != ".git" {
            return None;
        }
    }
    Some(NewWorktree { git_dir, root })
}

/// The shared git dir: the target of `commondir` for a linked worktree, else
/// the git dir itself.
fn common_dir(git_dir: &Path) -> Option<PathBuf> {
    match fs::read_to_string(git_dir.join("commondir")) {
        Ok(text) => fs::canonicalize(git_dir.join(text.trim_end())).ok(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::canonicalize(git_dir).ok(),
        Err(_) => None,
    }
}

/// True for `<common>/worktrees/<name>`.
pub(crate) fn is_linked_git_dir(git_dir: &Path) -> bool {
    git_dir
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|n| n == "worktrees")
        && git_dir.join("commondir").is_file()
}

/// The hooks directory Git uses for `git_dir`. A linked worktree has none of
/// its own: Git runs the hooks of `<common>`. The location decides, never the
/// `commondir` record, so a changed record cannot select other hooks.
pub(crate) fn hooks_dir(git_dir: &Path) -> PathBuf {
    let common = if is_linked_git_dir(git_dir) {
        git_dir.parent().and_then(Path::parent)
    } else {
        None
    };
    common.unwrap_or(git_dir).join("hooks")
}

/// The gitfile path recorded in a linked git dir. The record is root-owned
/// policy, so an agent cannot redirect it.
fn linked_gitfile(git_dir: &Path) -> Option<PathBuf> {
    let text = fs::read_to_string(git_dir.join("gitdir")).ok()?;
    let path = PathBuf::from(text.trim_end());
    Some(if path.is_absolute() {
        path
    } else {
        git_dir.join(path)
    })
}

/// The worktree root whose policy files belong to `git_dir`. For a linked git
/// dir the parent directory is `.git/worktrees`, which holds no checkout.
pub(crate) fn worktree_root(git_dir: &Path) -> Option<PathBuf> {
    if is_linked_git_dir(git_dir) {
        return linked_gitfile(git_dir)?.parent().map(Path::to_path_buf);
    }
    git_dir.parent().map(Path::to_path_buf)
}

#[cfg(test)]
#[path = "worktree_add_tests.rs"]
mod tests;

//! Post-exec policy reconcile (REQ-GGUARD-176, REQ-GGUARD-178;
//! SPEC-GIT-GUARD section 8).
//!
//! Git operations and tampering are the same syscalls; only the actor
//! differs. When sealed/git exits after a mutating porcelain, every
//! worktree path it recreated (unlink+create on pull, merge, checkout,
//! switch, restore, rebase, cherry-pick, revert, apply, am, submodule
//! update, plus the root-only reset/clean paths) is owned by the
//! CALLING USER, not root: the ownership invariant the guard asserts
//! pre-exec (gitdir.rs) no longer holds. This module is the
//! post-flight that restores it in the SAME guard invocation, using
//! the guard's own cap_chown/cap_fowner (never loaned onward; the
//! ambient loan to sealed/git carries only CAP_DAC_OVERRIDE).
//!
//! Two enforcement classes:
//!
//!   STRICT (drift -> caller exits EX_IOERR 74):
//!     - `<repo>/config/` directory (root:root 0o755) and its direct
//!       `*.yaml` children (root:root 0o644): the repo policy set.
//!     - files matching the compiled LOCKED_GLOB_PATTERNS
//!       (e.g. `*_exceptions.yaml`, `exemption_files.yaml`) and
//!       LOCKED_INDIVIDUAL_FILE_PATHS (e.g. `.gitmodules`) anywhere in
//!       the worktree, with the same prune set as gitdir.rs.
//!
//!   WARN-ONLY (stderr, never alters the exit code; REQ-GGUARD-178):
//!     - `.git/hooks/*` missing root ownership or the immutable flag.
//!     - the tier registries (`ci/config/project_enforcement.yaml`,
//!       `workspace/config/project_enforcement.yaml` under the
//!       workspace root) missing root ownership or the immutable flag.
//!     Re-applying `+i` remains a root-run repair action
//!     (`install-hooks-recursive`), not a guard duty: the guard does
//!     not carry CAP_LINUX_IMMUTABLE.
//!
//! Symlinks are never followed (lstat first, matching gitdir.rs);
//! symlink entries in the strict set are skipped with a warning.
//!
//! The module is compiled only in capability mode (`#[cfg(feature =
//! "capability-mode")]`): root-only builds pass no resolved git dir to
//! the exec path, so reconcile stays inert there (the operator is
//! root; the invariant is theirs to keep, SPEC-GIT-GUARD section 8.7).

use std::fs;
use std::os::fd::AsFd;
use std::os::linux::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use nix::unistd::{chown, Gid, Uid};

/// Porcelains that mutate worktree files (REQ-GGUARD-175). Resolved
/// canonical names only: args.rs expands abbreviations before this is
/// consulted. `stash` is present because it is sudo-gated
/// (REQ-GGUARD-050) and unlinks/recreates worktree files, so root runs
/// must take the same ownership lock and reconcile as the other
/// mutating porcelains. `commit` is absent: it writes only under `.git/`
/// (reclaimed by gitdir::lock), never the worktree policy set.
pub const MUTATING_SUBCOMMANDS: &[&str] = &[
    "am",
    "apply",
    "cherry-pick",
    "checkout",
    "clean",
    "merge",
    "pull",
    "rebase",
    "reset",
    "restore",
    "revert",
    "stash",
    "submodule",
    "switch",
];

/// Mode for policy directories and regular policy files.
const DIR_MODE: u32 = 0o755;
const FILE_MODE: u32 = 0o644;

/// Linux inode flag: immutable (chattr +i). Stable ABI constant from
/// linux/fs.h; the libc crate does not expose the FL flag values.
const FS_IMMUTABLE_FL: i32 = 0x0000_0010;

/// Linux inode flag: append-only (chattr +a). Same ABI source as above.
const FS_APPEND_FL: i32 = 0x0000_0020;

/// Tier registries that never change via `git pull` and keep `chattr
/// +i` (REQ-GGUARD-178), relative to the workspace root.
const TIER_REGISTRIES: [&str; 2] = [
    "ci/config/project_enforcement.yaml",
    "workspace/config/project_enforcement.yaml",
];

pub fn is_mutating(subcommand: &str) -> bool {
    MUTATING_SUBCOMMANDS.contains(&subcommand)
}

/// Reconcile the policy manifest for the repo whose git dir is
/// `git_dir`. Returns the drift list: one entry per path whose
/// ownership/mode could not be re-asserted. An empty list means the
/// invariant holds. Warnings (hooks, registries, symlinks) go to
/// stderr and never appear in the drift list.
pub fn run(git_dir: &Path) -> Vec<String> {
    let mut drift = Vec::new();
    let toplevel = match git_dir.parent() {
        Some(p) => p.to_path_buf(),
        None => return drift,
    };
    if !in_scope(&toplevel) {
        return drift;
    }
    reconcile_config_policy(&toplevel, &mut drift);
    reconcile_locked_paths(&toplevel, &mut drift);
    // Same root rule as gitdir::lock_at: root is exempt from the ownership
    // split, so a git dir root just created (clone, init) is never locked.
    // Checking it anyway made every root clone fatal with exit 74 on a fresh
    // 0755 git dir, which blocked deploy-guard and the bootstrap candidate.
    // Config policy and locked paths above still apply to root.
    if nix::unistd::geteuid().as_raw() != 0 {
        if let Some((uid, gid)) = crate::wsgit::wsgit_ids() {
            drift.extend(crate::gitown::check(git_dir, uid, gid));
        }
    }
    warn_hooks_drift(git_dir);
    warn_registry_drift(&toplevel);
    drift
}

/// Same scope rule as gitdir::lock: repos inside the recorded workspace
/// root and clones of provisioned remotes. Anything else is left alone.
fn in_scope(toplevel: &Path) -> bool {
    let s = toplevel.to_string_lossy().to_string();
    crate::wsroot::is_workspace_path(&s) || crate::remote::repo_targets_provisioned_host(&s)
}

/// `<repo>/config/` and its direct `*.yaml` children (non-recursive;
/// SPEC-GIT-GUARD section 8.4).
fn reconcile_config_policy(toplevel: &Path, drift: &mut Vec<String>) {
    let dir = toplevel.join("config");
    let meta = match fs::symlink_metadata(&dir) {
        Ok(m) => m,
        Err(_) => return,
    };
    if meta.is_symlink() {
        warn(&format!("{}: symlink, skipped", dir.display()));
        return;
    }
    if !meta.is_dir() {
        return;
    }
    assert_owner_mode(&dir, &meta, DIR_MODE, drift);
    if let Ok(entries) = fs::read_dir(&dir) {
        for ent in entries.flatten() {
            let path = ent.path();
            let name = match path.file_name().and_then(|n| n.to_str()) {
                Some(n) => n.to_owned(),
                None => continue,
            };
            if !name.ends_with(".yaml") {
                continue;
            }
            match fs::symlink_metadata(&path) {
                Ok(m) if m.is_symlink() => {
                    warn(&format!("{}: symlink, skipped", path.display()));
                }
                Ok(m) if m.is_file() => {
                    assert_owner_mode(&path, &m, FILE_MODE, drift);
                }
                _ => {}
            }
        }
    }
}

/// Files matching the compiled LOCKED_GLOB_PATTERNS plus
/// LOCKED_INDIVIDUAL_FILE_PATHS, in one recursive worktree walk with
/// the same prune set as gitdir.rs (`.git` always pruned).
fn reconcile_locked_paths(toplevel: &Path, drift: &mut Vec<String>) {
    for &(file_path, mode) in crate::LOCKED_INDIVIDUAL_FILE_PATHS {
        let path = toplevel.join(file_path);
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_symlink() => {
                warn(&format!("{}: symlink, skipped", path.display()));
            }
            Ok(m) if m.is_file() => assert_owner_mode(&path, &m, mode, drift),
            _ => {}
        }
    }
    walk_globs(toplevel, drift);
}

fn walk_globs(dir: &Path, drift: &mut Vec<String>) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for ent in entries.flatten() {
        let path = ent.path();
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n.to_owned(),
            None => continue,
        };
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if name != ".git" && !crate::LOCK_PRUNE_DIR_NAMES.contains(&name.as_str()) {
                walk_globs(&path, drift);
            }
        } else if meta.is_file() {
            for &(pattern, mode) in crate::LOCKED_GLOB_PATTERNS {
                if glob_match(pattern, &name) {
                    assert_owner_mode(&path, &meta, mode, drift);
                    break;
                }
            }
        }
    }
}

/// Filename-only glob matcher (`*` wildcard), identical semantics to
/// gitdir.rs. Duplicated because gitdir.rs is compiled only in
/// capability mode while this module builds in both modes.
fn glob_match(pattern: &str, name: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if !pattern.contains('*') {
        return pattern == name;
    }
    let segments: Vec<&str> = pattern.split('*').collect();
    let mut pos = 0usize;
    for (i, seg) in segments.iter().enumerate() {
        if seg.is_empty() {
            continue;
        }
        match name[pos..].find(seg) {
            Some(idx) => pos += idx + seg.len(),
            None => return false,
        }
        if i == 0 && !name.starts_with(seg) {
            return false;
        }
    }
    let last = segments.last().unwrap_or(&"");
    if !pattern.ends_with('*') && !last.is_empty() && !name.ends_with(last) {
        return false;
    }
    true
}

/// Re-assert root:root and `mode` on one path. Failures are appended
/// to the drift list, never dropped without a diagnostic
/// (REQ-GGUARD-176: a missed reconcile halts the pipeline via the
/// caller's EX_IOERR).
fn assert_owner_mode(path: &Path, meta: &fs::Metadata, mode: u32, drift: &mut Vec<String>) {
    if meta.st_uid() != 0 || meta.st_gid() != 0 {
        if let Err(e) = chown(path, Some(Uid::from_raw(0)), Some(Gid::from_raw(0))) {
            drift.push(format!("{}: chown root:root failed: {}", path.display(), e));
            return;
        }
    }
    if (meta.st_mode() & 0o777) != mode || meta.st_uid() != 0 {
        if let Err(e) = fs::set_permissions(path, fs::Permissions::from_mode(mode)) {
            drift.push(format!(
                "{}: chmod 0{:o} failed: {}",
                path.display(),
                mode,
                e
            ));
        }
    }
}

/// Warn when any `.git/hooks/` entry is not root-owned or lacks the
/// immutable flag (REQ-GGUARD-178). Non-blocking by design.
fn warn_hooks_drift(git_dir: &Path) {
    let hooks = git_dir.join("hooks");
    warn_if_unlocked(&hooks);
    if let Ok(entries) = fs::read_dir(&hooks) {
        for ent in entries.flatten() {
            warn_if_unlocked(&ent.path());
        }
    }
}

/// Warn when a tier registry (workspace level) or the host
/// exempt-project registry is not root-owned or lacks the immutable
/// flag (REQ-GGUARD-178). Absent registries are skipped: not every
/// checkout carries both trees.
fn warn_registry_drift(toplevel: &Path) {
    let s = toplevel.to_string_lossy();
    if let crate::wsroot::WorkspaceRoot::Full(ws) = crate::wsroot::classify_workspace_root(&s) {
        for rel in TIER_REGISTRIES {
            let path = PathBuf::from(&ws).join(rel);
            if path.exists() {
                warn_if_unlocked(&path);
            }
        }
    }
    // REQ-GGUARD-179: the exempt-project registry is host-global, not
    // workspace-relative.
    let exempt = Path::new(crate::exempt::EXEMPT_REGISTRY);
    if exempt.exists() {
        warn_if_unlocked(exempt);
    }
}

fn warn_if_unlocked(path: &Path) {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return,
    };
    if meta.is_symlink() {
        warn(&format!(
            "{}: symlink where a locked path was expected",
            path.display()
        ));
        return;
    }
    if meta.st_uid() != 0 || meta.st_gid() != 0 {
        warn(&format!(
            "{}: not root-owned; repair: sudo make install-hooks-recursive",
            path.display()
        ));
    }
    if immutable_flag(path) == Some(false) {
        warn(&format!(
            "{}: immutable flag missing; repair: sudo make install-hooks-recursive",
            path.display()
        ));
    }
}

/// Read the inode immutable flag via FS_IOC_GETFLAGS. Returns None
/// when the flag state cannot be determined (unreadable path,
/// unsupported filesystem): callers treat None as "unknown", never as
/// "immutable".
pub(crate) fn immutable_flag(path: &Path) -> Option<bool> {
    Some(inode_flags(path)? & FS_IMMUTABLE_FL as u32 != 0)
}

/// True when the inode carries immutable or append-only flags: the two
/// states in which `setfacl` fails with EPERM and only the sudo-gated
/// editor may write. None means the flag state could not be determined.
pub(crate) fn write_locked(path: &Path) -> Option<bool> {
    Some(inode_flags(path)? & (FS_IMMUTABLE_FL | FS_APPEND_FL) as u32 != 0)
}

/// The one reviewed ioctl wrapper (REQ-GGUARD-121); any error means
/// "unknown", never a locked inode.
fn inode_flags(path: &Path) -> Option<u32> {
    let fd = fs::File::open(path).ok()?;
    crate::linux_ffi::immutable_flags(fd.as_fd()).ok()
}

fn warn(msg: &str) {
    eprintln!("guard reconcile WARNING: {}", msg);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutating_subcommands_are_classified() {
        for sub in [
            "am",
            "apply",
            "cherry-pick",
            "checkout",
            "clean",
            "merge",
            "pull",
            "rebase",
            "reset",
            "restore",
            "revert",
            "stash",
            "submodule",
            "switch",
        ] {
            assert!(is_mutating(sub), "{sub} must be classified mutating");
        }
    }

    #[test]
    fn non_mutating_subcommands_are_classified() {
        for sub in [
            "commit", "status", "log", "diff", "fetch", "push", "show", "branch", "tag",
        ] {
            assert!(!is_mutating(sub), "{sub} must not be classified mutating");
        }
    }

    #[test]
    fn immutable_flag_unknown_for_missing_path() {
        assert_eq!(
            immutable_flag(Path::new("/nonexistent-guard-test-path")),
            None
        );
    }

    #[test]
    fn immutable_flag_reads_real_file() {
        let dir = std::env::temp_dir().join(format!("guard-reconcile-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("plain.txt");
        fs::write(&f, b"x").unwrap();
        // A freshly created temp file is never immutable; the ioctl must
        // succeed and report Some(false) on any filesystem that supports
        // inode flags, and None where unsupported. Both are acceptable,
        // but Some(true) is impossible here.
        assert_ne!(immutable_flag(&f), Some(true));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_locked_unknown_for_missing_path() {
        assert_eq!(
            write_locked(Path::new("/nonexistent-guard-test-path")),
            None
        );
    }

    #[test]
    fn write_locked_reads_real_file_and_directory() {
        let dir =
            std::env::temp_dir().join(format!("guard-reconcile-wlock-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("plain.txt");
        fs::write(&f, b"x").unwrap();
        // Neither a fresh file nor its parent directory carries +i or +a,
        // so the reader must not report a lock. None is acceptable where
        // the filesystem exposes no inode flags.
        assert_ne!(write_locked(&f), Some(true));
        assert_ne!(write_locked(&dir), Some(true));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_out_of_scope_repo_yields_no_drift() {
        let dir =
            std::env::temp_dir().join(format!("guard-reconcile-scope-{}", std::process::id()));
        let git_dir = dir.join(".git");
        fs::create_dir_all(&git_dir).unwrap();
        fs::create_dir_all(dir.join("config")).unwrap();
        fs::write(dir.join("config/policy.yaml"), b"k: v\n").unwrap();
        // /tmp is outside the workspace and not a provisioned remote:
        // reconcile must not touch it and must report no drift.
        let drift = run(&git_dir);
        assert!(drift.is_empty(), "unexpected drift: {:?}", drift);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn root_created_git_dir_is_not_ownership_drift() {
        use std::os::unix::fs::PermissionsExt;
        // lock_at exempts root from the ownership split, so a git dir root
        // creates (clone, init) is never locked. run() must use the same rule
        // or every root clone dies with exit 74 on a fresh 0755 git dir.
        let base = match crate::wsroot::classify_workspace_root(env!("CARGO_MANIFEST_DIR")) {
            crate::wsroot::WorkspaceRoot::Full(r) => std::path::PathBuf::from(r),
            crate::wsroot::WorkspaceRoot::None => std::env::temp_dir(),
        };
        let dir = base.join(format!("guard-reconcile-root-{}", std::process::id()));
        let git_dir = dir.join(".git");
        fs::create_dir_all(&git_dir).unwrap();
        fs::set_permissions(&git_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let drift = run(&git_dir);
        let ownership: Vec<&String> = drift
            .iter()
            .filter(|d| d.contains("git dir mode is") || d.contains("git-dir ACL absent"))
            .collect();
        if nix::unistd::geteuid().as_raw() == 0 {
            assert!(ownership.is_empty(), "root is exempt: {:?}", drift);
        } else if crate::wsroot::is_workspace_path(&dir.to_string_lossy()) {
            assert!(!ownership.is_empty(), "non-root drift must be reported");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn glob_match_semantics() {
        assert!(glob_match("*_exceptions.yaml", "quality_exceptions.yaml"));
        assert!(glob_match("*_exceptions.yaml", "_exceptions.yaml"));
        assert!(!glob_match("*_exceptions.yaml", "exceptions.yaml"));
        assert!(!glob_match("*_exceptions.yaml", "quality_exceptions.yml"));
        assert!(glob_match("exemption_files.yaml", "exemption_files.yaml"));
        assert!(!glob_match("exemption_files.yaml", "other.yaml"));
        assert!(glob_match("*", "anything"));
    }

    #[test]
    fn missing_git_dir_parent_yields_no_drift() {
        let drift = run(Path::new("/"));
        assert!(drift.is_empty());
    }
}

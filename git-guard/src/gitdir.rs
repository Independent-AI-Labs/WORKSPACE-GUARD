//! Capability-mode ownership lock for all paths declared in
//! `config/shared_locked_paths.yaml`.
//!
//! Before delegating to the real git binary, the guard claims ownership
//! of every path declared in the config: the `.git/` tree MINUS its
//! object stores (see GITDIR_PRUNE_DIR_NAMES), configured recursive
//! directory-tree glob patterns, individual files
//! (e.g. `.gitmodules`), and files matching filename glob patterns
//! (e.g. `*_exceptions.yaml`).  Every matched path is `chown`'d to
//! `root:root` at the mode specified in the config.  Files that
//! already are `root:root` with the correct mode are skipped
//! (idempotent, metadata stat only).
//!
//! The object stores (`.git/objects`, `.git/lfs`) are pruned from the
//! recursive walk: they hold content-addressed data, not policy input,
//! and they account for ~99% of the files under `.git/`.  The pruned
//! directories themselves are still locked `root:root` 0o755, so the
//! agent cannot add, remove, or rename entries directly; object
//! content written by git stays hash-verified on read.  All
//! policy-bearing paths (`HEAD`, `config`, `index`, `refs/`, `logs/`,
//! `hooks/`, `info/`, `packed-refs`, `modules/`, `worktrees/`, and the
//! transient state files at the git-dir root) remain fully locked.
//!
//! For `.git/` specifically:
//!   - Directories → 0o755 (world-traversable, root-writable)
//!   - Regular files → 0o644 (world-readable, root-writable)
//!   - Hook files under `.git/hooks/` → 0o755 (executable so git
//!     invokes them; non-executable hooks are skipped by git)
//!   - The hook directory itself prevents `core.hooksPath` / `core.fsmonitor`
//!     RCE and `.git/hooks/` trojaning (CVE-2025-48384).
//!   - `.git/config` is root-owned read-only, preventing `include.path`
//!     and other injection vectors.
//!
//! Locking `*_exceptions.yaml` prevents tampering with quality-gate
//! exemptions (`quality_exceptions.yaml`), banned-word overrides
//! (`banned_words_exceptions.yaml`), sensitive-file exceptions
//! (`sensitive_files_exceptions.yaml`), or any other exception policy
//! files that could be used to bypass CI enforcement.
//!
//! Once locked, the user cannot directly write to any locked path.
//! They can still operate the repository normally because the guard
//! grants `CAP_DAC_OVERRIDE` to `sealed/git` via the Ambient
//! capability set for the duration of the authorized subcommand only.
//!
//! The lock runs TWICE per invocation:
//!   1. Before the policy engine (`main.rs`): closes the window
//!      where a planted `.git/config` payload could fire during
//!      policy-check sub-calls, and locks exception files before any
//!      git operation can read them.
//!   2. After `sealed/git` exits (`exec.rs`): reclaims files
//!      that sealed/git created or modified back to `root:root`,
//!      closing the backdoor window between git operations.
//!
//! Both passes share a single `rev-parse` git-dir resolution performed
//! once in `main.rs`, and all worktree glob patterns are evaluated in
//! ONE recursive walk (previously one walk per pattern).
//!
//! The guard's own `rev-parse` resolution uses a hardened environment
//! (`GIT_CONFIG_NOSYSTEM`, `GIT_CONFIG_GLOBAL=/dev/null`,
//! `GIT_CONFIG_SYSTEM=/dev/null`, plus `core.fsmonitor=` via
//! `GIT_CONFIG_*` overrides) so the resolution call itself cannot be
//! weaponised by a fsmonitor payload planted in `.git/config`. Agent
//! commit/push exec does not null `core.hooksPath`; locked `.git/hooks/`
//! runs normally (see SPEC-GIT-IDENTITY §5.1).
//!
//! This module is compiled only in capability mode (`#[cfg(feature =
//! "capability-mode")]`).  In root-only mode the user IS root, so the
//! ownership lock would just impede them and they can chown it back
//! trivially (see docs/ROOT-ONLY-MODE.md).
//!
//! All locked paths are defined in `config/shared_locked_paths.yaml` --
//! NOT hardcoded in Rust.  Edit the YAML and rebuild; no code changes
//! needed to add or remove a locked path.

use std::ffi::OsString;
use std::fs;
use std::os::linux::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::GIT_ORIGINAL_PATH;

#[path = "gitdir_chown.rs"]
mod chown;

/// Mode for regular files: world-readable, root-writable only.
const FILE_MODE: u32 = 0o644;
/// Mode for hook files: executable so git actually invokes them
/// (non-executable hooks are skipped by git, resulting in no enforcement).
const HOOK_FILE_MODE: u32 = 0o755;
/// Mode for directories: traversable by all, root can create entries.
const DIR_MODE: u32 = 0o755;

/// Directory names under `.git/` that hold content-addressed object
/// data. The recursive git-dir walk locks these directories themselves
/// (root:root 0o755, so the agent cannot add/remove/rename entries)
/// but does NOT descend into them: they contain ~99% of the files
/// under `.git/` and none of them are policy input.
const GITDIR_PRUNE_DIR_NAMES: [&str; 2] = ["objects", "lfs"];

/// Lock all paths declared in `config/shared_locked_paths.yaml` for the
/// repo whose git dir is `git_dir` (already resolved by the caller, so
/// both the pre-exec and post-exec passes share one `rev-parse`
/// resolution).
///
/// The grant is scope-limited (REQ-GGUARD-213, S4): the guard holds
/// `CAP_FOWNER`, so granting access to a caller-chosen path outside the
/// guarded workspace would make it a confused deputy. An out-of-scope repo is
/// refused, never granted. A pre-exec grant failure is fatal (REQ-GGUARD-198,
/// S13): real Git must not run against a half-migrated tree.
pub fn lock(git_dir: &Path) -> Result<(), crate::GuardError> {
    lock_at(git_dir, None)
}

/// `caller_worktree` is the worktree the invocation actually ran in. It differs
/// from `git_dir.parent()` when `.git` is a gitfile pointing elsewhere.
pub fn lock_at(git_dir: &Path, caller_worktree: Option<&Path>) -> Result<(), crate::GuardError> {
    // Skip only for a real root operator (root can chown anything back, so
    // the lock would just impede them). is_sudo()/AT_SECURE is the wrong
    // gate here: file-capability host-exec sets AT_SECURE for every agent
    // git invocation, which disabled the lock in exactly the deployment it
    // protects (observed: .git/index left agent-owned and agent-writable).
    if nix::unistd::geteuid().as_raw() == 0 {
        return Ok(());
    }
    let toplevel = match git_dir.parent() {
        Some(p) => p.to_path_buf(),
        None => return Ok(()),
    };

    // Scope: the guard grants the Git identity access only where it owns a
    // root-owned policy tree to protect. An out-of-scope repo is left alone
    // and real Git runs there as the calling uid with no capability, so no
    // grant is ever written to a caller-chosen path (REQ-GGUARD-213, S4).
    if !lock_in_scope(&toplevel) {
        return Ok(());
    }
    // REQ-GGUARD-242: a linked git dir sits in `.git/worktrees`, which holds no
    // checkout. Lock the policy files of the worktree it belongs to.
    let toplevel = crate::worktree_add::worktree_root(git_dir).ok_or_else(|| {
        crate::GuardError::GuardUnavailable(format!(
            "cannot read the worktree path recorded in {}",
            git_dir.display()
        ))
    })?;

    // A sealed git dir (chattr +i) is the operator's explicit no-write state,
    // e.g. the /opt/workspace-ci deployment mirror. Immutability is a stronger
    // guarantee than the ownership split, and chown against it fails EPERM,
    // which aborted even a read-only `ls-files` with exit 3. The sealed-repo
    // gate (sealed_repo.rs) governs writes there; the split must not try to
    // mutate a tree the operator has sealed.
    #[cfg(feature = "capability-mode")]
    if crate::reconcile::immutable_flag(git_dir) == Some(true) {
        return Ok(());
    }

    // The ownership split is what lets the dedicated Git identity run real
    // Git at all. Without a provisioned wsgit identity the tree stays
    // root-owned and the exec path refuses to run real Git.
    let wsgit = crate::wsgit::wsgit_ids();

    // A failed claim leaves a policy path agent-owned. Reporting success
    // there is the defect REQ-GGUARD-198 forbids, so every lock failure is
    // collected and aborts the invocation.
    let mut drift = Vec::new();

    // 1. Recursive tree paths. The git dir uses the ownership split
    // (REQ-GGUARD-188/189/190): root owns policy paths, wsgit owns mutable
    // state.
    for entry in crate::LOCKED_RECURSIVE_TREE_PATHS {
        if *entry == ".git" {
            if wsgit.is_none() {
                lock_tree(git_dir, git_dir, &mut drift);
            }
        } else {
            let path = toplevel.join(entry);
            if path.exists() {
                lock_tree(&path, &path, &mut drift);
            }
        }
    }

    // 2. Individual files (e.g. .gitmodules)
    for &(file_path, mode) in crate::LOCKED_INDIVIDUAL_FILE_PATHS {
        let path = toplevel.join(file_path);
        if path.exists() && !path.is_symlink() {
            match fs::symlink_metadata(&path) {
                Ok(meta) => {
                    if let Err(e) = chown::claim(&path, &meta, mode) {
                        drift.push(format!("{}: lock failed: {e}", path.display()));
                    }
                }
                Err(e) => drift.push(format!("{}: lock stat failed: {e}", path.display())),
            }
        }
    }

    // 3. Policy directories. The directory is the control against unlink and
    // recreate, so it is claimed here on the pre-exec path: a fresh clone is
    // protected without waiting for a mutating porcelain (REQ-GGUARD-238).
    chown::lock_policy_dirs(&toplevel, &mut drift);

    // 4+5. Configured tree glob patterns and filename glob patterns
    // (e.g. *_exceptions.yaml) in ONE recursive worktree walk. The lock
    // is unconditional: edits to locked policy files go through the
    // root-gated workspace-yaml-edit binary (SPEC-YAML-EDIT); there is
    // no unseal skip list.
    lock_worktree_globs(&toplevel, &mut drift);

    // 6. Ownership split and worktree ACLs, AFTER every ownership claim above.
    // The ACL walk classifies a policy directory by its declared name and its
    // owner, so running it first made a fresh clone classify `config/` while
    // Git still owned it: the children were stripped of the agent grant and a
    // second invocation was needed to repair them. Claiming ownership first
    // makes the clone leave the tree correct in one pass (REQ-GGUARD-238).
    if let Some((uid, _)) = wsgit {
        // The agent principal is the calling identity, never the worktree
        // root's owner. A clone runs real Git as wsgit, so the root it creates
        // is wsgit-owned; deriving the principal from it named wsgit twice and
        // dropped the agent grant entirely.
        let agent = nix::unistd::geteuid();
        // `rev-parse --absolute-git-dir` always resolves a `.git` gitfile to
        // its target directory, so the gitfile itself would never be owned.
        // Pass the gitfile when the worktree has one: it is a root-owned
        // policy file (REQ-GGUARD-211, S3), and apply() follows its pointer
        // to the real git dir afterwards.
        let gitfile = caller_worktree.unwrap_or(&toplevel).join(".git");
        let own_target = if fs::symlink_metadata(&gitfile)
            .map(|m| m.is_file())
            .unwrap_or(false)
        {
            gitfile.as_path()
        } else {
            git_dir
        };
        let own_drift = crate::gitown::apply(own_target, uid, agent);
        if !own_drift.is_empty() {
            for d in &own_drift {
                eprintln!("guard: git-dir ownership drift: {d}");
            }
            return Err(crate::GuardError::GuardUnavailable(format!(
                "the Git ownership split could not be applied to {}; \
                 real Git was not run. Run sudo make deploy-guard.",
                git_dir.display()
            )));
        }
    }

    if drift.is_empty() {
        return Ok(());
    }
    for d in &drift {
        eprintln!("guard: policy lock drift: {d}");
    }
    Err(crate::GuardError::GuardUnavailable(format!(
        "the policy ownership lock could not be applied to {}; \
         real Git was not run. Run sudo make deploy-guard.",
        toplevel.display()
    )))
}

/// True when the ownership lock applies to the repo at `toplevel`: repos
/// inside the recorded workspace root, and clones of provisioned remotes
/// outside the workspace (H4). Any other repo (scratch clones, test
/// sandboxes under /tmp, upstream checkouts) is out of scope: it has no
/// root-owned policy tree to protect, so real Git runs there as the calling
/// uid with no capability and no grant (REQ-GGUARD-213, S4).
pub(crate) fn lock_in_scope(toplevel: &Path) -> bool {
    let s = toplevel.to_string_lossy().to_string();
    crate::wsroot::is_workspace_path(&s) || crate::remote::repo_targets_provisioned_host(&s)
}

/// Directory names the unified worktree glob walk never descends into.
/// `.git` is always pruned (locked separately via lock_tree); the rest
/// come from `config/shared_locked_paths.yaml` prune_dir_names.
fn is_pruned_dir(name: &str) -> bool {
    name == ".git" || crate::LOCK_PRUNE_DIR_NAMES.contains(&name)
}

fn is_nested_repo(path: &Path) -> bool {
    path.join(".git").exists()
}

/// Single recursive worktree walk that evaluates BOTH glob pattern
/// classes in one pass:
///   - directory names matching LOCKED_RECURSIVE_TREE_GLOB_PATTERNS
///     have their whole tree locked via lock_tree()
///   - file names matching LOCKED_GLOB_PATTERNS (e.g.
///     `*_exceptions.yaml`) are locked with the pattern's mode
///
/// Previously each pattern triggered its own full worktree walk (7+
/// traversals per lock pass); now every entry is visited once and
/// matched against all patterns.
fn lock_worktree_globs(root: &Path, drift: &mut Vec<String>) {
    let meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(e) => {
            drift.push(format!("{}: lock stat failed: {e}", root.display()));
            return;
        }
    };
    if meta.is_symlink() {
        if let Err(e) = chown::lchown_root(root) {
            drift.push(format!("{}: lock failed: {e}", root.display()));
        }
        return;
    }
    if !meta.is_dir() {
        return;
    }
    if let Some(name) = root.file_name().and_then(|n| n.to_str()) {
        if name != ".git"
            && crate::LOCKED_RECURSIVE_TREE_GLOB_PATTERNS
                .iter()
                .any(|p| glob_match(p, name))
        {
            lock_tree(root, root, drift);
            return;
        }
    }
    let entries = match fs::read_dir(root) {
        Ok(e) => e,
        Err(e) => {
            drift.push(format!("{}: lock read failed: {e}", root.display()));
            return;
        }
    };
    for ent in entries.flatten() {
        let path = ent.path();
        let file_name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n.to_owned(),
            None => continue,
        };
        if path.is_dir() && !is_pruned_dir(&file_name) && !is_nested_repo(&path) {
            lock_worktree_globs(&path, drift);
        } else if path.is_file() {
            for &(pattern, mode) in crate::LOCKED_GLOB_PATTERNS {
                if glob_match(pattern, &file_name) {
                    match fs::symlink_metadata(&path) {
                        Ok(m) => {
                            if let Err(e) = chown::claim(&path, &m, mode) {
                                drift.push(format!("{}: lock failed: {e}", path.display()));
                            }
                        }
                        Err(e) => {
                            drift.push(format!("{}: lock stat failed: {e}", path.display()));
                        }
                    }
                    break;
                }
            }
        }
    }
}

/// Simple filename-only glob matching. Supports `*` as a wildcard that
/// matches any sequence of characters (including empty).
pub(crate) fn glob_match(pattern: &str, name: &str) -> bool {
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

/// Check if `file` is inside the `hooks` subdirectory of `git_dir`.
fn is_hook_file(path: &Path, git_dir: &Path) -> bool {
    let hooks_dir = git_dir.join("hooks");
    path.starts_with(&hooks_dir)
}

/// Compute the mode to apply to a non-hook file: preserve any existing
/// user/group/other execute bits while enforcing the base `FILE_MODE`.
fn file_lock_mode(st_mode: u32) -> u32 {
    (st_mode & 0o111) | FILE_MODE
}

/// Recursively lock an entire directory tree to root:root.
/// Object-store directories (see GITDIR_PRUNE_DIR_NAMES) are locked
/// themselves but not descended into: they hold content-addressed
/// data, not policy input, and skipping them keeps the per-invocation
/// cost proportional to the policy surface rather than the repo size.
fn lock_tree(path: &Path, git_dir: &Path, drift: &mut Vec<String>) {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            drift.push(format!("{}: lock stat failed: {e}", path.display()));
            return;
        }
    };
    let mode = if meta.is_dir() {
        DIR_MODE
    } else if is_hook_file(path, git_dir) && !meta.is_symlink() {
        HOOK_FILE_MODE
    } else {
        file_lock_mode(meta.st_mode())
    };
    if let Err(e) = chown::claim(path, &meta, mode) {
        drift.push(format!("{}: lock failed: {e}", path.display()));
        return;
    }
    if !meta.is_dir() {
        return;
    }
    let pruned = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| GITDIR_PRUNE_DIR_NAMES.contains(&n))
        .unwrap_or(false);
    if pruned {
        return;
    }
    match fs::read_dir(path) {
        Ok(entries) => {
            for ent in entries.flatten() {
                lock_tree(&ent.path(), git_dir, drift);
            }
        }
        Err(e) => drift.push(format!("{}: lock read failed: {e}", path.display())),
    }
}

/// Root-ownership lock for a policy subtree, used by the ownership split
/// (REQ-GGUARD-188). Hook files keep their executable mode.
pub(crate) fn lock_root_tree(path: &Path, git_dir: &Path, drift: &mut Vec<String>) {
    lock_tree(path, git_dir, drift);
}

/// Resolve the absolute git dir for this invocation. Called ONCE per
/// guard invocation from main.rs; both lock passes reuse the result.
/// `location` is the leading global location options from the parse
/// (REQ-GGUARD-011), so the lock follows the same repository the real Git
/// child will operate on.
pub fn resolve_git_dir(location: &[OsString]) -> Option<PathBuf> {
    rev_parse_path(location, "--absolute-git-dir")
}

/// The caller's worktree top level. For a `.git` gitfile this is the directory
/// holding the gitfile, not the parent of the git dir it points at.
pub fn resolve_worktree(location: &[OsString]) -> Option<PathBuf> {
    rev_parse_path(location, "--show-toplevel")
}

fn rev_parse_path(location: &[OsString], flag: &str) -> Option<PathBuf> {
    let mut cmd = Command::new(GIT_ORIGINAL_PATH);
    crate::agent_identity::apply_agent_hardened_git_env(&mut cmd, false);
    // Preserve repo-location env overrides; env_clear would drop them and
    // the lock would resolve the cwd repo instead of the intended one.
    for var in ["GIT_DIR", "GIT_WORK_TREE"] {
        if let Some(v) = std::env::var_os(var) {
            cmd.env(var, v);
        }
    }
    let out = cmd.args(location).args(["rev-parse", flag]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        return None;
    }
    Some(PathBuf::from(s))
}

#[cfg(test)]
#[path = "gitdir_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "gitdir_nested_tests.rs"]
mod nested_tests;

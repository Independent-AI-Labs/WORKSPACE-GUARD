//! Who issued a Git command, for structural authorization
//! (REQ-GGUARD-064/183/184/236, identity per REQ-GGUARD-239).
//!
//! Git forks children for work the guard already approved: `merge` snapshots
//! with `stash create`, `pull` replays with `rebase --onto`, `stash` stores
//! with index plumbing. A caller typing the same verb is denied. The only
//! difference is who issued it, so that evidence must be unforgeable.
//!
//! Under the exec broker the evidence is the guard's own. The guard process
//! that serves a request is the one that forked the sealed real Git, so it
//! knows that Git's pid and the subcommand it validated for it. The kernel
//! names the sender of each request (`SCM_CREDENTIALS`), and the guard checks
//! that the sender is a direct child of that Git. Nothing is read from the
//! sealed Git's own `/proc` entry, so no ptrace-class access is needed.
//!
//! The attestation is bound to the repository the parent command was
//! validated for. A request aimed anywhere else carries no parent, so a child
//! of a Git running in one repository can never borrow its authorization to
//! run blocked plumbing in another.

#[cfg(feature = "capability-mode")]
use std::path::Path;

/// Subcommands whose sealed real Git forks an internally authorized child.
/// Porcelain-equivalent destructive verbs are never parents.
#[cfg(feature = "capability-mode")]
const PARENT_OPS: &[&str] = &[
    "merge",
    "rebase",
    "am",
    "pull",
    "stash",
    "submodule",
    "submodule--helper",
];

/// Where a brokered request points, relative to the parent's repository.
#[cfg(feature = "capability-mode")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ParentScope {
    /// The repository the parent command was validated for.
    SameRepo,
    /// A repository inside it (a submodule). Operator root only.
    NestedRepo,
    /// A new, still empty linked worktree of it (REQ-GGUARD-241).
    NewWorktree,
}

/// A sealed real Git parent, attested by the guard that launched it.
#[cfg(feature = "capability-mode")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SealedParent {
    pub op: &'static str,
    pub scope: ParentScope,
}

#[cfg(feature = "capability-mode")]
impl SealedParent {
    /// Attest a parent for one brokered request. `op` is the subcommand this
    /// guard validated for the sealed Git it forked; the caller has already
    /// proven the sender is that Git's direct child. `request` and `parent`
    /// are the resolved git dirs. Any unknown op, unresolved path, or
    /// unrelated repository yields no parent.
    pub(crate) fn attest(op: &str, request: Option<&Path>, parent: Option<&Path>) -> Option<Self> {
        let op = PARENT_OPS.iter().copied().find(|known| *known == op)?;
        let scope = repo_scope(request?, parent?, crate::is_config_privileged())?;
        Some(Self { op, scope })
    }

    /// Parent of a `worktree add` child. The caller has proven the sender is
    /// a direct child of the `worktree` Git it forked and has validated the
    /// new worktree. `worktree` is not in `PARENT_OPS`, so this scope is the
    /// only one it can carry and it satisfies no other exemption.
    pub(crate) fn new_worktree() -> Self {
        Self {
            op: "worktree",
            scope: ParentScope::NewWorktree,
        }
    }
}

/// Relate the request's git dir to the parent's. Both are canonicalized, so a
/// symlinked or relative spelling cannot fake equality. A nested repository
/// counts only for operator root: the one nested flow is the sudo-gated
/// submodule pin (REQ-GGUARD-184).
#[cfg(feature = "capability-mode")]
fn repo_scope(request: &Path, parent: &Path, privileged: bool) -> Option<ParentScope> {
    let request = std::fs::canonicalize(request).ok()?;
    let parent = std::fs::canonicalize(parent).ok()?;
    if request == parent {
        return Some(ParentScope::SameRepo);
    }
    if !privileged {
        return None;
    }
    let worktree = parent
        .file_name()
        .filter(|name| *name == ".git")
        .and_then(|_| parent.parent())
        .filter(|top| top.parent().is_some());
    if request.starts_with(&parent) || worktree.is_some_and(|top| request.starts_with(top)) {
        return Some(ParentScope::NestedRepo);
    }
    None
}

/// The process that issued the command the engine is deciding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issuer {
    /// A typed invocation: the engine runs in the guard process itself.
    Typed,
    /// A brokered exec. `None` means the guard could not attest a sealed Git
    /// parent for this request; it never falls back to the typed probe.
    #[cfg(feature = "capability-mode")]
    Brokered(Option<SealedParent>),
}

impl Issuer {
    pub(crate) fn of(brokered: crate::Brokered<'_>) -> Self {
        #[cfg(feature = "capability-mode")]
        if let Some(b) = brokered {
            return Issuer::Brokered(b.parent);
        }
        #[cfg(not(feature = "capability-mode"))]
        let _ = brokered;
        Issuer::Typed
    }

    /// True only for a brokered child of `worktree add` aimed at the new
    /// worktree. A typed invocation never qualifies.
    #[cfg(feature = "capability-mode")]
    pub(crate) fn creates_worktree(self) -> bool {
        self == Issuer::Brokered(Some(SealedParent::new_worktree()))
    }

    /// True only when the issuer's parent is the sealed real Git running one
    /// of `ops`. `nested_ok` admits a parent attested for a nested repository.
    ///
    /// A typed invocation keeps the unchanged `/proc` parent probe. A brokered
    /// one uses only the guard's own attestation and never falls back to it.
    pub(crate) fn parent_runs(self, ops: &[&str], nested_ok: bool) -> bool {
        #[cfg(not(feature = "capability-mode"))]
        let _ = nested_ok;
        match self {
            Issuer::Typed => crate::child::typed_parent_is_sealed_git_running(ops),
            #[cfg(feature = "capability-mode")]
            Issuer::Brokered(parent) => parent.is_some_and(|p| {
                ops.contains(&p.op) && (nested_ok || p.scope == ParentScope::SameRepo)
            }),
        }
    }
}

#[cfg(all(test, feature = "capability-mode"))]
mod tests;

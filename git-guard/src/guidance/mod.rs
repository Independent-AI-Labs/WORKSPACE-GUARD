//! Policy-owned wording for block reports (REQ-GGUARD-111).
//!
//! Every hint names a way forward that the guard itself allows for the
//! same caller. Suggested commands are written in backticks so the tests
//! can run each one through the policy engine. A line starting with
//! `Operator: ` is a root-only route and is reported under its own label.

const OPERATOR: &str = "Operator: ";

/// Why a whole subcommand is denied, and what to do instead.
pub struct Guidance {
    pub why: &'static str,
    pub hint: &'static str,
}

/// Guidance for a blocked or sudo-gated subcommand. `None` only for a
/// name the policy lists but this table does not; the tests reject that.
pub fn subcommand(name: &str) -> Option<Guidance> {
    let (why, hint) = match name {
        "reset" => (
            "it discards commits or uncommitted work",
            "undo a commit with `git revert <commit>`.\nTo undo an uncommitted edit, edit the file back; `git diff HEAD` shows what changed.\nStaged files cannot be unstaged; the next commit takes the whole tree.",
        ),
        "clean" => (
            "it deletes untracked files that Git cannot recover",
            "list untracked files with `git ls-files --others --exclude-standard`.\nDelete only the files you created, by name, with rm.",
        ),
        "gc" | "prune" => (
            "it can delete unreachable objects needed for recovery",
            "no action is needed; the repository works without it.\nCheck its size with `git count-objects -v`. If it is too large, ask the operator.",
        ),
        "bisect" => (
            "it repeatedly replaces the files in the shared worktree",
            "test an older commit in its own worktree: `git worktree add --detach /tmp/wt-test <commit>`.\nFind candidates with `git log --oneline <good>..<bad>`.",
        ),
        "filter-branch" | "filter-repo" => (
            "it rewrites published history",
            "correct the content in a new commit with `git commit`.\nIf a secret was committed, stop and tell the operator so it can be revoked.",
        ),
        "reflog" => (
            "it can delete the entries needed to recover lost commits",
            "read the reflog with `git log -g --oneline`.\nKeep a commit you found with `git branch <new-name> <commit>`.",
        ),
        "replace" => (
            "it substitutes one object for another without showing it",
            "make the change in a new commit with `git commit`.",
        ),
        "lfs" => (
            "it installs hooks and filters that run outside the guard",
            "commit small files normally with `git commit`.\nFor large files, ask the operator where to store them.",
        ),
        "daemon" => (
            "it serves repositories over the network without authentication",
            "share work with `git push`, or clone locally with `git clone <path> <dir>`.",
        ),
        "fast-import" => (
            "it writes objects and refs without running the commit gates",
            "apply a patch with `git apply <file>`, then run `git commit`.",
        ),
        "update-ref" | "symbolic-ref" => (
            "it moves refs directly and skips the branch rules",
            "create a branch with `git branch <new-name> <commit>`.\nRead a ref with `git rev-parse <ref>`, or the current branch with `git rev-parse --abbrev-ref HEAD`.",
        ),
        "read-tree" | "write-tree" | "commit-tree" => (
            "it builds index or commit state without running the commit gates",
            "commit with `git commit`. Inspect a tree with `git ls-tree <commit>`.",
        ),
        "checkout-index" => (
            "it overwrites worktree files from the index",
            "print the staged version with `git show :<path>`, then edit the file.",
        ),
        "update-index" => (
            "it changes the index without running the commit gates",
            "commit with `git commit`; the hook stages every change.\nInspect the index with `git ls-files --stage`.",
        ),
        "merge-file" | "merge-index" => (
            "it writes merge results without running the merge rules",
            "edit the conflicted files by hand, then run `git commit`.",
        ),
        "submodule" => (
            "it runs checkouts and fetches in nested repositories",
            "read the pinned commit with `git ls-files --stage <path>`.\nIf the submodule must change, stop and ask the operator.\nOperator: sudo git submodule <args>",
        ),
        "checkout" | "switch" => (
            "it replaces the files in a worktree that other agents share",
            "use a separate worktree, with a new path under /tmp: `git worktree add -b <new-branch> <path>`.\nFor an existing branch: `git worktree add <path> <branch>`.\nRead a file from another commit with `git show <commit>:<path>`.\nOperator: sudo git switch <branch>",
        ),
        "restore" => (
            "it overwrites uncommitted work",
            "print the committed version with `git show HEAD:<path>`, then edit the file back.\nOperator: sudo git restore <path>",
        ),
        "stash" => (
            "it removes and recreates worktree files, and fails half-way on locked policy files",
            "save a snapshot with `git diff HEAD > /tmp/change.patch`; reapply it with `git apply /tmp/change.patch`.\nCompare with HEAD in a separate worktree: `git worktree add --detach /tmp/wt-baseline HEAD`.\nOperator: sudo git stash <args>",
        ),
        _ => return None,
    };
    Some(Guidance { why, hint })
}

pub const SUBCOMMAND_FALLBACK: &str =
    "stop and ask the operator; this command has no approved alternative.";

pub const DISCARD: &str = "print the committed version with `git show HEAD:<path>`, then edit the file back.\nTo work on another branch, use `git worktree add <path> <branch>`.\nOperator: sudo git restore <path>";
pub const RM: &str = "delete the file with rm, then run `git commit`; the hook stages the deletion.\nTo stop tracking a file but keep it on disk, use `git rm --cached <path>`.";
pub const BRANCH_DELETE: &str = "delete a merged branch with `git branch -d <branch>`.\nIf it is not merged, leave it in place and ask the operator.";
pub const BRANCH_FORCE: &str =
    "create a new branch at that commit: `git branch <new-name> <commit>`.";
pub const BRANCH_RENAME: &str =
    "rename to an unused name with `git branch -m <branch> <new-name>`.";
pub const TAG: &str = "leave the existing tag and create a new one: `git tag <new-tag> <commit>`.";
pub const PUSH_FORCE: &str = "push normally with `git push`.\nIf the remote rejects it, run `git pull --rebase`, then `git push` again.\nFix a pushed commit with a new commit or `git revert <commit>`.";
pub const PUSH_DELETE: &str =
    "leave the remote branch in place. If it must go, ask the operator to remove it on the Git host.";
pub const PUSH_UNVERIFIED: &str =
    "run `git push` again in the foreground.\nIf this repeats, report it to the operator; /proc may be unavailable.";
pub const PUSH_BACKGROUND: &str =
    "run `git push` in the foreground, without & or nohup, and wait for the hooks to finish.";
pub const WORKTREE_ADD_FORCE: &str =
    "choose a new path under /tmp: `git worktree add <path> <branch>`.";
pub const WORKTREE_REMOVE: &str = "leave the worktree in place and tell the operator its path.\nList worktrees with `git worktree list`.\nOperator: sudo git worktree <remove|prune|repair>";
pub const WORKTREE_VERB: &str =
    "use add (without -f), list, lock, unlock or move; for example `git worktree list`.";
pub const PULL: &str = "if you have no local commits, run `git pull --ff-only`.\nIf you have local commits, run `git pull --rebase`.";
pub const MERGE: &str = "run `git merge --ff-only <branch>`.\nIf your branch has diverged from its upstream, run `git pull --rebase`.\nTo cancel a merge in progress, run `git merge --abort`.\nOperator: sudo git merge <branch>";
pub const REBASE: &str = "to replay local commits onto upstream, run `git pull --rebase`.\nFor a rebase in progress, run `git rebase --continue`, `git rebase --skip` or `git rebase --abort`.";
pub const REBASE_EXEC: &str = "run `git pull --rebase`, then run your command separately.";
pub const NO_VERIFY: &str = "run the command again without this option.\nIf a hook fails, fix the problem it reports and retry.";
pub const EXEC_FLAG: &str = "run the command again without this option; the default remote program is used.\nFor example, `git fetch origin`.";
pub const CONFIG_FLAG: &str = "run the command again without this config option.\nIf the setting is required, ask the operator.";
pub const CONFIG_KEY: &str = "leave this key unchanged. Read its value with `git config --get <key>`.\nIf the change is required, ask the operator.";
pub const CONFIG_KEY_GATED: &str = "leave this key unchanged. Read its value with `git config --get <key>`.\nOperator: sudo git config <key> <value>";
pub const TEMPLATE: &str =
    "run the command again without --template; for example `git init <dir>`.";
pub const AMEND: &str =
    "put the correction in a new commit with `git commit`.\nOperator: sudo git commit --amend";
pub const AUTHOR: &str = "run `git commit` without the author options; the guard sets your identity.\nCredit someone else in the commit message.\nOperator: sudo git commit --author=<author>";
pub const DATE: &str = "run `git commit` without --date; the current time is used.\nOperator: sudo git commit --date=<date>";
pub const FETCH_REFSPEC: &str = "fetch by branch or tag name: `git fetch origin <branch>`.\nThen inspect the commit with `git show <commit>`.";
pub const NO_INDEX: &str = "compare tracked files with `git diff <commit> -- <path>`.\nFor files outside the repository, use the diff program.";
pub const OUTPUT: &str = "redirect the output to a file you own: `git diff > /tmp/change.patch`.";
#[cfg(any(test, feature = "capability-mode"))]
pub const SEALED: &str = "make the change in the project's source checkout, then commit and push it there.\nReading still works here; for example `git log` or `git status`.\nOperator: deploy the change with the installed release tooling";

/// Hook-bypass variable guidance; `var` comes from the compiled policy.
pub fn bypass_var(var: &str) -> String {
    format!("run `unset {var}`, then retry.\nIf a hook fails, fix the problem it reports.")
}

/// Keep printable ASCII; escape everything else, so a caller's argument
/// cannot move the cursor, recolour the terminal, or fake a report line.
fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c == ' ' || c.is_ascii_graphic() {
            out.push(c);
        } else {
            out.extend(c.escape_default());
        }
    }
    out
}

/// The visible block report: command, reason, next step, operator route.
pub fn render(cmd: &str, ts: &str, reason: &str, hint: &str) -> String {
    let mut out = format!(
        "BLOCKED: {} ({})\n  -> Reason: {}",
        printable(cmd),
        ts,
        printable(reason)
    );
    let mut first = true;
    for line in hint.lines() {
        if let Some(rest) = line.strip_prefix(OPERATOR) {
            out.push_str("\n  -> Operator only: ");
            out.push_str(&printable(rest));
        } else {
            out.push_str(if first {
                "\n  -> Instead: "
            } else {
                "\n              "
            });
            out.push_str(&printable(line));
            first = false;
        }
    }
    out
}

#[cfg(test)]
mod tests;

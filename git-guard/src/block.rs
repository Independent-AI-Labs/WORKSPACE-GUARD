use std::ffi::OsString;
use std::fs;

use crate::{
    args::ArgState, guidance, lineage::Issuer, GuardError, BLOCKED_BYPASS_VARS,
    BLOCKED_SUBCOMMANDS, PROTECTED_BRANCHES, PROTECTED_BRANCH_PREFIXES, SUDO_GATED_SUBCOMMANDS,
};

#[path = "block/pathspec.rs"]
mod pathspec;
use pathspec::{extract_worktree_verb, looks_like_pathspec, path_exists_on_disk};

/// Full policy check (categories plus subcommand rules) for test
/// harnesses; the engine in main.rs runs the two halves separately with
/// sanitize::decide between them (SPEC-GIT-GUARD section 4 order).
#[cfg(test)]
pub fn check_blocked(
    state: &ArgState,
    subcommand: &str,
    argv_os: &[OsString],
    git_path: &str,
    cwd: Option<&str>,
) -> Result<(), GuardError> {
    check_categories(subcommand, argv_os, cwd, Issuer::Typed)?;
    check_subcommand_rules(state, subcommand, argv_os, git_path, cwd, Issuer::Typed)
}

/// Engine step 1: category dispatch (blocked / sudo-gated / partial).
/// The `config` branch is NOT here: its dangerous-key checks are the
/// dangerous-config decision of step 3 plus subcommand rules of step 4,
/// so the whole branch lives in check_subcommand_rules.
pub fn check_categories(
    subcommand: &str,
    argv_os: &[OsString],
    cwd: Option<&str>,
    issuer: Issuer,
) -> Result<(), GuardError> {
    let operator_root = crate::is_config_privileged();
    if SUDO_GATED_SUBCOMMANDS.contains(&subcommand) {
        // Destructive checkout/switch before sudo-gate: agents must see the
        // discard reason, not a generic non-root denial.
        if let Some(kind) = destructive_checkout_or_switch_cwd(subcommand, argv_os, cwd) {
            // REQ-GGUARD-184: Git's submodule pin checkout is `checkout -q -f <oid>`.
            // That is a force discard for every direct caller. Only the sealed
            // submodule parent plus that exact shape is exempt.
            let pin_checkout = kind == "force discard"
                && crate::child::submodule_pin_checkout_allowed(argv_os, issuer);
            if !pin_checkout {
                return Err(GuardError::Blocked {
                    reason: format!(
                        "git {} ({}) overwrites uncommitted work; blocked for every user, including root",
                        subcommand, kind
                    ),
                    hint: guidance::DISCARD.into(),
                });
            }
        }
        // REQ-GGUARD-183: the `stash create`/`stash apply` snapshot that an
        // approved porcelain (merge/rebase/am/pull) forks internally is
        // authorized structurally, so a non-root non-fast-forward merge does
        // not deadlock on the guarded exec-path frontend. A caller-issued
        // stash verb never matches: its parent is a shell, not a running
        // porcelain, so the non-root denial below still applies.
        // REQ-GGUARD-184: the same structural parent authorizes the pin checkout
        // for a non-root child. A shell parent never matches.
        let pin_checkout = crate::child::submodule_pin_checkout_allowed(argv_os, issuer);
        if !operator_root && !internal_stash_approved(subcommand, argv_os, issuer) && !pin_checkout
        {
            return Err(subcommand_block(
                format!("sudo-gated subcommand: git {subcommand} (non-root denied)"),
                subcommand,
            ));
        }
    } else if BLOCKED_SUBCOMMANDS.contains(&subcommand) {
        // REQ-GGUARD-236: the index and object plumbing an approved porcelain
        // forks is part of carrying out a command the guard already validated.
        // A caller typing the same verb has a shell parent and stays blocked.
        if crate::child::internal_plumbing_approved(subcommand, argv_os, issuer) {
            return Ok(());
        }
        // REQ-GGUARD-241: `worktree add` sets HEAD and fills an empty worktree.
        #[cfg(feature = "capability-mode")]
        if crate::worktree_add::child_approved(argv_os, issuer) {
            return Ok(());
        }
        return Err(subcommand_block(
            format!("destructive subcommand: git {subcommand} (blocked for every user)"),
            subcommand,
        ));
    }
    Ok(())
}

/// Denial of a whole subcommand: the policy category, then why, then the
/// allowed alternatives for that subcommand.
fn subcommand_block(category: String, subcommand: &str) -> GuardError {
    match guidance::subcommand(subcommand) {
        Some(g) => GuardError::Blocked {
            reason: format!("{category}; {}", g.why),
            hint: g.hint.into(),
        },
        None => GuardError::Blocked {
            reason: category,
            hint: guidance::SUBCOMMAND_FALLBACK.into(),
        },
    }
}

/// True when an allowed invocation must be recorded to the audit sink:
/// an effective-UID-0 operator running a sudo-gated subcommand
/// (REQ-GGUARD-021a). Covers the root tracked-wipe (`git restore`) and any
/// nested sudo-gated child a root-managed git spawns. Read-only, partial,
/// and blocked categories are never recorded here, and non-root
/// invocations are excluded.
pub(crate) fn should_audit_allowed(subcommand: &str, privileged: bool) -> bool {
    privileged && SUDO_GATED_SUBCOMMANDS.contains(&subcommand)
}

/// Engine steps 4-6: subcommand-specific rules, protected-branch checks,
/// env bypass vars.
pub fn check_subcommand_rules(
    state: &ArgState,
    subcommand: &str,
    argv_os: &[OsString],
    git_path: &str,
    cwd: Option<&str>,
    issuer: Issuer,
) -> Result<(), GuardError> {
    let operator_root = crate::is_config_privileged();
    let config_privileged = operator_root;
    crate::block_diff::check(subcommand, argv_os)?;
    crate::sanitize::template_dir_check(subcommand, argv_os)?;
    if subcommand == "config" {
        // Only block git config when setting a dangerous key.
        // Legitimate git config (user.name, user.email, etc.) is allowed.
        // Dangerous keys (core.hookspath, filter.*.smudge, etc.) are blocked.
        // Checks both -c flags (parsed during arg processing) and positional
        // key argument (the first non-flag arg after "config").
        if !state.dangerous_config_keys.is_empty() {
            let keys = state.dangerous_config_keys.join(", ");
            return Err(GuardError::Blocked {
                reason: format!("git config: dangerous config key(s): {}", keys),
                hint: guidance::CONFIG_FLAG.into(),
            });
        }
        // Positional keys: read shapes pass, write shapes block
        // (policy details in sanitize::config_write_key_check).
        crate::sanitize::config_write_key_check(argv_os, config_privileged)?;
    }

    if subcommand == "rm" && !state.has_cached {
        return Err(GuardError::Blocked {
            reason: "git rm (destructive - removes files from index + disk)".into(),
            hint: guidance::RM.into(),
        });
    }

    if subcommand == "branch" && state.has_branch_d {
        return Err(GuardError::Blocked {
            reason: "git branch -D (force delete) can lose unmerged commits".into(),
            hint: guidance::BRANCH_DELETE.into(),
        });
    }

    // REQ-GGUARD-030: `git branch -f/--force` force-resets an existing branch
    // ref to another commit (the missing regression for that force-reset).
    if subcommand == "branch" && state.has_force_flag {
        return Err(GuardError::Blocked {
            reason: "git branch -f / --force (force reset existing branch) can lose commits".into(),
            hint: guidance::BRANCH_FORCE.into(),
        });
    }

    if subcommand == "branch" && state.has_branch_force_rename {
        return Err(GuardError::Blocked {
            reason: "git branch -M (force rename) can overwrite an existing branch".into(),
            hint: guidance::BRANCH_RENAME.into(),
        });
    }

    if subcommand == "tag" && state.has_force_flag {
        return Err(GuardError::Blocked {
            reason: "git tag -f (force move tag); tags are immutable here".into(),
            hint: guidance::TAG.into(),
        });
    }

    if subcommand == "tag" && (state.has_branch_d || state.has_delete_flag) {
        return Err(GuardError::Blocked {
            reason: "git tag -d / -D (delete tag); tags are immutable here".into(),
            hint: guidance::TAG.into(),
        });
    }

    if subcommand == "push" && (state.has_force_flag || state.has_force_with_lease_flag) {
        return Err(GuardError::Blocked {
            reason: "git push --force (or --force-with-lease) overwrites commits on the remote"
                .into(),
            hint: guidance::PUSH_FORCE.into(),
        });
    }

    if subcommand == "push" && state.has_delete_flag {
        return Err(GuardError::Blocked {
            reason: "git push --delete / -d (delete remote branch)".into(),
            hint: guidance::PUSH_DELETE.into(),
        });
    }

    if subcommand == "push" {
        // REQ-GGUARD-053: fail closed. An unreadable, truncated, or malformed
        // stat line means the foreground check cannot be verified, so the push
        // is refused as a policy block instead of being allowed through.
        let stat = fs::read_to_string("/proc/self/stat").map_err(|e| GuardError::Blocked {
            reason: format!("cannot verify a foreground push: cannot read /proc/self/stat: {e}"),
            hint: guidance::PUSH_UNVERIFIED.into(),
        })?;
        let (pgrp, tpgid) =
            parse_stat_process_groups(&stat).map_err(|why| GuardError::Blocked {
                reason: format!(
                    "cannot verify a foreground push: /proc/self/stat is malformed: {why}"
                ),
                hint: guidance::PUSH_UNVERIFIED.into(),
            })?;
        if push_is_backgrounded(pgrp, tpgid) {
            return Err(GuardError::Blocked {
                reason: "git push from background process".into(),
                hint: guidance::PUSH_BACKGROUND.into(),
            });
        }
    }

    if subcommand == "commit" {
        crate::commit::check_commit_attribution(state, operator_root)?;
    }

    if subcommand == "fetch" {
        crate::fetch::check_fetch_refspecs(argv_os, issuer)?;
    }

    if subcommand == "worktree" {
        // Agents share one checkout per repo because worktree was fully
        // blocked, which caused cross-agent staging pollution (5161f9e).
        // Safe lifecycle verbs are allowed; destructive ones are sudo-gated
        // like amend. `add -f` is denied even for root (force-checkouts
        // into a dirty path defeat the forward-only guarantee).
        let verb = extract_worktree_verb(argv_os);
        match verb.as_str() {
            "" | "list" | "lock" | "unlock" | "move" => {}
            "add" => {
                if state.has_force_flag {
                    return Err(GuardError::Blocked {
                        reason: "git worktree add -f can overwrite files at the target path".into(),
                        hint: guidance::WORKTREE_ADD_FORCE.into(),
                    });
                }
            }
            "remove" | "prune" | "repair" if !operator_root => {
                return Err(GuardError::Blocked {
                    reason: format!(
                        "git worktree {verb} (non-root denied) can delete uncommitted work"
                    ),
                    hint: guidance::WORKTREE_REMOVE.into(),
                });
            }
            "remove" | "prune" | "repair" => {}
            other => {
                return Err(GuardError::Blocked {
                    reason: format!("git worktree {other} is not an allowed worktree verb"),
                    hint: guidance::WORKTREE_VERB.into(),
                });
            }
        }
    }

    if subcommand == "pull"
        && is_protected_branch(git_path, cwd)
        && !state.pull_ff_only
        && !state.pull_rebase
    {
        return Err(GuardError::Blocked {
            reason: "git pull on protected branch without --ff-only or --rebase can create a merge commit".into(),
            hint: guidance::PULL.into(),
        });
    }

    if subcommand == "merge"
        && !operator_root
        && is_protected_branch(git_path, cwd)
        && !state.merge_ff_only
        && !state.merge_abort
    {
        return Err(GuardError::Blocked {
            reason: "git merge on protected branch without --ff-only can create a merge commit"
                .into(),
            hint: guidance::MERGE.into(),
        });
    }

    // REQ-GGUARD-064: a direct `git rebase` remains blocked for every user
    // (including root). The one exception is the rebase Git itself forks as
    // the child of a `pull` the guard already allowed. That child is
    // identified structurally - its parent process is the sealed real Git
    // running a `pull`, which only the guard can launch - and its argv
    // carries the `--onto` signature Git always generates. Without this the
    // exec-path guard deadlocks `git pull --rebase` on a diverged branch.
    if subcommand == "rebase"
        && !state.has_rebase_safe_flag
        && !rebase_approval(rebase_has_onto(argv_os), parent_is_pull_rebase(issuer))
    {
        return Err(GuardError::Blocked {
            reason: "git rebase (destructive rewrite of history)".into(),
            hint: guidance::REBASE.into(),
        });
    }

    for &var in BLOCKED_BYPASS_VARS {
        if let Ok(val) = std::env::var(var) {
            if !val.is_empty() {
                return Err(GuardError::Blocked {
                    reason: format!("{} environment variable set (hook bypass)", var),
                    hint: guidance::bypass_var(var),
                });
            }
        }
    }

    Ok(())
}

fn git_cmd(git_path: &str, cwd: Option<&str>) -> std::process::Command {
    let mut cmd = std::process::Command::new(git_path);
    crate::agent_identity::apply_agent_hardened_git_env(&mut cmd, false);
    if let Some(cwd) = cwd {
        cmd.current_dir(cwd);
    }
    cmd
}

fn get_current_branch(git_path: &str, cwd: Option<&str>) -> Result<String, ()> {
    let output = git_cmd(git_path, cwd)
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()
        .map_err(|_| ())?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        Err(())
    }
}

fn is_protected_branch(git_path: &str, cwd: Option<&str>) -> bool {
    match get_current_branch(git_path, cwd) {
        Ok(b) => is_protected_branch_name(&b),
        Err(_) => false,
    }
}

/// ASCII-only, case-insensitive classification (REQ-GGUARD-060). The catalog
/// is compiled lowercase ASCII; a non-ASCII branch name can never match an
/// entry, so it is rejected outright rather than run through Unicode
/// case folding (which can map characters like U+017F onto ASCII letters).
fn is_protected_branch_name(branch: &str) -> bool {
    if !branch.is_ascii() {
        return false;
    }
    let lower = branch.to_ascii_lowercase();
    PROTECTED_BRANCHES.contains(&lower.as_str())
        || PROTECTED_BRANCH_PREFIXES
            .iter()
            .any(|p| lower.starts_with(p))
}

/// Detect checkout/switch variants that discard worktree state. Blocked even
/// for root: sudo-gating covers branch switches, not reset-equivalent discards.
///
/// Mirrors git checkout.c cases (2) and (3): restore from index/tree-ish and
/// `checkout <tree-ish>` plus pathspecs (with or without `--`) overwrite the worktree.
/// Test-only entry point: path resolution falls back to the process CWD.
#[cfg(test)]
fn destructive_checkout_or_switch(subcommand: &str, argv_os: &[OsString]) -> Option<&'static str> {
    destructive_checkout_or_switch_cwd(subcommand, argv_os, None)
}

fn destructive_checkout_or_switch_cwd(
    subcommand: &str,
    argv_os: &[OsString],
    cwd: Option<&str>,
) -> Option<&'static str> {
    if subcommand != "checkout" && subcommand != "switch" {
        return None;
    }
    let args: Vec<String> = argv_os
        .iter()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let mut past_sep = false;
    let mut seen_sub = false;
    let mut positionals_before_sep: Vec<String> = Vec::new();
    for s in &args {
        if s == "git" {
            continue;
        }
        if s == subcommand {
            seen_sub = true;
            continue;
        }
        if !seen_sub {
            continue;
        }
        if s == "--" {
            past_sep = true;
            continue;
        }
        if !past_sep {
            if s == "-f" || s == "--force" {
                return Some("force discard");
            }
            if s == "-p" || s == "--patch" {
                return Some("patch discard");
            }
            if s == "--pathspec-from-file" || s.starts_with("--pathspec-from-file=") {
                return Some("pathspec-from-file");
            }
            if s == "--pathspec-file-nul" {
                return Some("pathspec-file-nul");
            }
            if subcommand == "switch"
                && (s == "-C"
                    || s == "-B"
                    || s == "--discard-changes"
                    || s.starts_with("--discard-changes="))
            {
                return Some("discard-changes / force-create");
            }
            if subcommand == "checkout" && (s == "-B" || s.starts_with("-B")) {
                return Some("force branch switch");
            }
            if !s.starts_with('-') {
                if s == "." || s == "*" {
                    return Some("pathspec discard");
                }
                positionals_before_sep.push(s.clone());
            }
        } else if !s.starts_with('-') {
            // checkout.c case (3): any pathspec after `--` overwrites worktree.
            return Some("pathspec discard");
        }
    }

    if subcommand == "checkout" {
        if positionals_before_sep.len() >= 2 {
            // checkout.c case (3) without separator: tree-ish then pathspecs
            return Some("tree-ish path restore");
        }
        if positionals_before_sep.len() == 1
            && (looks_like_pathspec(&positionals_before_sep[0])
                || path_exists_on_disk(&positionals_before_sep[0], cwd))
        {
            // checkout.c case (2): restore tracked paths from index.
            // Ambiguous single names (Makefile, LICENSE, src/init) are
            // treated as paths when they exist on disk: git resolves the
            // ambiguity as a pathspec too, so the branch interpretation
            // must not be the one that slips through.
            return Some("pathspec discard");
        }
    }
    None
}

use crate::child::{
    internal_stash_approved, parent_is_pull_rebase, parse_stat_process_groups,
    push_is_backgrounded, rebase_approval, rebase_has_onto,
};

#[cfg(test)]
#[path = "block/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "block/fgpush_tests.rs"]
mod fgpush_tests;

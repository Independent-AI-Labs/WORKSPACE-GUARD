# AGENTS.md - WORKSPACE-GUARD agent operating rules

## The one git flow

The commit flow is exactly one path: the pre-commit hook auto-stages
everything (`git add -A` via `check-unstaged`) and then `git commit`
runs the gates. There is NO other flow:

- No selective staging (`git add <file>`), no unstaging, no
  `git restore`/`checkout` of paths to dodge the hook, no snapshot
  dances around it.
- A dirty tree rides the next commit as-is. If that is unacceptable,
  STOP and ask the operator - never improvise a side flow.
- Session-start ritual: run `git status` in every repo you will touch
  before making changes.
- Never fight the hook. If a hook gate fails, fix the underlying
  problem and commit again.

## Never run `git stash`

Agents must not run `git stash`: it is **sudo-gated** by the git guard
(`config/git_guard_subcommands.yaml`, REQ-GGUARD-050), so a non-root
invocation exits 1. Do not attempt it, do not work around it. The
operator may run `sudo git stash` deliberately; that path takes the
mutating-subcommand ownership lock and reconcile (REQ-GGUARD-175).

Why agents are denied: stash is unlink+recreate on the worktree -
byte-identical to exemption-file tampering at the syscall level - and it
deadlocks mid-merge on root-owned `chattr +i` policy files, leaving the
tree half-applied (incident 2026-07-28). Root owns the recovery, so root
is trusted with it; agents are not.

Sanctioned alternatives:

| Need | Do this |
|------|---------|
| Baseline comparison against HEAD | `git worktree add --detach /tmp/wt-baseline HEAD` (removal is operator-only: `sudo git worktree remove`; report the path when done) |
| Work on another branch | `git worktree add -b <new-branch> /tmp/<dir>`, or `git worktree add /tmp/<dir> <branch>` for an existing one. Read, build and test there. `commit` and `push` are refused under `/tmp` when the repo has a provisioned remote such as GitHub (H4) |
| Snapshot uncommitted changes | `git diff > /tmp/change.patch` (restore: `git apply /tmp/change.patch`) |
| Staged + unstaged snapshot | `git diff HEAD > /tmp/change.patch` |

Operator-only tracked-wipe (root): `sudo git restore --source=HEAD --staged
--worktree :/` resets the index and worktree to HEAD without moving the HEAD
pointer; untracked files remain. Every allowed root `sudo_gated` operation,
including this one, is recorded to the audit sink as `event=allow` before real
Git runs (REQ-GGUARD-021a); a sink failure aborts the invocation with exit 3.

## Updating from upstream (fetch / pull / merge / rebase)

The git guard blocks history rewrites and merge commits on protected
branches (`main`, `master`, `develop`, `release/*`, ...). The sanctioned
ways to incorporate upstream work are:

| Situation | Do this |
|-----------|---------|
| Inspect upstream without touching the worktree | `git fetch origin` |
| Fast-forward only | `git pull --ff-only` (or `git fetch && git merge --ff-only origin/<branch>`) |
| Local commits need replaying onto upstream (divergence) | `git pull --rebase` |

- `git pull --ff-only`, `git pull --rebase`, `-r`, and `--rebase=<value>`
  are the only safe pull modes. `--ff`, `--no-ff`, `--rebase=false`, and
  `--no-rebase` make a pull unsafe and are blocked on a protected branch.
- Ordinary `git pull`, `git merge` (without `--ff-only`), and every
  direct `git rebase` are blocked by design; a `git rebase` only passes
  for `--continue`/`--abort`/`--skip` recovery.
- The rebase Git itself forks for an allowed `git pull --rebase` is
  authorized internally (REQ-GGUARD-064) by its parent process being the
  sealed real Git running that pull. Environment variables grant no
  authorization. Do not try to run `git rebase --onto ...` directly, and
  do not set
  `WORKSPACE_GUARD_APPROVED_REBASE`/`WORKSPACE_GUARD_SESSION`: forging
  them grants nothing.

## Never hand-edit policy YAMLs

Root-owned policy files (`config/*.yaml`, exemption manifests) are
mutated ONLY through the sudo-gated secure editor:

```bash
sudo make yaml-add    FILE=config/<file>.yaml KEY=<key> FIELDS="<spec>"
sudo make yaml-map-add FILE=config/<file>.yaml KEY=<map-key> NEW_KEY=<entry-key> FIELDS="<spec>"
sudo make yaml-remove FILE=config/<file>.yaml KEY=<key> FIELDS="<spec>"
sudo make yaml-set    FILE=config/<file>.yaml KEY=<key> VALUE=<value>
sudo make yaml-set-item FILE=config/<file>.yaml KEY=<list> MATCH="id=<id>" FIELD=<field> VALUE=<value>
sudo make yaml-unset  FILE=config/<file>.yaml KEY='hooks[].field'
sudo make yaml-remove-comment FILE=config/<file>.yaml VALUE='<exact comment text>'
sudo make yaml-delete FILE=config/<file>.yaml EXPECT_SHA256=<reviewed-digest>
```

All YAML mutations under `/opt` are forbidden. `yaml-delete` is single-file,
non-recursive, and requires a digest obtained and reviewed immediately before
the operation.

Field-spec grammar (SPEC-YAML-EDIT): `name=value`, `name=[v1,v2]`,
bare `value` for scalar-list keys. The editor preserves root ownership
and `chattr +i`. Never `rm`+`cp`, `sed -i`, or redirect into a policy
file: root ownership does NOT protect a file whose parent directory is
agent-owned (unlink+recreate), so the editor gate is the only
compliant write path. If the editor rejects the change, stop and ask
the operator.

One-off root operations (renames, relocks) are prepared as scripts in
`/tmp/` and run by the operator with sudo. They are NEVER committed to
the repo and NEVER added as Makefile targets.

## Exempt projects are operator-only

The CI-contract exemption registry lives at
`/etc/workspace-guard/exempt-projects.yaml` (`root:root` 0644, `chattr +i`,
root-owned parent chain). Adding, removing, or editing an entry is an operator
action:

```bash
sudo make yaml-add FILE=/etc/workspace-guard/exempt-projects.yaml KEY=exemptions \
  FIELDS="path=/abs/repo;reason=<20+ chars>;added_by=<operator>"
```

Agents must not create, delete, replace, chmod, unlink, or otherwise tamper
with the registry, and must not treat a missing exemption as a reason to work
around the hook gate (the fix for a non-exempt project is the operator's
`sudo make install-hooks`, or an operator registry entry). Inside the workspace
the guard honors only a root-owned, immutable, parent-chain-verified registry;
an agent-owned or forged copy grants nothing. Repositories outside the recorded
workspace root are already outside CI-contract scope, but the H4 rule still
blocks an out-of-tree clone whose remote points at a provisioned host.

## Guard installs are release deploys

The only install path is the operator's `sudo make deploy-guard` (build,
tests, seal, preflight, install from origin/main; REQ-SHG-610). Agents push
the change, then hand the command to the operator. The old working-tree
targets (`install-shell-guard`, `install-guard-host-exec`, `install-lock`, ...)
hard-fail. Never install from the checkout by another route.

## Verify before declaring done

- `make test-shell` - bats suite (gated in `check-push`; must be green)
- `make lint && make check && make test` - Rust gate
- Never suppress, skip, or silence a failing check to make a run green.

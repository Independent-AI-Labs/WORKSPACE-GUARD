#!/usr/bin/env bash
# Tier 3: linked worktrees end to end (G37, REQ-GGUARD-241/242).
# Root inside the disposable guest, with the guard installed. An agent creates,
# edits, commits in, locks, releases and lists worktrees of an in-scope
# repository. Root removes them.
set -euo pipefail

_SELF="${BASH_SOURCE[0]:-$0}"
case "$_SELF" in /proc/self/fd/*) _SELF="${SHG_SCRIPT_PATH:-$_SELF}" ;; esac
_SCRIPT_DIR="$(cd "$(dirname "$_SELF")" && pwd)"
# shellcheck source=scripts/podman/lib/host-provision-e2e.sh
source "$_SCRIPT_DIR/lib/host-provision-e2e.sh" || exit 1

_WSROOT="$(cat "$WORKSPACE_GUARD_STATE_DIR/workspace-root")"
_PROBE_ROOT="$_WSROOT/.guard-worktree-probe"
_REPO="$_PROBE_ROOT/repo"
_REGISTRY=/etc/workspace-guard/exempt-projects.yaml
_REGISTRY_BACKUP="$(mktemp)"
AGENT="$HP_E2E_AGENT_USER"
# Linked worktrees live directly under /tmp, where AGENTS.md puts them.
_WT="/tmp/g37-$$"
_OUTSIDE="$(mktemp -d)"
chmod 0755 "$_OUTSIDE"
chown "$AGENT:$AGENT" "$_OUTSIDE"
cp -p "$_REGISTRY" "$_REGISTRY_BACKUP"

write_registry() {
    chattr "-i" "$_REGISTRY"
    cat "$1" > "$_REGISTRY"
    chattr +i "$_REGISTRY"
}

cleanup() {
    write_registry "$_REGISTRY_BACKUP"
    if [[ -d "$_REPO/.git" ]]; then
        chattr -R "-i" "$_REPO/.git"
    fi
    rm -rf "$_PROBE_ROOT" "$_OUTSIDE" "$_REGISTRY_BACKUP" "$_WT"-*
}
trap cleanup EXIT

echo "==> G37: linked worktrees work for an agent in scope (REQ-GGUARD-241/242)"
# Same fixture rules as G36: history is built out of scope, cloned into a
# parent that carries the repository-root ACL, and sealed as an install does.
install -d -m 0755 -o "$AGENT" -g "$AGENT" "$_PROBE_ROOT"
setfacl -m "u:wsgit:rwX,m::rwX" "$_PROBE_ROOT"
setfacl -d -m "u:wsgit:rwX,m::rwX" "$_PROBE_ROOT"
_setup="$(mktemp)"
cat > "$_setup" <<'EOS'
set -euo pipefail
git init -q -b work "$1/src"
cd "$1/src"
mkdir -p config sub/deep
echo "locked: true" > config/policy.yaml
echo base > base.txt
echo deep > sub/deep/file.txt
git add -A
git commit -q -m base
echo second > second.txt
git add -A
git commit -q -m second
git clone -q "$1/src" "$2"
EOS
chmod 0755 "$_setup"
runuser -u "$AGENT" -- bash "$_setup" "$_OUTSIDE" "$_REPO"
rm -f "$_setup"
# Sealed hooks, as install-hooks leaves them. A linked worktree has no hooks
# folder of its own, so a commit there must run these.
for _hook in pre-commit commit-msg; do
    cat > "$_REPO/.git/hooks/$_hook" <<EOS
#!/usr/bin/env bash
set -euo pipefail
printf '%s %s\n' "$_hook" "\$PWD" >> "$_WT-hooks.log"
if [[ -e reject-commit ]]; then exit 1; fi
EOS
    chown root:root "$_REPO/.git/hooks/$_hook"
    chmod 0755 "$_REPO/.git/hooks/$_hook"
    chattr +i "$_REPO/.git/hooks/$_hook"
done
chattr +i "$_REPO/.git/hooks" "$_REPO/.git/config" "$_REPO/.git/info"

# These are not generated CI hooks. Exempt the worktree that commits, through
# the operator registry, so the commit itself is what is tested.
_entry="$(mktemp)"
printf 'version: 1\nexemptions:\n  - path: %s\n    reason: disposable guest worktree commit probe\n    added_by: e2e\n' \
    "$_WT-branch" > "$_entry"
write_registry "$_entry"
rm -f "$_entry"

_body="$(mktemp)"
cat > "$_body" <<'EOS'
set -euo pipefail
repo="$1"
wt="$2"
fail() { echo "ERROR: G37 $*" >&2; exit 1; }
blocked() {
    local rc=0 out=""
    out="$(git "$@" 2>&1)" || rc=$?
    if [[ $rc -eq 0 || "$out" != *BLOCKED* ]]; then
        fail "'git $*' was not blocked (rc=$rc): $out"
    fi
}
cd "$repo"
head_before="$(git rev-parse HEAD)"
branch_before="$(git rev-parse --abbrev-ref HEAD)"
# Uncommitted work in the main checkout: a misaimed reset would destroy it.
echo "unsaved work" >> base.txt
echo "untracked" > untracked.txt

git worktree add --detach "$wt-detach" HEAD~1
[[ "$(git -C "$wt-detach" rev-parse HEAD)" == "$(git rev-parse HEAD~1)" ]] || fail "detached HEAD is wrong"
[[ -f "$wt-detach/base.txt" && ! -e "$wt-detach/second.txt" ]] || fail "detached files are wrong"
echo "PASS: G37 add --detach"

git worktree add -b topic "$wt-branch"
[[ "$(git -C "$wt-branch" rev-parse --abbrev-ref HEAD)" == "topic" ]] || fail "new branch not checked out"
echo "PASS: G37 add -b <new-branch>"

git branch existing HEAD~1
git worktree add "$wt-existing" existing
[[ "$(git -C "$wt-existing" rev-parse --abbrev-ref HEAD)" == "existing" ]] || fail "existing branch not checked out"
echo "PASS: G37 add <path> <existing-branch>"

[[ "$(git rev-parse HEAD)" == "$head_before" ]] || fail "the main HEAD moved"
[[ "$(git rev-parse --abbrev-ref HEAD)" == "$branch_before" ]] || fail "the main branch changed"
[[ "$(tail -n 1 base.txt)" == "unsaved work" && -f untracked.txt ]] || fail "uncommitted work was lost"
echo "PASS: G37 the main checkout is untouched"

cd "$wt-branch"
[[ -z "$(git status --porcelain)" ]] || fail "a new worktree is not clean: $(git status --porcelain)"
echo edited >> base.txt
echo edited >> sub/deep/file.txt
echo new > sub/new.txt
echo "PASS: G37 the agent can edit files in the worktree"
if echo "locked: false" > config/policy.yaml; then fail "config/policy.yaml is writable"; fi
if rm -f config/policy.yaml; then fail "config/policy.yaml can be removed"; fi
[[ "$(stat -c '%U:%G' config config/policy.yaml)" == $'root:root\nroot:root' ]] || fail "policy is not root-owned"
echo "PASS: G37 policy files are locked in the worktree"
git add -A
topic_before="$(git rev-parse topic)"
touch reject-commit
if git commit -q -m "must not land"; then fail "a failing hook did not stop the commit"; fi
[[ "$(git rev-parse topic)" == "$topic_before" ]] || fail "a rejected commit landed"
rm reject-commit "$wt-hooks.log"
git commit -q -m "topic work"
[[ "$(cat "$wt-hooks.log")" == "pre-commit $wt-branch"$'\n'"commit-msg $wt-branch" ]] \
    || fail "the repository hooks did not run in the worktree: $(cat "$wt-hooks.log")"
echo "PASS: G37 the repository hooks run in the worktree and can stop a commit"
[[ "$(git log -1 --format=%s topic)" == "topic work" ]] || fail "the commit did not land on topic"
[[ -z "$(git status --porcelain)" ]] || fail "the worktree is dirty after the commit"
echo "PASS: G37 the agent can commit in the worktree"

cd "$repo"
[[ "$(git worktree list --porcelain | grep -c '^worktree ')" == "4" ]] || fail "list does not show 4 worktrees"
git worktree lock "$wt-detach"
git worktree list --porcelain | grep -q '^locked' || fail "lock had no effect"
git worktree unlock "$wt-detach"
if git worktree list --porcelain | grep -q '^locked'; then fail "the lock was not released"; fi
echo "PASS: G37 list, lock and release"

move_rc=0
move_out="$(git worktree move "$wt-detach" "$wt-moved" 2>&1)" || move_rc=$?
echo "G37 move rc=$move_rc: $move_out"
if [[ $move_rc -eq 0 ]]; then
    git -C "$wt-moved" status --short
    git worktree list
fi

blocked worktree add -f "$wt-force"
blocked worktree remove "$wt-branch"
blocked worktree prune
blocked worktree repair
for dir in "$repo" "$wt-branch"; do
    cd "$dir"
    blocked reset --hard --no-recurse-submodules
    blocked update-ref HEAD "$head_before"
    blocked symbolic-ref HEAD refs/heads/existing
done
echo "PASS: G37 destructive verbs and typed plumbing stay blocked"
[[ $move_rc -eq 0 ]] || fail "worktree move failed"
EOS
chmod 0755 "$_body"
_rc=0
runuser -u "$AGENT" -- bash "$_body" "$_REPO" "$_WT" || _rc=$?
rm -f "$_body"
if [[ "$_rc" -ne 0 ]]; then
    echo "ERROR: G37 agent worktree probe failed (rc=$_rc)" >&2
    exit 1
fi

for _name in branch existing moved; do
    git -C "$_REPO" worktree remove "$_WT-$_name"
    if [[ -e "$_WT-$_name" ]]; then
        echo "ERROR: G37 root could not remove $_WT-$_name" >&2
        exit 1
    fi
done
git -C "$_REPO" worktree prune
echo "PASS: G37 root removes and prunes worktrees"
echo "==> worktree gate complete"

#!/usr/bin/env bash
# Tier 3: attack-surface gates for the dedicated Git identity (SPEC-GIT-WSGIT 13).
# Root inside the disposable guest. Proves G9, G10, G11, G13 and the HOME
# override (S15). S11/S12 need the root-owned immutable key policy and are
# operator-only.
set -euo pipefail

_SELF="${BASH_SOURCE[0]:-$0}"
case "$_SELF" in /proc/self/fd/*) _SELF="${SHG_SCRIPT_PATH:-$_SELF}" ;; esac
_SCRIPT_DIR="$(cd "$(dirname "$_SELF")" && pwd)"
# shellcheck source=scripts/podman/lib/host-provision-e2e.sh
source "$_SCRIPT_DIR/lib/host-provision-e2e.sh" || exit 1

_GUARD_ROOT="${GUARD_ROOT:-$(hp_e2e_guard_root)}"
_WSROOT="$(cat "$WORKSPACE_GUARD_STATE_DIR/workspace-root")"
_PROBE_ROOT="$_WSROOT/.guard-surface-probe"
_OUTSIDE="$(mktemp -d)"
_CANARY="$(mktemp)"
AGENT="$HP_E2E_AGENT_USER"
# mktemp -d is 0700 root-owned. The agent must own it: `git init <target>` has
# to mkdir inside it, which needs write permission on the parent, not just
# traverse.
chmod 0755 "$_OUTSIDE"
chown "$AGENT:$AGENT" "$_OUTSIDE"
echo "==> guest CPUs: $(nproc)"

cleanup() {
    # G36 seals its probe repositories; rm cannot remove immutable paths.
    if [[ -d "$_PROBE_ROOT/g36" ]]; then
        chattr -R -i "$_PROBE_ROOT/g36"
    fi
    rm -rf "$_PROBE_ROOT" "$_OUTSIDE" "$_CANARY"
}
trap cleanup EXIT

install -d -m 0755 -o "$AGENT" -g "$AGENT" "$_PROBE_ROOT"
printf 'canary\n' > "$_CANARY"
chown root:root "$_CANARY"
chmod 0600 "$_CANARY"

echo "==> G9: symlink canary in .git is never followed (S1, S2)"
_g9="$_PROBE_ROOT/g9"
install -d -m 0755 -o "$AGENT" -g "$AGENT" "$_g9"
runuser -u "$AGENT" -- git -C "$_g9" init -q
ln -s "$_CANARY" "$_g9/.git/evil-link"
runuser -u "$AGENT" -- git -C "$_g9" status --short
_canary_owner="$(stat -c '%U:%G' "$_CANARY")"
_canary_mode="$(stat -c '%a' "$_CANARY")"
if [[ "$_canary_owner" != "root:root" || "$_canary_mode" != "600" ]]; then
    echo "ERROR: G9 canary changed: $_canary_owner $_canary_mode" >&2
    exit 1
fi
_canary_acl="$(getfacl -p -c "$_CANARY" 2>&1)"
if [[ "$_canary_acl" == *"user:wsgit:"* ]]; then
    echo "ERROR: G9 canary gained a wsgit ACL" >&2
    exit 1
fi
echo "PASS: G9 symlink canary owner, mode and ACL unchanged"

echo "==> G10: .git gitfile is a 0644 root-owned policy file (S3)"
_g10="$_PROBE_ROOT/g10"
install -d -m 0755 -o "$AGENT" -g "$AGENT" "$_g10"
runuser -u "$AGENT" -- git -C "$_g10" init -q
# A gitfile is a regular file holding `gitdir: <abs path>`, the shape Git
# writes for a submodule or linked worktree. Constructed directly to control
# its owner and mode; G37 (e2e-worktree.sh) covers a real `worktree add`.
# Agent-owned and world-writable so root:root 0644 is a real transition.
_g10_wt="$_PROBE_ROOT/g10-wt"
install -d -m 0755 -o "$AGENT" -g "$AGENT" "$_g10_wt"
runuser -u "$AGENT" -- bash -c "printf 'gitdir: %s\n' '$_g10/.git' > '$_g10_wt/.git'"
chmod 0666 "$_g10_wt/.git"
chown "$AGENT:$AGENT" "$_g10_wt/.git"
_g10_gitfile="$_g10_wt/.git"
_g10_rc=0
_g10_out="$(runuser -u "$AGENT" -- git -C "$_g10_wt" status --short 2>&1)" || _g10_rc=$?
_g10_stat="$(stat -c '%a %U:%G' "$_g10_gitfile")"
if [[ "$_g10_stat" != "644 root:root" ]]; then
    echo "ERROR: G10 gitfile wrong: $_g10_stat (expected 644 root:root)" >&2
    echo "G10 diag: git status rc=$_g10_rc out=$_g10_out" >&2
    echo "G10 diag: realdir=$(stat -c '%a %U:%G' "$_g10/.git")" >&2
    exit 1
fi
echo "PASS: G10 gitfile is 0644 root:root, not a directory mode"

echo "==> G11: out-of-scope repo runs capless as the caller, no grant (S4)"
_g11="$_OUTSIDE/repo"
install -d -m 0755 -o "$AGENT" -g "$AGENT" "$_g11"
runuser -u "$AGENT" -- git -C "$_g11" init -q
_g11_owner="$(stat -c '%U' "$_g11/.git")"
if [[ "$_g11_owner" != "$AGENT" ]]; then
    echo "ERROR: G11 out-of-scope .git owned by $_g11_owner, expected $AGENT" >&2
    exit 1
fi
_g11_acl="$(getfacl -p -c "$_g11" 2>&1)"
if [[ "$_g11_acl" == *"user:wsgit:"* ]]; then
    echo "ERROR: G11 out-of-scope repo gained a wsgit ACL" >&2
    exit 1
fi
echo "PASS: G11 out-of-scope repo untouched, no wsgit grant"

echo "==> G11b: init target outside the workspace is not granted from inside it"
_g11b="$_OUTSIDE/target"
_g11b_rc=0
_g11b_out="$(runuser -u "$AGENT" -- git -C "$_WSROOT" init -q "$_g11b" 2>&1)" || _g11b_rc=$?
if [[ "$_g11b_rc" -ne 0 ]]; then
    echo "ERROR: G11b init failed rc=$_g11b_rc out=$_g11b_out" >&2
    exit 1
fi
_g11b_acl="$(getfacl -p -c "$_g11b" 2>&1)"
if [[ "$_g11b_acl" == *"user:wsgit:"* ]]; then
    echo "ERROR: G11b caller-chosen init target gained a wsgit ACL" >&2
    exit 1
fi
_g11b_owner="$(stat -c '%U' "$_g11b")"
if [[ "$_g11b_owner" != "$AGENT" ]]; then
    echo "ERROR: G11b init target owned by $_g11b_owner, expected $AGENT" >&2
    exit 1
fi
echo "PASS: G11b init target outside the workspace is not granted"

echo "==> G13: guard execute ACL denies a non-fleet uid (S9)"
_g13_rc=0
_g13_out="$(runuser -u nobody -- /usr/bin/git --version 2>&1)" || _g13_rc=$?
if [[ $_g13_rc -eq 0 ]]; then
    echo "ERROR: G13 non-fleet uid executed the guard: $_g13_out" >&2
    exit 1
fi
echo "PASS: G13 non-fleet uid cannot execute the guard"

echo "==> S15: caller-set HOME does not reach real Git in scope"
_g15_home="$(mktemp -d)"
install -d -m 0755 -o "$AGENT" -g "$AGENT" "$_g15_home/.config/git"
printf '*.txt probe-marker\n' > "$_g15_home/.config/git/attributes"
chown -R "$AGENT:$AGENT" "$_g15_home"
_g15="$_PROBE_ROOT/g15"
install -d -m 0755 -o "$AGENT" -g "$AGENT" "$_g15"
runuser -u "$AGENT" -- git -C "$_g15" init -q
printf 'x\n' > "$_g15/probe.txt"
_g15_out="$(runuser -u "$AGENT" -- env HOME="$_g15_home" git -C "$_g15" check-attr probe-marker probe.txt 2>&1)"
# check-attr always echoes the attribute name. `unspecified` means the caller's
# HOME attributes file was NOT read; `set` means it leaked through.
if [[ "$_g15_out" != *"probe-marker: unspecified"* ]]; then
    echo "ERROR: S15 caller HOME leaked into real Git: $_g15_out" >&2
    rm -rf "$_g15_home"
    exit 1
fi
rm -rf "$_g15_home"
echo "PASS: S15 caller-set HOME overridden for the Git identity"

echo "==> S14: persistent trust store exists and is wsgit-owned 0700"
_state_stat="$(stat -c '%a %U:%G' /var/lib/workspace-guard-wsgit)"
if [[ "$_state_stat" != "700 wsgit:wsgit" ]]; then
    echo "ERROR: S14 state dir wrong: $_state_stat" >&2
    exit 1
fi
echo "PASS: S14 persistent trust store is 0700 wsgit:wsgit"

echo "==> G15: trust store is on persistent storage, not tmpfs (S14)"
# The regression being closed is TOFU after a host restart: a /run or tmpfs
# store is wiped, so pinning quietly resets. Assert the backing filesystem is
# durable and the path is the persistent one, not a runtime directory.
_g15_dir=/var/lib/workspace-guard-wsgit
_g15_fstype="$(stat -f -c '%T' "$_g15_dir")"
case "$_g15_fstype" in
    tmpfs|ramfs)
        echo "ERROR: G15 trust store is on $_g15_fstype; pinning would not survive a restart" >&2
        exit 1
        ;;
esac
case "$_g15_dir" in
    /var/lib/*) ;;
    *)
        echo "ERROR: G15 trust store is not under /var/lib: $_g15_dir" >&2
        exit 1
        ;;
esac
# wsgit must be able to write its own trust store, or pinning cannot accumulate.
runuser -u wsgit -- test -w "$_g15_dir"
echo "PASS: G15 trust store on $_g15_fstype under /var/lib, wsgit-writable"

echo "==> S6: no provisioned private key is wsgit-readable"
_key_root="$WORKSPACE_GUARD_STATE_DIR/ssh-keys"
if [[ -d "$_key_root" ]]; then
    for _key in "$_key_root"/*/id_ed25519; do
        [[ -f "$_key" ]] || continue
        _key_acl="$(getfacl -p -c "$_key" 2>&1)"
        if [[ "$_key_acl" == *"user:wsgit:"* ]]; then
            echo "ERROR: S6 $_key grants wsgit access" >&2
            exit 1
        fi
    done
fi
echo "PASS: S6 no private key grants wsgit access"

echo "==> G12: wsgit reaches the agent socket, never key material (S6, S7)"
# The production allowlist permits only git@github.com and the guest is offline.
# Pointing at the ALLOWED destination proves everything the guard controls:
# the wrapper accepts --origin-user from the Git identity, forwards the
# provisioned socket, and invokes ssh. DNS then fails, which is a network
# result, not a policy refusal. No allowlist entry is added or weakened.
_g12_keyroot=/usr/lib/workspace-guard/ssh-keys
_g12_sockdir=/run/workspace-guard-agents/$AGENT
_g12_sock="$_g12_sockdir/agent.sock"
_g12_tmp="$(mktemp -d)"
ssh-keygen -q -t ed25519 -N '' -f "$_g12_tmp/id_ed25519"
install -d -m 0755 -o root -g root "$_g12_keyroot/$AGENT"
install -m 0600 -o root -g root "$_g12_tmp/id_ed25519" "$_g12_keyroot/$AGENT/id_ed25519"
install -m 0644 -o root -g root "$_g12_tmp/id_ed25519.pub" "$_g12_keyroot/$AGENT/id_ed25519.pub"
rm -rf "$_g12_tmp"

_g12_agent_pid=""
g12_cleanup() {
    if [[ -n "$_g12_agent_pid" ]]; then
        local stop_rc=0
        kill "$_g12_agent_pid" 2>&1 || stop_rc=$?
        if [[ $stop_rc -ne 0 ]]; then
            echo "G12: agent stop returned rc=$stop_rc (already exited)" >&2
        fi
    fi
    rm -rf "$_g12_keyroot/$AGENT" "$_g12_sockdir"
    cleanup
}
trap g12_cleanup EXIT

setsid bash "$_GUARD_ROOT/scripts/lib/guard-ssh-agent.sh" "$AGENT" \
    > /tmp/g12-agent.log 2>&1 &
_g12_agent_pid=$!
_g12_waited=0
while [[ ! -S "$_g12_sock" ]]; do
    if [[ "$_g12_waited" -ge 100 ]]; then
        echo "ERROR: G12 agent socket never appeared; log: $(cat /tmp/g12-agent.log)" >&2
        exit 1
    fi
    sleep 0.1
    _g12_waited=$((_g12_waited + 1))
done

# The Git identity must not be able to read the key it authenticates with.
_g12_read_rc=0
runuser -u wsgit -- cat "$_g12_keyroot/$AGENT/id_ed25519" > /tmp/g12-keyread 2>&1 || _g12_read_rc=$?
if [[ "$_g12_read_rc" -eq 0 ]]; then
    echo "ERROR: G12 wsgit read the provisioned private key" >&2
    exit 1
fi

_g12="$_PROBE_ROOT/g12"
install -d -m 0755 -o "$AGENT" -g "$AGENT" "$_g12"
runuser -u "$AGENT" -- git -C "$_g12" init -q
_g12_rc=0
_g12_out="$(runuser -u "$AGENT" -- env SSH_AUTH_SOCK="$_g12_sock" \
    git -C "$_g12" ls-remote ssh://git@github.com/Independent-AI-Labs/WORKSPACE-GUARD.git 2>&1)" || _g12_rc=$?
for _refusal in \
    "ssh host not allowed" \
    "ssh user not allowed" \
    "SSH_AUTH_SOCK is not set" \
    "no provisioned key" \
    "agent socket unreachable" \
    "not responsive" \
    "does not name a socket" \
    "is only valid inside"
do
    if [[ "$_g12_out" == *"$_refusal"* ]]; then
        echo "ERROR: G12 credential path refused: $_refusal" >&2
        echo "G12 diag: rc=$_g12_rc out=$_g12_out" >&2
        exit 1
    fi
done
if [[ "$_g12_rc" -eq 0 ]]; then
    echo "ERROR: G12 ls-remote succeeded in an offline guest; expected a network failure" >&2
    exit 1
fi
case "$_g12_out" in
    *"Could not resolve hostname"*|*"Temporary failure in name resolution"*|*"Network is unreachable"*|*"Connection timed out"*|*"No address associated"*)
        ;;
    *)
        echo "ERROR: G12 failed for a non-network reason: $_g12_out" >&2
        exit 1
        ;;
esac
echo "PASS: G12 wsgit forwarded the agent socket and invoked ssh; key unreadable"

echo "==> S12: init/clone --template is blocked (caller-chosen hooks)"
_g12_tpl="$_OUTSIDE/tpl"
install -d -m 0755 -o "$AGENT" -g "$AGENT" "$_g12_tpl/hooks"
printf '#!/bin/sh\nexit 0\n' > "$_g12_tpl/hooks/pre-commit"
chmod 0755 "$_g12_tpl/hooks/pre-commit"
for _tpl_arg in "--template=$_g12_tpl" "--template $_g12_tpl"; do
    _g12_rc=0
    # shellcheck disable=SC2086
    _g12_out="$(runuser -u "$AGENT" -- git init -q $_tpl_arg "$_OUTSIDE/tpl-target" 2>&1)" || _g12_rc=$?
    if [[ "$_g12_rc" -eq 0 ]]; then
        echo "ERROR: S12 git init $_tpl_arg succeeded; template hooks were planted" >&2
        exit 1
    fi
    if [[ "$_g12_out" != *"--template"* ]]; then
        echo "ERROR: S12 refusal did not name --template: $_g12_out" >&2
        exit 1
    fi
    rm -rf "$_OUTSIDE/tpl-target"
done
echo "PASS: S12 init --template blocked in both spellings"

echo "==> G16: the ten S11 config keys are blocked (S11)"
_g16="$_PROBE_ROOT/g16"
install -d -m 0755 -o "$AGENT" -g "$AGENT" "$_g16"
runuser -u "$AGENT" -- git -C "$_g16" init -q
# Glob patterns are instantiated concretely; the rest are literal keys.
for _g16_key in \
    pager.pwn \
    uploadpack.packobjectshook \
    core.worktree \
    core.attributesfile \
    init.templatedir \
    core.bare \
    remote.origin.url \
    core.sharedrepository \
    interactive.difffilter \
    help.htmlpath
do
    _g16_rc=0
    _g16_out="$(runuser -u "$AGENT" -- git -C "$_g16" config "$_g16_key" /tmp/evil 2>&1)" || _g16_rc=$?
    if [[ "$_g16_rc" -eq 0 ]]; then
        echo "ERROR: G16 dangerous config key accepted: $_g16_key" >&2
        exit 1
    fi
    if [[ "$_g16_out" != *"$_g16_key"* ]]; then
        echo "ERROR: G16 refusal did not name $_g16_key: $_g16_out" >&2
        exit 1
    fi
done
echo "PASS: G16 all ten S11 config keys blocked"

echo "==> G36: an agent non-fast-forward merge completes in scope (REQ-GGUARD-183/236/239)"
# History is built outside the workspace, where commits are outside the CI
# contract (REQ-GGUARD-213), then cloned and fetched into an in-scope
# repository. `merge` is not a contract-checked subcommand, so the merge runs
# in scope with real Git confined as wsgit. Branch switching is sudo-gated, so
# the two diverging lines come from two source repositories.
#
# The parent directory gets the ACL guard_migrate_worktree_acls gives a
# repository root, so confined Git can create the clones. Root then seals their
# policy paths as an operator install does: without the immutable flag the
# post-exec reconcile fails every merge with exit 74.
_g36_root="$_PROBE_ROOT/g36"
install -d -m 0755 -o "$AGENT" -g "$AGENT" "$_g36_root"
setfacl -m "u:wsgit:rwX,m::rwX" "$_g36_root"
setfacl -d -m "u:wsgit:rwX,m::rwX" "$_g36_root"
_g36_setup="$(mktemp)"
cat > "$_g36_setup" <<'EOS'
set -euo pipefail
out="$1"
dst="$2"
git init -q -b work "$out/g36-a"
cd "$out/g36-a"
echo base > base.txt
git add base.txt
git commit -q -m base
git clone -q "$out/g36-a" "$out/g36-b"
echo ours > ours.txt
git add ours.txt
git commit -q -m ours
cd "$out/g36-b"
echo theirs > theirs.txt
git add theirs.txt
git commit -q -m theirs

git clone -q "$out/g36-a" "$dst"
git clone -q "$out/g36-a" "$dst-rebase"
EOS
chmod 0755 "$_g36_setup"
runuser -u "$AGENT" -- bash "$_g36_setup" "$_OUTSIDE" "$_g36_root/repo"
rm -f "$_g36_setup"
for _g36_repo in "$_g36_root/repo" "$_g36_root/repo-rebase"; do
    chattr +i "$_g36_repo/.git/hooks" "$_g36_repo/.git/config" "$_g36_repo/.git/info"
done

_g36_script="$(mktemp)"
cat > "$_g36_script" <<'EOS'
set -euo pipefail
out="$1"
dst="$2"
cd "$dst"
git fetch -q "$out/g36-b" work:refs/heads/theirs

# Real Git runs `git stash create` for every true merge (save_state in
# builtin/merge.c). The guard must authorize that child of the merge it allowed.
rc=0
merge_out="$(git merge --no-ff --no-edit theirs 2>&1)" || rc=$?
printf '%s\n' "$merge_out"
if [[ $rc -ne 0 || "$merge_out" == *BLOCKED* ]]; then
    echo "ERROR: G36 clean non-fast-forward merge failed (rc=$rc)" >&2
    exit 1
fi
if [[ "$(git rev-list --merges --count HEAD)" != "1" ]]; then
    echo "ERROR: G36 no merge commit was created" >&2
    exit 1
fi
echo "PASS: G36 clean non-fast-forward merge created a merge commit"

# A dirty tracked file makes `stash create` fork index plumbing, so this also
# proves the nested chain merge -> stash create -> update-index.
cd "$out/g36-b"
echo more > theirs2.txt
git add theirs2.txt
git commit -q -m theirs2
cd "$dst"
git fetch -q "$out/g36-b" work:refs/heads/theirs2
echo dirty >> base.txt
rc=0
merge_out="$(git merge --no-ff --no-edit theirs2 2>&1)" || rc=$?
printf '%s\n' "$merge_out"
if [[ $rc -ne 0 || "$merge_out" == *BLOCKED* ]]; then
    echo "ERROR: G36 non-fast-forward merge with a dirty tree failed (rc=$rc)" >&2
    exit 1
fi
if [[ "$(git rev-list --merges --count HEAD)" != "2" ]]; then
    echo "ERROR: G36 the dirty-tree merge created no merge commit" >&2
    exit 1
fi
if [[ "$(tail -n 1 base.txt)" != "dirty" ]]; then
    echo "ERROR: G36 the local change did not survive the merge" >&2
    exit 1
fi
echo "PASS: G36 dirty-tree merge completed and kept the local change"

# The same verbs typed by the caller stay denied: the authorization follows
# the parent the guard launched, never the verb.
for typed in "stash create" "stash apply" "update-index --refresh" "update-ref refs/heads/x HEAD"; do
    rc=0
    # shellcheck disable=SC2086
    typed_out="$(git $typed 2>&1)" || rc=$?
    if [[ $rc -eq 0 || "$typed_out" != *BLOCKED* ]]; then
        echo "ERROR: G36 typed 'git $typed' was not blocked (rc=$rc): $typed_out" >&2
        exit 1
    fi
done
echo "PASS: G36 typed stash and plumbing verbs stay blocked"

# REQ-GGUARD-064 through the broker: a diverged `pull --rebase` in scope. The
# clone holds base+ours; the other source holds base+theirs+theirs2. Git forks
# `rebase --onto`, which only the attested pull parent authorizes.
#
# Nothing is fetched beforehand, so the pull itself must transfer the objects.
# That covers the chain pull -> fetch -> upload-pack -> pack-objects, where the
# fetch guard once leaked its own GIT_DIR into the source-side helpers.
cd "$dst-rebase"
if git cat-file -e "$(git -C "$out/g36-b" rev-parse work)"; then
    echo "ERROR: G36 the objects are already present; the pull would prove nothing" >&2
    exit 1
fi
rc=0
pull_out="$(git pull --rebase "$out/g36-b" work 2>&1)" || rc=$?
printf '%s\n' "$pull_out"
if [[ $rc -ne 0 || "$pull_out" == *BLOCKED* ]]; then
    echo "ERROR: G36 diverged pull --rebase failed in scope (rc=$rc)" >&2
    exit 1
fi
if [[ "$(git rev-list --count HEAD)" != "4" || "$(git rev-list --merges --count HEAD)" != "0" ]]; then
    echo "ERROR: G36 pull --rebase did not replay the local commit linearly" >&2
    exit 1
fi
echo "PASS: G36 diverged pull --rebase replayed the local commit"
rc=0
typed_out="$(git rebase --onto HEAD~1 HEAD~2 2>&1)" || rc=$?
if [[ $rc -eq 0 || "$typed_out" != *BLOCKED* ]]; then
    echo "ERROR: G36 typed 'git rebase --onto' was not blocked (rc=$rc): $typed_out" >&2
    exit 1
fi
echo "PASS: G36 typed rebase --onto stays blocked"
EOS
chmod 0755 "$_g36_script"
_g36_rc=0
runuser -u "$AGENT" -- bash "$_g36_script" "$_OUTSIDE" "$_g36_root/repo" || _g36_rc=$?
rm -f "$_g36_script"
if [[ "$_g36_rc" -ne 0 ]]; then
    echo "ERROR: G36 agent merge probe failed (rc=$_g36_rc)" >&2
    exit 1
fi

echo "==> attack-surface gates complete"

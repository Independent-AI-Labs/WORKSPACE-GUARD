#!/usr/bin/env bash
# Install fault gate: a failed install must leave the live guard as it was.
#
# Run by e2e-host-exec.sh as root in a disposable guest, with the guard
# installed. Each case breaks the installer from the outside (a PATH wrapper, a
# missing client, a stand-in guard, a failing next installer, a signal). The
# installer has no test hook. After each case every live file must be the same
# inode with the same content, mode, capabilities, ACL and flags, the agent must
# still be blocked, and no staged or saved copy may remain.
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
    echo "ERROR: e2e-install-faults.sh requires root inside the guest" >&2
    exit 1
fi

_GUARD_ROOT="${GUARD_ROOT:-/projects/WORKSPACE-GUARD}"
_CI_ROOT="${CI_ROOT:-/opt/workspace-ci}"
_AGENT="${HP_E2E_AGENT_USER:-agent}"
_STATE="${WORKSPACE_GUARD_STATE_DIR:-/usr/lib/workspace-guard}"
_CLIENT="$_GUARD_ROOT/target/release/workspace-exec-client"
_INSTALL=(env CI_DIR="$_CI_ROOT" WORKSPACE_GUARD_ROOT="$_GUARD_ROOT"
    GUARD_NONINTERACTIVE=1 GUARD_PROVISION_CONTEXT=1 GUARD_FORCE_RECONCILE=1)
_LIVE=(
    /usr/bin/git
    /usr/lib/git-core/git
    /usr/bin/git-upload-pack
    /usr/bin/git-receive-pack
    /usr/bin/git-upload-archive
    "$_STATE/git-ssh-wrapper"
    /usr/lib/workspace-guard/hookbin/bash
    /usr/lib/workspace-guard/sealed/git
)

work="$(mktemp -d)"
chmod 0755 "$work"
client_moved=0
cleanup() {
    if [[ $client_moved -eq 1 ]]; then
        mv -f -- "$work/exec-client" "$_CLIENT"
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT

fail() {
    echo "ERROR: $*" >&2
    exit 1
}

snapshot() {
    local path
    for path in "${_LIVE[@]}"; do
        stat -c '%n inode=%i mode=%a owner=%U:%G' "$path"
        if [[ -L "$path" ]]; then
            readlink "$path"
            continue
        fi
        sha256sum "$path"
        getcap "$path"
        getfacl -p -c "$path"
        lsattr -d "$path"
    done
    dpkg-divert --list '*git*'
}

assert_no_leftovers() {
    local found
    found="$(find /usr/bin /usr/lib/git-core /usr/lib/workspace-guard "$_STATE" \
        \( -name '.*.guard-new' -o -name '.*.guard-old' \) -print)"
    [[ -z "$found" ]] || fail "$1: staged or saved files remain: $found"
}

assert_agent_blocked() {
    local rc=0 out
    out="$(runuser -u "$_AGENT" -- git -C "$work/repo" reset --hard 2>&1)" || rc=$?
    [[ $rc -ne 0 ]] || fail "$1: the agent ran git reset --hard"
    [[ "$out" == *BLOCKED* || "$out" == *blocked* ]] \
        || fail "$1: reset --hard failed for another reason: $out"
    [[ "$(cat "$work/repo/f")" == "uncommitted" ]] || fail "$1: uncommitted work was lost"
}

# Usage: expect_unchanged <case> <expected-output> <rc>
expect_unchanged() {
    local name="$1" want="$2" rc="$3"
    if [[ $rc -eq 0 ]]; then
        cat "$work/out"
        fail "$name: the install succeeded"
    fi
    if ! grep -qF -- "$want" "$work/out"; then
        cat "$work/out"
        fail "$name: the install failed for another reason (want: $want)"
    fi
    if grep -qF 'STILL UNGUARDED' "$work/out"; then
        fail "$name: the message calls a guarded host unguarded"
    fi
    snapshot > "$work/after"
    if ! diff -u "$work/before" "$work/after"; then
        cat "$work/out"
        fail "$name: live files changed"
    fi
    assert_no_leftovers "$name"
    assert_agent_blocked "$name"
    echo "PASS: $name: the old guard is unchanged and still blocks"
}

install_guard() {
    "$@" bash "$_GUARD_ROOT/scripts/install-git-guard" install-host-exec > "$work/out" 2>&1
}

install -d -m 0755 -o "$_AGENT" -g "$_AGENT" "$work/repo"
runuser -u "$_AGENT" -- bash -c '
    set -euo pipefail
    cd "$1"
    git init -q
    printf "committed\n" > f
    git add f
    git commit -q -m one
    printf "uncommitted\n" > f
' _ "$work/repo"
assert_agent_blocked "baseline"
assert_no_leftovers "baseline"
snapshot > "$work/before"

real_lsattr="$(command -v lsattr)"
mkdir "$work/broken" "$work/slow"
cat > "$work/broken/lsattr" <<'EOF'
#!/bin/bash
echo "lsattr: injected failure" >&2
exit 1
EOF
cat > "$work/slow/lsattr" <<EOF
#!/bin/bash
if [[ ! -e "$work/scanning" ]]; then
    : > "$work/scanning"
    sleep 5
fi
exec "$real_lsattr" "\$@"
EOF
chmod 0755 "$work/broken/lsattr" "$work/slow/lsattr"

# 1. The repository scan fails. This is the 2027-01-01 incident.
rc=0
install_guard "${_INSTALL[@]}" PATH="$work/broken:$PATH" || rc=$?
expect_unchanged "scan failure" "cannot read file attributes" "$rc"

# 2. A release file is missing while the new guard is being staged.
mv -- "$_CLIENT" "$work/exec-client"
client_moved=1
rc=0
install_guard "${_INSTALL[@]}" || rc=$?
mv -- "$work/exec-client" "$_CLIENT"
client_moved=0
expect_unchanged "missing client" "exec client not built" "$rc"

# 3. The new guard blocks nothing. Only the staged test can notice.
cp /bin/true "$work/standin"
printf 'capability\n' > "$work/standin.mode"
rc=0
install_guard "${_INSTALL[@]}" GUARD_BIN="$work/standin" || rc=$?
expect_unchanged "guard that blocks nothing" "The staged guard failed its tests" "$rc"

# 4. The next installer fails after the new git guard went live.
printf '#!/bin/bash\nexit 1\n' > "$work/next"
rc=0
install_guard "${_INSTALL[@]}" GUARD_NEXT_INSTALLER="$work/next" || rc=$?
expect_unchanged "failure after the swap" "$work/next failed" "$rc"

# 5. The operator interrupts the scan.
rm -f "$work/scanning"
env "${_INSTALL[@]:1}" PATH="$work/slow:$PATH" \
    bash "$_GUARD_ROOT/scripts/install-git-guard" install-host-exec > "$work/out" 2>&1 &
pid=$!
for ((i = 0; i < 600; i++)); do
    [[ ! -e "$work/scanning" ]] || break
    sleep 0.1
done
[[ -e "$work/scanning" ]] || fail "interrupt: the scan never started"
kill -TERM "$pid"
rc=0
wait "$pid" || rc=$?
expect_unchanged "interrupt during the scan" "Install failed" "$rc"

# 6. A good install replaces the guard, and git never disappears meanwhile.
# Usage: watch_for_gap <done-file> <gap-file>
watch_for_gap() {
    while [[ ! -e "$1" ]]; do
        if [[ ! -e /usr/bin/git || ! -e /usr/lib/git-core/git ]]; then
            : > "$2"
        fi
    done
}
watch_for_gap "$work/done" "$work/gap" &
watcher=$!
rc=0
install_guard "${_INSTALL[@]}" || rc=$?
: > "$work/done"
wait "$watcher"
if [[ $rc -ne 0 ]]; then
    cat "$work/out"
    fail "good install failed (rc=$rc)"
fi
[[ ! -e "$work/gap" ]] || fail "good install: a live git path was missing for a moment"
old_inode="$(grep -m1 -o 'inode=[0-9]*' "$work/before")"
[[ "$old_inode" != "inode=$(stat -c %i /usr/bin/git)" ]] || fail "good install: the guard was not replaced"
assert_no_leftovers "good install"
assert_agent_blocked "good install"
echo "PASS: good install: swapped without a gap"
echo "==> e2e-install-faults complete"

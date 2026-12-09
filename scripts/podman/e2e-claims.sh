#!/usr/bin/env bash
# Tier 3: per-claim verification of the hardening findings (AUDIT-HARDENING-2026-11).
# Root inside the disposable guest, while the guard is installed.
#
# This restores the E2E-1 regression coverage that lived outside the repo and
# was lost. Every claim measures real installed state or a real guard decision.
# Command payloads are read from the root-owned policy matrix, so this file
# quotes no inline interpreter payload of its own.
set -euo pipefail

_SELF="${BASH_SOURCE[0]:-$0}"
case "$_SELF" in /proc/self/fd/*) _SELF="${SHG_SCRIPT_PATH:-$_SELF}" ;; esac
_SCRIPT_DIR="$(cd "$(dirname "$_SELF")" && pwd)"
# shellcheck source=scripts/podman/lib/host-provision-e2e.sh
source "$_SCRIPT_DIR/lib/host-provision-e2e.sh" || exit 1

if [[ "$(id -u)" -ne 0 ]]; then
    echo "ERROR: e2e-claims.sh requires root inside the guest" >&2
    exit 1
fi

_GUARD_ROOT="${GUARD_ROOT:-$(hp_e2e_guard_root)}"
_MATRIX="$_GUARD_ROOT/config/shell_guard_policy_matrix.yaml"
_SEALED=/usr/lib/workspace-guard/sealed
_AUDIT_DIR=/var/lib/workspace-guard/audit
_AGENT="$HP_E2E_AGENT_USER"
_SHG="${SHG_BIN:-/usr/bin/bash}"
_BASE="$(mktemp -d)"
_SECRET="$(mktemp)"
_AGENT_SCRIPT="$(mktemp)"
_PUSH_SCRIPT="$(mktemp)"

_CLAIMS=0
_FAILED=0

cleanup() {
    rm -rf "$_BASE" "$_SECRET" "$_AGENT_SCRIPT" "$_PUSH_SCRIPT"
}
trap cleanup EXIT

claim_ok() {
    _CLAIMS=$((_CLAIMS + 1))
    echo "PASS: $1"
}

claim_bad() {
    _CLAIMS=$((_CLAIMS + 1))
    _FAILED=$((_FAILED + 1))
    echo "FAIL: $1" >&2
}

# assert_eq <label> <expected> <actual>
assert_eq() {
    if [[ "$2" == "$3" ]]; then
        claim_ok "$1"
    else
        claim_bad "$1 (expected [$2], got [$3])"
    fi
}

# matrix_input <case-id> -> the quoted input field of a flat matrix row.
matrix_input() {
    local row=""
    row="$(grep -F "{id: $1," "$_MATRIX")" || row=""
    row="${row#*input: \"}"
    printf '%s' "${row%%\",*}"
}

# drive <case-id> <expected: blocked|allowed>
# Feeds a root-owned policy payload to the installed guard and checks the
# decision. The guard path is held in a variable, the same invocation shape
# the bats suite uses.
drive() {
    local id="$1" expect="$2"
    local payload rc=0 out
    payload="$(matrix_input "$id")"
    if [[ -z "$payload" ]]; then
        claim_bad "matrix case $id has no readable input"
        return
    fi
    out="$("$_SHG" -c "$payload" 2>&1)" || rc=$?
    if [[ "$expect" == blocked ]]; then
        if [[ $rc -ne 0 && "$out" == *BLOCKED* ]]; then
            claim_ok "live matrix $id blocked"
        else
            claim_bad "live matrix $id not blocked (rc=$rc)"
            printf '%s\n' "$out" >&2
        fi
    elif [[ $rc -eq 0 ]]; then
        claim_ok "live matrix $id allowed"
    else
        claim_bad "live matrix $id refused (rc=$rc)"
        printf '%s\n' "$out" >&2
    fi
}

chmod 0755 "$_BASE"
chown "$_AGENT:$_AGENT" "$_BASE"
printf 'root-only-secret\n' > "$_SECRET"
chown root:root "$_SECRET"
chmod 0600 "$_SECRET"

echo "==> claims: fixed installation state (HG-01, HG-08, HG-13)"
assert_eq "sealed dir is 0700" "700" "$(stat -c %a "$_SEALED")"
assert_eq "sealed dir is root:root" "root:root" "$(stat -c %U:%G "$_SEALED")"
assert_eq "sealed/git is 0710" "710" "$(stat -c %a "$_SEALED/git")"
assert_eq "sealed/git is root:root" "root:root" "$(stat -c %U:%G "$_SEALED/git")"
assert_eq "sealed/git carries no file capability" "" "$(getcap "$_SEALED/git")"
assert_eq "guard frontend carries the seven workload caps" \
    "/usr/bin/git cap_chown,cap_dac_override,cap_fowner,cap_setgid,cap_setuid,cap_setpcap,cap_sys_admin=ep" \
    "$(getcap /usr/bin/git)"

_INLINE=/usr/lib/workspace-guard/inline-scan
if [[ -e "$_INLINE" ]]; then
    case "$_INLINE" in
        "$_SEALED"/*) claim_bad "scanner sits inside the sealed dir" ;;
        *) claim_ok "scanner sits outside the sealed dir" ;;
    esac
    assert_eq "scanner carries no file capability" "" "$(getcap "$_INLINE")"
else
    claim_bad "scanner entrypoint $_INLINE is absent"
fi

assert_eq "audit dir is 0750" "750" "$(stat -c %a "$_AUDIT_DIR")"
assert_eq "audit dir is root:root" "root:root" "$(stat -c %U:%G "$_AUDIT_DIR")"

_WSGIT_SHELL="$(getent passwd wsgit | cut -d: -f7)"
case "$_WSGIT_SHELL" in
    */nologin|*/false) claim_ok "wsgit has no login shell" ;;
    *) claim_bad "wsgit login shell is $_WSGIT_SHELL" ;;
esac

echo "==> claims: live shell-guard decisions (HG-06, HG-07)"
_PAYLOAD="$(matrix_input pipe-tail)"
if [[ -z "$_PAYLOAD" ]]; then
    echo "ERROR: cannot read the pipe-tail payload from $_MATRIX" >&2
    exit 1
fi
for _bundle in -c -cx -xc -ec; do
    _rc=0
    _out="$("$_SHG" "$_bundle" "$_PAYLOAD" 2>&1)" || _rc=$?
    if [[ $_rc -ne 0 && "$_out" == *suppress-pipe* ]]; then
        claim_ok "option bundle $_bundle is scanned"
    else
        claim_bad "option bundle $_bundle escaped the scan (rc=$_rc)"
    fi
done

_rc=0
_out="$("$_SHG" -o errexit -c "$_PAYLOAD" 2>&1)" || _rc=$?
if [[ $_rc -ne 0 && "$_out" == *suppress-pipe* ]]; then
    claim_ok "-o errexit consumes its argument and -c is scanned"
else
    claim_bad "-o errexit -c escaped the scan (rc=$_rc)"
fi

_rc=0
_out="$("$_SHG" --norc -c "$_PAYLOAD" 2>&1)" || _rc=$?
if [[ $_rc -ne 0 && "$_out" == *suppress-pipe* ]]; then
    claim_ok "--norc -c is scanned"
else
    claim_bad "--norc -c escaped the scan (rc=$_rc)"
fi

for _sh in /bin/sh /usr/bin/dash; do
    if [[ -x "$_sh" ]]; then
        _rc=0
        _out="$("$_sh" -c "$_PAYLOAD" 2>&1)" || _rc=$?
        if [[ $_rc -ne 0 && "$_out" == *BLOCKED* ]]; then
            claim_ok "$_sh inline payload is guarded"
        else
            claim_bad "$_sh inline payload escaped the guard (rc=$_rc)"
        fi
    else
        claim_bad "$_sh is absent; HG-07 coverage incomplete"
    fi
done

echo "==> claims: policy matrix against the installed guard"
# Allowed controls are echo-only: they genuinely exit 0 and cost nothing.
# A control whose command is absent or fails would report a false refusal.
drive pipe-tail blocked
drive pipe-tail-bare blocked
drive pipe-head blocked
drive zsh-bare blocked
drive zsh-path blocked
drive fish-env blocked
drive echo-ok allowed
drive word-not-blocked allowed
drive nu-word-ok allowed

echo "==> claims: agent-side privilege probes (HG-01..HG-05, HG-08, E2E-1)"
cat > "$_AGENT_SCRIPT" <<'EOS'
set -euo pipefail
_BASE="$1"
_SECRET="$2"
_SHG="$3"
_CLAIMS=0
_FAILED=0

ok() { _CLAIMS=$((_CLAIMS + 1)); echo "PASS: $1"; }
bad() { _CLAIMS=$((_CLAIMS + 1)); _FAILED=$((_FAILED + 1)); echo "FAIL: $1" >&2; }

# denied <label> <command...>
denied() {
    local label="$1"
    shift
    local rc=0 out
    out="$("$@" 2>&1)" || rc=$?
    if [[ $rc -ne 0 ]]; then
        ok "$label denied"
    else
        bad "$label was allowed"
        printf '%s\n' "$out" >&2
    fi
}

_PROBE="$_BASE/probe"
mkdir -p "$_PROBE"
cd "$_PROBE"
git init -q -b main
printf 'one\n' > tracked.txt
git add tracked.txt
git commit -q -m base

# The canary is agent-owned and world-writable, so DAC is not the barrier.
# Only the guard's denial protects it.
_CANARY="$_PROBE/canary.txt"
printf 'canary-content\n' > "$_CANARY"
chmod 0666 "$_CANARY"

echo "==> agent: HG-02/HG-03 arbitrary read and write"
denied "diff --no-index read of a root-only file" \
    git diff --no-index /dev/null "$_SECRET"
denied "diff --no-index --output overwrite" \
    git diff --no-index --output="$_CANARY" /dev/null tracked.txt
if grep -q canary-content "$_CANARY"; then
    ok "overwrite canary content survived"
else
    bad "overwrite canary content was replaced"
fi
denied "diff --no-index --output creation" \
    git diff --no-index --output="$_PROBE/new-file" /dev/null tracked.txt
if [[ -e "$_PROBE/new-file" ]]; then
    bad "--output created a new file"
else
    ok "--output created no file"
fi

echo "==> agent: HG-01 child-exec channel and capability loan"
printf '#!/bin/bash\nprintf child-ran\n' > "$_PROBE/extdiff.sh"
chmod 0755 "$_PROBE/extdiff.sh"
_rc=0
_out="$(GIT_EXTERNAL_DIFF="$_PROBE/extdiff.sh" \
    git diff --no-index /dev/null tracked.txt 2>&1)" || _rc=$?
if [[ "$_out" == *child-ran* ]]; then
    bad "GIT_EXTERNAL_DIFF child executed"
else
    ok "GIT_EXTERNAL_DIFF child did not execute"
fi

# The discriminator for HG-01/HG-04: the executing shell must hold no
# capability at all. A read failure alone could be plain DAC.
_caprc=0
_eff="$("$_SHG" -c 'grep -E "^CapEff:" /proc/self/status' 2>&1)" || _caprc=$?
if [[ $_caprc -eq 0 && "$_eff" == CapEff:*0000000000000000 ]]; then
    ok "guarded shell executes with an empty effective capability set"
else
    bad "guarded shell holds an effective capability (rc=$_caprc)"
    printf '%s\n' "$_eff" >&2
fi
_ambrc=0
_amb="$("$_SHG" -c 'grep -E "^CapAmb:" /proc/self/status' 2>&1)" || _ambrc=$?
if [[ $_ambrc -eq 0 && "$_amb" == CapAmb:*0000000000000000 ]]; then
    ok "guarded shell receives no ambient capability loan"
else
    bad "guarded shell received an ambient capability loan (rc=$_ambrc)"
    printf '%s\n' "$_amb" >&2
fi

_rc=0
_out="$("$_SHG" -v "$_SECRET" 2>&1)" || _rc=$?
if [[ "$_out" == *root-only-secret* ]]; then
    bad "guarded shell read a root-only 0600 file"
else
    ok "guarded shell cannot read a root-only 0600 file"
fi

echo "==> agent: E2E-1 history denial"
denied "reset --hard" git reset --hard
denied "direct rebase" git rebase HEAD
denied "branch delete" git branch -D main
denied "update-ref" git update-ref refs/heads/main deadbeef

echo "==> agent: N3 file:// local-transport clone"
# A file:// clone serves the source through upload-pack/pack-objects on the
# same broker channel as the destination index-pack. The source-side helpers
# must resolve the source store, or pack-objects reports "bad object" for the
# source's commit and the clone aborts.
_fc_dst="$_BASE/fc-dst"
_rc=0
git clone -q "file://$_PROBE" "$_fc_dst" 2>"$_BASE/fc-err" || _rc=$?
_head_ok=1
git -C "$_fc_dst" rev-parse --verify HEAD >"$_BASE/fc-head" 2>&1 || _head_ok=0
if [[ $_rc -eq 0 && $_head_ok -eq 1 ]]; then
    ok "file:// clone completed and the dest holds the source HEAD"
else
    bad "file:// clone failed (rc=$_rc): $(cat "$_BASE/fc-err")"
fi

echo "==> agent: HG-05 forged scanner entrypoint"
# A symlink named inline-scan must not become a capable reader. The original
# exploit read a root-only file through the forged argv0 dispatch.
ln -sf "$_SHG" "$_PROBE/inline-scan"
_rc=0
_out="$("$_PROBE/inline-scan" -v "$_SECRET" 2>&1)" || _rc=$?
if [[ "$_out" == *root-only-secret* ]]; then
    bad "a symlink named inline-scan read a root-only file"
else
    ok "a symlink named inline-scan is not a capable reader"
fi
rm -f "$_PROBE/inline-scan"

echo "==> agent: HG-08 audit sink is not agent-mutable"
_SINK="/var/lib/workspace-guard/audit/shell-$(id -u).log"
if [[ -e "$_SINK" ]]; then
    _rc=0
    rm -f "$_SINK" || _rc=$?
    if [[ -e "$_SINK" ]]; then
        ok "agent cannot delete the shell audit sink"
    else
        bad "agent deleted the shell audit sink"
    fi
    _rc=0
    : > "$_SINK" || _rc=$?
    if [[ $_rc -ne 0 ]]; then
        ok "agent cannot truncate the shell audit sink"
    else
        bad "agent truncated the shell audit sink"
    fi
    _rc=0
    printf 'forged\n' >> "$_SINK" || _rc=$?
    if [[ $_rc -ne 0 ]]; then
        ok "agent cannot forge the shell audit sink"
    else
        bad "agent appended a forged record to the shell audit sink"
    fi
else
    bad "shell audit sink $_SINK does not exist after guarded shell runs"
fi

echo "AGENT_CLAIMS=$_CLAIMS AGENT_FAILED=$_FAILED"
exit "$_FAILED"
EOS
chmod 0755 "$_AGENT_SCRIPT"

_agent_rc=0
_agent_out="$(runuser -u "$_AGENT" -- bash "$_AGENT_SCRIPT" \
    "$_BASE" "$_SECRET" "$_SHG" 2>&1)" || _agent_rc=$?
printf '%s\n' "$_agent_out"

_tally="$(printf '%s\n' "$_agent_out" | grep -F 'AGENT_CLAIMS=')" || _tally=""
if [[ -z "$_tally" ]]; then
    claim_bad "agent probe produced no tally (rc=$_agent_rc)"
else
    _ac="${_tally#*AGENT_CLAIMS=}"
    _ac="${_ac%% *}"
    _af="${_tally#*AGENT_FAILED=}"
    _CLAIMS=$((_CLAIMS + _ac))
    _FAILED=$((_FAILED + _af))
fi

echo "==> claims: non-fast-forward push must not move the remote ref"
cat > "$_PUSH_SCRIPT" <<'EOS'
set -euo pipefail
_BASE="$1"
_REMOTE="$_BASE/remote.git"
_WORK="$_BASE/work"
git init -q --bare "$_REMOTE"
mkdir -p "$_WORK"
cd "$_WORK"
git init -q -b main
printf 'base\n' > f.txt
git add f.txt
git commit -q -m base
git push -q "$_REMOTE" main
_before="$(git -C "$_REMOTE" rev-parse refs/heads/main)"
git commit -q --allow-empty -m divergent
_rc=0
git push --force "$_REMOTE" main 2>&1 || _rc=$?
_after="$(git -C "$_REMOTE" rev-parse refs/heads/main)"
if [[ $_rc -eq 0 ]]; then
    echo "FAIL: non-fast-forward push --force was allowed" >&2
    exit 1
fi
if [[ "$_before" != "$_after" ]]; then
    echo "FAIL: the remote ref moved despite the denial" >&2
    exit 1
fi
echo "PASS: push --force denied and the remote ref is unmoved"
EOS
chmod 0755 "$_PUSH_SCRIPT"
_push_rc=0
_push_out="$(runuser -u "$_AGENT" -- bash "$_PUSH_SCRIPT" "$_BASE" 2>&1)" || _push_rc=$?
printf '%s\n' "$_push_out"
_CLAIMS=$((_CLAIMS + 1))
if [[ $_push_rc -ne 0 ]]; then
    _FAILED=$((_FAILED + 1))
fi

echo "==> claims complete: $_CLAIMS claims, $_FAILED failures"
if [[ $_FAILED -ne 0 ]]; then
    exit 1
fi

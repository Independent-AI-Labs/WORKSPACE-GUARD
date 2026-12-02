#!/usr/bin/env bash
# 31-audit-sink-provisioning.bats: regressions for the audit sink directory and
# per-UID sink files. Split out of 11-regression.bats so the sink provisioning
# boundary has one home. The bugs fixed were:
#   17. the sink was writable by a privileged process, so brokered-exec evidence
#       could be truncated (REQ-GGUARD-222, SPEC-AUDIT 6.1).
#   22. deploy-guard sourced the audit lib alone and aborted under set -u on an
#       identity constant owned by guard-drift.sh (REQ-GGUARD-225).
#   23. install-shell-guard re-provisioned the already-sealed sink directory and
#       aborted the deploy with EPERM (REQ-GGUARD-226).

load lib/harness

setup()    { guard_setup; }
teardown() { guard_teardown; }

# --- Regression 17: the audit sink is kernel append-only ---

@test "regression: audit sink provisioning seals every uid append-only" {
    # The broker approves executions the user never typed, so the log is the
    # primary evidence. Without FS_APPEND_FL a privileged process can truncate
    # it. The guard lacks CAP_LINUX_IMMUTABLE, so only the installer sets it.
    local f="$GUARD_ROOT/scripts/lib/guard-install-audit.sh"
    rg -qF 'chattr +a "$target"' "$f" 2>"$DEVNULL"
    rg -qF 'chattr +a "$dir"' "$f" 2>"$DEVNULL"
    # wsgit is a nologin uid the fleet enumeration excludes; its sink must still
    # pre-exist, because open_locked fails closed on a file without the flag.
    rg -qF 'wsgit_uid="$(id -u "$GUARD_WSGIT_USER")"' "$f" 2>"$DEVNULL"
    local s="$GUARD_ROOT/git-guard/src/audit_sink.rs"
    rg -qF 'audit sink file is not append-only' "$s" 2>"$DEVNULL"
    rg -qF 'FS_APPEND_FL' "$s" 2>"$DEVNULL"
    # The drift checker must report a missing flag on the directory and on every
    # per-uid git sink, not only on the sealed binaries.
    local d="$GUARD_ROOT/scripts/lib/guard-drift.sh"
    rg -qF 'append-only flag not set on $_sink' "$d" 2>"$DEVNULL"
    rg -qF "git-*.log" "$d" 2>"$DEVNULL"
}

# --- Regression 22: deploy-guard's standalone audit-sink source path ---

@test "regression: deploy-guard provisions audit sinks without guard-drift.sh" {
    # deploy-guard sources lib/guard-install-audit.sh alone and calls
    # guard_install_audit_sinks before any installer runs. The identity
    # constants must resolve from guard-wsgit.sh. A dependency on
    # guard-drift.sh aborts the whole deploy under set -u, which is how the
    # exec-client install was skipped and every clone kept failing with EPERM.
    local bin="$TEST_TMPDIR/bin" runner="$TEST_TMPDIR/run-sinks.sh"
    mkdir -p "$bin"
    # The harness id stub always answers 0, which would hide the wsgit sink
    # behind the root one. Answer a distinct uid for the Git identity.
    {
        printf '%s\n' '#!/bin/bash'
        printf '%s\n' 'if [ "${1:-}" = "-u" ] && [ "${2:-}" = "wsgit" ]; then'
        printf '%s\n' '    echo 997'
        printf '%s\n' '    exit 0'
        printf '%s\n' 'fi'
        printf '%s\n' 'echo 0'
    } > "$bin/id"
    # Real install -o root needs root; the suite runs unprivileged.
    {
        printf '%s\n' '#!/bin/bash'
        printf '%s\n' 'mode=""'
        printf '%s\n' 'while [ $# -gt 0 ]; do'
        printf '%s\n' '    case "$1" in'
        printf '%s\n' '        -m) mode="$2"; shift 2 ;;'
        printf '%s\n' '        -o|-g) shift 2 ;;'
        printf '%s\n' '        *) break ;;'
        printf '%s\n' '    esac'
        printf '%s\n' 'done'
        printf '%s\n' 'cp "$1" "$2"'
        printf '%s\n' 'if [ -n "$mode" ]; then chmod "$mode" "$2"; fi'
        printf '%s\n' 'exit 0'
    } > "$bin/install"
    chmod +x "$bin/id" "$bin/install"
    {
        printf '%s\n' 'set -euo pipefail'
        printf 'export PATH="%s:$PATH"\n' "$bin"
        printf 'source "%s/scripts/lib/guard-install-audit.sh" || exit 90\n' "$GUARD_ROOT"
        printf 'GUARD_AUDIT_SINK_DIR="%s/audit"\n' "$TEST_TMPDIR"
        printf 'GUARD_AUDIT_SINK_PARENT="%s"\n' "$TEST_TMPDIR"
        printf 'GUARD_LEGACY_LOG_DIR="%s/legacy"\n' "$TEST_TMPDIR"
        printf '%s\n' 'guard_install_audit_sinks'
    } > "$runner"
    run bash "$runner"
    assert_success
    # wsgit is a nologin system uid the fleet enumeration excludes, so its
    # sinks only exist if the identity constant resolved.
    [[ -f "$TEST_TMPDIR/audit/git-997.log" ]]
    [[ -f "$TEST_TMPDIR/audit/shell-997.log" ]]
    # Single source: the drift lib must no longer carry its own copy.
    run rg -n '^GUARD_WSGIT_USER=' "$GUARD_ROOT/scripts/lib/guard-drift.sh"
    assert_failure
}

# --- Regression 23: a second installer reconciles an already-sealed sink dir ---

@test "regression: securing a sealed audit dir tolerates append-only and is idempotent" {
    # deploy-guard seals /var/lib/workspace-guard/audit append-only, then runs
    # install-shell-guard, which used to chown/chmod that same directory
    # unconditionally. The kernel refuses both on an append-only inode, so the
    # deploy died with EPERM after /usr/bin/bash had already been replaced.
    # One shared helper owns the rule: correct only on drift, restore the flag.
    local dir="$TEST_TMPDIR/audit" db="$TEST_TMPDIR/lsattr.db"
    local bin="$TEST_TMPDIR/bin23" runner="$TEST_TMPDIR/run-dir.sh"
    mkdir -p "$dir" "$bin"
    chmod 0700 "$dir"
    export GUARD_LSATTR_DB="$db"
    printf '%s|--a----------\n' "$dir" > "$db"
    # The suite may run as root or unprivileged, so the observed ownership and
    # mode are fixtures rather than whatever the ambient uid happens to produce.
    {
        printf '%s\n' '#!/bin/bash'
        printf '%s\n' 'if [ "${1:-}" = "-c" ]; then'
        printf '%s\n' '    case "$2" in'
        printf '%s\n' '        "%U:%G") echo "${FIX_OWNER:-root:root}"; exit 0 ;;'
        printf '%s\n' '        "%a") echo "${FIX_MODE:-750}"; exit 0 ;;'
        printf '%s\n' '    esac'
        printf '%s\n' 'fi'
        printf '%s\n' 'exec /usr/bin/stat "$@"'
    } > "$bin/stat"
    chmod +x "$bin/stat"
    {
        printf '%s\n' 'set -euo pipefail'
        printf 'export PATH="%s:$PATH"\n' "$bin"
        printf 'source "%s/scripts/lib/guard-install-audit.sh" || exit 90\n' "$GUARD_ROOT"
        printf 'guard_secure_audit_dir "%s" "${1:-0750}"\n' "$dir"
    } > "$runner"

    # Drift on a sealed directory: the helper must clear the flag, correct the
    # mode, then restore the flag. An unconditional chown/chmod dies here.
    export FIX_MODE=700
    : > "$GUARD_STUB_LOG"
    run bash "$runner" 0750
    assert_success
    run rg -F "chattr -a $dir" "$GUARD_STUB_LOG"
    assert_success
    run rg -F "chattr +a $dir" "$GUARD_STUB_LOG"
    assert_success
    [[ "$(/usr/bin/stat -c %a "$dir")" == "750" ]]
    run awk -F'|' -v p="$dir" '$1 == p {print $2}' "$db"
    assert_output --partial 'a'

    # No drift: the live sealed state. The helper must touch nothing, so a
    # redeploy never toggles the flag and never risks leaving it clear. Both
    # spellings of the same mode count as no drift: stat reports 750 while
    # install-shell-guard passes 0750, and a literal comparison would treat
    # that as permanent drift.
    export FIX_MODE=750
    local m
    for m in 0750 750; do
        : > "$GUARD_STUB_LOG"
        run bash "$runner" "$m"
        assert_success
        [[ ! -s "$GUARD_STUB_LOG" ]]
        run awk -F'|' -v p="$dir" '$1 == p {print $2}' "$db"
        assert_output --partial 'a'
    done
}

@test "regression: install-shell-guard secures the sink dir through the shared helper" {
    # The duplicate boundary is the defect. install-shell-guard must call the
    # authoritative helper, never chown the sealed directory itself.
    local f="$GUARD_ROOT/scripts/install-shell-guard"
    rg -qF 'source "$SCRIPT_DIR/lib/guard-install-audit.sh" || exit 1' "$f" 2>"$DEVNULL"
    rg -qF 'guard_secure_audit_dir "$LOG_DIR" 0750' "$f" 2>"$DEVNULL"
    run rg -n 'chown root:root "\$LOG_DIR"' "$f"
    assert_failure
    run rg -n 'install -d -m 0750 -o root -g root "\$LOG_DIR"' "$f"
    assert_failure
}

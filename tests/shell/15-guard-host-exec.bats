#!/usr/bin/env bash
# 15-guard-host-exec.bats: host-exec deployment class helpers.

load lib/harness

setup()    { guard_setup; }
teardown() { guard_teardown; }

# Source the installer libs the way install-git-guard does, against a fixture
# state dir, then run one function.
_host_exec_lib() {
    run bash -c "
        _guard_dir='$GUARD_ROOT'
        log_error() { echo \"ERROR: \$*\"; }
        log_warn() { echo \"WARN: \$*\"; }
        export WORKSPACE_GUARD_STATE_DIR='$TEST_TMPDIR/state'
        export WORKSPACE_HOST_PROVISION_FILE='$TEST_TMPDIR/host-provision.yaml'
        unset GUARD_PROVISION_CONTEXT
        source \"$GUARD_ROOT/scripts/lib/guard-drift.sh\" || exit 90
        source \"$GUARD_ROOT/scripts/lib/guard-host-exec.sh\" || exit 91
        $1
    "
}

@test "guard-host-exec: install does not depend on the machine's hostname" {
    local lib="$GUARD_ROOT/scripts/lib/guard-host-exec.sh"
    ! grep -q 'hostname' "$lib"
    ! grep -q 'shared_host_profiles' "$lib"
    mkdir -p "$TEST_TMPDIR/state"
    _host_exec_lib guard_assert_installed_class_host_exec
    assert_success
}

@test "guard-host-exec: an installed host-exec class is accepted" {
    mkdir -p "$TEST_TMPDIR/state"
    printf 'host-exec\n' > "$TEST_TMPDIR/state/deployment-class"
    _host_exec_lib guard_assert_installed_class_host_exec
    assert_success
}

@test "guard-host-exec: a different installed class is refused" {
    mkdir -p "$TEST_TMPDIR/state"
    printf 'sandbox-service\n' > "$TEST_TMPDIR/state/deployment-class"
    _host_exec_lib guard_assert_installed_class_host_exec
    assert_failure
    assert_output --partial "Installed deployment class is 'sandbox-service'"
    _host_exec_lib guard_check_host_ready
    assert_failure
    assert_output --partial "Installed deployment class is 'sandbox-service'"
}

@test "guard-host-exec: host check refuses an unprovisioned host" {
    mkdir -p "$TEST_TMPDIR/state"
    printf 'version: 1\nuser_management:\n  enabled: true\nadmin:\n  name: testadmin\n' \
        > "$TEST_TMPDIR/host-provision.yaml"
    _host_exec_lib guard_check_host_ready
    assert_failure
    assert_output --partial "Host provision incomplete"
}

@test "guard-host-exec: host check is read-only and wired as check-host" {
    local lib="$GUARD_ROOT/scripts/lib/guard-host-exec.sh" body
    grep -q '^    check-host) guard_check_host_ready ;;' "$GUARD_ROOT/scripts/install-git-guard"
    body="$(sed -n '/^guard_check_host_ready()/,/^}/p' "$lib")"
    [ -n "$body" ]
    ! grep -qE '(^|[[:space:]])(chattr|setcap -r|rm|mv|install|mkdir|dpkg-divert)([[:space:]]|$)' <<< "$body"
    # The installer enforces the same two assertions the early check runs.
    body="$(sed -n '/^install_guard_host_exec()/,/^}/p' "$lib")"
    grep -q 'guard_assert_host_provision_complete || return 1' <<< "$body"
    grep -q 'guard_assert_installed_class_host_exec || return 1' <<< "$body"
}

@test "guard-host-exec: getcap parser handles space-separated format" {
    run bash -c 'line="/usr/bin/git cap_chown,cap_setpcap=ep"; caps="${line#*cap_}"; printf "cap_%s" "$caps"'
    [ "$status" -eq 0 ]
    [ "$output" = "cap_chown,cap_setpcap=ep" ]
}

@test "guard-host-exec: getcap parser handles equals-separated format" {
    run bash -c 'line="/usr/bin/git = cap_setpcap,cap_chown=ep"; caps="${line#*cap_}"; printf "cap_%s" "$caps"'
    [ "$status" -eq 0 ]
    [ "$output" = "cap_setpcap,cap_chown=ep" ]
}

@test "guard-host-exec: normalized cap sets match regardless of order" {
    local ci_root
    ci_root="${CI_ROOT:-/opt/workspace-ci}"
    run bash -c "
        source \"$GUARD_ROOT/scripts/lib/guard-drift.sh\"
        a=\$(guard_file_cap_normalize 'cap_chown,cap_setpcap=ep')
        b=\$(guard_file_cap_normalize 'cap_setpcap,cap_chown=ep')
        [[ \"\$a\" == \"\$b\" ]]
    "
    [ "$status" -eq 0 ]
}

@test "guard-host-exec: file cap string is the seven-cap wsgit ep set" {
    local ci_root
    ci_root="${CI_ROOT:-/opt/workspace-ci}"
    run bash -c "
        source \"$GUARD_ROOT/scripts/lib/guard-drift.sh\"
        guard_workload_file_cap_string
    "
    [ "$status" -eq 0 ]
    [ "$output" = "cap_setpcap,cap_chown,cap_dac_override,cap_fowner,cap_setuid,cap_setgid,cap_sys_admin=ep" ]
}

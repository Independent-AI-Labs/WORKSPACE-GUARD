#!/usr/bin/env bash
# 32-install-verification.bats: regressions for the post-install structural
# verification of the Git exec path. Split out of 11-regression.bats so the
# install-time verification boundary has one home. The bug fixed was:
#   26. the structural check still demanded a symlink to /usr/bin/git after the
#       exec path became the capless client, so a correct install was reported
#       as structurally broken and the whole release rolled back
#       (REQ-GGUARD-220/230, SPEC-GIT-WSGIT 7.2).
#   27. the generated apt hook warned "unguarded" for any non-symlink exec path,
#       so a correctly guarded host reported drift after every package
#       operation (REQ-GGUARD-230).

load lib/harness

setup()    { guard_setup; }
teardown() { guard_teardown; }

# Exercise the real verifier against a fixture path in a fresh shell. Sourcing
# the installer defines the lib functions without running an install.
_verify_exec_client() {
    local core="$1" runner="$TEST_TMPDIR/run-verify.sh"
    {
        printf '%s\n' 'set -euo pipefail'
        printf 'source "%s/scripts/install-git-guard" || exit 90\n' "$GUARD_ROOT"
        printf 'guard_verify_exec_client_shape "%s"\n' "$core"
    } > "$runner"
    run bash "$runner"
}

# --- Regression 26: the verifier accepts the client the installer installs ---

@test "regression: install verification accepts the capless exec client regular file" {
    # install_guard_git_core_frontend installs a regular-file capless client.
    # The structural verifier still required a symlink to the capability-bearing
    # guard, which the confined identity cannot execve at any permission, so
    # every deploy installed correctly and then rolled itself back.
    local core="$TEST_TMPDIR/core/git"
    mkdir -p "$(dirname "$core")"
    printf 'exec-client\n' > "$core"
    chmod 0755 "$core"
    _verify_exec_client "$core"
    refute_output --partial "is not the capless exec client regular file"

    # The symlink shape is the one that cannot work, and must be refused.
    rm -f "$core"
    ln -s /usr/bin/git "$core"
    _verify_exec_client "$core"
    assert_failure
    assert_output --partial "is not the capless exec client regular file"

    # A directory is not an executable client either.
    rm -f "$core"
    mkdir -p "$core"
    _verify_exec_client "$core"
    assert_failure
    assert_output --partial "is not the capless exec client regular file"
}

@test "regression: install verification enforces the exec client mode and owner" {
    [ "$(id -u)" -eq 0 ] || skip "owner premise needs root (the fixture must be root:root)"
    local core="$TEST_TMPDIR/core/git"
    mkdir -p "$(dirname "$core")"
    printf 'exec-client\n' > "$core"
    chown root:root "$core"
    chmod 0755 "$core"
    _verify_exec_client "$core"
    assert_success

    # A group-writable client could be replaced by the confined identity.
    chmod 0775 "$core"
    _verify_exec_client "$core"
    assert_failure
    assert_output --partial "wrong permissions"
}

@test "regression: the apt hook accepts the capless exec client regular file" {
    [ "$(id -u)" -eq 0 ] || skip "generating the apt hook needs root"
    [ -f /usr/lib/git-core/git ] || skip "needs the distro git exec path present"
    local hook=/usr/lib/workspace-guard/apt-check.sh
    local runner="$TEST_TMPDIR/run-apt-hook.sh"
    {
        printf '%s\n' 'set -euo pipefail'
        printf 'source "%s/scripts/install-git-guard" || exit 90\n' "$GUARD_ROOT"
        printf 'guard_install_write_apt_hook\n'
    } > "$runner"
    run bash "$runner"
    assert_success

    # A regular-file client behind an active diversion is guarded. The old
    # check warned on any non-symlink, so a correct install looked unguarded
    # after every package operation.
    printf '%s\t%s\n' /usr/lib/git-core/git \
        /usr/lib/workspace-guard/sealed/pkg/git-core/git > "$GUARD_DIVERT_DB"
    run bash "$hook"
    refute_output --partial "Git exec path /usr/lib/git-core/git is unguarded"

    # Without the diversion, stock helper dispatch is reachable and must warn.
    : > "$GUARD_DIVERT_DB"
    run bash "$hook"
    assert_output --partial "Git exec path /usr/lib/git-core/git is unguarded"
}

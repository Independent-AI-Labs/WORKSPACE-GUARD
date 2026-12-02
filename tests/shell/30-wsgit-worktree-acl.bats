#!/usr/bin/env bash
# 30-wsgit-worktree-acl.bats: scope of the worktree ACL migration.
#
# The grant must cover what Git touches as the repo owner, and nothing else.
# setfacl follows symlinks, so the walk excludes them: a broken link otherwise
# fails the whole install with ENOENT, and a link into /opt/workspace-ci would
# modify the protected root-deployed trust boundary.

load lib/harness

setup()    { guard_setup; }
teardown() { guard_teardown; }

# The principal must not be the fixture owner, or setfacl edits the owner entry
# instead of adding a named one and the assertions cannot see the grant.
_ACL_USER=agent

# Source guard-wsgit.sh with the parent helpers it expects, then migrate one
# fixture repo. Written to a script file so the body is scanned as a script.
# The harness stubs find and lsattr; this walk needs a real directory
# traversal, so find is restored ahead of the stub. lsattr stays stubbed so
# GUARD_LSATTR_IMMUTABLE / GUARD_LSATTR_FAIL can drive the attribute cases.
_wsgit_acl() {
    local runner="$TEST_TMPDIR/run-acl.sh" realbin="$TEST_TMPDIR/realbin"
    mkdir -p "$realbin"
    ln -sf /usr/bin/find "$realbin/find"
    {
        printf '%s\n' 'set -uo pipefail'
        printf 'export PATH="%s:$PATH"\n' "$realbin"
        printf 'log_error() { echo "ERROR: $*"; }\n'
        printf 'log_info() { echo "INFO: $*"; }\n'
        printf 'log_warn() { echo "WARN: $*"; }\n'
        printf 'source "%s/scripts/lib/guard-wsgit.sh" || exit 90\n' "$GUARD_ROOT"
        printf 'GUARD_WSGIT_USER=%s\n' "$_ACL_USER"
        printf 'guard_migrate_worktree_acls "%s"\n' "$1"
    } > "$runner"
    run bash "$runner"
}

@test "wsgit ACL: a broken symlink does not fail the migration" {
    local repo="$TEST_TMPDIR/repo"
    mkdir -p "$repo/bin"
    echo tracked > "$repo/file.txt"
    ln -s ../missing/target "$repo/bin/dangling"
    _wsgit_acl "$repo"
    assert_success
    run getfacl -p "$repo/file.txt"
    assert_output --partial "user:${_ACL_USER}:rw"
}

@test "wsgit ACL: a symlink into another tree is never followed" {
    local repo="$TEST_TMPDIR/repo" protected="$TEST_TMPDIR/protected"
    mkdir -p "$repo/bin" "$protected"
    echo tool > "$protected/tool"
    chmod 0755 "$protected/tool"
    ln -s "$protected/tool" "$repo/bin/tool"
    _wsgit_acl "$repo"
    assert_success
    run getfacl -p "$protected/tool"
    refute_output --partial "user:${_ACL_USER}:"
}

@test "wsgit ACL: gitignored boot overlays are out of scope" {
    local repo="$TEST_TMPDIR/repo"
    mkdir -p "$repo/.boot-linux/bin" "$repo/.boot-macos/bin"
    echo tool > "$repo/.boot-linux/bin/uv"
    echo tool > "$repo/.boot-macos/bin/uv"
    echo tracked > "$repo/file.txt"
    _wsgit_acl "$repo"
    assert_success
    run getfacl -p "$repo/.boot-linux/bin/uv"
    refute_output --partial "user:${_ACL_USER}:"
    run getfacl -p "$repo/.boot-macos/bin/uv"
    refute_output --partial "user:${_ACL_USER}:"
    run getfacl -p "$repo/file.txt"
    assert_output --partial "user:${_ACL_USER}:rw"
}

@test "wsgit ACL: immutable policy files are filtered out of the grant" {
    local repo="$TEST_TMPDIR/repo"
    mkdir -p "$repo/config"
    echo policy > "$repo/config/policy.yaml"
    echo tracked > "$repo/file.txt"
    export GUARD_LSATTR_IMMUTABLE="*/config/policy.yaml"
    _wsgit_acl "$repo"
    assert_success
    run getfacl -p "$repo/config/policy.yaml"
    refute_output --partial "user:${_ACL_USER}:"
    run getfacl -p "$repo/file.txt"
    assert_output --partial "user:${_ACL_USER}:rw"
}

@test "wsgit ACL: an unreadable attribute set fails explicitly" {
    local repo="$TEST_TMPDIR/repo"
    mkdir -p "$repo"
    echo tracked > "$repo/file.txt"
    export GUARD_LSATTR_FAIL="*/file.txt"
    _wsgit_acl "$repo"
    assert_failure
    assert_output --partial "cannot read file attributes"
}

@test "wsgit ACL: a private home ancestor gets execute-only traverse" {
    local home="$TEST_TMPDIR/private/agent" repo="$TEST_TMPDIR/private/agent/repo"
    mkdir -p "$repo"
    echo tracked > "$repo/file.txt"
    chmod 0750 "$home"
    _wsgit_acl "$repo"
    assert_success
    run getfacl -p -c "$home"
    assert_output --partial "user:${_ACL_USER}:--x"
    refute_output --partial "user:${_ACL_USER}:rw"
}

@test "wsgit ACL: a world-executable ancestor is left untouched" {
    local home="$TEST_TMPDIR/private/agent" repo="$TEST_TMPDIR/private/agent/repo"
    mkdir -p "$repo"
    echo tracked > "$repo/file.txt"
    chmod 0755 "$home"
    _wsgit_acl "$repo"
    assert_success
    run getfacl -p -c "$home"
    refute_output --partial "user:${_ACL_USER}:"
}

@test "wsgit ACL: a symlinked ancestor fails explicitly" {
    mkdir -p "$TEST_TMPDIR/real/repo"
    echo tracked > "$TEST_TMPDIR/real/repo/file.txt"
    ln -s "$TEST_TMPDIR/real" "$TEST_TMPDIR/link"
    _wsgit_acl "$TEST_TMPDIR/link/repo"
    assert_failure
    assert_output --partial "ancestor is a symlink"
}

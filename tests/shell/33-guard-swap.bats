#!/usr/bin/env bash
# 33-guard-swap.bats: staged files replace the live guard only as a whole.
#
# A failed deploy once removed a working guard and left stock Git in place. The
# swap must leave the previous files live, flags included, after any failure.

load lib/harness

setup() {
    guard_setup
    export GUARD_LSATTR_DB="$TEST_TMPDIR/lsattr.db"
    LIVE="$TEST_TMPDIR/live"
    mkdir -p "$LIVE"
    printf 'old-guard\n' > "$LIVE/git"
    printf 'old-client\n' > "$LIVE/client"
}
teardown() { guard_teardown; }

# Run a body against the library in a fresh shell, with two files staged.
_swap() {
    local runner="$TEST_TMPDIR/run-swap.sh"
    {
        printf '%s\n' 'set -euo pipefail'
        printf 'source "%s/scripts/lib/guard-swap.sh" || exit 90\n' "$GUARD_ROOT"
        printf 'LIVE="%s"\n' "$LIVE"
        printf '%s\n' 'guard_swap_begin'
        printf '%s\n' 'for name in git client; do'
        printf '%s\n' '    printf "new-%s\n" "$name" > "$(guard_swap_staged "$LIVE/$name")"'
        printf '%s\n' '    guard_swap_add "$LIVE/$name"'
        printf '%s\n' 'done'
        printf '%s\n' "$1"
    } > "$runner"
    run bash "$runner"
}

_assert_old_files() {
    [ "$(cat "$LIVE/git")" = "old-guard" ]
    [ "$(cat "$LIVE/client")" = "old-client" ]
    [ -z "$(find "$LIVE" -name '.*.guard-*')" ]
}

@test "guard swap: commit and finish install every file and leave no copies" {
    _swap 'guard_swap_commit; guard_swap_finish'
    assert_success
    [ "$(cat "$LIVE/git")" = "new-git" ]
    [ "$(cat "$LIVE/client")" = "new-client" ]
    [ -z "$(find "$LIVE" -name '.*.guard-*')" ]
}

@test "guard swap: staging alone changes no live file" {
    _swap 'guard_swap_discard'
    assert_success
    _assert_old_files
}

@test "guard swap: a missing staged file stops the commit before any change" {
    _swap 'rm -f "$(guard_swap_staged "$LIVE/client")"; guard_swap_commit || { guard_swap_discard; exit 7; }'
    [ "$status" -eq 7 ]
    assert_output --partial "nothing was changed"
    _assert_old_files
}

@test "regression: a failure halfway through the swap restores the old guard" {
    _swap 'mv() {
    if [[ "$*" == *client.guard-new* ]]; then return 1; fi
    command mv "$@"
}
guard_swap_commit || exit 7'
    [ "$status" -eq 7 ]
    assert_output --partial "restoring the previous files"
    _assert_old_files
}

@test "regression: a failed live check restores the same old inode" {
    local before
    before="$(stat -c %i "$LIVE/git")"
    _swap 'guard_swap_commit; guard_swap_restore'
    assert_success
    _assert_old_files
    [ "$(stat -c %i "$LIVE/git")" = "$before" ]
}

@test "guard swap: a restore puts the immutable flag back" {
    _swap 'chattr +i "$LIVE/git"
guard_swap_commit
guard_swap_restore
lsattr -d "$LIVE/git"'
    assert_success
    [[ "${lines[-1]%% *}" == *i* ]]
    _assert_old_files
}

@test "guard swap: a restore removes a file that was absent before" {
    rm -f "$LIVE/client"
    _swap 'guard_swap_commit; guard_swap_restore'
    assert_success
    [ "$(cat "$LIVE/git")" = "old-guard" ]
    [ ! -e "$LIVE/client" ]
}

@test "guard swap: a failed restore is reported and returns an error" {
    _swap 'guard_swap_commit
mv() { return 1; }
guard_swap_restore || exit 7'
    [ "$status" -eq 7 ]
    assert_output --partial "CRITICAL: cannot restore"
}

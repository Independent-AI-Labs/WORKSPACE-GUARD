#!/usr/bin/env bash
# 22-shell-guard-install.bats: fixture tests for the shell-guard
# deployment scripts (install-shell-guard, uninstall-shell-guard,
# shell-guard-check). Runs entirely under SHG_ROOT fake roots with
# the chattr/lsattr/dpkg-divert/setcap/getcap stubs; no real system
# path is touched. Stock bash and the guard build are both faked with
# /bin/true copies (real ELF, distinct content via appended byte).

load lib/harness

setup() {
    guard_setup
    FAKE="$TEST_TMPDIR/root"
    mkdir -p "$FAKE/bin" "$FAKE/etc/apt/apt.conf.d"
    cp /bin/true "$FAKE/bin/bash"
    GUARD_FIX="$TEST_TMPDIR/guard-bin"
    cp /bin/true "$GUARD_FIX"
    printf '#' >> "$GUARD_FIX"
    export SHG_ROOT="$FAKE" SHG_GUARD_BIN="$GUARD_FIX"
    SEALED="$FAKE/usr/lib/workspace-guard/sealed"
    SEALED_PKG="$SEALED/pkg"
    export GUARD_DIVERT_DB="$TEST_TMPDIR/divert.db"
    export GUARD_SETCAP_DB="$TEST_TMPDIR/setcap.db"
    export GUARD_LSATTR_DB="$TEST_TMPDIR/lsattr.db"
    export GUARD_STUB_LOG="$TEST_TMPDIR/stub.log"
    export GUARD_LSATTR_IMMUTABLE="$GUARD_ROOT/config/*"
}

teardown() { guard_teardown; }

INSTALL="$GUARD_ROOT/scripts/install-shell-guard"
UNINSTALL="$GUARD_ROOT/scripts/uninstall-shell-guard"
CHECK="$GUARD_ROOT/scripts/shell-guard-check"

hash_of() { sha256sum "$1" | awk '{print $1}'; }
assert_diverted() {
    awk -F'\t' -v p="$1" '$1==p{found=1} END{exit !found}' "$GUARD_DIVERT_DB"
}

@test "shell-guard-install: --help prints usage and exits 0" {
    run bash "$INSTALL" --help
    assert_success
    assert_output --partial "install-shell-guard"
    assert_output --partial "--dry-run"
}

@test "shell-guard-install/check: one artifact path, never the agent-writable target" {
    for f in "$INSTALL" "$CHECK"; do
        grep -q 'target/release/workspace-shell-guard' "$f"
        ! grep -q 'target/agent/release' "$f"
        ! grep -q ' -nt ' "$f"
    done
}

@test "shell-guard-install: unknown arg exits 2" {
    run bash "$INSTALL" --bogus
    assert_failure
    [ "$status" -eq 2 ]
}

@test "shell-guard-install: dry-run changes nothing" {
    run bash "$INSTALL" --dry-run
    assert_success
    assert_output --partial "dry-run"
    [ ! -e "$SEALED/bash" ]
    [ ! -e "$GUARD_DIVERT_DB" ]
}

@test "shell-guard-install: applies guard to a fresh fixture" {
    run bash "$INSTALL"
    assert_success
    assert_output --partial "installed and verified"
    # /bin/sh untouched (no sh in fixture)
    assert_output --partial "left untouched"
    # guard at the bash path, matching the fixture build byte-for-byte
    [ "$(hash_of "$FAKE/bin/bash")" = "$(hash_of "$GUARD_FIX")" ]
    [ "$(stat -c %a "$FAKE/bin/bash")" = "755" ]
    # sealed original
    [ -f "$SEALED/bash" ]
    [ "$(stat -c %a "$SEALED/bash")" = "700" ]
    # diverted original preserved
    [ -f "$SEALED_PKG/bash" ]
    [ "$(hash_of "$SEALED_PKG/bash")" = "$(hash_of /bin/true)" ]
    [ "$(stat -c %a "$SEALED_PKG/bash")" = "700" ]
    # capabilities recorded against the installed inode
    run getcap "$FAKE/bin/bash"
    assert_output --partial "cap_dac_override=ep"
    # immutable flag toggled via chattr stub
    grep -q "chattr +i $SEALED/bash" "$GUARD_STUB_LOG"
    # apt hook written
    [ -f "$FAKE/etc/apt/apt.conf.d/99workspace-guard-shell" ]
    [ -x "$FAKE/usr/lib/workspace-guard/apt-shell-check" ]
    grep -qF 'DPkg::Post-Invoke { "/usr/lib/workspace-guard/apt-shell-check"; };' \
        "$FAKE/etc/apt/apt.conf.d/99workspace-guard-shell"
}

@test "shell-guard-install: inline scanner is a capability-less copy outside sealed/" {
    # HG-13: an obsolete hardlink in the sealed dir must be removed.
    mkdir -p "$SEALED"
    : > "$SEALED/inline-scan"
    run bash "$INSTALL"
    assert_success
    scanner="$FAKE/usr/lib/workspace-guard/inline-scan"
    [ -f "$scanner" ]
    [ ! -e "$SEALED/inline-scan" ]
    [ "$(stat -c %a "$scanner")" = "755" ]
    [ "$(hash_of "$scanner")" = "$(hash_of "$GUARD_FIX")" ]
    [ "$(stat -c %i "$scanner")" != "$(stat -c %i "$FAKE/bin/bash")" ]
    run getcap "$scanner"
    assert_success
    [ -z "$output" ]
}

@test "shell-guard-check: flags file capabilities on the inline scanner" {
    run bash "$INSTALL"
    assert_success
    setcap cap_dac_override=ep "$FAKE/usr/lib/workspace-guard/inline-scan"
    run bash "$CHECK"
    assert_output --partial "inline-scan carries file capabilities"
    assert_output --partial "DRIFTED"
}

@test "shell-guard-check: flags an inline scanner hardlinked to the guard" {
    run bash "$INSTALL"
    assert_success
    ln -f "$FAKE/bin/bash" "$FAKE/usr/lib/workspace-guard/inline-scan"
    run bash "$CHECK"
    assert_output --partial "inline-scan shares the guard inode"
    assert_output --partial "DRIFTED"
}

@test "shell-guard-install: second run is a reconciling no-op" {
    run bash "$INSTALL"
    assert_success
    run bash "$INSTALL"
    assert_success
    assert_output --partial "already current"
}

@test "shell-guard-install: reconcile repairs a missing apt hook" {
    run bash "$INSTALL"
    assert_success
    rm -f "$FAKE/etc/apt/apt.conf.d/99workspace-guard-shell"
    run bash "$INSTALL"
    assert_success
    [ -f "$FAKE/etc/apt/apt.conf.d/99workspace-guard-shell" ]
}

@test "shell-guard-install: reconcile repairs a missing apt hook checker" {
    run bash "$INSTALL"
    assert_success
    rm -f "$FAKE/usr/lib/workspace-guard/apt-shell-check"
    run bash "$INSTALL"
    assert_success
    [ -x "$FAKE/usr/lib/workspace-guard/apt-shell-check" ]
}

@test "shell-guard-install: covers /bin/sh when it resolves to bash" {
    ln -s bash "$FAKE/bin/sh"
    run bash "$INSTALL"
    assert_success
    [ "$(hash_of "$FAKE/bin/sh")" = "$(hash_of "$GUARD_FIX")" ]
    assert_diverted "$FAKE/bin/sh"
}

@test "shell-guard-install: an upgrade replaces a covered /bin/sh" {
    ln -s bash "$FAKE/bin/sh"
    run bash "$INSTALL"
    assert_success
    printf 'v2' >> "$GUARD_FIX"
    run bash "$INSTALL"
    assert_success
    [ "$(hash_of "$FAKE/bin/sh")" = "$(hash_of "$GUARD_FIX")" ]
}

# No staged or saved copy may outlive a run: each one is a guard or a shell.
assert_no_leftovers() {
    run find "$FAKE" -name '.*.guard-new' -o -name '.*.guard-old'
    assert_output ""
}

@test "regression: a failed stage keeps the previous shell guard live" {
    run bash "$INSTALL"
    assert_success
    local before
    before="$(hash_of "$FAKE/bin/bash")"
    printf 'v2' >> "$GUARD_FIX"
    run env SHG_SETCAP=/bin/false bash "$INSTALL"
    assert_failure
    assert_output --partial "the previous shell files are in place"
    refute_output --partial "STILL UNGUARDED"
    [ "$(hash_of "$FAKE/bin/bash")" = "$before" ]
    assert_no_leftovers
}

@test "regression: a failed live check puts the previous shell guard back" {
    run bash "$INSTALL"
    assert_success
    local before new
    before="$(hash_of "$FAKE/bin/bash")"
    printf 'v2' >> "$GUARD_FIX"
    new="$(hash_of "$GUARD_FIX")"
    # Reports no capability once the new guard is live, so the post-check fails
    # after the swap.
    {
        printf '%s\n' '#!/usr/bin/env bash'
        printf '[ "$(sha256sum "%s" | cut -d" " -f1)" != "%s" ] || exit 0\n' "$FAKE/bin/bash" "$new"
        printf '%s\n' 'exec getcap "$@"'
    } > "$TEST_TMPDIR/getcap-wrapper"
    chmod +x "$TEST_TMPDIR/getcap-wrapper"
    run env SHG_GETCAP="$TEST_TMPDIR/getcap-wrapper" bash "$INSTALL"
    assert_failure
    assert_output --partial "guard capability missing"
    [ "$(hash_of "$FAKE/bin/bash")" = "$before" ]
    [ "$(hash_of "$FAKE/usr/lib/workspace-guard/inline-scan")" = "$before" ]
    run getcap "$FAKE/bin/bash"
    assert_output --partial "cap_dac_override=ep"
    assert_no_leftovers
}

@test "regression: a failed first install leaves the original shell and says so" {
    local before
    before="$(hash_of "$FAKE/bin/bash")"
    run env SHG_SETCAP=/bin/false bash "$INSTALL"
    assert_failure
    assert_output --partial "THE SHELL IS STILL UNGUARDED"
    [ "$(hash_of "$FAKE/bin/bash")" = "$before" ]
    [ ! -s "$GUARD_DIVERT_DB" ]
    assert_no_leftovers
}

@test "shell-guard-check: reports NOT INSTALLED on an empty fixture" {
    run bash "$CHECK"
    [ "$status" -eq 2 ]
    assert_output --partial "NOT INSTALLED"
}

@test "shell-guard-check: OK after install" {
    run bash "$INSTALL"
    assert_success
    run bash "$CHECK"
    assert_success
    assert_output --partial "shell guard: OK"
}

@test "shell-guard-check: deployed-release record is the hash reference" {
    run bash "$INSTALL"
    assert_success
    printf 'rev=abc123\nshell_guard_sha256=%s\n' "$(hash_of "$GUARD_FIX")" \
        > "$FAKE/usr/lib/workspace-guard/deployed-release"
    run bash "$CHECK"
    assert_success
    assert_output --partial "matches deployed release abc123"
    refute_output --partial "matches repo build"
}

@test "shell-guard-check: flags a bash that differs from the deployed release" {
    run bash "$INSTALL"
    assert_success
    printf 'rev=abc123\nshell_guard_sha256=%s\n' "$(printf 'x' | sha256sum | awk '{print $1}')" \
        > "$FAKE/usr/lib/workspace-guard/deployed-release"
    run bash "$CHECK"
    assert_failure
    assert_output --partial "differs from deployed release abc123"
}

@test "shell-guard-check: flags a deployed-release record without a hash" {
    run bash "$INSTALL"
    assert_success
    printf 'rev=abc123\n' > "$FAKE/usr/lib/workspace-guard/deployed-release"
    run bash "$CHECK"
    assert_failure
    assert_output --partial "has no shell_guard_sha256"
}

@test "shell-guard-check: flags a missing apt hook as DRIFTED" {
    run bash "$INSTALL"
    assert_success
    rm -f "$FAKE/etc/apt/apt.conf.d/99workspace-guard-shell"
    run bash "$CHECK"
    [ "$status" -eq 1 ]
    assert_output --partial "DRIFTED"
    assert_output --partial "apt hook missing"
}

@test "shell-guard-check: flags a missing apt hook checker as DRIFTED" {
    run bash "$INSTALL"
    assert_success
    rm -f "$FAKE/usr/lib/workspace-guard/apt-shell-check"
    run bash "$CHECK"
    [ "$status" -eq 1 ]
    assert_output --partial "DRIFTED"
    assert_output --partial "apt hook checker missing"
}

@test "shell-guard-check: flags relaxed .real mode as DRIFTED" {
    run bash "$INSTALL"
    assert_success
    chmod 0755 "$SEALED/bash"
    run bash "$CHECK"
    [ "$status" -eq 1 ]
    assert_output --partial "mode != 0700"
}

@test "shell-guard-check: flags a stale guard hash as DRIFTED" {
    run bash "$INSTALL"
    assert_success
    printf 'x' >> "$FAKE/bin/bash"
    run bash "$CHECK"
    [ "$status" -eq 1 ]
    assert_output --partial "DRIFTED"
    assert_output --partial "hash differs"
}

@test "shell-guard-check: accepts execute-only traverse on the sealed dir" {
    run bash "$INSTALL"
    assert_success
    # The Git identity needs traverse to exec the sealed original. The ACL
    # mask becomes the group bits, so the dir reports 0710, not 0700.
    setfacl -m u:1000:--x "$SEALED"
    [ "$(stat -c %a "$SEALED")" = "710" ]
    run bash "$CHECK"
    assert_success
    assert_output --partial "shell guard: OK"
}

@test "shell-guard-check: flags a widened sealed dir mask as DRIFTED" {
    run bash "$INSTALL"
    assert_success
    setfacl -m u:1000:rwx "$SEALED"
    [ "$(stat -c %a "$SEALED")" = "770" ]
    run bash "$CHECK"
    [ "$status" -eq 1 ]
    assert_output --partial "expected 0700 or 0710"
}

@test "shell-guard-install: a re-run preserves the execute-only traverse grant" {
    run bash "$INSTALL"
    assert_success
    setfacl -m u:1000:--x "$SEALED"
    run bash "$INSTALL"
    assert_success
    [ "$(stat -c %a "$SEALED")" = "710" ]
    run getfacl -p -c -n "$SEALED"
    assert_output --partial "user:1000:--x"
}

@test "shell-guard-check: repo root argument survives memfd-style staging" {
    run bash "$INSTALL"
    assert_success
    # Process substitution gives BASH_SOURCE=/dev/fd/N, mirroring the
    # guard's sealed-memfd staging (/proc/self/fd/N); the derivation
    # must be rejected and the explicit argument used instead.
    run bash -c 'bash <(cat "$1") "$2"' _ "$CHECK" "$GUARD_ROOT"
    assert_success
    assert_output --partial "shell guard: OK"
    refute_output --partial "policy config checks skipped"
}

@test "shell-guard-check: staged script without explicit root exits 2 with remediation" {
    run bash "$INSTALL"
    assert_success
    # No argument, no SHG_REPO_ROOT, BASH_SOURCE=/dev/fd/N: there is
    # no fallback, the script must refuse explicitly.
    run bash -c 'env -u SHG_REPO_ROOT bash <(cat "$1")' _ "$CHECK"
    [ "$status" -eq 2 ]
    assert_output --partial "repo root not determinable from script path"
    assert_output --partial "shell-guard-check <repo-root>"
}

@test "shell-guard-check: explicit root that is not a directory exits 2" {
    run bash "$INSTALL"
    assert_success
    run bash "$CHECK" /nonexistent-repo-root
    [ "$status" -eq 2 ]
    assert_output --partial "is not a directory"
    run bash -c 'SHG_REPO_ROOT=/nonexistent-repo-root bash "$1"' _ "$CHECK"
    [ "$status" -eq 2 ]
    assert_output --partial "is not a directory"
}

@test "shell-guard-check: unreadable sealed bash reports OK-with-note for the +i probe" {
    [ "$(id -u)" -ne 0 ] || skip "unreadable-file premise needs a non-root caller (root reads through chmod 0000)"
    run bash "$INSTALL"
    assert_success
    chmod 0000 "$SEALED/bash"
    export GUARD_LSATTR_FAIL="$SEALED/bash"
    run bash "$CHECK"
    [ "$status" -eq 1 ]
    assert_output --partial "mode != 0700"
    assert_output --partial "not verifiable as non-root"
    refute_output --partial "missing +i"
}

@test "shell-guard-check: SHG_GETCAP override is honored" {
    run bash "$INSTALL"
    assert_success
    run env SHG_GETCAP=/bin/false bash "$CHECK"
    [ "$status" -eq 1 ]
    assert_output --partial "missing cap_dac_override=ep"
}

@test "shell-guard-uninstall: restores stock bash and cleans up" {
    run bash "$INSTALL"
    assert_success
    run bash "$UNINSTALL"
    assert_success
    assert_output --partial "stock bash restored"
    [ "$(hash_of "$FAKE/bin/bash")" = "$(hash_of /bin/true)" ]
    [ "$(stat -c %a "$FAKE/bin/bash")" = "755" ]
    [ ! -e "$SEALED/bash" ]
    [ ! -e "$SEALED_PKG/bash" ]
    [ ! -e "$FAKE/etc/apt/apt.conf.d/99workspace-guard-shell" ]
    [ ! -e "$FAKE/usr/lib/workspace-guard/apt-shell-check" ]
    [ ! -s "$GUARD_DIVERT_DB" ]
    grep -q "chattr -i $SEALED/bash" "$GUARD_STUB_LOG"
}

@test "shell-guard-uninstall: no-op when not installed" {
    run bash "$UNINSTALL"
    assert_success
    assert_output --partial "nothing to do"
}

@test "shell-guard-uninstall: dry-run changes nothing" {
    run bash "$INSTALL"
    assert_success
    run bash "$UNINSTALL" --dry-run
    assert_success
    [ -e "$SEALED/bash" ]
    [ -f "$GUARD_DIVERT_DB" ]
}

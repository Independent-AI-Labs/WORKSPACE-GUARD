#!/usr/bin/env bash
# 28-real-shell-invocation.bats: repository scripts must not execute the
# guard's backing real shell (/usr/lib/workspace-guard/sealed/bash) directly.
#
# The guard binary execs it (src/shell_guard/main.rs SEALED_BASH); the
# install/uninstall/check scripts reference the path to create, restore and
# verify the relocation; the test containers build a throwaway backing shell
# for the runtime tests. None of those execute it. Invoking it as an
# interpreter bypasses the guard entirely, so that pattern must stay absent.

load lib/harness

@test "no repository script invokes the sealed real shell via a wrapper" {
    run grep -rqE \
        '(^|[[:space:]])(exec|sudo|nohup|env|command)[[:space:]]+[^[:space:]]*sealed/bash' \
        "$GUARD_ROOT/scripts"
    [ "$status" -eq 1 ]
}
@test "sealed path constants match documented fixed paths" {
    run grep -qF \
        'pub const SEALED_BASH: &str = "/usr/lib/workspace-guard/sealed/bash";' \
        "$GUARD_ROOT/sealed_paths.rs"
    [ "$status" -eq 0 ]
    run grep -qF '/usr/lib/workspace-guard/sealed/bash' \
        "$GUARD_ROOT/docs/OPERATOR.md"
    [ "$status" -eq 0 ]
    run grep -qF 'pub const INLINE_SCAN: &str = "/usr/lib/workspace-guard/inline-scan";' \
        "$GUARD_ROOT/sealed_paths.rs"
    [ "$status" -eq 0 ]
    run grep -qF 'SCANNER_PATH="$SHG_ROOT/usr/lib/workspace-guard/inline-scan"' \
        "$GUARD_ROOT/scripts/install-shell-guard"
    [ "$status" -eq 0 ]
    run grep -qF 'SCANNER_PATH="$SHG_ROOT/usr/lib/workspace-guard/inline-scan"' \
        "$GUARD_ROOT/scripts/shell-guard-check"
    [ "$status" -eq 0 ]
}

@test "inline scanner is never a hardlink of the capability-bearing guard" {
    # HG-13: a hardlink shares the inode and its cap_dac_override.
    run grep -qE '^[[:space:]]*ln[[:space:]].*SCANNER_PATH' \
        "$GUARD_ROOT/scripts/install-shell-guard"
    [ "$status" -eq 1 ]
}

@test "normative documentation names no legacy real-shell path" {
    run grep -rqE 'bash\.real' \
        "$GUARD_ROOT/docs/requirements" \
        "$GUARD_ROOT/docs/specifications" \
        "$GUARD_ROOT/docs/OPERATOR.md" \
        "$GUARD_ROOT/README.md"
    [ "$status" -eq 1 ]
}

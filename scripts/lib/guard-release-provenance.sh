# lib/guard-release-provenance.sh - provenance gate for root-mode installers.
#
# Replaces the ownership-only is_trusted_tier predicate. Ownership and mode
# cannot prove provenance: copying an agent-owned checkout script into a
# root-owned directory satisfies an ownership test while leaving the content
# unreviewed. That laundering path is AUDIT-HARDENING-2026-11 HG-16.
#
# A root-mode installer must execute from the published immutable release tree.
# Nothing else is a deployment trust anchor.
#
# NOT a standalone script. Inherits `set -euo pipefail` from the sourcing shell.

GUARD_RELEASE_ROOT="/var/lib/workspace-guard/deploy/current"

# guard_release_provenance <script-path>
# Returns 0 only when the script is a regular root-owned file inside the
# published immutable release, with no symlink anywhere in that resolution.
guard_release_provenance() {
    local f="$1" dir attrs
    [ -f "$f" ] || return 1
    [ ! -L "$f" ] || return 1

    dir="$(cd "$(dirname "$f")" && pwd)"
    case "$dir" in
        "$GUARD_RELEASE_ROOT/scripts") ;;
        *) return 1 ;;
    esac

    [ -d "$GUARD_RELEASE_ROOT" ] || return 1
    [ ! -L "$GUARD_RELEASE_ROOT" ] || return 1
    [ "$(stat -c %u "$GUARD_RELEASE_ROOT")" = "0" ] || return 1
    [ $((8#$(stat -c %a "$GUARD_RELEASE_ROOT") & 8#022)) -eq 0 ] || return 1
    attrs="$(lsattr -d "$GUARD_RELEASE_ROOT" | awk '{print $1}')"
    case "$attrs" in
        *i*) ;;
        *) return 1 ;;
    esac

    [ "$(stat -c %u "$f")" = "0" ] || return 1
    [ $((8#$(stat -c %a "$f") & 8#022)) -eq 0 ] || return 1
    return 0
}

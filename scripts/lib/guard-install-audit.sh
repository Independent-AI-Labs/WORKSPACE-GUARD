# lib/guard-install-audit.sh - authoritative audit sink provisioning
#
# Sourced by scripts/install-git-guard before lib/guard-install.sh, standalone
# by scripts/deploy-guard, and by scripts/install-shell-guard for
# guard_secure_audit_dir. NOT a standalone script. Inherits `set -euo pipefail`
# from the sourcing shell; do not add a shebang or `set` here.
#
# REQ-GGUARD-090 / REQ-SHG-500. The sink is deliberately NOT under /var/log:
# that directory is root:syslog 0775 on Debian/Ubuntu, so it is group-writable
# and fails the verified parent chain. Every component of
# /var/lib/workspace-guard is root:root and not group/other-writable.

# shellcheck source=guard-wsgit.sh
source "$(dirname "${BASH_SOURCE[0]}")/guard-wsgit.sh" || return 1

GUARD_AUDIT_SINK_DIR="/var/lib/workspace-guard/audit"
GUARD_AUDIT_SINK_PARENT="/var/lib/workspace-guard"
# Legacy directory, still used by the yaml-edit and binary-guard sinks.
GUARD_LEGACY_LOG_DIR="/var/log/workspace-guard"

# Secure one audit directory to root:root at the given mode. Every installer
# that touches the sink directory calls this, so there is exactly one place
# that knows the append-only rule. The kernel refuses chown/chmod on an
# append-only inode, so ownership and mode are corrected only when they
# actually drift, clearing the flag transiently and restoring it. A reconcile
# is idempotent and never weakens the guarantee.
guard_secure_audit_dir() {
    local dir="$1" mode="$2"
    local owner actual want attrs had_append=0
    mkdir -p "$dir"
    # stat prints 750 while chmod accepts 0750. Compare in one canonical form,
    # otherwise every caller passing a leading zero sees permanent drift and
    # toggles the append-only flag on each reconcile.
    want="$(printf '%o' "$((8#$mode))")"
    owner="$(stat -c '%U:%G' "$dir")"
    actual="$(stat -c '%a' "$dir")"
    if [[ "$owner" == "root:root" && "$actual" == "$want" ]]; then
        return 0
    fi
    attrs="$(lsattr -d "$dir")"
    attrs="${attrs%% *}"
    if [[ "$attrs" == *a* ]]; then
        chattr -a "$dir"
        had_append=1
    fi
    chown root:root "$dir"
    chmod "$mode" "$dir"
    if [[ "$had_append" -eq 1 ]]; then
        chattr +a "$dir"
    fi
    return 0
}

guard_install_audit_sinks() {
    guard_secure_audit_dir "$GUARD_AUDIT_SINK_DIR" 750
    local parent_owner parent_mode
    parent_owner="$(stat -c '%U:%G' "$GUARD_AUDIT_SINK_PARENT")"
    parent_mode="$(stat -c '%a' "$GUARD_AUDIT_SINK_PARENT")"
    if [[ "$parent_owner" != "root:root" || "$parent_mode" != "700" ]]; then
        chown root:root "$GUARD_AUDIT_SINK_PARENT"
        chmod 0700 "$GUARD_AUDIT_SINK_PARENT"
    fi

    # Per-UID sink files (root and every fleet login uid) must pre-exist at
    # the exact verified mode: deploy-guard and guard-preflight append
    # deploy/override records to them, and a script-created file with a
    # looser mode would make the guard fail closed on every later invocation.
    #
    # install-shell-guard marks the shell sink append-only (chattr +a), and the
    # kernel refuses chown/chmod on an append-only file. Clear the flag only
    # when the ownership or mode actually needs correcting, then restore it, so
    # a reconcile is idempotent and never weakens the append-only guarantee.
    local sink target owner mode entry uid prefix
    local -a sinks=(shell-0.log git-0.log)
    # Per-UID sinks for every fleet login account. The guard opens these
    # without O_CREATE (src/shell_guard/audit_sink.rs), so provisioning must
    # establish each one root:root 0600 before that uid's first invocation.
    # A caller holding CAP_DAC_OVERRIDE but not CAP_CHOWN can create a file
    # it cannot secure, which would fail closed on every later call.
    while IFS= read -r entry; do
        [[ -n "$entry" ]] || continue
        uid="${entry%%:*}"
        for prefix in shell git; do
            sinks+=("${prefix}-${uid}.log")
        done
    done < <(guard_fleet_login_accounts)
    # REQ-GGUARD-222: the confined Git identity writes its own records too, and
    # it is a nologin system uid the fleet enumeration excludes.
    local wsgit_uid
    wsgit_uid="$(id -u "$GUARD_WSGIT_USER")"
    for prefix in shell git; do
        sinks+=("${prefix}-${wsgit_uid}.log")
    done
    for sink in "${sinks[@]}"; do
        target="$GUARD_AUDIT_SINK_DIR/$sink"
        if [[ ! -e "$target" ]]; then
            install -m 0600 -o root -g root /dev/null "$target"
            continue
        fi
        owner="$(stat -c '%U:%G' "$target")"
        mode="$(stat -c '%a' "$target")"
        if [[ "$owner" == "root:root" && "$mode" == "600" ]]; then
            continue
        fi
        local had_append=0 attrs=""
        if [[ -n "$(command -v chattr)" ]]; then
            attrs="$(lsattr -d "$target")"
            attrs="${attrs%% *}"
            if [[ "$attrs" == *a* ]]; then
                chattr -a "$target"
                had_append=1
            fi
        fi
        chown root:root "$target"
        chmod 0600 "$target"
        if [[ "$had_append" -eq 1 ]]; then
            chattr +a "$target"
        fi
    done

    # REQ-GGUARD-222 / SPEC-AUDIT 6.1: the git sink is kernel append-only, so a
    # privileged process cannot truncate or rewrite an existing record. The
    # guard verifies the flag and fails closed without it, and is deliberately
    # not given CAP_LINUX_IMMUTABLE, so only this installer may set it. The
    # directory flag permits adding entries but never removing them.
    if [[ -z "$(command -v chattr)" ]]; then
        printf 'audit sink: chattr is required to seal the sink append-only\n' >&2
        return 1
    fi
    for sink in "${sinks[@]}"; do
        target="$GUARD_AUDIT_SINK_DIR/$sink"
        attrs="$(lsattr -d "$target")"
        attrs="${attrs%% *}"
        if [[ "$attrs" != *a* ]]; then
            chattr +a "$target"
        fi
    done
    attrs="$(lsattr -d "$GUARD_AUDIT_SINK_DIR")"
    attrs="${attrs%% *}"
    if [[ "$attrs" != *a* ]]; then
        chattr +a "$GUARD_AUDIT_SINK_DIR"
    fi

    mkdir -p "$GUARD_LEGACY_LOG_DIR"
    chown root:root "$GUARD_LEGACY_LOG_DIR"
    chmod 0750 "$GUARD_LEGACY_LOG_DIR"
    return 0
}
#!/usr/bin/env bash
# guard-operator.sh - canonical guard operator intents (safe by design).
set -euo pipefail

SCRIPT_SOURCE="${BASH_SOURCE[0]}"
case "$SCRIPT_SOURCE" in /proc/self/fd/*) SCRIPT_SOURCE="${SHG_SCRIPT_PATH:-$SCRIPT_SOURCE}" ;; esac
SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_SOURCE")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

MODE="${1:-}"
MARKER="${WORKSPACE_GUARD_STATE_DIR:-/usr/lib/workspace-guard}/host-provision.ok"
SYSTEM_CFG="/etc/workspace-guard/host-provision.yaml"
REPO_CFG="$REPO_ROOT/config/host-provision.yaml"

usage() {
    printf 'Usage: %s <up|refresh|check|down>\n' "$0"
    printf '  up      Idempotent bring-up (provision + git/shell guards + stage exec policy)\n'
    printf '  refresh Redeploy the guard stack (make deploy-guard) + stage exec policy\n'
    printf '  check   Read-only health check (git/shell guards + exec policy)\n'
    printf '  down    Unstage exec policy, then remove shell + git guards; keep provision state\n'
}

require_root() {
    if [[ "$(id -u)" -ne 0 ]]; then
        echo "ERROR: sudo make guard-$MODE" >&2
        exit 1
    fi
}

_user_mgmt_enabled() {
    local cfg=""
    if [[ -n "${WORKSPACE_HOST_PROVISION_FILE:-}" && -f "${WORKSPACE_HOST_PROVISION_FILE}" ]]; then
        cfg="${WORKSPACE_HOST_PROVISION_FILE}"
    elif [[ -f "$SYSTEM_CFG" ]]; then
        cfg="$SYSTEM_CFG"
    elif [[ -f "$REPO_CFG" ]]; then
        cfg="$REPO_CFG"
    else
        return 1
    fi
    local enabled=""
    enabled="$(awk '
        /^[[:space:]]*user_management:[[:space:]]*$/ { in_um=1; next }
        in_um && /^[[:space:]]*enabled:/ {
            v=$0; sub(/^[^:]*:[[:space:]]*/, "", v); gsub(/["'\'']/, "", v)
            print v; exit
        }
        /^[^[:space:]#]/ { in_um=0 }
    ' "$cfg")"
    [[ "${enabled:-true}" == "true" || "${enabled:-true}" == "1" || "${enabled:-true}" == "yes" ]]
}

_guard_check_status() {
    if [[ ! -x "$REPO_ROOT/scripts/check-guard-host-exec-readonly" ]]; then
        echo "ERROR: read-only host-exec checker missing" >&2
        return 2
    fi
    bash "$REPO_ROOT/scripts/check-guard-host-exec-readonly" 2>&1
}

_guard_needs_install() {
    local out status=0
    out="$(_guard_check_status)" || status=$?
    if [[ $status -ne 0 ]]; then
        return 0
    fi
    if grep -q 'NOT INSTALLED\|DRIFTED' <<<"$out"; then
        return 0
    fi
    return 1
}

_shell_guard_available() {
    [[ -x "$REPO_ROOT/scripts/install-shell-guard" && -x "$REPO_ROOT/scripts/shell-guard-check" ]]
}

_shell_guard_check_status() {
    bash "$REPO_ROOT/scripts/shell-guard-check" "$REPO_ROOT" 2>&1
}

_shell_guard_needs_install() {
    local out status=0
    out="$(_shell_guard_check_status)" || status=$?
    if [[ $status -ne 0 ]]; then
        return 0
    fi
    if grep -q 'NOT INSTALLED\|DRIFTED' <<<"$out"; then
        return 0
    fi
    return 1
}

_shell_guard_up_needed() {
    _shell_guard_available && _shell_guard_needs_install
}

# Every install goes through the reviewed release path (deploy-guard).
_deploy_guard() {
    make -C "$REPO_ROOT" deploy-guard
}

_exec_policy_available() {
    [[ -x "$REPO_ROOT/scripts/exec-policy" ]]
}

_exec_policy_stage() {
    _exec_policy_available || return 0
    echo "==> guard-up: staging exec policy (stays unarmed; arming stays manual)"
    local stage_status=0
    bash "$REPO_ROOT/scripts/exec-policy" stage || stage_status=$?
    if [[ "$stage_status" -ne 0 ]]; then
        echo "WARN: exec-policy stage reported a problem (see above)" >&2
    fi
    return 0
}

_exec_policy_check_status() {
    bash "$REPO_ROOT/scripts/exec-policy" check 2>&1
}

guard_up() {
    require_root
    if _user_mgmt_enabled && [[ ! -f "$MARKER" ]]; then
        echo "==> guard-up: running full host provision"
        make -C "$REPO_ROOT" provision-host
    fi
    if _guard_needs_install || _shell_guard_up_needed; then
        echo "==> guard-up: deploying the guard stack from the reviewed release"
        _deploy_guard
    else
        echo "==> guard-up: git and shell guards already healthy"
    fi
    _exec_policy_stage
}

guard_refresh() {
    require_root
    echo "==> guard-refresh: redeploy the guard stack from the reviewed release"
    _deploy_guard
    _exec_policy_stage
}

guard_check() {
    local status=0
    _guard_check_status || status=$?
    if _shell_guard_available; then
        _shell_guard_check_status || status=$?
    fi
    if _exec_policy_available; then
        _exec_policy_check_status || status=$?
    fi
    return "$status"
}

guard_down() {
    require_root
    if _exec_policy_available; then
        echo "==> guard-down: unstaging exec policy"
        bash "$REPO_ROOT/scripts/exec-policy" unstage
    fi
    if [[ -x "$REPO_ROOT/scripts/uninstall-shell-guard" ]]; then
        echo "==> guard-down: removing shell guard"
        make -C "$REPO_ROOT" uninstall-shell-guard
    fi
    echo "==> guard-down: removing git guard (provision state preserved)"
    make -C "$REPO_ROOT" uninstall-guard
}

[[ -n "$MODE" ]] || { usage >&2; exit 2; }

case "$MODE" in
    up) guard_up ;;
    refresh) guard_refresh ;;
    check) guard_check ;;
    down) guard_down ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown mode: $MODE" >&2; usage >&2; exit 2 ;;
esac

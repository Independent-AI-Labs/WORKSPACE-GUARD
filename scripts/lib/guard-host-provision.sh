# lib/guard-host-provision.sh - host-provision checks for the git guard
#
# Sourced by lib/guard-host-exec.sh.
# Depends on: _guard_dir, log_*, _guard_capture_line, _guard_try_line.

guard_host_provision_config_file() {
    if [[ -n "${WORKSPACE_HOST_PROVISION_FILE:-}" ]]; then
        printf '%s\n' "$WORKSPACE_HOST_PROVISION_FILE"
        return 0
    fi
    local system_cfg="/etc/workspace-guard/host-provision.yaml"
    if [[ -f "$system_cfg" ]]; then
        printf '%s\n' "$system_cfg"
        return 0
    fi
    printf '%s/config/host-provision.yaml\n' "$_guard_dir"
}

guard_host_provision_marker_file() {
    local base="${WORKSPACE_GUARD_STATE_DIR:-/usr/lib/workspace-guard}"
    printf '%s/host-provision.ok\n' "$base"
}

guard_host_provision_user_mgmt_enabled() {
    local cfg
    cfg="$(guard_host_provision_config_file)"
    [[ -f "$cfg" ]] || return 1
    local HP_CONFIG="$cfg" HP_REPO_ROOT="$_guard_dir"
    local enabled=""
    enabled="$(_guard_capture_line awk '
        /^[[:space:]]*user_management:[[:space:]]*$/ { in_um=1; next }
        in_um && /^[[:space:]]*enabled:/ {
            v=$0; sub(/^[^:]*:[[:space:]]*/, "", v); gsub(/["'\'']/, "", v)
            print v; exit
        }
        /^[^[:space:]#]/ { in_um=0 }
    ' "$cfg")"
    [[ "${enabled:-true}" == "true" || "${enabled:-true}" == "1" || "${enabled:-true}" == "yes" ]]
}

guard_host_provision_fleet_file() {
    local cfg rel
    cfg="$(guard_host_provision_config_file)"
    [[ -f "$cfg" ]] || return 1
    rel="$(_guard_capture_line awk '
        /^[[:space:]]*fleet_users_file:/ {
            v=$0; sub(/^[^:]*:[[:space:]]*/, "", v); gsub(/["'\'']/, "", v); print v; exit
        }
    ' "$cfg")"
    [[ -z "$rel" ]] && rel="config/home-lock-users.yaml"
    if [[ "$rel" != /* ]]; then
        printf '%s/%s\n' "$_guard_dir" "$rel"
    else
        printf '%s\n' "$rel"
    fi
}

guard_host_provision_fleet_in_sudo() {
    local fleet user _users_file _awk_rc=0
    fleet="$(_guard_capture_line guard_host_provision_fleet_file)" || return 1
    [[ -f "$fleet" ]] || return 1
    getent group sudo 2>&1 || return 1
    _users_file="$(mktemp)"
    awk '
        /^[[:space:]]*-[[:space:]]*name:/ {
            v=$0; sub(/^[^:]*:[[:space:]]*/, "", v); gsub(/["'\'']/, "", v)
            if (v) print v
        }
    ' "$fleet" >"$_users_file" || _awk_rc=$?
    if [[ $_awk_rc -ne 0 ]]; then
        rm -f "$_users_file"
        return 1
    fi
    while IFS= read -r user; do
        local _id_err _id_rc=0 _groups=""
        [[ -z "$user" ]] && continue
        _id_err="$(mktemp)"
        _groups="$(id -nG "$user" 2>"$_id_err")" || _id_rc=$?
        if [[ $_id_rc -ne 0 ]]; then
            rm -f "$_id_err"
            continue
        fi
        rm -f "$_id_err"
        if printf '%s\n' "$_groups" | tr ' ' '\n' | grep -qx sudo; then
            rm -f "$_users_file"
            printf '%s\n' "$user"
            return 0
        fi
    done < "$_users_file"
    rm -f "$_users_file"
    return 1
}

guard_assert_host_provision_complete() {
    guard_host_provision_user_mgmt_enabled || return 0
    if [[ "${GUARD_PROVISION_CONTEXT:-}" == "1" ]]; then
        return 0
    fi
    local marker cfg_admin marker_admin offender
    marker="$(guard_host_provision_marker_file)"
    if [[ ! -f "$marker" ]]; then
        log_error "Host provision incomplete: $marker missing"
        log_error "Run: sudo make guard-up"
        return 1
    fi
    cfg_admin="$(_guard_capture_line awk '
        /^[[:space:]]*admin:[[:space:]]*$/ { in_a=1; next }
        in_a && /^[[:space:]]*name:/ {
            v=$0; sub(/^[^:]*:[[:space:]]*/, "", v); gsub(/["'\'']/, "", v); print v; exit
        }
        /^[^[:space:]#]/ { in_a=0 }
    ' "$(guard_host_provision_config_file)")"
    marker_admin="$(_guard_capture_line awk -F= '$1=="admin"{print $2; exit}' "$marker")"
    if [[ -n "$cfg_admin" && -n "$marker_admin" && "$cfg_admin" != "$marker_admin" ]]; then
        log_error "Host provision marker admin=$marker_admin does not match config ($cfg_admin)"
        log_error "Re-run: sudo make guard-up"
        return 1
    fi
    offender=""
    local _fleet_rc=0
    offender="$(_guard_try_line guard_host_provision_fleet_in_sudo)" || _fleet_rc=$?
    if [[ -n "$offender" ]]; then
        log_warn "Fleet user '$offender' is in group sudo (audit-only; install continues)"
        log_warn "Use break-glass admin for root ops; provision does not demote fleet sudo."
    fi
    return 0
}

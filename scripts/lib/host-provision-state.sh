# host-provision-state.sh - system provision config and completion marker helpers.

HP_SYSTEM_CONFIG_DIR="/etc/workspace-guard"
HP_SYSTEM_CONFIG="$HP_SYSTEM_CONFIG_DIR/host-provision.yaml"

hp_install_system_config() {
    local src="${1:?source config}"
    [[ -f "$src" ]] || return 1
    mkdir -p "$HP_SYSTEM_CONFIG_DIR"
    install -m 0644 "$src" "$HP_SYSTEM_CONFIG"
}

# Completion marker (SPEC-HOST-PROVISION 4.5). The caller sets HP_STATE_DIR.
hp_write_marker() {
    local admin="$1" fleet_sha="$2" um="$3"
    local state_dir="${HP_STATE_DIR:?HP_STATE_DIR}" marker
    marker="$state_dir/host-provision.ok"
    mkdir -p "$state_dir"
    {
        echo "admin=$admin"
        echo "fleet_sha256=$fleet_sha"
        echo "completed_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "user_management=$um"
    } > "$marker"
    chmod 0644 "$marker"
}
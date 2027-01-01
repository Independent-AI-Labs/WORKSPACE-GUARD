# lib/guard-install.sh - git guard install orchestration
#
# Sourced by scripts/install-git-guard. NOT a standalone script.
# Depends on the parent script's globals: _CI_ROOT, CYAN, BOLD, RED, NC,
# and the log_info / log_warn / log_error helpers. Also calls
# divert_is_active (defined in the parent script).
#
# The install phases live in sibling libs, sourced before this file:
#   guard-install-preflight.sh  binary/mode validation, banners, confirmation
#   guard-install-realgit.sh    locate and freeze the real git binary
#   guard-install-modes.sh      root-only and capability delivery
#   guard-install-lockdown.sh   close guard bypass vectors
#   guard-install-audit.sh      authoritative audit sink provisioning
#   guard-install-verify.sh     checks shared by the staged and the live test
#   guard-stage.sh, guard-swap.sh  stage, test in a namespace, swap or restore
# Drift/host-exec helpers live in lib/guard-drift.sh and lib/guard-host-exec.sh.
#
# Inherits `set -euo pipefail` from the sourcing shell; do not add a
# shebang or `set` here. Keep this file under the 512-line source-length
# gate per AGENTS.md Rule 4.

install_guard_binary() {
    local guard_bin="${1:-$GUARD_BIN}"

    guard_install_validate_binary "$guard_bin" || return 1

    local install_mode
    guard_install_resolve_mode "$guard_bin" install_mode || return 1
    guard_install_check_setcap "$install_mode" || return 1

    local nr_count
    guard_install_nonroot_count nr_count
    guard_install_banner "$install_mode" "$nr_count"
    if [[ "$install_mode" == "root-only" ]]; then
        guard_install_rootonly_gate "$nr_count" || return 1
    fi

    local confirm_rc=0
    guard_install_confirm || confirm_rc=$?
    if [[ $confirm_rc -eq 2 ]]; then
        return 0
    fi
    if [[ $confirm_rc -ne 0 ]]; then
        return 1
    fi

    local guard_hash
    guard_hash=$(sha256sum "$guard_bin" | awk '{print $1}')
    guard_install_sealed_dirs || return 1

    # From here until guard_swap_finish, every exit restores what was live.
    GUARD_HAD_LIVE_GUARD=no
    if guard_live_git_is_guard; then
        GUARD_HAD_LIVE_GUARD=yes
    fi
    guard_swap_begin
    trap guard_install_abort EXIT INT TERM

    guard_install_select_real_git "$guard_hash" || return 1
    if [[ "$install_mode" == "root-only" ]]; then
        guard_install_root_only "$guard_bin" || return 1
    else
        guard_install_capability "$guard_bin" || return 1
    fi
    trap - EXIT INT TERM
    guard_swap_finish || {
        log_error "The new guard is active, but saved copies of the old files remain (.*.guard-old)."
        return 1
    }

    guard_install_remove_boot_wrapper
    guard_install_lockdown_alt_git
    guard_install_verify_alt_git

    echo ""
    if [[ "$install_mode" == "root-only" ]]; then
        log_info "Git guard installation complete (root-only mode: SOFT BARRIER)."
        log_info "  /usr/bin/git          (0755 root:root, no caps)"
        log_info "  $GUARD_GIT_SEALED (0700 root:root)"
        log_info "  audit log: $GUARD_AUDIT_SINK_DIR/"
        log_warn "  root-only mode: root can bypass (soft barrier, see threat model docs)"
    else
        log_info "Git guard installation complete (host-exec)."
        log_info "  /usr/bin/git          (0710 root:root, file caps, execute ACL, immutable)"
        log_info "  $GUARD_GIT_SEALED (0710 root:root, wsgit exec-only ACL, immutable)"
        log_info "  deployment-class: host-exec (see /usr/lib/workspace-guard/deployment-class)"
        log_info "  dpkg-divert configured"
        log_info "  apt hook registered"
        log_info "  audit log: $GUARD_AUDIT_SINK_DIR/"
    fi
    echo ""
    log_info "To verify: make check-guard-host-exec"

    return 0
}
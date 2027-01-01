# lib/guard-install-modes.sh - mode-specific git guard delivery
#
# Sourced by scripts/install-git-guard before lib/guard-install.sh. NOT a
# standalone script. Inherits `set -euo pipefail` from the sourcing shell; do
# not add a shebang or `set` here.
#
# Depends on parent globals: log_info / log_warn / log_error, divert_is_active,
# guard_install_agent_git_identity, install_guard_host_exec,
# _guard_attempt, and the GUARD_SEALED_* paths from lib/guard-host-exec.sh.

# The apt post-invoke hook warns when dpkg replaces git behind the guard, and
# re-secures the diverted package slots after any package operation.
guard_install_write_apt_hook() {
    cat > /etc/apt/apt.conf.d/99workspace-guard << 'EOF'
DPkg::Post-Invoke { "/usr/lib/workspace-guard/apt-check.sh"; };
EOF
    mkdir -p /usr/lib/workspace-guard
    cat > /usr/lib/workspace-guard/apt-check.sh << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
if dpkg -l git | grep -q '^ii' && [[ ! -f /usr/lib/workspace-guard/sealed/git ]]; then
    echo '[WARN] Git package changed but workspace guard not detected. Re-run: sudo make deploy-guard' >&2
fi
if [[ -f /usr/lib/workspace-guard/sealed/pkg/git ]]; then
    chmod 0700 /usr/lib/workspace-guard/sealed/pkg/git
    chown root:root /usr/lib/workspace-guard/sealed/pkg/git
fi
if [[ -f /usr/lib/workspace-guard/sealed/pkg/git-core/git ]]; then
    chmod 0700 /usr/lib/workspace-guard/sealed/pkg/git-core/git
    chown root:root /usr/lib/workspace-guard/sealed/pkg/git-core/git
fi
if [[ -e /usr/lib/git-core/git ]]; then
    # REQ-GGUARD-220: the exec path holds the capless exec client, a regular
    # file. A symlink, a non-file, or a missing diversion means stock helper
    # dispatch is reachable, so warn. Capture the list rather than piping it
    # into grep -q, which would SIGPIPE dpkg-divert under pipefail.
    _core_list="$(dpkg-divert --list /usr/lib/git-core/git)"
    if [[ -L /usr/lib/git-core/git || ! -f /usr/lib/git-core/git \
        || "$_core_list" != *sealed/pkg/git-core/git* ]]; then
        echo '[WARN] Git exec path /usr/lib/git-core/git is unguarded. Re-run: sudo make deploy-guard' >&2
    fi
fi
EOF
    chmod 755 /usr/lib/workspace-guard/apt-check.sh
    return 0
}

# Undo an install that did not finish. Runs from a trap, so it also covers an
# interrupt. It puts back exactly what was live before; on a first install that
# is the unguarded Git that was already there, and the message says so.
guard_install_abort() {
    local status=$? had_guard="${GUARD_HAD_LIVE_GUARD:-no}"
    trap - EXIT INT TERM
    log_error "Install failed."
    if ! guard_swap_restore; then
        log_error "CRITICAL: the previous files could not all be restored (see above)."
    elif [[ "$had_guard" == yes ]]; then
        guard_divert_undo || log_error "could not undo the diversions this run added"
        log_warn "The previous guard files are in place and active."
    else
        guard_divert_undo || log_error "could not undo the diversions this run added"
        log_error "No guard was active before this install, so GIT IS STILL UNGUARDED on this host."
    fi
    [[ $status -ne 0 ]] || status=1
    exit "$status"
}

# Any file capability counts: an older guard may carry a different set.
guard_live_git_is_guard() {
    local caps
    divert_is_active || return 1
    caps="$(/usr/sbin/getcap /usr/bin/git)" || return 1
    [[ -n "$caps" ]]
}

# Root-only: no dpkg-divert, no setcap, no immutable attributes.
guard_install_root_only() {
    local guard_bin="$1" staged
    mkdir -p /usr/lib/workspace-guard || return 1
    guard_install_agent_git_identity || return 1
    guard_install_audit_sinks || return 1
    staged="$(guard_swap_staged /usr/bin/git)"
    rm -f -- "$staged" || return 1
    install -m 0755 -o root -g root -- "$guard_bin" "$staged" || return 1
    guard_swap_add /usr/bin/git || return 1
    guard_swap_commit || return 1
    guard_install_check root-only || return 1
    log_info "Installed guard in root-only mode (no caps, no chattr, no dpkg-divert)"
}

# Capability mode. The order is the safety property: everything slow or likely
# to fail runs first, then the release is staged and tested, and only then do
# renames make it live.
guard_install_capability() {
    local guard_bin="$1"
    install_guard_host_exec || return 1
    guard_install_audit_sinks || return 1
    guard_stage_host_exec "$guard_bin" || return 1
    if ! guard_test_staged; then
        log_error "The staged guard failed its tests; it was not installed."
        return 1
    fi

    guard_swap_commit || return 1
    chattr +i /usr/bin/git || {
        log_error "cannot make /usr/bin/git immutable"
        return 1
    }
    guard_install_write_apt_hook || return 1
    if ! guard_install_check capability; then
        log_error "The installed guard failed its live check."
        return 1
    fi
    if ! guard_exec_helper_links_ok; then
        log_error "A git helper link does not resolve to the exec client."
        return 1
    fi
    # deploy-guard names the shell guard installer here. It restores its own
    # files on failure, and this failure then restores the git guard too.
    if [[ -n "${GUARD_NEXT_INSTALLER:-}" ]]; then
        /bin/bash "$GUARD_NEXT_INSTALLER" || {
            log_error "$GUARD_NEXT_INSTALLER failed"
            return 1
        }
    fi
}

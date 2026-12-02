# lib/guard-install-modes.sh - mode-specific git guard delivery
#
# Sourced by scripts/install-git-guard before lib/guard-install.sh. NOT a
# standalone script. Inherits `set -euo pipefail` from the sourcing shell; do
# not add a shebang or `set` here.
#
# Depends on parent globals: log_info / log_warn / log_error, divert_is_active,
# rollback_guard, guard_install_agent_git_identity, install_guard_host_exec,
# _guard_attempt, and the GUARD_SEALED_* paths from lib/guard-host-exec.sh.

# Root-only: a plain copy. No dpkg-divert, no setcap, no immutable attributes.
guard_install_root_only() {
    local guard_bin="$1"
    guard_install_unseal_immutable /usr/bin/git
    mkdir -p /usr/lib/workspace-guard
    guard_install_agent_git_identity || return 1
    cp "$guard_bin" /usr/bin/git
    chown root:root /usr/bin/git
    chmod 0755 /usr/bin/git
    log_info "Installed guard in root-only mode (no caps, no chattr, no dpkg-divert)"
    return 0
}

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

# Capability mode: full delivery with dpkg-divert, setcap and immutable flags.
#
# The guard is staged next to the target and swapped in with a single atomic
# rename. `dpkg-divert --rename` moves the real git out of /usr/bin/git, so
# without a staged file there is a window (and a non-atomic cp) where
# /usr/bin/git is missing or partial. In that window callers in a root-locked
# repo lose the guard's safe.directory injection and fail with "dubious
# ownership".
guard_install_capability() {
    local guard_bin="$1"
    if [[ ! -x /usr/sbin/setcap ]]; then
        log_error "setcap not found: run 'make init' to install system dependencies"
        return 1
    fi

    local guard_stage=/usr/bin/git.guard
    cp "$guard_bin" "$guard_stage"
    chown root:root "$guard_stage"
    chmod 0755 "$guard_stage"

    if divert_is_active; then
        log_warn "dpkg-divert already in place: continuing"
    else
        dpkg-divert --local --divert "$GUARD_GIT_PKG" --rename --add /usr/bin/git
    fi
    chmod 0700 "$GUARD_GIT_PKG"
    chown root:root "$GUARD_GIT_PKG"

    guard_install_unseal_immutable /usr/bin/git
    # Atomic swap: fills the dpkg-divert gap (or replaces a prior guard) in one
    # rename, so no caller ever observes a missing/partial binary.
    mv -f "$guard_stage" /usr/bin/git
    chown root:root /usr/bin/git
    chmod 0755 /usr/bin/git
    _guard_attempt /usr/sbin/setcap -r /usr/bin/git
    if ! install_guard_host_exec; then
        log_error "host-exec capability delivery failed: rolling back"
        rollback_guard
        return 1
    fi

    if [[ -n "$(command -v chattr)" ]]; then
        chattr +i /usr/bin/git || log_warn "Could not set immutable on /usr/bin/git"
        chattr +i "$GUARD_GIT_SEALED" || log_warn "Could not set immutable on $GUARD_GIT_SEALED"
    else
        log_warn "chattr not available: skipping immutable attributes"
    fi

    guard_install_write_apt_hook
    guard_install_agent_git_identity || {
        log_error "Failed to install agent git identity"
        rollback_guard
        return 1
    }
    return 0
}
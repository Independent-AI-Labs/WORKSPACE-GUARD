# lib/guard-install-realgit.sh - locate and freeze the real git binary
#
# Sourced by scripts/install-git-guard before lib/guard-install.sh. NOT a
# standalone script. Inherits `set -euo pipefail` from the sourcing shell; do
# not add a shebang or `set` here.
#
# Depends on parent globals: log_info / log_warn / log_error, divert_is_active,
# guard_git_core_divert_is_active, and the GUARD_SEALED_* paths from
# lib/guard-host-exec.sh.

# Never treat a guard binary as real Git: sealing one would make the guard exec
# itself forever. An older guard has a different hash, so the hash alone is no
# proof. A candidate that carries file capabilities is a guard too.
guard_install_is_real_git() {
    local candidate="$1" guard_hash="$2" h caps
    [[ -x "$candidate" ]] || return 1
    h=$(sha256sum "$candidate" | awk '{print $1}') || return 1
    [[ "$h" != "$guard_hash" ]] || return 1
    if [[ -x /usr/sbin/getcap ]]; then
        caps="$(/usr/sbin/getcap "$candidate")" || return 1
        [[ -z "$caps" ]] || return 1
    fi
}

# Clear the immutable flag on an existing sealed git so it can be replaced.
# A failure here is always reported: chattr may be a no-op on some
# filesystems, and the rename that follows surfaces a real permission error.
guard_install_unseal_immutable() {
    local target="$1"
    if [[ -f "$target" && -n "$(command -v chattr)" ]]; then
        local rc=0
        chattr -i "$target" || rc=$?
        if [[ $rc -ne 0 ]]; then
            echo "chattr -i $target: no-op or failed (rc=$rc)" >&2
        fi
    fi
    return 0
}

# Pick the real Git and freeze it into the sealed slot. A good sealed copy is
# left untouched, because the live guard runs it. Otherwise the copy is checked
# beside the slot and renamed in. While a diversion is active, the live path
# holds a guard file, so only the package copy is a candidate.
guard_install_select_real_git() {
    local guard_hash="$1"
    local sealed="$GUARD_GIT_SEALED" git_src="" fresh src_hash copy_hash

    if [[ -f "$sealed" ]] && guard_install_is_real_git "$sealed" "$guard_hash"; then
        log_info "Preserving existing real git at $sealed"
        return 0
    fi

    if divert_is_active; then
        if guard_install_is_real_git "$GUARD_GIT_PKG" "$guard_hash"; then
            git_src="$GUARD_GIT_PKG"
        fi
    elif guard_install_is_real_git /usr/bin/git "$guard_hash"; then
        git_src=/usr/bin/git
    fi
    if [[ -z "$git_src" ]]; then
        if guard_git_core_divert_is_active; then
            if guard_install_is_real_git "$GUARD_GIT_CORE_PKG" "$guard_hash"; then
                git_src="$GUARD_GIT_CORE_PKG"
            fi
        elif guard_install_is_real_git "$GUARD_GIT_CORE_PATH" "$guard_hash"; then
            git_src="$GUARD_GIT_CORE_PATH"
        fi
        [[ -z "$git_src" ]] || log_warn "Using apt package git: $git_src"
    fi
    if [[ -z "$git_src" ]]; then
        log_error "Cannot find real git (all candidates are the guard or missing)"
        log_error "Restore: apt install --reinstall git"
        return 1
    fi

    fresh="$sealed.new"
    install -m 0700 -o root -g root -- "$git_src" "$fresh" || return 1
    src_hash=$(sha256sum "$git_src" | awk '{print $1}') || return 1
    copy_hash=$(sha256sum "$fresh" | awk '{print $1}') || return 1
    if [[ "$src_hash" != "$copy_hash" ]]; then
        log_error "Checksum mismatch: the sealed copy does not match $git_src"
        rm -f -- "$fresh"
        return 1
    fi
    guard_install_unseal_immutable "$sealed"
    mv -fT -- "$fresh" "$sealed"
}

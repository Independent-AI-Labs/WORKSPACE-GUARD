# lib/guard-install-realgit.sh - locate and freeze the real git binary
#
# Sourced by scripts/install-git-guard before lib/guard-install.sh. NOT a
# standalone script. Inherits `set -euo pipefail` from the sourcing shell; do
# not add a shebang or `set` here.
#
# Depends on parent globals: log_info / log_warn / log_error, divert_is_active,
# and the GUARD_SEALED_* paths from lib/guard-host-exec.sh.

# Guard-aware source selection: never treat the guard itself as real git.
# On reinstall /usr/bin/git IS the old guard, so copying it to the sealed slot
# would create an infinite fork loop (guard execs sealed git which IS the
# guard, execs sealed git again ...). Every candidate is verified by sha256
# against the guard's own hash.
guard_install_is_real_git() {
    local candidate="$1" guard_hash="$2"
    [[ -x "$candidate" ]] || return 1
    local h
    h=$(sha256sum "$candidate" | awk '{print $1}')
    [[ "$h" != "$guard_hash" ]]
}

# Clear the immutable flag on an existing sealed git so it can be replaced.
# A failure here is reported, not swallowed: chattr may be a no-op on some
# filesystems, and the subsequent copy will surface a real permission error.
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

# Pick the real git source, freeze it into the sealed slot, and prove the copy
# is byte-identical and is not the guard. Preference order: an existing sealed
# real git, the dpkg-divert slot, /usr/bin/git, the relocated apt package
# binary, then the apt package binary.
guard_install_select_real_git() {
    local guard_hash="$1"
    local sealed="$GUARD_GIT_SEALED"

    guard_install_unseal_immutable "$sealed"

    local git_src=""
    if [[ -f "$sealed" ]] && guard_install_is_real_git "$sealed" "$guard_hash"; then
        log_info "Preserving existing real git at $sealed"
        git_src="$sealed"
    else
        if divert_is_active && guard_install_is_real_git "$GUARD_GIT_PKG" "$guard_hash"; then
            git_src="$GUARD_GIT_PKG"
        elif guard_install_is_real_git /usr/bin/git "$guard_hash"; then
            git_src="/usr/bin/git"
        elif guard_install_is_real_git "$GUARD_GIT_CORE_PKG" "$guard_hash"; then
            git_src="$GUARD_GIT_CORE_PKG"
            log_warn "Using relocated apt package git: $GUARD_GIT_CORE_PKG"
        elif guard_install_is_real_git /usr/lib/git-core/git "$guard_hash"; then
            git_src="/usr/lib/git-core/git"
            log_warn "Using apt package git: /usr/lib/git-core/git"
        fi
        if [[ -z "$git_src" ]]; then
            log_error "Cannot find real git (all candidates are the guard or missing)"
            log_error "Restore: apt install --reinstall git"
            return 1
        fi
        cp "$git_src" "$sealed"
        chown root:root "$sealed"
        chmod 0700 "$sealed"
    fi

    local src_hash copy_hash
    src_hash=$(sha256sum "$git_src" | awk '{print $1}')
    copy_hash=$(sha256sum "$sealed" | awk '{print $1}')
    if [[ "$src_hash" != "$copy_hash" ]]; then
        log_error "Checksum mismatch: git.original does not match"
        rm -f "$sealed"
        return 1
    fi

    # Safety net: prove the sealed binary is NOT the guard before proceeding.
    if [[ "$copy_hash" == "$guard_hash" ]]; then
        log_error "git.original has the same sha256 as the guard: refusing to install"
        log_error "This would cause an infinite fork loop. Restore: apt install --reinstall git"
        rm -f "$sealed"
        return 1
    fi
    return 0
}
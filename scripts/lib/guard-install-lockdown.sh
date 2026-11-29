# lib/guard-install-lockdown.sh - close git guard bypass vectors
#
# Sourced by scripts/install-git-guard before lib/guard-install.sh. NOT a
# standalone script. Inherits `set -euo pipefail` from the sourcing shell; do
# not add a shebang or `set` here.
#
# Depends on parent globals: WORKSPACE_ROOT, log_info / log_warn.

# Alternate git binaries bypass the /usr/bin/git guard entirely, so they are
# reduced to mode 000. The list is shared with the post-install verification.
GUARD_ALT_GIT_PATHS=(
    /snap/bin/git
    /usr/local/bin/git
    /var/lib/flatpak/exports/bin/org.freedesktop.Sdk.Extension.git
)

# A stale bash wrapper in the checkout boot bin shadows the guarded git.
guard_install_remove_boot_wrapper() {
    local boot_name
    case "$(uname -s | tr 'A-Z' 'a-z')" in
        darwin) boot_name=".boot-macos" ;;
        *) boot_name=".boot-linux" ;;
    esac
    if [[ -f "$WORKSPACE_ROOT/$boot_name/bin/git" ]]; then
        rm -f "$WORKSPACE_ROOT/$boot_name/bin/git"
        log_info "Removed previous bash wrapper at $boot_name/bin/git"
    fi
    hash -r
    return 0
}

guard_install_lockdown_alt_git() {
    local path
    for path in "${GUARD_ALT_GIT_PATHS[@]}"; do
        if [[ -e "$path" ]]; then
            local chmod_err chmod_rc=0
            chmod_err="$(mktemp)"
            chmod 000 "$path" 2>"$chmod_err" || chmod_rc=$?
            if [[ $chmod_rc -ne 0 ]]; then
                if [[ -s "$chmod_err" ]]; then
                    echo "chmod 000 $path: $(cat "$chmod_err")" >&2
                fi
                echo "chmod 000 $path: failed (rc=$chmod_rc)" >&2
            fi
            rm -f "$chmod_err"
            log_info "Restricted $path (guard bypass vector)"
        fi
    done
    return 0
}
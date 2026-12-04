#!/usr/bin/env bash
# dpkg ships /usr/bin/git-upload-pack, git-receive-pack and git-upload-archive
# as symlinks to `git`, which the guard replaces with the capability-bearing
# binary. Git's local transport spawns these helpers with a replacement child
# environment carrying no PATH, so execvp searches the default /bin:/usr/bin
# and resolves them there. That bypasses both GIT_EXEC_PATH and the guard-owned
# PATH, so no environment the guard injects can reach this lane.
#
# A confined identity has an empty capability bounding set, so execve of the
# capability-bearing guard returns EPERM (capabilities(7), capability-dumb
# safety check) and the local transport dies with:
#   fatal: cannot exec 'git-upload-pack ...': Operation not permitted
#
# Each symlink is diverted and repointed at the capless exec client. The client
# forwards to the caller-domain parent for every caller class, so a privileged
# caller keeps the full engine and a confined caller gains a binary it can exec.
# The dpkg original is preserved in the sealed pkg dir and restored on uninstall.

GUARD_EXEC_HELPER_NAMES=(git-upload-pack git-receive-pack git-upload-archive)

_guard_exec_helper_pkg_dir() {
    printf '%s' "${GUARD_SEALED_PKG_DIR:-/usr/lib/workspace-guard/sealed/pkg}"
}

_guard_exec_helper_bin_dir() {
    printf '%s' "${GUARD_EXEC_HELPER_BIN_DIR:-/usr/bin}"
}

_guard_exec_helper_client() {
    printf '%s' "${GUARD_GIT_CORE_PATH:-/usr/lib/git-core/git}"
}

_guard_exec_helper_divert_active() {
    local link="$1" distrib="$2" out="" rc=0
    out="$(dpkg-divert --list "$link" 2>&1)" || rc=$?
    if [[ $rc -ne 0 ]]; then
        return 1
    fi
    [[ "$out" == *"$distrib"* ]]
}

# Predicate for the read-only checkers: every present helper symlink resolves to
# the capless exec client and keeps its dpkg diversion. Silent on success.
guard_exec_helper_links_ok() {
    local name link distrib client
    client="$(_guard_exec_helper_client)"
    for name in "${GUARD_EXEC_HELPER_NAMES[@]}"; do
        link="$(_guard_exec_helper_bin_dir)/$name"
        distrib="$(_guard_exec_helper_pkg_dir)/$name"
        if [[ ! -e "$link" && ! -L "$link" ]]; then
            continue
        fi
        if [[ "$(readlink "$link")" != "$client" ]]; then
            return 1
        fi
        if ! _guard_exec_helper_divert_active "$link" "$distrib"; then
            return 1
        fi
    done
    return 0
}

guard_install_exec_helper_links() {
    local name link distrib client
    client="$(_guard_exec_helper_client)"
    if [[ ! -f "$client" || -L "$client" ]]; then
        log_error "capless exec client missing; cannot repoint helpers: $client"
        return 1
    fi
    for name in "${GUARD_EXEC_HELPER_NAMES[@]}"; do
        link="$(_guard_exec_helper_bin_dir)/$name"
        distrib="$(_guard_exec_helper_pkg_dir)/$name"
        if [[ ! -e "$link" && ! -L "$link" ]]; then
            log_info "Exec helper absent, nothing to divert: $link"
            continue
        fi
        if ! _guard_exec_helper_divert_active "$link" "$distrib"; then
            dpkg-divert --add --rename --divert "$distrib" "$link" || {
                log_error "cannot divert $link"
                return 1
            }
        fi
        rm -f "$link"
        ln -s "$client" "$link" || {
            log_error "cannot repoint $link at $client"
            return 1
        }
        if [[ "$(readlink "$link")" != "$client" ]]; then
            log_error "$link does not resolve to the capless exec client"
            return 1
        fi
        log_info "Exec helper repointed at the capless client: $link"
    done
}

# Restore the dpkg originals. Runs before the exec-path and /usr/bin/git
# restores so a helper symlink never dangles while the client is being replaced.
guard_restore_exec_helper_links() {
    local name link distrib rc
    for name in "${GUARD_EXEC_HELPER_NAMES[@]}"; do
        link="$(_guard_exec_helper_bin_dir)/$name"
        distrib="$(_guard_exec_helper_pkg_dir)/$name"
        if ! _guard_exec_helper_divert_active "$link" "$distrib"; then
            continue
        fi
        rm -f "$link"
        rc=0
        dpkg-divert --rename --remove "$link" || rc=$?
        if [[ $rc -ne 0 ]]; then
            log_error "cannot restore the dpkg original for $link (rc=$rc)"
            return 1
        fi
        log_info "Exec helper restored to the dpkg original: $link"
    done
}

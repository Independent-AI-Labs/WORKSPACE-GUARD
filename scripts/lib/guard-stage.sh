# lib/guard-stage.sh - stage the git guard and test it before it goes live
#
# Sourced by scripts/install-git-guard after guard-host-exec.sh, guard-wsgit.sh
# and guard-exec-helpers.sh. NOT a standalone script. Inherits
# `set -euo pipefail` from the sourcing shell.

# shellcheck source=guard-swap.sh
source "${BASH_SOURCE[0]%/*}/guard-swap.sh" || return 1

# Where to write a helper. An existing helper is staged for the swap. A missing
# one is written in place: nothing uses it until the guard itself is live, and
# the staged test needs a file to mount over.
guard_stage_target() {
    if [[ -e "$1" || -L "$1" ]]; then
        guard_swap_staged "$1"
    else
        printf '%s\n' "$1"
    fi
}

# Add a helper to the swap when it was staged rather than written in place.
guard_stage_register() {
    local live="$1" written="$2"
    if [[ "$written" != "$live" ]]; then
        guard_swap_add "$live"
    fi
}

guard_stage_git_binary() {
    local guard_bin="$1" live=/usr/bin/git staged
    staged="$(guard_swap_staged "$live")"
    rm -f -- "$staged" || return 1
    install -m 0755 -o root -g root -- "$guard_bin" "$staged" || return 1
    # Registered before it gains capabilities, so any failure removes it.
    guard_swap_add "$live" || return 1
    if ! /usr/sbin/setcap "$(guard_workload_file_cap_string)" "$staged"; then
        log_error "cannot set the guard capabilities on $staged"
        return 1
    fi
    if ! guard_git_has_required_file_caps "$staged"; then
        log_error "staged guard does not carry the expected capabilities: $staged"
        return 1
    fi
    guard_restrict_guard_exec "$staged"
}

guard_stage_exec_client() {
    local live="$GUARD_GIT_CORE_PATH" staged
    if [[ ! -e "$live" ]]; then
        log_error "Git exec path missing: $live"
        log_error "Reinstall git: sudo apt install --reinstall git"
        return 1
    fi
    guard_divert_add "$live" "$GUARD_GIT_CORE_PKG" || return 1
    chown root:root "$GUARD_GIT_CORE_PKG" || return 1
    chmod 0700 "$GUARD_GIT_CORE_PKG" || return 1
    guard_strip_file_caps "$GUARD_GIT_CORE_PKG" || return 1
    staged="$(guard_swap_staged "$live")"
    guard_install_exec_client "$staged" || return 1
    guard_swap_add "$live"
}

# Build every file of the release beside its live path. Nothing live changes.
guard_stage_host_exec() {
    local guard_bin="$1" live target
    guard_divert_add /usr/bin/git "$GUARD_GIT_PKG" || return 1
    chown root:root "$GUARD_GIT_PKG" || return 1
    chmod 0700 "$GUARD_GIT_PKG" || return 1

    guard_stage_git_binary "$guard_bin" || return 1
    guard_stage_exec_client || return 1
    guard_stage_exec_helper_links || return 1

    live="$(guard_state_dir)/git-ssh-wrapper"
    target="$(guard_stage_target "$live")"
    rm -f -- "$(guard_swap_staged "$live")" || return 1
    guard_install_git_ssh_wrapper "$target" || return 1
    # An unbuilt wrapper is skipped with a warning; a live one then stays.
    if [[ -e "$target" ]]; then
        guard_stage_register "$live" "$target" || return 1
    fi

    live=/usr/lib/workspace-guard/hookbin/bash
    target="$(guard_stage_target "$live")"
    guard_install_hook_client "$target" || return 1
    guard_stage_register "$live" "$target" || return 1
}

# The guard has its paths compiled in, so it is tested at those paths. A
# private mount namespace shows the staged files there to the test alone; every
# other process keeps using the live files.
guard_test_staged() {
    local live
    local -a files=()
    for live in "${GUARD_SWAP_LIVE[@]}"; do
        # A bind mount cannot replace a symlink. The helper links are checked
        # after the swap.
        [[ -L "$(guard_swap_staged "$live")" ]] || files+=("$live")
    done
    log_info "Testing the staged guard in a private mount namespace..."
    WORKSPACE_ROOT="$WORKSPACE_ROOT" unshare --mount --propagation private -- \
        /bin/bash "$_SCRIPT_DIR/install-git-guard" verify-staged "${files[@]}"
}

# Runs inside the namespace guard_test_staged created.
guard_verify_staged_inside() {
    local own host live
    own="$(readlink /proc/self/ns/mnt)" || return 1
    host="$(readlink /proc/1/ns/mnt)" || return 1
    if [[ "$own" == "$host" ]]; then
        log_error "verify-staged must run in a private mount namespace"
        return 1
    fi
    for live in "$@"; do
        if ! mount --bind -- "$(guard_swap_staged "$live")" "$live"; then
            log_error "cannot mount the staged file over $live"
            return 1
        fi
    done
    guard_install_check capability
}

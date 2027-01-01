# lib/guard-install-verify.sh - post-installation verification
#
# Sourced by scripts/install-git-guard before lib/guard-install.sh. NOT a
# standalone script. Inherits `set -euo pipefail` from the sourcing shell; do
# not add a shebang or `set` here.
#
# Depends on parent globals: log_info / log_warn / log_error, _guard_capture_line,
# guard_read_deployment_class, guard_git_has_required_file_caps,
# guard_workload_file_cap_string, guard_git_core_divert_is_active,
# guard_verify_login_user, guard_host_exec_functional_healthy,
# guard_git_file_cap_actual, guard_verify_user_run, and GUARD_ALT_GIT_PATHS
# from lib/guard-install-lockdown.sh.
#
# Error counts are returned through caller-named output variables via
# `printf -v`, because the log helpers write to stdout.
#
# Convention: a function's own locals must NEVER share a name with an output
# variable it writes. Bash dynamic scoping would otherwise make `printf -v`
# assign to the local and quietly drop the caller's result.

# The exec path holds the capless exec client (REQ-GGUARD-220): a regular file,
# 0755 root:root, carrying no file capability. The confined Git identity has an
# empty bounding set, so the kernel refuses execve of the capability-bearing
# guard from that domain; a symlink back to /usr/bin/git cannot work at any
# permission. Same shape guard-drift.sh reports, checked at install time.
guard_verify_exec_client_shape() {
    local core="$1"
    if [[ -L "$core" || ! -f "$core" ]]; then
        log_error "git exec path $core is not the capless exec client regular file"
        return 1
    fi
    local core_mode core_owner
    core_mode="$(_guard_capture_line stat -c '%a' "$core")"
    core_owner="$(_guard_capture_line stat -c '%U:%G' "$core")"
    if [[ "$core_mode" != "755" || "$core_owner" != "root:root" ]]; then
        log_error "exec client $core wrong permissions (expected 0755 root:root, got $core_mode $core_owner)"
        return 1
    fi
    if [[ -x /usr/sbin/getcap ]]; then
        local core_caps
        core_caps="$(_guard_capture_line /usr/sbin/getcap "$core")"
        if [[ -n "$core_caps" ]]; then
            log_error "exec client $core must carry no file capability (got: $core_caps)"
            return 1
        fi
    fi
    return 0
}

guard_install_verify_structural() {
    local install_mode="$1" outvar="$2"
    local errors=0

    local guard_mode guard_owner
    guard_mode=$(stat -c '%a' /usr/bin/git)
    guard_owner=$(stat -c '%U:%G' /usr/bin/git)
    # Root-only mode sets no ACL, so its modes are the plain ones.
    local want_guard=710 want_real=710
    if [[ "$install_mode" == "root-only" ]]; then
        want_guard=755
        want_real=700
    fi
    if [[ "$guard_mode" != "$want_guard" || "$guard_owner" != "root:root" ]]; then
        log_error "Guard binary has wrong permissions: $guard_mode $guard_owner (expected $want_guard root:root)"
        errors=1
    fi

    if [[ "$install_mode" == "capability" ]]; then
        local cls
        cls="$(_guard_capture_line guard_read_deployment_class)"
        if [[ "$cls" != "host-exec" ]]; then
            log_error "deployment-class must be host-exec (got: ${cls:-missing})"
            errors=1
        fi
        if [[ -x /usr/sbin/getcap ]]; then
            local gc
            gc="$(_guard_capture_line /usr/sbin/getcap /usr/bin/git)"
            if guard_git_has_required_file_caps; then
                log_info "Guard binary has host-exec file caps: $gc"
            else
                log_error "host-exec requires $(guard_workload_file_cap_string) (got: ${gc:-none})"
                errors=1
            fi
        fi
        if [[ -e "$GUARD_GIT_CORE_PATH" ]]; then
            if ! guard_verify_exec_client_shape "$GUARD_GIT_CORE_PATH"; then
                errors=1
            fi
            if ! guard_git_core_divert_is_active; then
                log_error "dpkg-divert for $GUARD_GIT_CORE_PATH not active"
                errors=1
            fi
        fi
        if [[ -f /etc/security/capability.conf ]] \
            && grep -q 'workspace-guard ambient caps' /etc/security/capability.conf; then
            log_error "pam_cap artifact still in capability.conf after host-exec install"
            errors=1
        fi
    fi

    local real_mode real_owner
    real_mode=$(stat -c '%a' "$GUARD_GIT_SEALED")
    real_owner=$(stat -c '%U:%G' "$GUARD_GIT_SEALED")
    if [[ "$real_mode" != "$want_real" || "$real_owner" != "root:root" ]]; then
        log_error "Sealed Git has wrong permissions: $real_mode $real_owner (expected $want_real root:root)"
        errors=1
    fi

    printf -v "$outvar" '%s' "$errors"
    return 0
}

guard_install_verify_functional() {
    local install_mode="$1" structural_out="$2" func_out="$3" user_out="$4"
    local func_errors=0
    local resolved_user=""

    if [[ "$install_mode" == "capability" && "${!structural_out}" -eq 0 ]]; then
        resolved_user="$(guard_verify_login_user)"
        if [[ -z "$resolved_user" ]]; then
            log_error "No login user for functional install verification"
            func_errors=1
        elif ! guard_host_exec_functional_healthy "$resolved_user"; then
            log_error "Agent $resolved_user cannot run git (host-exec file-cap delivery ineffective)"
            local gc
            gc="$(_guard_capture_line guard_git_file_cap_actual)"
            log_warn "  deployment-class: host-exec"
            log_warn "  getcap /usr/bin/git: ${gc:-<empty>}"
            func_errors=1
        else
            local ver_out ver_rc=0
            ver_out="$(/usr/sbin/runuser -u "$resolved_user" -- git --version 2>&1)" || ver_rc=$?
            if [[ $ver_rc -eq 0 ]]; then
                log_info "git --version ($resolved_user, host-exec): $ver_out"
            else
                log_error "git --version failed for $resolved_user: $ver_out"
                func_errors=1
            fi
        fi
    elif [[ "$install_mode" == "root-only" ]]; then
        local git_ver
        if git_ver="$(git --version 2>&1)"; then
            log_info "git --version: $git_ver"
        else
            log_error "git --version failed"
            # A root-only install that cannot run git at all is structurally
            # broken, so the structural count rises alongside the functional one.
            printf -v "$structural_out" '%s' "$(( ${!structural_out} + 1 ))"
            func_errors=1
        fi
    fi

    printf -v "$func_out" '%s' "$func_errors"
    printf -v "$user_out" '%s' "$resolved_user"
    return 0
}

# One destructive-command probe. A probe that reports missing workload caps is
# invalid evidence, not a pass: the guard never reached its policy engine.
guard_install_verify_one_block() {
    local verify_user="$1" func_out="$2" label="$3"
    shift 3
    local tmpdir stderr rc=0
    tmpdir=$(mktemp -d)
    chmod 755 "$tmpdir"
    stderr="$(mktemp)"
    local cmd="cd '$tmpdir' && $*"
    guard_verify_user_run "$verify_user" "$cmd" "$stderr" || rc=$?
    local errors="${!func_out}"
    if grep -q 'missing workload capabilities' "$stderr"; then
        log_error "Functional verify invalid for $label (workload caps missing)"
        errors=1
    elif [[ $rc -eq 0 ]]; then
        log_error "Guard did not block: $label"
        errors=1
    else
        log_info "Guard correctly blocked: $label"
    fi
    printf -v "$func_out" '%s' "$errors"
    rm -f "$stderr"
    rm -rf "$tmpdir"
    return 0
}

guard_install_verify_blocks() {
    local install_mode="$1" prior_errors="$2" login_user="$3" func_out="$4"
    if [[ "$install_mode" != "capability" || "$prior_errors" -ne 0 || -z "$login_user" ]]; then
        printf -v "$func_out" '%s' "$prior_errors"
        return 0
    fi
    printf -v "$func_out" '%s' "$prior_errors"
    guard_install_verify_one_block "$login_user" "$func_out" "git reset --hard" git reset --hard
    guard_install_verify_one_block "$login_user" "$func_out" "git update-ref" git update-ref refs/heads/main deadbeefcafe
    guard_install_verify_one_block "$login_user" "$func_out" "git read-tree --reset" git read-tree -u --reset HEAD
    guard_install_verify_one_block "$login_user" "$func_out" "git switch --discard-changes" git switch --discard-changes
    guard_install_verify_one_block "$login_user" "$func_out" "git -- --hard bypass" git -- --hard
    return 0
}

guard_install_verify_alt_git() {
    local alt
    for alt in "${GUARD_ALT_GIT_PATHS[@]}"; do
        if [[ -e "$alt" ]]; then
            local alt_mode stat_err stat_rc=0
            stat_err="$(mktemp)"
            alt_mode="$(stat -c '%a' "$alt" 2>"$stat_err")" || stat_rc=$?
            if [[ $stat_rc -ne 0 ]]; then
                if [[ -s "$stat_err" ]]; then
                    log_warn "stat $alt failed: $(cat "$stat_err")"
                fi
                alt_mode="missing"
            fi
            rm -f "$stat_err"
            if [[ "$alt_mode" != "0" ]]; then
                log_warn "Alternate git $alt mode is $alt_mode (expected 000)"
            else
                log_info "Alternate git restricted: $alt (mode 000)"
            fi
        fi
    done
    return 0
}

# One verdict over every check. The staged test and the live check both use it,
# so a release cannot pass one and be judged by different rules in the other.
guard_install_check() {
    local install_mode="$1" login_user
    # Internal names must never match a caller's output-variable name: bash
    # dynamic scoping would make `printf -v` write to this local instead of the
    # caller's variable, quietly dropping the result.
    local struct_count=0 func_count=0
    log_info "Checking the guard..."
    guard_install_verify_structural "$install_mode" struct_count
    guard_install_verify_functional "$install_mode" struct_count func_count login_user
    guard_install_verify_blocks "$install_mode" "$func_count" "$login_user" func_count
    if [[ "$struct_count" -ne 0 || "$func_count" -ne 0 ]]; then
        return 1
    fi
    if [[ "$install_mode" == "capability" ]]; then
        guard_verify_repo_access "$login_user" || return 1
    fi
}

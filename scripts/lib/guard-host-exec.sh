# lib/guard-host-exec.sh - host-exec deployment class for git guard
#
# Sourced by scripts/install-git-guard after guard-drift.sh.
# Depends on: _guard_dir, log_*, guard_* helpers from guard-drift.sh.

guard_state_dir() {
    printf '%s\n' "${WORKSPACE_GUARD_STATE_DIR:-/usr/lib/workspace-guard}"
}

GUARD_DEPLOYMENT_CLASS_FILE="/usr/lib/workspace-guard/deployment-class"
GUARD_PRIOR_DELIVERY_MODE_FILE="/usr/lib/workspace-guard/delivery.mode"
GUARD_WORKSPACE_ROOT_FILE="/usr/lib/workspace-guard/workspace-root"
GUARD_HOST_EXEC_CLASS="host-exec"
GUARD_SEALED_DIR="/usr/lib/workspace-guard/sealed"
GUARD_SEALED_PKG_DIR="$GUARD_SEALED_DIR/pkg"
GUARD_GIT_SEALED="$GUARD_SEALED_DIR/git"
GUARD_GIT_PKG="$GUARD_SEALED_PKG_DIR/git"
GUARD_GIT_CORE_PATH="/usr/lib/git-core/git"
GUARD_GIT_CORE_PKG="$GUARD_SEALED_PKG_DIR/git-core/git"
GUARD_PAM_CAP_AUTH_LINE='auth optional pam_cap.so defer keepcaps'
GUARD_CAPABILITY_CONF_MARKERS=(
    "# workspace-guard ambient caps (managed by make install-guard)"
    "# workspace-guard ambient caps (managed by make install-guard-host-exec)"
)
GUARD_CAPABILITY_CONF_END="# end workspace-guard ambient caps"

# shellcheck source=guard-host-provision.sh
source "${BASH_SOURCE[0]%/*}/guard-host-provision.sh" || return 1

# The install is host-exec on every host: the operator's root invocation is
# the authorization, not the machine's name. The only class refusal left is a
# host that already records a different installed class.
guard_assert_installed_class_host_exec() {
    local actual
    actual="$(_guard_capture_line guard_read_deployment_class)"
    if [[ -n "$actual" && "$actual" != "$GUARD_HOST_EXEC_CLASS" ]]; then
        log_error "Installed deployment class is '$actual' (expected host-exec)"
        log_error "Run: sudo make uninstall-guard, then sudo make deploy-guard"
        return 1
    fi
    return 0
}

# Read-only host preconditions of install_guard_host_exec. deploy-guard runs
# these (install-git-guard check-host) before it builds or installs anything,
# so a host that would be refused is refused with nothing changed.
guard_check_host_ready() {
    local tool rc=0
    for tool in /usr/sbin/setcap /usr/sbin/getcap; do
        if [[ ! -x "$tool" ]]; then
            log_error "host-exec requires $tool (apt install libcap2-bin)"
            rc=1
        fi
    done
    guard_assert_host_provision_complete || rc=1
    guard_assert_installed_class_host_exec || rc=1
    return "$rc"
}

guard_clear_prior_delivery_mode() {
    rm -f "$(guard_state_dir)/delivery.mode"
}

guard_read_deployment_class() {
    local base class_file prior_file
    base="$(guard_state_dir)"
    class_file="$base/deployment-class"
    prior_file="$base/delivery.mode"
    if [[ -f "$class_file" ]]; then
        tr -d '[:space:]' < "$class_file"
        return 0
    fi
    if [[ -f "$prior_file" ]]; then
        local prior_mode
        prior_mode="$(tr -d '[:space:]' < "$prior_file")"
        if [[ "$prior_mode" == "file-cap" ]]; then
            printf '%s\n' "$GUARD_HOST_EXEC_CLASS"
            return 0
        fi
    fi
    return 1
}

guard_write_deployment_class() {
    local class="${1:?class}" base
    base="$(guard_state_dir)"
    mkdir -p "$base"
    mkdir -p "$(dirname "$GUARD_DEPLOYMENT_CLASS_FILE")"
    printf '%s\n' "$class" > "$GUARD_DEPLOYMENT_CLASS_FILE"
    chmod 0644 "$GUARD_DEPLOYMENT_CLASS_FILE"
    printf '%s\n' "$class" > "$base/deployment-class"
    chmod 0644 "$base/deployment-class"
    rm -f "$base/delivery.mode"
}

guard_write_workspace_root() {
    local root="${1:?workspace root}" base
    base="$(guard_state_dir)"
    mkdir -p "$base"
    mkdir -p "$(dirname "$GUARD_WORKSPACE_ROOT_FILE")"
    # The guard binary reads the canonical path, not the state-dir override.
    # Writing only the override left is_workspace_path() false everywhere, so
    # the ownership split never applied (REQ-GGUARD-213).
    printf '%s\n' "$root" > "$GUARD_WORKSPACE_ROOT_FILE"
    chmod 0644 "$GUARD_WORKSPACE_ROOT_FILE"
    chown root:root "$GUARD_WORKSPACE_ROOT_FILE"
    printf '%s\n' "$root" > "$base/workspace-root"
    chmod 0644 "$base/workspace-root"
    chown root:root "$base/workspace-root"
}

guard_remove_git_install_artifacts() {
    local base
    base="$(guard_state_dir)"
    rm -f "$GUARD_DEPLOYMENT_CLASS_FILE" "$GUARD_WORKSPACE_ROOT_FILE"
    rm -f "$base/deployment-class" "$base/git-ssh-wrapper" "$base/delivery.mode" "$base/workspace-root"
}

guard_strip_file_caps() {
    local target="${1:?target}" present
    if [[ ! -e "$target" ]]; then
        return 0
    fi
    present="$(_guard_capture /usr/sbin/getcap "$target")"
    if [[ -z "$present" ]]; then
        return 0
    fi
    local err rc=0
    err="$(mktemp)"
    /usr/sbin/setcap -r "$target" 2>"$err" || rc=$?
    if [[ $rc -ne 0 ]]; then
        log_error "Failed to remove capabilities from $target: $(cat "$err")"
        rm -f "$err"
        return 1
    fi
    rm -f "$err"
}

guard_install_git_ssh_wrapper() {
    local src="" candidate dest
    dest="$(guard_state_dir)/git-ssh-wrapper"
    for candidate in \
        "$_guard_dir/target/x86_64-unknown-linux-musl/release/workspace-git-ssh" \
        "$_guard_dir/target/release/workspace-git-ssh"; do
        if [[ -f "$candidate" ]]; then
            src="$candidate"
            break
        fi
    done
    if [[ -z "$src" ]]; then
        log_warn "workspace-git-ssh binary not found; git fetch/push SSH wrapper skipped"
        log_warn "Rebuild: make build-guard"
        return 0
    fi
    _setcap_path=/usr/sbin/setcap
    if [[ ! -x "$_setcap_path" ]]; then
        log_error "git-ssh-wrapper requires setcap (libcap2-bin)"
        return 1
    fi
    mkdir -p /usr/lib/workspace-guard
    install -m 0755 -o root -g root "$src" "$dest"
    guard_strip_file_caps "$dest" || return 1
    log_info "Installed git SSH wrapper: $dest (no file capability; runs as $GUARD_WSGIT_USER)"
}

guard_install_agent_git_identity() {
    local src="${_guard_dir}/config/agent-git-identity"
    local dest
    dest="$(guard_state_dir)/agent-git-identity"
    if [[ ! -f "$src" ]]; then
        log_error "Agent git identity missing: $src"
        log_error "Copy and edit locally: cp config/agent-git-identity.example config/agent-git-identity"
        log_error "(config/agent-git-identity is gitignored - never commit real emails/names)"
        return 1
    fi
    mkdir -p /usr/lib/workspace-guard
    install -m 0644 -o root -g root "$src" "$dest"
    log_info "Installed agent git identity: $dest"
}

_guard_capability_conf_strip_managed_blocks() {
    local cap_conf="$1"
    [[ -f "$cap_conf" ]] || return 0
    local tmp marker
    tmp="$(mktemp)"
    awk -v end="$GUARD_CAPABILITY_CONF_END" '
        function is_marker(line,    m) {
            if (line == "# workspace-guard ambient caps (managed by make install-guard)") return 1
            if (line == "# workspace-guard ambient caps (managed by make install-guard-host-exec)") return 1
            return 0
        }
        is_marker($0) { skip = 1; next }
        $0 == end { skip = 0; next }
        !skip { print }
    ' "$cap_conf" > "$tmp"
    mv "$tmp" "$cap_conf"
}

_guard_pam_remove_managed_auth_cap() {
    local target="$1"
    [[ -f "$target" ]] || return 0
    local tmp
    tmp="$(mktemp)"
    if ! grep -vE '^[[:space:]]*auth[[:space:]]+optional[[:space:]]+pam_cap\.so[[:space:]]+defer' \
        "$target" > "$tmp"; then
        local rc=$?
        if [ $rc -gt 1 ]; then
            printf 'guard probe: grep filter %s failed (rc=%s)\n' "$target" "$rc" >&2
            rm -f "$tmp"
            return $rc
        fi
    fi
    if ! cmp -s "$target" "$tmp"; then
        mv "$tmp" "$target"
        log_info "Removed pam_cap.so auth line from $target"
    else
        rm -f "$tmp"
    fi
}

guard_scrub_pam_artifacts() {
    _guard_capability_conf_strip_managed_blocks /etc/security/capability.conf
    _guard_pam_remove_managed_auth_cap /etc/pam.d/common-auth
    _guard_pam_remove_managed_auth_cap /etc/pam.d/su
    _guard_pam_remove_managed_auth_cap /etc/pam.d/sshd
    local target
    for target in /etc/pam.d/common-session /etc/pam.d/common-session-noninteractive \
        /etc/pam.d/login /etc/pam.d/sshd /etc/pam.d/su; do
        [[ -f "$target" ]] || continue
        if grep -qE '^[[:space:]]*session[[:space:]]+optional[[:space:]]+pam_cap\.so' "$target"; then
            local tmp
            tmp="$(mktemp)"
            grep -vE '^[[:space:]]*session[[:space:]]+optional[[:space:]]+pam_cap\.so' \
                "$target" > "$tmp"
            mv "$tmp" "$target"
            log_info "Removed session pam_cap.so from $target"
        fi
    done
}

agent_git_works_runuser() {
    local user="${1:?user}"
    local _out _rc=0
    _out="$(/usr/sbin/runuser -u "$user" -- git --version 2>&1)" || _rc=$?
    if [[ $_rc -ne 0 ]] || grep -q 'missing workload capabilities' <<<"$_out"; then
        log_error "git --version as $user failed (rc=$_rc): $_out"
        return 1
    fi
}

# Catches stock git: root-locked .git without safe.directory=* is dubious ownership.
agent_git_ownership_works_runuser() {
    local user="${1:?user}" repo="${2:?repo}"
    local _out _rc=0
    _out="$(/usr/sbin/runuser -u "$user" -- git -C "$repo" rev-parse --show-toplevel 2>&1)" || _rc=$?
    if [[ $_rc -ne 0 ]] || grep -qi 'dubious ownership' <<<"$_out" \
        || grep -q 'missing workload capabilities' <<<"$_out"; then
        log_error "git rev-parse as $user in $repo failed (rc=$_rc): $_out"
        return 1
    fi
}

guard_verify_user_run_runuser() {
    local user="$1" cmd="$2" stderr_file="$3"
    local rc=0
    /usr/sbin/runuser -u "$user" -- bash -lc "$cmd" 2>"$stderr_file" || rc=$?
    return $rc
}

# The probe runs the deployed CI's hermetic interpreter through uv, the same
# cross-repo form ci_uv_run uses. One explicit source; absence is a deploy-ci repair.
GUARD_PROBE_UV="/opt/workspace-ci/.boot-linux/bin/uv"
GUARD_PROBE_PROJECT="/opt/workspace-ci"

# A real commit per identity, in a throwaway in-scope repo. `git --version` and
# `rev-parse` both passed while every brokered invocation failed, so the gate
# must exercise the two paths that actually broke: a hook whose git call comes
# from a subprocess that closes inherited descriptors, and the confined
# identity's rename of index.lock over a root-owned index (REQ-GGUARD-235).
_guard_commit_probe_repo() {
    local probe="$1" user="$2" interp="$3" hook="$1/.git/hooks/pre-commit" out rc=0
    if ! git -C "$probe" init -q -b main; then
        log_error "commit probe: git init failed in $probe"
        return 1
    fi
    git -C "$probe" config user.email guard-probe@localhost
    git -C "$probe" config user.name "Guard Commit Probe"
    printf 'probe\n' > "$probe/tracked.txt"
    # The hook must call git from a Python subprocess, because that is the path
    # that closes inherited descriptors. The shell guard refuses an inline
    # interpreter channel, so the Python lives in an extension-qualified script.
    printf '%s\n' \
        'import subprocess' \
        'import sys' \
        '' \
        'with open(sys.argv[1], "wb") as out:' \
        '    subprocess.run(' \
        '        ["git", "rev-parse", "--show-toplevel"], check=True, stdout=out' \
        '    )' > "$probe/probe_git.py"
    install -d -o root -g root -m 0755 "$probe/.git/hooks"
    {
        printf '%s\n' '#!/usr/bin/env bash'
        printf '%s\n' 'set -euo pipefail'
        # Each identity writes its own output file: a fixed name would be owned
        # by whichever commit ran first and refuse the other's truncate.
        printf 'shell_out="$(mktemp %q)"\n' "$probe/shell.XXXXXX"
        printf '%s\n' 'git rev-parse --show-toplevel > "$shell_out"'
        printf 'python_out="$(mktemp %q)"\n' "$probe/python.XXXXXX"
        printf '%q run --project %q --no-sync python %q "$python_out"\n' \
            "$interp" "$GUARD_PROBE_PROJECT" "$probe/probe_git.py"
    } > "$hook"
    chown root:root "$hook"
    chmod 0755 "$hook"
    chattr +i "$hook"
    if ! out="$(git -C "$probe" add -A 2>&1)"; then
        log_error "commit probe: root git add failed: $out"
        return 1
    fi
    if ! out="$(git -C "$probe" commit -q -m 'probe: privileged commit' 2>&1)"; then
        log_error "commit probe: privileged commit failed: $out"
        return 1
    fi
    printf 'second\n' > "$probe/tracked.txt"
    if ! out="$(/usr/sbin/runuser -u "$user" -- git -C "$probe" add -A 2>&1)"; then
        log_error "commit probe: $user git add failed: $out"
        return 1
    fi
    if ! out="$(/usr/sbin/runuser -u "$user" -- git -C "$probe" commit -q -m 'probe: confined commit' 2>&1)"; then
        log_error "commit probe: $user commit failed: $out"
        rc=1
    fi
    # REQ-GGUARD-236: stash is sudo-gated, but the builtin forks index and object
    # plumbing that the unconditional block list denies even to root. A real
    # round-trip is the only proof that the structural authorization reaches the
    # brokered child.
    if [[ $rc -eq 0 ]]; then
        printf 'third\n' > "$probe/tracked.txt"
        if ! out="$(git -C "$probe" stash push -m 'probe: privileged stash' 2>&1)"; then
            log_error "commit probe: privileged git stash push failed: $out"
            rc=1
        elif ! out="$(git -C "$probe" stash pop 2>&1)"; then
            log_error "commit probe: privileged git stash pop failed: $out"
            rc=1
        fi
    fi
    return $rc
}

guard_verify_commit_paths() {
    local user="${1:?user}" root="${2:?root}" probe rc=0
    if [[ ! -x "$GUARD_PROBE_UV" ]]; then
        log_error "commit probe: uv absent at $GUARD_PROBE_UV; run: sudo make deploy-ci"
        return 1
    fi
    probe="$(mktemp -d "$root/.guard-commit-probe.XXXXXX")" || {
        log_error "commit probe: cannot create a directory under $root"
        return 1
    }
    chown "$user" "$probe"
    if ! _guard_commit_probe_repo "$probe" "$user" "$GUARD_PROBE_UV"; then
        rc=1
    fi
    chattr -R -i "$probe"
    find "$probe" -depth -delete
    if [[ $rc -ne 0 ]]; then
        return 1
    fi
    log_info "host-exec verified: a real commit succeeded for root and for $user"
}

# Git prepends its exec path (/usr/lib/git-core) to PATH when running
# hooks and child processes, and every git-* helper there is a symlink to
# `git`. The confined Git identity has an empty capability bounding set, so
# the kernel refuses execve of the capability-bearing guard from that domain
# (capabilities(7), capability-dumb safety check). The exec path therefore
# holds the CAPLESS exec client, which forwards argv and its actual 0/1/2 over
# an inherited socket to the caller-domain guard parent; the parent runs the
# full engine, including multi-call normalisation, and execs real Git. Every
# reachable git frontend is still guarded, and no helper can bypass the
# subcommand rules by being named directly (REQ-GGUARD-220, SPEC-GIT-WSGIT 7.2).
install_guard_git_core_frontend() {
    local core="$GUARD_GIT_CORE_PATH" distrib="$GUARD_GIT_CORE_PKG"
    local setcap_path="/usr/sbin/setcap"
    if [[ ! -e "$core" && ! -e "$distrib" ]]; then
        log_warn "Git exec path $core not present; skipping exec-path guard"
        return 0
    fi
    if [[ -n "$(command -v chattr)" && -e "$core" ]]; then
        _guard_attempt chattr -i "$core"
    fi
    if ! guard_git_core_divert_is_active; then
        dpkg-divert --local --divert "$distrib" --rename --add "$core"
    fi
    chown root:root "$distrib"
    chmod 0700 "$distrib"
    guard_strip_file_caps "$distrib" || return 1
    guard_install_exec_client || return 1
    log_info "Guarded git exec path: $core is the capless exec client"
}

install_guard_host_exec() {
    _setcap_path=/usr/sbin/setcap
    _getcap_path=/usr/sbin/getcap
    if [[ ! -x "$_setcap_path" || ! -x "$_getcap_path" ]]; then
        log_error "host-exec requires setcap and getcap (libcap2-bin)"
        return 1
    fi

    guard_scrub_pam_artifacts
    guard_clear_prior_delivery_mode
    guard_assert_host_provision_complete || return 1
    guard_assert_installed_class_host_exec || return 1

    local cap_str
    cap_str="$(guard_workload_file_cap_string)"

    if [[ -n "$(command -v chattr)" && -f /usr/bin/git ]]; then
        _guard_attempt chattr -i /usr/bin/git
    fi
    guard_strip_file_caps /usr/bin/git || return 1

    local _setcap_err
    _setcap_err="$(mktemp)"
    if ! "$_setcap_path" "$cap_str" /usr/bin/git 2>"$_setcap_err"; then
        log_error "Failed to set file capabilities on /usr/bin/git: $cap_str"
        [[ -s "$_setcap_err" ]] && log_error "$(cat "$_setcap_err")"
        rm -f "$_setcap_err"
        return 1
    fi
    rm -f "$_setcap_err"
    if ! guard_git_has_required_file_caps; then
        local _gc_full
        _gc_full="$(_guard_capture getcap /usr/bin/git)"
        log_error "File capabilities on /usr/bin/git do not match expected: $cap_str"
        log_error "getcap output: ${_gc_full:-<empty>}"
        return 1
    fi

    local _sealed_git=/usr/lib/workspace-guard/sealed/git
    if [[ -f "$_sealed_git" ]]; then
        if [[ -n "$(command -v chattr)" ]]; then
            _guard_attempt chattr -i "$_sealed_git"
        fi
        guard_strip_file_caps "$_sealed_git" || return 1
        local _sg_caps
        _sg_caps="$(_guard_capture "$_getcap_path" "$_sealed_git")"
        if [[ -n "$_sg_caps" ]]; then
            log_error "$_sealed_git must carry no file capability (got: $_sg_caps)"
            return 1
        fi
    fi

    install_guard_git_core_frontend || return 1

    guard_write_deployment_class "$GUARD_HOST_EXEC_CLASS"
    guard_write_workspace_root "${WORKSPACE_ROOT:?WORKSPACE_ROOT must name the workspace root}"
    guard_wsgit_require_acl_tools || return 1
    guard_provision_wsgit_identity || return 1
    guard_provision_wsgit_runtime || return 1
    guard_provision_wsgit_state || return 1
    guard_install_git_ssh_wrapper || return 1
    guard_install_agent_git_identity || return 1
    guard_grant_wsgit_sealed_exec || return 1
    guard_install_hook_client || return 1
    guard_provision_wsgit_agents || return 1
    guard_migrate_workspace_worktrees || return 1
    guard_restrict_guard_exec || return 1
    log_info "Deployment class: host-exec (file capabilities on /usr/bin/git; Git runs as $GUARD_WSGIT_USER)"

    local verify_user
    verify_user="$(_guard_capture_line guard_verify_login_user)"
    if [[ -z "$verify_user" ]]; then
        log_error "No login user for host-exec functional verification"
        return 1
    fi
    if agent_no_new_privs_enabled "$verify_user"; then
        log_error "Agent $verify_user has NoNewPrivs=1; file-cap delivery unavailable"
        return 1
    fi
    if ! agent_git_works_runuser "$verify_user"; then
        log_error "runuser git-version check failed for $verify_user (host-exec delivery)"
        return 1
    fi
    log_info "host-exec verified: runuser git-version check for $verify_user"

    local verify_repo="${WORKSPACE_GUARD_VERIFY_REPO:-$WORKSPACE_ROOT}"
    if [[ -e "$verify_repo/.git" ]]; then
        local ownership_user
        ownership_user="$(guard_repo_owner_user "$verify_repo" "$verify_user")"
        if ! agent_git_ownership_works_runuser "$ownership_user" "$verify_repo"; then
            log_error "runuser 'git -C $verify_repo rev-parse --show-toplevel' failed for $ownership_user"
            log_error "the guard's safe.directory injection is not reaching callers in a root-locked repo"
            return 1
        fi
        log_info "host-exec verified: safe.directory injection works in $verify_repo"
    else
        log_warn "no git repo at $verify_repo; skipping safe.directory injection check"
    fi
    guard_verify_commit_paths "$verify_user" "$WORKSPACE_ROOT" || return 1
    return 0
}

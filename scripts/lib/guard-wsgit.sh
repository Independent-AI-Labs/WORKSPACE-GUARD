# lib/guard-wsgit.sh - dedicated Git execution identity provisioning
#
# Sourced by scripts/install-git-guard. NOT a standalone script.
# Implements REQ-GGUARD-185/190/193/195 and SPEC-GIT-WSGIT sections 2, 4.4, 6, 8.
# Depends on parent helpers: log_info, log_warn, log_error, _guard_capture,
# _guard_attempt, guard_state_dir.
#
# Defines the identity constants below. This module is their single source:
# deploy-guard sources lib/guard-install-audit.sh standalone, which sources this
# file, so the constants must resolve here without lib/guard-drift.sh.

GUARD_WSGIT_USER='wsgit'
GUARD_WSGIT_RUNTIME='/run/workspace-guard-wsgit'
GUARD_WSGIT_STATE='/var/lib/workspace-guard-wsgit'

guard_wsgit_require_acl_tools() {
    local tool
    for tool in /usr/bin/setfacl /usr/bin/getfacl; do
        if [[ ! -x "$tool" ]]; then
            log_error "wsgit provisioning requires $tool (acl package)"
            return 1
        fi
    done
}

guard_provision_wsgit_identity() {
    if [[ -z "$(_guard_try_line getent group "$GUARD_WSGIT_USER")" ]]; then
        if ! groupadd --system "$GUARD_WSGIT_USER"; then
            log_error "groupadd $GUARD_WSGIT_USER failed"
            return 1
        fi
    fi
    if [[ -z "$(_guard_try_line getent passwd "$GUARD_WSGIT_USER")" ]]; then
        if ! useradd --system --gid "$GUARD_WSGIT_USER" --home-dir /var/empty \
            --no-create-home --shell /usr/sbin/nologin "$GUARD_WSGIT_USER"; then
            log_error "useradd $GUARD_WSGIT_USER failed"
            return 1
        fi
    fi
    local shell
    shell="$(getent passwd "$GUARD_WSGIT_USER" | cut -d: -f7)"
    if [[ "$shell" != "/usr/sbin/nologin" && "$shell" != "/bin/false" ]]; then
        log_error "$GUARD_WSGIT_USER must have no login shell (got: $shell)"
        return 1
    fi
    log_info "Git execution identity provisioned: $GUARD_WSGIT_USER"
}

guard_provision_wsgit_runtime() {
    install -d -m 0700 -o "$GUARD_WSGIT_USER" -g "$GUARD_WSGIT_USER" "$GUARD_WSGIT_RUNTIME"
    local tmpfiles=/etc/tmpfiles.d/workspace-guard-wsgit.conf
    printf 'd %s 0700 %s %s -\n' \
        "$GUARD_WSGIT_RUNTIME" "$GUARD_WSGIT_USER" "$GUARD_WSGIT_USER" > "$tmpfiles"
    chown root:root "$tmpfiles"
    chmod 0644 "$tmpfiles"
    log_info "Git identity runtime dir: $GUARD_WSGIT_RUNTIME (0700 $GUARD_WSGIT_USER)"
}

# Persistent host-key trust. /run is tmpfs and loses contents at boot, which
# would reset SSH pinning and re-open a TOFU window (SPEC-GIT-WSGIT 6.2, S14).
guard_provision_wsgit_state() {
    install -d -m 0700 -o "$GUARD_WSGIT_USER" -g "$GUARD_WSGIT_USER" "$GUARD_WSGIT_STATE"
    log_info "Git identity state dir: $GUARD_WSGIT_STATE (0700 $GUARD_WSGIT_USER, persistent)"
}

# Single source of truth for the fleet login rule (REQ-GGUARD-211, S9).
# Prints "uid:name" per fleet login account. Shared by guard execute ACL
# provisioning and per-UID audit sink provisioning so the two can never
# disagree about which accounts exist. wsgit itself is excluded: it is a
# system uid with nologin, and reaches no interactive shell.
guard_fleet_login_accounts() {
    awk -F: '$3>=1000 && $3<65534 && $7 ~ /\/(bash|sh|zsh|fish)$/{print $3 ":" $1}' /etc/passwd
}

# File capabilities are granted to any executor, so a world-executable guard
# lets every local uid reach the Git identity. Execute is restricted to the
# fleet login users plus the Git identity itself; read and write stay root-only
# (REQ-GGUARD-211, S9).
guard_restrict_guard_exec() {
    local target="${1:-/usr/bin/git}" spec="" name entry
    if [[ ! -f "$target" ]]; then
        log_error "guard binary missing: $target"
        return 1
    fi
    while IFS= read -r entry; do
        [[ -n "$entry" ]] || continue
        name="${entry##*:}"
        spec+="u:${name}:--x,"
    done < <(guard_fleet_login_accounts)
    if [[ -z "$spec" ]]; then
        log_error "no fleet login user resolved; cannot restrict guard execute access"
        return 1
    fi
    # Real Git runs as the Git identity and execs its subcommands through
    # /usr/lib/git-core, whose entries resolve back to this guard. Without
    # execute for that identity every subcommand dies with EACCES (pack-objects,
    # rev-list, maintenance), so fetch and push cannot complete. The nested
    # invocation is the designed path (REQ-GGUARD-187/194): it enforces policy
    # and execs Git, and its empty bounding set means the file capabilities grant
    # it nothing. This is not a fleet login account and reaches no shell.
    spec+="u:${GUARD_WSGIT_USER}:--x,"
    if ! setfacl -m "${spec}g::--x,m::--x,o::---" "$target"; then
        log_error "setfacl on $target failed"
        return 1
    fi
    log_info "Guard execute access restricted to fleet login users and $GUARD_WSGIT_USER"
}

# The capless hook client. Real Git runs confined with an empty capability
# bounding set, so the kernel refuses execve of the guarded shell. The client is
# installed as hookbin/bash so a hook's `#!/usr/bin/env bash` resolves to it
# under the guard-owned PATH, with no hook modified. It is not a shell: it only
# forwards to the caller-domain guard parent, which executes the verified
# root-owned immutable hook through the guarded shell (SPEC-GIT-WSGIT section 7).
guard_install_hook_client() {
    local src dir dst caps
    src="${WORKSPACE_GUARD_ROOT:?}/target/release/workspace-hook-client"
    dir=/usr/lib/workspace-guard/hookbin
    dst="${1:-$dir/bash}"
    if [[ ! -f "$src" ]]; then
        log_error "hook client not built: $src"
        return 1
    fi
    install -d -m 0755 -o root -g root "$dir"
    install -m 0755 -o root -g root "$src" "$dst"
    caps="$(_guard_capture_line getcap "$dst")"
    if [[ -n "$caps" ]]; then
        log_error "hook client must carry no file capability: $dst ($caps)"
        return 1
    fi
    log_info "Capless hook client installed at $dst"
}

# The capless Git exec-path client (REQ-GGUARD-220). Installed as
# /usr/lib/git-core/git, which every git-* helper symlink resolves to. The
# confined Git identity cannot exec the capability-bearing guard, so this
# client forwards to the caller-domain parent, which runs the full engine.
# It must carry no file capability, or the kernel would refuse it too.
guard_install_exec_client() {
    local src dst caps
    src="${WORKSPACE_GUARD_ROOT:?}/target/release/workspace-exec-client"
    dst="${1:-$GUARD_GIT_CORE_PATH}"
    if [[ ! -f "$src" ]]; then
        log_error "exec client not built: $src"
        return 1
    fi
    rm -f "$dst"
    install -m 0755 -o root -g root "$src" "$dst"
    caps="$(_guard_capture_line getcap "$dst")"
    if [[ -n "$caps" ]]; then
        log_error "exec client must carry no file capability: $dst ($caps)"
        return 1
    fi
    if [[ ! -f "$dst" || -L "$dst" ]]; then
        log_error "exec client is not a regular file: $dst"
        return 1
    fi
    log_info "Capless exec client installed at $dst"
}

# The sealed tree stays root-only. The Git identity gets execute-only access
# through an ACL so it can exec real Git but cannot read or replace it, and
# no other unprivileged uid can reach it.
guard_grant_wsgit_sealed_exec() {
    local sealed_dir sealed_git
    sealed_dir="$GUARD_SEALED_DIR"
    sealed_git="$sealed_dir/git"
    if [[ ! -d "$sealed_dir" || ! -f "$sealed_git" ]]; then
        log_error "sealed Git tree missing; cannot grant $GUARD_WSGIT_USER exec access"
        return 1
    fi
    if ! setfacl -m "u:${GUARD_WSGIT_USER}:--x" "$sealed_dir"; then
        log_error "setfacl on $sealed_dir failed"
        return 1
    fi
    if ! setfacl -m "u:${GUARD_WSGIT_USER}:--x" "$sealed_git"; then
        log_error "setfacl on $sealed_git failed"
        return 1
    fi
    log_info "Granted $GUARD_WSGIT_USER execute-only access to sealed Git"
}

# The Git identity holds no capability and no private-key ACL. It authenticates
# through a provisioned per-user ssh-agent that runs as wsgit, because OpenSSH
# admits only its own uid or root as a peer. Root creates the directory, sets the
# ACL and loads the key; only the agent process drops to wsgit. The key file
# stays 0600 root:root (REQ-GGUARD-193/217, SPEC-GIT-WSGIT 6.1, S6, S20).
guard_provision_wsgit_agents() {
    local key_root user_dir unit_src unit_dst script_src script_dst
    key_root="$(guard_state_dir)/ssh-keys"
    if [[ ! -d "$key_root" ]]; then
        log_warn "no provisioned SSH keys at $key_root; skipping agent provisioning"
        return 0
    fi
    script_src="${_guard_dir}/scripts/lib/guard-ssh-agent.sh"
    script_dst=/usr/lib/workspace-guard/guard-ssh-agent
    if [[ ! -f "$script_src" ]]; then
        log_error "agent helper missing: $script_src"
        return 1
    fi
    install -m 0755 -o root -g root "$script_src" "$script_dst"

    unit_dst=/etc/systemd/system/workspace-guard-ssh-agent@.service
    cat > "$unit_dst" <<UNIT
[Unit]
Description=WORKSPACE-GUARD provisioned ssh-agent for %i
After=local-fs.target

[Service]
Type=simple
Environment=GUARD_WSGIT_USER=${GUARD_WSGIT_USER}
ExecStart=/usr/lib/workspace-guard/guard-ssh-agent %i
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
UNIT
    chown root:root "$unit_dst"
    chmod 0644 "$unit_dst"
    systemctl daemon-reload

    for user_dir in "$key_root"/*; do
        [[ -d "$user_dir" ]] || continue
        local name="${user_dir##*/}"
        if [[ ! -f "$user_dir/id_ed25519" ]]; then
            continue
        fi
        # The public key is not secret; ssh reads it to select the identity.
        if [[ -f "$user_dir/id_ed25519.pub" ]]; then
            chmod 0644 "$user_dir/id_ed25519.pub"
        fi
        if ! systemctl enable "workspace-guard-ssh-agent@${name}.service"; then
            log_error "cannot enable provisioned agent for $name"
            return 1
        fi
        # enable --now leaves an already-active unit running the previous helper,
        # so a redeploy would keep the stale agent process. Restart unconditionally.
        if ! systemctl restart "workspace-guard-ssh-agent@${name}.service"; then
            log_error "cannot start provisioned agent for $name"
            return 1
        fi
    done
    log_info "Provisioned per-user ssh-agents; $GUARD_WSGIT_USER has connect access only"
}

# Worktree ACLs: the agent owns the tree, the Git identity reads and writes it.
# The explicit mask is required so a restrictive create mode does not remove
# access (research F8). Idempotent. Ownership is never changed.
#
# Default ACLs go on the repository root ONLY. A default ACL is a permanent
# grant: every file created later in that directory inherits wsgit access,
# including secrets written after Git exits (SPEC-GIT-WSGIT 4.4, S8).
# Gitignored build/dependency trees and the root-owned .git policy tree are
# excluded: Git does not need them, and .git is handled by the ownership split.
# The Git identity must be able to reach the repository. A home directory is
# commonly 0750 owner-only, so wsgit is refused at the parent even though every
# entry below it is granted, and git dies with "cannot change to ...:
# Permission denied". Execute-only is the minimum that restores traversal: no
# listing, no read, no write. World-executable ancestors already allow it and
# are left untouched, so the migration adds no ACL to / or /home.
guard_grant_ancestor_traverse() {
    local repo="$1" dir perms
    dir="$(dirname "$repo")"
    while [[ -n "$dir" && "$dir" != "/" && "$dir" != "." ]]; do
        if [[ -L "$dir" ]]; then
            log_error "worktree ACL: ancestor is a symlink: $dir"
            return 1
        fi
        if [[ ! -d "$dir" ]]; then
            log_error "worktree ACL: ancestor is not a directory: $dir"
            return 1
        fi
        perms="$(stat -c '%A' "$dir")"
        if [[ "${perms: -1}" != "x" && "${perms: -1}" != "t" ]]; then
            if ! setfacl -m "u:${GUARD_WSGIT_USER}:--x" "$dir"; then
                log_error "worktree ACL: ancestor traverse grant failed: $dir"
                return 1
            fi
        fi
        dir="$(dirname "$dir")"
    done
}

# Run a command on a batch of paths in a live tree. Another process may delete
# a file between the walk and the command, which fails the whole batch. Then
# each path runs alone: a path that no longer exists is skipped, and a path
# that still exists and fails is a real error.
# Usage: _guard_batch_live <command> [arg...] -- <path>...
_guard_batch_live() {
    local -a cmd=()
    while [[ "$1" != "--" ]]; do
        cmd+=("$1")
        shift
    done
    shift
    local out path rc=0
    out="$("${cmd[@]}" "$@")" || rc=$?
    if [[ $rc -eq 0 ]]; then
        if [[ -n "$out" ]]; then
            printf '%s\n' "$out"
        fi
        return 0
    fi
    for path in "$@"; do
        [[ -e "$path" ]] || continue
        rc=0
        out="$("${cmd[@]}" "$path")" || rc=$?
        if [[ $rc -ne 0 ]]; then
            [[ -e "$path" ]] || continue
            printf 'worktree ACL: %s failed on %s (rc=%s)\n' "${cmd[0]}" "$path" "$rc" >&2
            return "$rc"
        fi
        if [[ -n "$out" ]]; then
            printf '%s\n' "$out"
        fi
    done
    return 0
}

guard_migrate_worktree_acls() {
    local repo="$1"
    if [[ ! -d "$repo" ]]; then
        log_error "worktree ACL migration: not a directory: $repo"
        return 1
    fi
    guard_grant_ancestor_traverse "$repo" || return 1
    local -a paths=()
    local entry
    # Symlinks are never granted: setfacl follows them, so a broken link fails
    # with ENOENT and a link into /opt/workspace-ci would reach the protected
    # root-deployed trust boundary. Git does not need the link itself.
    # .boot-linux/.boot-macos are gitignored dev-toolchain overlays holding no
    # tracked file, so a write grant there is surplus attack surface.
    while IFS= read -r entry; do
        paths+=("$entry")
    done < <(find "$repo" \
        \( -name .git -o -name .venv -o -name node_modules -o -name target \
        -o -name .boot-linux -o -name .boot-macos \) -prune \
        -o ! -type l -print)
    local spec="u:${GUARD_WSGIT_USER}:rwX,m::rwX"
    local i total=${#paths[@]} applied=0 rc
    local -a batch mutable
    local attrs flags path
    for ((i = 0; i < total; i += 400)); do
        batch=("${paths[@]:i:400}")
        mutable=()
        rc=0
        attrs="$(_guard_batch_live lsattr -d -- "${batch[@]}")" || rc=$?
        if [[ $rc -ne 0 ]]; then
            log_error "worktree ACL: cannot read file attributes in $repo (rc=$rc)"
            return 1
        fi
        # Immutable and append-only files are committed policy and hook work.
        # Mode 0644 already grants the Git identity read access, and only the
        # sudo-gated editor may write them. setfacl cannot modify them, and a
        # write grant would strip the control protecting guard policy.
        while read -r flags path; do
            [[ -n "$path" ]] || continue
            if [[ "$flags" == *i* || "$flags" == *a* ]]; then
                continue
            fi
            mutable+=("$path")
        done <<<"$attrs"
        if [[ ${#mutable[@]} -eq 0 ]]; then
            continue
        fi
        if ! _guard_batch_live setfacl -m "$spec" -- "${mutable[@]}"; then
            log_error "worktree access ACL failed: $repo"
            return 1
        fi
        applied=$((applied + ${#mutable[@]}))
    done
    if ! setfacl -d -m "$spec" "$repo"; then
        log_error "worktree default ACL failed: $repo"
        return 1
    fi
    log_info "Worktree ACLs applied: $repo ($applied entries)"
}

# Policy names directly under the git dir, mirroring gitown::POLICY_NAMES.
# .git carries no sticky bit: check_sticky would refuse the confined identity's
# rename of root-owned mutable state, and Git writes the index by renaming
# index.lock over it. The seal protects each policy entry instead, per inode
# rather than per directory (REQ-GGUARD-234). Only the installer sets it: the
# guard is deliberately not given CAP_LINUX_IMMUTABLE, which would also let it
# clear the audit sink's append-only flag.
GUARD_GIT_DIR_POLICY_NAMES=(config config.worktree hooks info commondir gitdir)

guard_seal_git_dir_policy() {
    local gitdir="$1" name path flags
    if [[ -L "$gitdir" ]]; then
        log_error "git-dir policy seal: refusing symlink $gitdir"
        return 1
    fi
    if [[ -f "$gitdir" ]]; then
        chattr +i "$gitdir" || {
            log_error "git-dir policy seal failed: $gitdir"
            return 1
        }
        return 0
    fi
    [[ -d "$gitdir" ]] || return 0
    for name in "${GUARD_GIT_DIR_POLICY_NAMES[@]}"; do
        path="$gitdir/$name"
        [[ -e "$path" && ! -L "$path" ]] || continue
        flags="$(lsattr -d "$path" | awk '{print $1}')"
        case "$flags" in
            *i*) continue ;;
        esac
        if ! chattr +i "$path"; then
            log_error "git-dir policy seal failed: $path"
            return 1
        fi
    done
}

guard_migrate_workspace_worktrees() {
    local root="${WORKSPACE_ROOT:?WORKSPACE_ROOT must name the workspace root}"
    local gitdir repo count=0
    while IFS= read -r gitdir; do
        repo="$(dirname "$gitdir")"
        guard_migrate_worktree_acls "$repo" || return 1
        guard_seal_git_dir_policy "$gitdir" || return 1
        count=$((count + 1))
    done < <(find "$root" \
        \( -name node_modules -o -name .venv -o -name target \
        -o -name .boot-linux -o -name .boot-macos \) -prune \
        -o -name .git -print -prune)
    log_info "Worktree ACL migration covered $count repository/repositories"
}

guard_wsgit_drift_reasons() {
    local -a reasons=()
    local entry shell mode owner acl
    if ! entry="$(getent passwd "$GUARD_WSGIT_USER")"; then
        reasons+=("$GUARD_WSGIT_USER identity missing; run sudo make deploy-guard")
        printf '%s\n' "${reasons[@]}"
        return 0
    fi
    shell="${entry##*:}"
    if [[ "$shell" != "/usr/sbin/nologin" && "$shell" != "/bin/false" ]]; then
        reasons+=("$GUARD_WSGIT_USER has a login shell ($shell)")
    fi
    if [[ ! -d "$GUARD_WSGIT_RUNTIME" ]]; then
        reasons+=("$GUARD_WSGIT_RUNTIME missing")
    else
        mode="$(stat -c '%a' "$GUARD_WSGIT_RUNTIME")"
        owner="$(stat -c '%U:%G' "$GUARD_WSGIT_RUNTIME")"
        if [[ "$mode" != "700" || "$owner" != "$GUARD_WSGIT_USER:$GUARD_WSGIT_USER" ]]; then
            reasons+=("$GUARD_WSGIT_RUNTIME wrong mode/owner (expected 700 $GUARD_WSGIT_USER:$GUARD_WSGIT_USER, got $mode $owner)")
        fi
    fi
    if [[ ! -d "$GUARD_WSGIT_STATE" ]]; then
        reasons+=("$GUARD_WSGIT_STATE missing; host-key trust would not survive reboot")
    else
        mode="$(stat -c '%a' "$GUARD_WSGIT_STATE")"
        owner="$(stat -c '%U:%G' "$GUARD_WSGIT_STATE")"
        if [[ "$mode" != "700" || "$owner" != "$GUARD_WSGIT_USER:$GUARD_WSGIT_USER" ]]; then
            reasons+=("$GUARD_WSGIT_STATE wrong mode/owner (expected 700 $GUARD_WSGIT_USER:$GUARD_WSGIT_USER, got $mode $owner)")
        fi
    fi
    if [[ -x /usr/bin/getfacl ]]; then
        acl="$(getfacl -p -c "$GUARD_SEALED_DIR/git" 2>&1)"
        if [[ "$acl" != *"user:$GUARD_WSGIT_USER:--x"* ]]; then
            reasons+=("sealed/git does not grant $GUARD_WSGIT_USER execute-only access")
        fi
        acl="$(getfacl -p -c /usr/bin/git 2>&1)"
        if [[ "$acl" != *"other::---"* ]]; then
            reasons+=("/usr/bin/git is world-executable; any local uid can reach $GUARD_WSGIT_USER")
        fi
        if [[ "$acl" != *"user:$GUARD_WSGIT_USER:--x"* ]]; then
            reasons+=("/usr/bin/git does not grant $GUARD_WSGIT_USER execute; Git subcommands fail with EACCES")
        fi
        local key_root key
        key_root="$(guard_state_dir)/ssh-keys"
        if [[ -d "$key_root" ]]; then
            for key in "$key_root"/*/id_ed25519; do
                [[ -f "$key" ]] || continue
                acl="$(getfacl -p -c "$key" 2>&1)"
                if [[ "$acl" == *"user:$GUARD_WSGIT_USER:"* ]]; then
                    reasons+=("$key grants $GUARD_WSGIT_USER access; key ACLs are withdrawn")
                fi
            done
        fi
    fi
    printf '%s\n' "${reasons[@]}"
}

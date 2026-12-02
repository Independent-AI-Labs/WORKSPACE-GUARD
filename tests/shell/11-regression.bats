#!/usr/bin/env bash
# 11-regression.bats: regression tests for previously fixed bugs.
# Each test documents a bug that was found and fixed, so a future
# regression is caught immediately. The bugs fixed were:
#   1. trap-shadow: per-step EXIT trap replacement leaked temp files
#      on mid-script abort (sync-gtfobins, suid-drift-check).
#   2. suid-drift-check section 4d: checked ALL baselined SUID paths
#      for .real existence, not just contained: true entries.
#   3. install-lock-runtime: staged guard AFTER dpkg-divert, leaving
#      a copy window where <path> was empty.
#   4. install-lock-runtime: per-name EXIT trap instead of single
#      register_temp + cleanup_temps.
#   5. config/binary-lock.yaml: obsolete 13-binary hand-curated file
#      superseded by generated res/binary-lock.yaml.
#   6. guard-refresh: .PHONY guard-refresh shadowed guard-% (Nothing to be done).

load lib/harness

setup()    { guard_setup; }
teardown() { guard_teardown; }

# --- Regression 1: trap-shadow (single EXIT trap) ---

@test "regression: sync-gtfobins uses single EXIT trap (not per-step)" {
    local f="$GUARD_ROOT/scripts/sync-gtfobins"
    [ -f "$f" ]
    # Must have exactly one `trap cleanup_temps EXIT`.
    local n
    n="$(rg -c 'trap cleanup_temps EXIT' "$f" 2>"$DEVNULL" || echo 0)"
    [ "$n" -eq 1 ]
}

@test "regression: suid-drift-check uses single EXIT trap" {
    local f="$GUARD_ROOT/scripts/suid-drift-check"
    [ -f "$f" ]
    local n
    n="$(rg -c 'trap cleanup_temps EXIT' "$f" 2>"$DEVNULL" || echo 0)"
    [ "$n" -eq 1 ]
}

@test "regression: install-lock-runtime uses single EXIT trap" {
    local f="$GUARD_ROOT/scripts/install-lock-runtime"
    [ -f "$f" ]
    local n
    n="$(rg -c 'trap cleanup_temps EXIT' "$f" 2>"$DEVNULL" || echo 0)"
    [ "$n" -eq 1 ]
}

@test "regression: all three scripts define register_temp + cleanup_temps" {
    local scripts=(
        "$GUARD_ROOT/scripts/sync-gtfobins"
        "$GUARD_ROOT/scripts/suid-drift-check"
        "$GUARD_ROOT/scripts/install-lock-runtime"
    )
    local f
    for f in "${scripts[@]}"; do
        [ -f "$f" ] || continue
        grep -q 'register_temp()' "$f"
        grep -q 'cleanup_temps()' "$f"
    done
}

# --- Regression 2: suid-drift-check section 4d contained gating ---

@test "regression: suid-drift-check 4d gates on contained: true only" {
    local f="$GUARD_ROOT/scripts/suid-drift-check"
    [ -f "$f" ]
    # Section 4d should parse binary-lock.yaml for contained: true
    # entries, NOT iterate all known SUID paths.
    grep -q 'contained: true' "$f"
    grep -q 'binary-lock.yaml' "$f"
    # Should NOT use known_suid_tmp for the .real check.
    ! rg -q 'known_suid_tmp.*\.real' "$f" 2>"$DEVNULL" \
        || { echo "4d still iterates known_suid for .real" >&2; return 1; }
}

# --- Regression 3: install-lock-runtime stages guard before divert ---

@test "regression: install-lock-runtime stages guard_new BEFORE dpkg-divert" {
    local f="$GUARD_ROOT/scripts/install-lock-runtime"
    [ -f "$f" ]
    # The staging step (cp guard to .guard_new) must appear in the
    # script BEFORE the dpkg-divert --add call.
    local stage_line divert_line
    stage_line="$(rg -n 'guard_new' "$f" 2>"$DEVNULL" | head -1 | cut -d: -f1)"
    divert_line="$(rg -n 'dpkg-divert --add' "$f" 2>"$DEVNULL" | head -1 | cut -d: -f1)"
    [ -n "$stage_line" ] && [ -n "$divert_line" ]
    [ "$stage_line" -lt "$divert_line" ]
}

@test "regression: install-lock-runtime mv guard_new fills the path" {
    local f="$GUARD_ROOT/scripts/install-lock-runtime"
    [ -f "$f" ]
    # After dpkg-divert, there must be an mv guard_new -> $path.
    rg -q 'mv "\$guard_new" "\$path"' "$f" 2>"$DEVNULL" \
        || rg -q 'mv.*guard_new.*path' "$f" 2>"$DEVNULL"
}

# --- Regression 4: install-lock-runtime uses register_temp (not per-name trap) ---

@test "regression: install-lock-runtime does not use per-name EXIT trap" {
    local f="$GUARD_ROOT/scripts/install-lock-runtime"
    [ -f "$f" ]
    # The old buggy pattern was `trap 'rm -f ...' EXIT` inside the
    # per-binary loop. The fix uses register_temp + a single cleanup.
    ! rg -q 'trap.*EXIT.*\$path' "$f" 2>"$DEVNULL" \
        || { echo "per-name trap still present" >&2; return 1; }
}

# --- Regression 5: config/binary-lock.yaml removed ---

@test "regression: config/binary-lock.yaml no longer exists" {
    [ ! -f "$GUARD_ROOT/config/binary-lock.yaml" ]
}

@test "regression: res/binary-lock.yaml exists as generated lock" {
    [ -f "$GUARD_ROOT/res/binary-lock.yaml" ]
}

# --- Regression 6: install-lock-runtime uses res/binary-lock.yaml ---

@test "regression: install-lock-runtime CONFIG points at res/binary-lock.yaml" {
    local f="$GUARD_ROOT/scripts/install-lock-runtime"
    [ -f "$f" ]
    rg -q 'CONFIG=.*res/binary-lock.yaml' "$f" 2>"$DEVNULL"
}

# --- Regression 7: dpkg-divert stub performs --rename ---

@test "regression: dpkg-divert stub performs rename on --add --rename" {
    local stub="$GUARD_ROOT/tests/shell/stubs/dpkg-divert"
    [ -f "$stub" ]
    rg -q '\-\-rename' "$stub" 2>"$DEVNULL"
    rg -q 'mv.*\$path.*\$divert' "$stub" 2>"$DEVNULL" \
        || rg -q 'mv.*path.*divert' "$stub" 2>"$DEVNULL"
}

# --- Regression 8: banned words banned from new bats files ---

@test "regression: no literal home-dir path in tests/shell/" {
    # The banned-words checker rejects literal HOMEPATH patterns in
    # tracked files. Search for the literal without embedding it in
    # this file's own source text.
    local needle
    needle="$(printf '/%s/' 'home')"
    ! rg -qF "$needle" "$GUARD_ROOT/tests/shell/" 2>"$DEVNULL" \
        || { echo "found literal home-dir path in tests" >&2; return 1; }
}

# --- Regression 9: one agent socket root across wrapper and provisioning ---

@test "regression: git-ssh-wrapper and guard-ssh-agent name the same agent socket" {
    # The wrapper used the caller's SSH_AUTH_SOCK, which lives in a 0700
    # per-user runtime dir wsgit cannot traverse. Both sides must name the
    # root-provisioned socket, or fetch/push fail with EACCES.
    local root='/run/workspace-guard-agents'
    rg -qF "AGENT_ROOT: &str = \"$root\"" "$GUARD_ROOT/src/git_ssh.rs" 2>"$DEVNULL"
    rg -qF "AGENT_ROOT=\"$root\"" "$GUARD_ROOT/scripts/lib/guard-ssh-agent.sh" 2>"$DEVNULL"
    rg -qF 'join(AGENT_SOCK_NAME)' "$GUARD_ROOT/src/git_ssh.rs" 2>"$DEVNULL"
    rg -qF 'SOCK="$SOCK_DIR/agent.sock"' "$GUARD_ROOT/scripts/lib/guard-ssh-agent.sh" 2>"$DEVNULL"
    ! rg -qF 'forwarded_agent_socket' "$GUARD_ROOT/src/git_ssh.rs" 2>"$DEVNULL" \
        || { echo "wrapper still reads the caller agent socket" >&2; return 1; }
}

# --- Regression 10: the wrapper must never be locked with a deny policy ---

@test "regression: the ssh wrapper is never contained with a deny policy" {
    # The wrapper executes as wsgit. Installing the lock with deny-all-non-root
    # at its path bricks the transport, and the parent-executable check in the
    # binary guard compares against that exact installed path. The wrapper is
    # capless, so the live scan drops it from the lock entirely; that is the
    # desired state. If it ever reappears with a path, it must not be denied.
    local f="$GUARD_ROOT/res/binary-lock.yaml"
    [ -f "$f" ]
    local fields path policy
    fields="$(awk '/^  - name: "git-ssh-wrapper"$/{f=1;next} f&&/^  - name:/{f=0} f&&/^    (path|policy):/{print}' "$f")"
    if [ -z "$fields" ]; then
        return 0
    fi
    path="$(printf '%s\n' "$fields" | awk '/^    path:/{sub(/^    path: */,"");print}')"
    policy="$(printf '%s\n' "$fields" | awk '/^    policy:/{sub(/^    policy: */,"");print}')"
    [ -n "$policy" ]
    if [ "$path" != "null" ]; then
        case "$policy" in
            deny-*)
                echo "wrapper locked with $policy at $path" >&2
                return 1
                ;;
        esac
    fi
}

# --- Regression 11: the provisioned agent runs as the Git identity ---

@test "regression: the provisioned ssh-agent runs as wsgit with no new privileges" {
    # OpenSSH admits only its own uid or root as a peer, so a root-owned agent
    # refuses wsgit and no ACL fixes it. The agent process must drop to wsgit,
    # and the setgid _ssh bit on ssh-agent must grant nothing.
    local s="$GUARD_ROOT/scripts/lib/guard-ssh-agent.sh"
    rg -qF 'SETPRIV=/usr/bin/setpriv' "$s" 2>"$DEVNULL"
    rg -qF -- '--reuid "$WSGIT_USER"' "$s" 2>"$DEVNULL"
    rg -qF -- '--no-new-privs /usr/bin/ssh-agent' "$s" 2>"$DEVNULL"
    # The agent binds the socket, so the directory needs write, not just traverse.
    rg -qF 'u:${WSGIT_USER}:-wx' "$s" 2>"$DEVNULL"
    rg -qF 'NoNewPrivileges=yes' "$GUARD_ROOT/scripts/lib/guard-wsgit.sh" 2>"$DEVNULL"
}

# --- Regression 12: ssh is contained so the wrapper allowlist is enforced ---

@test "regression: ssh and ssh-add are locked with git-identity-only" {
    # Once wsgit can reach the agent socket, an uncontained ssh lets any wsgit
    # process bypass the wrapper's argv and host allowlist (S19).
    local f="$GUARD_ROOT/res/binary-lock.yaml"
    local n fields
    for n in ssh ssh-add; do
        fields="$(awk -v want="  - name: \"$n\"" '$0==want{f=1;next} f&&/^  - name:/{f=0} f&&/^    (path|policy):/{print}' "$f")"
        [ -n "$fields" ] || { echo "$n missing from the lock" >&2; return 1; }
        printf '%s\n' "$fields" | grep -q 'policy: git-identity-only' \
            || { echo "$n is not git-identity-only" >&2; return 1; }
        printf '%s\n' "$fields" | grep -q "path: \"/usr/bin/$n\"" \
            || { echo "$n has no host path" >&2; return 1; }
    done
    rg -qF 'git-identity-only' "$GUARD_ROOT/build_binary_guard.rs" 2>"$DEVNULL"
    rg -qF 'GitIdentityOnly' "$GUARD_ROOT/src/binary_guard/policy_types.rs" 2>"$DEVNULL"
}

# --- Regression 13: the lock never re-locks another guard's path ---

@test "regression: install-lock skips a 0710 sealed copy held by another guard" {
    # bash, dash and git are already held by the shell/git guards, whose sealed
    # copies are 0710 (execute-ACL form), not the lock's 0700. Without this skip
    # the installer replaces a working guard with a deny-non-root binary guard
    # and bricks every non-root shell or git invocation.
    local f="$GUARD_ROOT/scripts/install-lock-runtime"
    rg -qF 'HELD BY ANOTHER GUARD' "$f" 2>"$DEVNULL"
    rg -qF '"$real_mode" == "710"' "$f" 2>"$DEVNULL"
    # The skip must not write lock state, or rollback would restore over it.
    local block
    block="$(awk '/HELD BY ANOTHER GUARD/{f=1} f&&/append_state_entry/{print;exit} f&&/^        if \[\[ "\$real_mode" == "700"/{exit}' "$f")"
    [ -z "$block" ]
}

# --- Regression 14: a redeploy restarts the provisioned agent ---

@test "regression: agent provisioning restarts the unit instead of enable --now" {
    # enable --now is a no-op on an already-active unit, so the installed helper
    # is replaced while the old agent process keeps running. A root-owned agent
    # then refuses every wsgit peer and agent-side fetch/push fails.
    local f="$GUARD_ROOT/scripts/lib/guard-wsgit.sh"
    if rg -qF 'enable --now "workspace-guard-ssh-agent@' "$f" 2>"$DEVNULL"; then
        echo "agent unit still started with enable --now" >&2
        return 1
    fi
    rg -qF 'systemctl enable "workspace-guard-ssh-agent@${name}.service"' "$f" 2>"$DEVNULL"
    rg -qF 'systemctl restart "workspace-guard-ssh-agent@${name}.service"' "$f" 2>"$DEVNULL"
}

# --- Regression 15: the Git identity can exec the guard for subcommands ---

@test "regression: /usr/bin/git grants wsgit execute for nested subcommands" {
    # Real Git runs as wsgit and execs git-pack-objects, git-rev-list and
    # git-maintenance through /usr/lib/git-core, which resolves back to the
    # guard. The fleet-login list excludes wsgit (nologin), so without an
    # explicit grant every subcommand dies with EACCES and fetch/push cannot
    # finish. other::--- must still hold so no arbitrary uid can execute it.
    local f="$GUARD_ROOT/scripts/lib/guard-wsgit.sh"
    rg -qF 'spec+="u:${GUARD_WSGIT_USER}:--x,"' "$f" 2>"$DEVNULL"
    rg -qF 'g::--x,m::--x,o::---' "$f" 2>"$DEVNULL"
    # The drift check must detect the missing grant, not just world-execute.
    rg -qF 'does not grant $GUARD_WSGIT_USER execute' "$f" 2>"$DEVNULL"
}

# --- Regression 16: the exec path holds a capless client, not the guard ---

@test "regression: git exec path is the capless client instead of a guard symlink" {
    # The confined Git identity has an empty bounding set, so execve of the
    # capability-bearing guard fails with EPERM (capability-dumb safety check).
    # A symlink back to /usr/bin/git therefore cannot work at any permission.
    local f="$GUARD_ROOT/scripts/lib/guard-host-exec.sh"
    if rg -qF 'ln -sfn /usr/bin/git "$core"' "$f" 2>"$DEVNULL"; then
        echo "exec path still symlinked to the capability-bearing guard" >&2
        return 1
    fi
    rg -qF 'guard_install_exec_client || return 1' "$f" 2>"$DEVNULL"
    local w="$GUARD_ROOT/scripts/lib/guard-wsgit.sh"
    rg -qF 'target/release/workspace-exec-client' "$w" 2>"$DEVNULL"
    rg -qF 'exec client must carry no file capability' "$w" 2>"$DEVNULL"
    # The drift check must reject a symlink, not require one.
    local d="$GUARD_ROOT/scripts/lib/guard-drift.sh"
    rg -qF 'is not the capless exec client regular file' "$d" 2>"$DEVNULL"
}

# --- Regression 17: the audit sink is kernel append-only ---

@test "regression: audit sink provisioning seals every uid append-only" {
    # The broker approves executions the user never typed, so the log is the
    # primary evidence. Without FS_APPEND_FL a privileged process can truncate
    # it. The guard lacks CAP_LINUX_IMMUTABLE, so only the installer sets it.
    local f="$GUARD_ROOT/scripts/lib/guard-install-audit.sh"
    rg -qF 'chattr +a "$target"' "$f" 2>"$DEVNULL"
    rg -qF 'chattr +a "$GUARD_AUDIT_SINK_DIR"' "$f" 2>"$DEVNULL"
    # wsgit is a nologin uid the fleet enumeration excludes; its sink must still
    # pre-exist, because open_locked fails closed on a file without the flag.
    rg -qF 'wsgit_uid="$(id -u "$GUARD_WSGIT_USER")"' "$f" 2>"$DEVNULL"
    local s="$GUARD_ROOT/git-guard/src/audit_sink.rs"
    rg -qF 'audit sink file is not append-only' "$s" 2>"$DEVNULL"
    rg -qF 'FS_APPEND_FL' "$s" 2>"$DEVNULL"
    # The drift checker must report a missing flag on the directory and on every
    # per-uid git sink, not only on the sealed binaries.
    local d="$GUARD_ROOT/scripts/lib/guard-drift.sh"
    rg -qF 'append-only flag not set on $_sink' "$d" 2>"$DEVNULL"
    rg -qF "git-*.log" "$d" 2>"$DEVNULL"
}

# --- Regression 18: every brokered exec is recorded before real Git runs ---

@test "regression: brokered execs are audited fail-closed on allow and deny" {
    local e="$GUARD_ROOT/git-guard/src/exec.rs"
    rg -qF 'crate::execbroker::audit_allow' "$e" 2>"$DEVNULL"
    local b="$GUARD_ROOT/git-guard/src/execbroker/mod.rs"
    rg -qF 'crate::log::audit_exec(&fields, true, client)' "$b" 2>"$DEVNULL"
    rg -qF 'crate::log::audit_exec(&fields, false, req.client)' "$b" 2>"$DEVNULL"
    # A sink failure must abort the exec, not merely warn.
    rg -qF 'GuardUnavailable(format!("exec allow audit: {e}"))' "$b" 2>"$DEVNULL"
    local l="$GUARD_ROOT/git-guard/src/log.rs"
    rg -qF 'event={}' "$l" 2>"$DEVNULL"
    rg -qF 'channel=exec' "$l" 2>"$DEVNULL"
}

# --- Regression 19: descriptors are passed, never captured ---

@test "regression: exec broker passes 0/1/2 with SCM_RIGHTS" {
    # Git wires send-pack's pack output straight to the transport descriptor and
    # reads index-pack's stdout while it runs. A capture-and-return channel
    # cannot carry a pack, so the three descriptors must cross the socket.
    local b="$GUARD_ROOT/git-guard/src/execbroker/mod.rs"
    rg -qF 'ControlMessageOwned::ScmRights' "$b" 2>"$DEVNULL"
    rg -qF 'dup2(raw, target as i32)' "$b" 2>"$DEVNULL"
    rg -qF 'expected 3 descriptors' "$b" 2>"$DEVNULL"
    local c="$GUARD_ROOT/src/exec_client/main.rs"
    rg -qF 'ControlMessage::ScmRights(&fds)' "$c" 2>"$DEVNULL"
    rg -qF 'send_request(sock.as_raw_fd(), head.as_bytes(), [0, 1, 2])' "$c" 2>"$DEVNULL"
    # No channel means Git aborts; there is no unguarded alternate path.
    rg -qF 'const REFUSED: u8 = 126' "$c" 2>"$DEVNULL"
}

# --- Regression 20: mutable git state is root-owned with a wsgit ACL grant ---

@test "regression: mutable git state is root-owned and grants wsgit by ACL" {
    # .git is sticky AND group-writable (the group bits are the ACL mask). With
    # fs.protected_regular=2 the kernel refuses O_CREAT on an existing file whose
    # owner differs from both the directory owner and the caller. A wsgit-owned
    # COMMIT_EDITMSG therefore made every root commit fail with EACCES.
    local o="$GUARD_ROOT/git-guard/src/gitown/mod.rs"
    rg -qF 'fn own_mutable_tree' "$o" 2>"$DEVNULL"
    rg -qF 'crate::linux_ffi::lchown(path, 0, 0)' "$o" 2>"$DEVNULL"
    rg -qF 'gitacl::mutable_dir_entries(wsgit)' "$o" 2>"$DEVNULL"
    rg -qF 'gitacl::mutable_file_entries(wsgit)' "$o" 2>"$DEVNULL"
    # The check must verify the grant, not just the owner: root ownership without
    # the ACL locks the Git identity out and would still report healthy.
    rg -qF 'mutable ACL does not grant wsgit the required access' "$o" 2>"$DEVNULL"
    rg -qF 'expected root:root' "$o" 2>"$DEVNULL"
    local a="$GUARD_ROOT/git-guard/src/gitacl.rs"
    rg -qF 'pub fn mutable_file_entries' "$a" 2>"$DEVNULL"
    rg -qF 'pub fn mutable_dir_entries' "$a" 2>"$DEVNULL"
    # The fix must not weaken an existing control to make a root write pass:
    # the sticky bit stays, and no code touches the sysctl path.
    rg -qF 'pub const GIT_DIR_MODE: u32 = 0o1775' "$o" 2>"$DEVNULL"
    run rg -n '/proc/sys/fs/protected' "$GUARD_ROOT/git-guard/src" "$GUARD_ROOT/scripts"
    assert_failure
}

# --- Regression 21: the kernel rule itself, proven live as root ---

@test "regression: sticky group-writable dir refuses O_CREAT on a foreign-owned file" {
    # The harness stubs `id` (always uid 0) and `chown` (no-op) for the install
    # suites. This probe must use the real binaries by absolute path, or it
    # would assert against a fixture that was never actually created.
    local real_id=/usr/bin/id
    local real_chown=/usr/bin/chown
    if [[ "$("$real_id" -u)" -ne 0 ]]; then
        skip "root required to reproduce the sticky-directory O_CREAT rule"
    fi
    local other_uid
    if ! other_uid="$("$real_id" -u nobody 2>"$TEST_TMPDIR/id.err")"; then
        skip "no second uid available to own the fixture file"
    fi
    local pr
    pr="$(cat /proc/sys/fs/protected_regular)"
    local d="$TEST_TMPDIR/sticky"
    mkdir -p "$d"
    chmod 1775 "$d"
    local f="$d/COMMIT_EDITMSG"
    printf 'message\n' > "$f"
    chmod 0664 "$f"
    "$real_chown" "$other_uid:$other_uid" "$f"
    # Prove the fixture is real before asserting on the kernel's behaviour.
    [[ "$(stat -c '%u' "$f")" == "$other_uid" ]]
    [[ "$(stat -c '%a' "$d")" == "1775" ]]

    # utimensat carries no O_CREAT, so it succeeds even when O_CREAT is refused.
    # This is why `touch` misdiagnosed the original failure as a non-issue.
    run touch "$f"
    assert_success

    # A shell truncating redirect is exactly git's open: O_WRONLY|O_CREAT|O_TRUNC.
    # cp is not used: its dest open flags vary by coreutils version and option.
    _trunc() { : > "$1"; }
    run _trunc "$f"
    if [[ "$pr" -ge 2 ]]; then
        assert_failure
        assert_output --partial "Permission denied"
    else
        assert_success
    fi

    # Equal file and directory owners exempt the check for every caller.
    "$real_chown" 0:0 "$f"
    run _trunc "$f"
    assert_success
}

# --- Regression 22: deploy-guard's standalone audit-sink source path ---

@test "regression: deploy-guard provisions audit sinks without guard-drift.sh" {
    # deploy-guard sources lib/guard-install-audit.sh alone and calls
    # guard_install_audit_sinks before any installer runs. The identity
    # constants must resolve from guard-wsgit.sh. A dependency on
    # guard-drift.sh aborts the whole deploy under set -u, which is how the
    # exec-client install was skipped and every clone kept failing with EPERM.
    local bin="$TEST_TMPDIR/bin" runner="$TEST_TMPDIR/run-sinks.sh"
    mkdir -p "$bin"
    # The harness id stub always answers 0, which would hide the wsgit sink
    # behind the root one. Answer a distinct uid for the Git identity.
    {
        printf '%s\n' '#!/bin/bash'
        printf '%s\n' 'if [ "${1:-}" = "-u" ] && [ "${2:-}" = "wsgit" ]; then'
        printf '%s\n' '    echo 997'
        printf '%s\n' '    exit 0'
        printf '%s\n' 'fi'
        printf '%s\n' 'echo 0'
    } > "$bin/id"
    # Real install -o root needs root; the suite runs unprivileged.
    {
        printf '%s\n' '#!/bin/bash'
        printf '%s\n' 'mode=""'
        printf '%s\n' 'while [ $# -gt 0 ]; do'
        printf '%s\n' '    case "$1" in'
        printf '%s\n' '        -m) mode="$2"; shift 2 ;;'
        printf '%s\n' '        -o|-g) shift 2 ;;'
        printf '%s\n' '        *) break ;;'
        printf '%s\n' '    esac'
        printf '%s\n' 'done'
        printf '%s\n' 'cp "$1" "$2"'
        printf '%s\n' 'if [ -n "$mode" ]; then chmod "$mode" "$2"; fi'
        printf '%s\n' 'exit 0'
    } > "$bin/install"
    chmod +x "$bin/id" "$bin/install"
    {
        printf '%s\n' 'set -euo pipefail'
        printf 'export PATH="%s:$PATH"\n' "$bin"
        printf 'source "%s/scripts/lib/guard-install-audit.sh" || exit 90\n' "$GUARD_ROOT"
        printf 'GUARD_AUDIT_SINK_DIR="%s/audit"\n' "$TEST_TMPDIR"
        printf 'GUARD_AUDIT_SINK_PARENT="%s"\n' "$TEST_TMPDIR"
        printf 'GUARD_LEGACY_LOG_DIR="%s/legacy"\n' "$TEST_TMPDIR"
        printf '%s\n' 'guard_install_audit_sinks'
    } > "$runner"
    run bash "$runner"
    assert_success
    # wsgit is a nologin system uid the fleet enumeration excludes, so its
    # sinks only exist if the identity constant resolved.
    [[ -f "$TEST_TMPDIR/audit/git-997.log" ]]
    [[ -f "$TEST_TMPDIR/audit/shell-997.log" ]]
    # Single source: the drift lib must no longer carry its own copy.
    run rg -n '^GUARD_WSGIT_USER=' "$GUARD_ROOT/scripts/lib/guard-drift.sh"
    assert_failure
}

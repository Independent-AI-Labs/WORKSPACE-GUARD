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
    # The client is staged and swapped in, never written over the live path.
    rg -qF 'guard_install_exec_client "$staged" || return 1' \
        "$GUARD_ROOT/scripts/lib/guard-stage.sh" 2>"$DEVNULL"
    local w="$GUARD_ROOT/scripts/lib/guard-wsgit.sh"
    rg -qF 'target/release/workspace-exec-client' "$w" 2>"$DEVNULL"
    rg -qF 'exec client must carry no file capability' "$w" 2>"$DEVNULL"
    # The drift check must reject a symlink, not require one.
    local d="$GUARD_ROOT/scripts/lib/guard-drift.sh"
    rg -qF 'is not the capless exec client regular file' "$d" 2>"$DEVNULL"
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
    local r="$GUARD_ROOT/git-guard/src/execbroker/request.rs"
    rg -qF 'ControlMessageOwned::ScmRights' "$r" 2>"$DEVNULL"
    rg -qF 'dup2(raw, target as i32)' "$b" 2>"$DEVNULL"
    rg -qF 'expected 4 descriptors' "$r" 2>"$DEVNULL"
    local c="$GUARD_ROOT/src/exec_client/main.rs"
    rg -qF 'ControlMessage::ScmRights(&fds)' "$c" 2>"$DEVNULL"
    rg -qF '[0, 1, 2, reply_remote.as_raw_fd()]' "$c" 2>"$DEVNULL"
    # No channel means Git aborts; there is no unguarded alternate path.
    rg -qF 'const REFUSED: u8 = 126' "$c" 2>"$DEVNULL"
}

@test "regression: concurrent exec clients keep private replies" {
    # Git clone keeps remote-https alive while index-pack runs. Both are exec
    # clients on ONE channel. A stream socket interleaves their requests and a
    # shared reply is readable by whichever client reads first.
    local b="$GUARD_ROOT/git-guard/src/execbroker/mod.rs"
    local r="$GUARD_ROOT/git-guard/src/execbroker/request.rs"
    rg -qF 'SockType::SeqPacket' "$b" 2>"$DEVNULL"
    rg -qF 'FDS must be 4' "$r" 2>"$DEVNULL"
    # The parser is a cursor over one message; it never reads the socket again.
    rg -qF 'struct Lines' "$r" 2>"$DEVNULL"
    rg -qF 'respond(&reply, code, b"")' "$b" 2>"$DEVNULL"
    local c="$GUARD_ROOT/src/exec_client/main.rs"
    rg -qF 'RawFdIo::socket(reply_local.as_raw_fd())' "$c" 2>"$DEVNULL"
    # Executing coverage: two real clients, replies answered out of order.
    local e="$GUARD_ROOT/tests/exec_client_protocol.rs"
    rg -qF 'two_concurrent_clients_get_their_own_responses' "$e" 2>"$DEVNULL"
    local u="$GUARD_ROOT/git-guard/src/execbroker/tests.rs"
    rg -qF 'two_concurrent_requests_keep_their_own_replies' "$u" 2>"$DEVNULL"
    rg -qF 'seqpacket_keeps_two_requests_separate' "$u" 2>"$DEVNULL"
    # The parent must not wait inline: remote-https lives for the whole
    # transfer, so an inline wait stalls index-pack forever.
    rg -qF 'pub fn reap_pending' "$b" 2>"$DEVNULL"
    rg -qF 'WaitPidFlag::WNOHANG' "$b" 2>"$DEVNULL"
    rg -qF 'pub fn drain_pending' "$b" 2>"$DEVNULL"
    rg -qF 'fn spawn_policy_child' "$b" 2>"$DEVNULL"
    local h="$GUARD_ROOT/git-guard/src/hookbroker/mod.rs"
    rg -qF 'e.reap_pending()' "$h" 2>"$DEVNULL"
    rg -qF 'e.drain_pending()' "$h" 2>"$DEVNULL"
    rg -qF 'reap_pending_keeps_a_running_child_pending' "$u" 2>"$DEVNULL"
    rg -qF 'two_overlapping_children_are_both_answered' "$u" 2>"$DEVNULL"
}

# --- Regression 20: mutable git state is root-owned with a wsgit ACL grant ---

@test "regression: mutable git state is root-owned and grants wsgit by ACL" {
    # Root ownership of git-dir metadata is the recorded design (SPEC-GIT-WSGIT
    # 4). The directory carries no sticky bit: check_sticky would refuse the
    # confined identity's rename of a root-owned index, and Git writes the index
    # by renaming index.lock over it. Policy paths are sealed immutable instead.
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
    # No code touches the sysctl path: the host protection stays as provisioned.
    rg -qF 'pub const GIT_DIR_MODE: u32 = 0o775' "$o" 2>"$DEVNULL"
    run rg -n '/proc/sys/fs/protected' "$GUARD_ROOT/git-guard/src" "$GUARD_ROOT/scripts"
    assert_failure
    # The seal replaces the sticky bit, and the check must name an unsealed one.
    rg -qF 'not sealed immutable' "$o" 2>"$DEVNULL"
    rg -qF 'crate::reconcile::immutable_flag(&path)' "$o" 2>"$DEVNULL"
    rg -qF 'check_reports_unsealed_policy_paths' "$GUARD_ROOT/git-guard/src/gitown/tests.rs" 2>"$DEVNULL"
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

# --- Regression 24: self-location must not adopt an inherited parent path ---

@test "regression: scripts resolve their own path, not an inherited SHG_SCRIPT_PATH" {
    # SPEC-SHELL-GUARD 9 requires the case guard. The variable is inherited by
    # children, so a script exec'd by path that uses the blanket form resolves
    # its parent's directory. run-shell-tests.sh then mounted the wrong root and
    # the suite could not start; deploy-guard hashes $SELF for its reviewed-sha
    # provenance check, so the blanket form there checks the wrong file.
    local blanket="$TEST_TMPDIR/blanket-self-loc.txt" line
    : > "$blanket"
    run rg -n '\$\{SHG_SCRIPT_PATH:-' "$GUARD_ROOT/scripts"
    assert_success
    while IFS= read -r line; do
        case "$line" in
            *'/proc/self/fd/*'*) ;;
            *) printf '%s\n' "$line" >> "$blanket" ;;
        esac
    done < <(rg -n '\$\{SHG_SCRIPT_PATH:-' "$GUARD_ROOT/scripts")
    [[ ! -s "$blanket" ]]

    # Executing proof of the contract: a parent publishes its own path, then
    # execs a child BY PATH. The child must keep its own directory.
    local parent="$TEST_TMPDIR/parent.sh" child="$TEST_TMPDIR/child.sh"
    {
        printf '%s\n' '#!/bin/bash'
        printf '%s\n' 'set -euo pipefail'
        printf '%s\n' '_SELF="${BASH_SOURCE[0]:-$0}"'
        printf '%s\n' 'case "$_SELF" in /proc/self/fd/*) _SELF="${SHG_SCRIPT_PATH:-$_SELF}" ;; esac'
        printf '%s\n' 'export SHG_SCRIPT_PATH="$_SELF"'
        printf 'exec bash "%s"\n' "$child"
    } > "$parent"
    {
        printf '%s\n' '#!/bin/bash'
        printf '%s\n' 'set -euo pipefail'
        printf '%s\n' '_SELF="${BASH_SOURCE[0]:-$0}"'
        printf '%s\n' 'case "$_SELF" in /proc/self/fd/*) _SELF="${SHG_SCRIPT_PATH:-$_SELF}" ;; esac'
        printf '%s\n' 'cd "$(dirname "$_SELF")" && pwd'
    } > "$child"
    chmod +x "$parent" "$child"
    run bash "$parent"
    assert_success
    assert_output "$TEST_TMPDIR"
}

# --- Regression 25: rollback must clear the capless exec client, not just a symlink ---

@test "regression: restoring the exec path removes the capless client regular file" {
    # The exec path used to hold a symlink to the guard. It now holds the capless
    # exec client, a regular file. _restore_git_core only removed symlinks, so
    # the client survived, dpkg-divert --rename --remove refused to overwrite it,
    # and the diversion stayed active. Every git-* helper then resolved to a
    # client demanding WORKSPACE_GUARD_EXEC_FD, which no stock Git run supplies,
    # so root could not commit or push after a rolled-back deploy.
    local core="$TEST_TMPDIR/core/git" distrib="$TEST_TMPDIR/pkg/git-core/git"
    local runner="$TEST_TMPDIR/run-restore.sh"
    mkdir -p "$(dirname "$core")" "$(dirname "$distrib")"
    printf 'exec-client\n' > "$core"
    printf 'real-git\n' > "$distrib"
    chmod 0755 "$core" "$distrib"
    printf '%s\t%s\n' "$core" "$distrib" >> "$GUARD_DIVERT_DB"
    {
        printf '%s\n' 'set -euo pipefail'
        printf 'source "%s/scripts/install-git-guard" || exit 90\n' "$GUARD_ROOT"
        printf '_restore_git_core "%s" "%s"\n' "$core" "$distrib"
    } > "$runner"
    run bash "$runner"
    assert_success
    # The real binary is back and the diversion is gone, so helper dispatch
    # resolves to stock Git again.
    [[ "$(cat "$core")" == "real-git" ]]
    [[ ! -e "$distrib" ]]
    run dpkg-divert --list "$core"
    assert_output ""
}

# --- Regression 25b: a restore with no source must fail, never claim success ---

@test "regression: an unrestoreable exec path fails instead of reporting Restored" {
    # _restore_git_core used to fall through to chown/chmod and log "Restored"
    # when neither a diversion nor a sealed original existed. The capless client
    # stayed in the exec path, chmodded 0755, and the uninstall reported success.
    # Every git-* helper then resolved to a client demanding a broker descriptor.
    local core="$TEST_TMPDIR/core/git" distrib="$TEST_TMPDIR/pkg/git-core/git"
    local runner="$TEST_TMPDIR/run-nosource.sh"
    mkdir -p "$(dirname "$core")" "$(dirname "$distrib")"
    printf 'exec-client\n' > "$core"
    chmod 0755 "$core"
    {
        printf '%s\n' 'set -euo pipefail'
        printf 'source "%s/scripts/install-git-guard" || exit 90\n' "$GUARD_ROOT"
        printf '%s\n' 'guard_is_installed() { return 0; }'
        printf '_restore_git_core "%s" "%s"\n' "$core" "$distrib"
    } > "$runner"
    run bash "$runner"
    assert_failure
    assert_output --partial "cannot restore the exec path"
    refute_output --partial "Restored $core"
    # The client must be left alone, not legitimised with a fresh mode.
    [[ "$(cat "$core")" == "exec-client" ]]
}

@test "regression: a stock exec path with no guard installed is a clean no-op" {
    local core="$TEST_TMPDIR/core/git" distrib="$TEST_TMPDIR/pkg/git-core/git"
    local runner="$TEST_TMPDIR/run-stock.sh"
    mkdir -p "$(dirname "$core")" "$(dirname "$distrib")"
    printf 'real-git\n' > "$core"
    chmod 0755 "$core"
    {
        printf '%s\n' 'set -euo pipefail'
        printf 'source "%s/scripts/install-git-guard" || exit 90\n' "$GUARD_ROOT"
        printf '%s\n' 'guard_is_installed() { return 1; }'
        printf '_restore_git_core "%s" "%s"\n' "$core" "$distrib"
    } > "$runner"
    run bash "$runner"
    assert_success
    assert_output --partial "Exec path already stock"
    refute_output --partial "Restored $core"
    [[ "$(cat "$core")" == "real-git" ]]
}

# --- Regression 25c: dpkg's /usr/bin/git-* helper symlinks ---

# Git's local transport spawns git-upload-pack with a replacement child
# environment carrying no PATH, so execvp searches the default /bin:/usr/bin.
# dpkg ships those helpers as symlinks to `git`, which the guard replaces with
# the capability-bearing binary. A confined identity cannot execve it (EPERM),
# so every local clone and fetch died with "cannot exec 'git-upload-pack ...':
# Operation not permitted". No PATH or GIT_EXEC_PATH the guard injects reaches
# this lane; the symlinks themselves must resolve to the capless exec client.

_guard_helper_fixture() {
    mkdir -p "$TEST_TMPDIR/bin" "$TEST_TMPDIR/pkg" "$TEST_TMPDIR/core"
    printf 'guarded-git\n' > "$TEST_TMPDIR/bin/git"
    printf 'exec-client\n' > "$TEST_TMPDIR/core/git"
    chmod 0755 "$TEST_TMPDIR/bin/git" "$TEST_TMPDIR/core/git"
    local n
    for n in git-upload-pack git-receive-pack git-upload-archive; do
        ln -s git "$TEST_TMPDIR/bin/$n"
    done
}

_guard_helper_runner() {
    local runner="$TEST_TMPDIR/helper-runner.sh"
    {
        printf '%s\n' 'set -euo pipefail'
        printf 'source "%s/scripts/install-git-guard" || exit 90\n' "$GUARD_ROOT"
        printf 'export GUARD_EXEC_HELPER_BIN_DIR="%s"\n' "$TEST_TMPDIR/bin"
        printf 'export GUARD_SEALED_PKG_DIR="%s"\n' "$TEST_TMPDIR/pkg"
        printf 'export GUARD_GIT_CORE_PATH="%s"\n' "$TEST_TMPDIR/core/git"
        printf '%s\n' "$1"
    } > "$runner"
    printf '%s' "$runner"
}

@test "regression: a helper symlink to the guarded binary fails the exec-helper predicate" {
    _guard_helper_fixture
    run bash "$(_guard_helper_runner 'guard_exec_helper_links_ok')"
    assert_failure
}

@test "regression: the dpkg git helper symlinks are repointed at the capless exec client" {
    _guard_helper_fixture
    run bash "$(_guard_helper_runner 'guard_swap_begin; guard_stage_exec_helper_links; guard_swap_commit; guard_swap_finish')"
    assert_success
    local n
    for n in git-upload-pack git-receive-pack git-upload-archive; do
        [[ "$(readlink "$TEST_TMPDIR/bin/$n")" == "$TEST_TMPDIR/core/git" ]]
        # The dpkg original is preserved, so an uninstall can restore it. It is
        # a relative symlink, so it dangles in the pkg dir; test the link itself.
        [[ -L "$TEST_TMPDIR/pkg/$n" ]]
        run dpkg-divert --list "$TEST_TMPDIR/bin/$n"
        assert_output --partial "$TEST_TMPDIR/pkg/$n"
    done
    run bash "$(_guard_helper_runner 'guard_exec_helper_links_ok')"
    assert_success
}

@test "regression: restoring the helper symlinks returns the dpkg originals" {
    _guard_helper_fixture
    run bash "$(_guard_helper_runner 'guard_swap_begin; guard_stage_exec_helper_links; guard_swap_commit; guard_swap_finish')"
    assert_success
    run bash "$(_guard_helper_runner 'guard_restore_exec_helper_links')"
    assert_success
    local n
    for n in git-upload-pack git-receive-pack git-upload-archive; do
        [[ "$(readlink "$TEST_TMPDIR/bin/$n")" == "git" ]]
        [[ ! -e "$TEST_TMPDIR/pkg/$n" ]]
        run dpkg-divert --list "$TEST_TMPDIR/bin/$n"
        assert_output ""
    done
}

# --- Regression 26: the sticky bit refuses the confined index rename ---

@test "regression: a sticky git dir refuses the confined rename of a root-owned index" {
    # Git writes the index by renaming index.lock over it. check_sticky exempts
    # a caller that owns the directory or the victim, or holds CAP_FOWNER; it has
    # no directory-owner-equals-victim-owner exemption. Root-owned mutable state
    # in a root-owned sticky .git therefore made every confined commit fail with
    # "unable to write new index file". Dropping the sticky bit is the fix.
    local real_id=/usr/bin/id
    if [[ "$("$real_id" -u)" -ne 0 ]]; then
        skip "root required to reproduce the sticky-directory rename rule"
    fi
    local other_uid
    if ! other_uid="$("$real_id" -u nobody 2>"$TEST_TMPDIR/id.err")"; then
        skip "no second uid available for the confined rename"
    fi
    local d="$TEST_TMPDIR/stickyrename"
    mkdir -p "$d"
    # The second uid must be able to traverse the fixture's parent chain, or the
    # rename fails with EACCES on access and never reaches the sticky rule.
    chmod 0755 "$TEST_TMPDIR"
    local idx="$d/index" lock="$d/index.lock"
    printf 'old\n' > "$idx"
    printf 'new\n' > "$lock"
    chmod 0664 "$idx" "$lock"
    /usr/bin/chown 0:0 "$idx"
    /usr/bin/chown "$other_uid:$other_uid" "$lock"
    # The confined identity reaches the directory through an ACL grant, exactly
    # as wsgit does, so the refusal below is the sticky rule and not a mode bit.
    /usr/bin/setfacl -m "u:${other_uid}:rwx" "$d"
    chmod 1775 "$d"
    [[ "$(stat -c '%a' "$d")" == "1775" ]]
    [[ "$(stat -c '%u' "$idx")" == "0" ]]

    run /usr/sbin/runuser -u nobody -- /usr/bin/mv "$lock" "$idx"
    assert_failure
    assert_output --partial "Operation not permitted"
    [[ "$(cat "$idx")" == "old" ]]

    chmod 0775 "$d"
    run /usr/sbin/runuser -u nobody -- /usr/bin/mv "$lock" "$idx"
    assert_success
    [[ "$(cat "$idx")" == "new" ]]
}

# --- Regression 27: privileged hooks are brokered, so a hook's git is the guard ---

@test "regression: privileged hooks resolve git to the guard, not the exec client" {
    # Git prepends its built-in exec path to a hook's PATH. GIT_EXEC_PATH is
    # dropped for every caller and injected only for the confined one, so a
    # privileged hook resolved `git` to /usr/lib/git-core/git, the capless exec
    # client. A hook subprocess closes the descriptor that client demands, so
    # every interpreter-spawned git call in a root hook died with exit 126.
    local x="$GUARD_ROOT/git-guard/src/exec.rs"
    rg -qF '(None, Some(_)) if privileged && in_scope' "$x" 2>"$DEVNULL"
    # The PATH values themselves are asserted by the unit tests that call
    # build_envp and compare what it injects for each caller class, including
    # that the confined PATH reaches the capless exec path before /usr/bin.
    local e="$GUARD_ROOT/git-guard/src/exec_env.rs"
    rg -qF 'confined_git_gets_the_guard_owned_hook_path' "$e" 2>"$DEVNULL"
    rg -qF 'confined_path_reaches_the_capless_exec_path_before_usr_bin' "$e" 2>"$DEVNULL"
    local g="$GUARD_ROOT/git-guard"
    (cd "$g" && CARGO_TARGET_DIR="$g/target/agent" \
        cargo test --quiet --bins exec_env::tests::confined) || return 1
    # The broker runs the hook in the caller domain, where git is the guard.
    local h="$GUARD_ROOT/git-guard/src/hookbroker/run.rs"
    rg -qF 'cmd.env("PATH", HOOK_PATH)' "$h" 2>"$DEVNULL"
}

# --- Regression 28: the installer seals git-dir policy in place of the sticky bit ---

@test "regression: the installer seals git-dir policy immutable, and never mutable state" {
    local w="$GUARD_ROOT/scripts/lib/guard-wsgit.sh"
    rg -qF 'GUARD_GIT_DIR_POLICY_NAMES=(config config.worktree hooks info commondir gitdir)' "$w" 2>"$DEVNULL"
    rg -qF 'guard_seal_git_dir_policy "$gitdir" || return 1' "$w" 2>"$DEVNULL"
    # The shell list must mirror the Rust allowlist entry for entry.
    local o="$GUARD_ROOT/git-guard/src/gitown/mod.rs" name
    for name in config config.worktree hooks info commondir gitdir; do
        rg -qF "\"$name\"," "$o" 2>"$DEVNULL"
    done

    local gitdir="$TEST_TMPDIR/seal/.git"
    mkdir -p "$gitdir/hooks" "$gitdir/info" "$gitdir/objects"
    printf '[core]\n' > "$gitdir/config"
    printf 'ref: refs/heads/main\n' > "$gitdir/HEAD"
    printf 'x\n' > "$gitdir/objects/aa"
    export GUARD_LSATTR_DB="$TEST_TMPDIR/seal-flags.db"
    local runner="$TEST_TMPDIR/run-seal.sh"
    {
        printf '%s\n' 'set -euo pipefail'
        printf '%s\n' 'log_info() { printf "INFO %s\n" "$1"; }'
        printf '%s\n' 'log_error() { printf "ERROR %s\n" "$1" >&2; }'
        printf 'source "%s" || exit 90\n' "$w"
        printf 'guard_seal_git_dir_policy "%s"\n' "$gitdir"
    } > "$runner"
    run bash "$runner"
    assert_success
    local sealed
    for sealed in "$gitdir/config" "$gitdir/hooks" "$gitdir/info"; do
        run awk -F'|' -v p="$sealed" '$1 == p {print $2}' "$GUARD_LSATTR_DB"
        assert_output --partial "i"
    done
    # Mutable state must stay writable: sealing it would break every commit.
    run rg -F "$gitdir/HEAD|" "$GUARD_LSATTR_DB"
    assert_failure
    run rg -F "$gitdir/objects|" "$GUARD_LSATTR_DB"
    assert_failure
    # A second run is idempotent: the flag is already set, so nothing is toggled.
    run bash "$runner"
    assert_success
}

@test "regression: the installer seals git-dir policy at any nesting depth" {
    local w="$GUARD_ROOT/scripts/lib/guard-wsgit.sh"
    run rg -qF -- '-maxdepth 4' "$w"
    assert_failure

    local root="$TEST_TMPDIR/root"
    local gitdir="$root/a/b/c/d/e/repo/.git"
    mkdir -p "$gitdir/hooks" "$gitdir/info" "$gitdir/objects"
    printf '[core]\n' > "$gitdir/config"
    printf 'ref: refs/heads/main\n' > "$gitdir/HEAD"
    printf 'x\n' > "$gitdir/objects/aa"
    export GUARD_LSATTR_DB="$TEST_TMPDIR/deep-seal-flags.db"
    make_stub find <<'STUB'
#!/usr/bin/env bash
exec /usr/bin/find "$@"
STUB
    make_stub setfacl <<'STUB'
#!/usr/bin/env bash
exit 0
STUB
    local runner="$TEST_TMPDIR/run-migrate.sh"
    {
        printf '%s\n' 'set -euo pipefail'
        printf '%s\n' 'log_info() { printf "INFO %s\n" "$1"; }'
        printf '%s\n' 'log_error() { printf "ERROR %s\n" "$1" >&2; }'
        printf 'export WORKSPACE_ROOT="%s"\n' "$root"
        printf '%s\n' 'export GUARD_WSGIT_USER="wsgit"'
        printf 'source "%s" || exit 90\n' "$w"
        printf '%s\n' 'guard_migrate_workspace_worktrees'
    } > "$runner"
    run bash "$runner"
    assert_success
    local sealed
    for sealed in "$gitdir/config" "$gitdir/hooks" "$gitdir/info"; do
        run awk -F'|' -v p="$sealed" '$1 == p {print $2}' "$GUARD_LSATTR_DB"
        assert_output --partial "i"
    done
    run rg -F "$gitdir/HEAD|" "$GUARD_LSATTR_DB"
    assert_failure
    run rg -F "$gitdir/objects|" "$GUARD_LSATTR_DB"
    assert_failure
}

# --- Regression 30: root stash needs its plumbing authorized structurally ---

@test "regression: an approved porcelain's plumbing child is authorized, a typed one is not" {
    # `git stash` is sudo-gated, so root may run it, but the builtin forks
    # update-index / commit-tree / update-ref, which the unconditional block list
    # denied even to root. `sudo git stash` was therefore impossible on this host.
    local c="$GUARD_ROOT/git-guard/src/child.rs"
    rg -qF 'pub(crate) fn internal_plumbing_approved' "$c" 2>"$DEVNULL"
    rg -qF 'const INTERNAL_PLUMBING' "$c" 2>"$DEVNULL"
    rg -qF '"stash", "merge", "rebase", "am", "pull"' "$c" 2>"$DEVNULL"
    # Porcelain-equivalent verbs stay out of the exemption.
    run rg -n '"reset"|"clean"|"gc"|"prune"' "$c"
    assert_failure
    local b="$GUARD_ROOT/git-guard/src/block.rs"
    rg -qF 'crate::child::internal_plumbing_approved(subcommand, argv_os, issuer)' "$b" 2>"$DEVNULL"
    # REQ-GGUARD-237: a brokered policy child's own parent is the guard, so the
    # structural probe must resolve the requesting client's parentage instead.
    rg -qF 'pub(crate) fn read_ppid_of(client: Option<i32>)' "$c" 2>"$DEVNULL"
    rg -qF 'format!("/proc/{pid}/status")' "$c" 2>"$DEVNULL"
    local m="$GUARD_ROOT/git-guard/src/main.rs"
    rg -qF 'let issuer = lineage::Issuer::of(brokered);' "$m" 2>"$DEVNULL"
    rg -qF 'block::check_categories(sub, argv_os, None, issuer)?;' "$m" 2>"$DEVNULL"
    # The config block list is unchanged: the exemption is structural, never a
    # policy exception.
    local y="$GUARD_ROOT/config/git_guard_subcommands.yaml"
    rg -qF '  - update-index' "$y" 2>"$DEVNULL"
    rg -qF '  - commit-tree' "$y" 2>"$DEVNULL"
    rg -qF '  - update-ref' "$y" 2>"$DEVNULL"
    rg -qF 'internal_plumbing_requires_a_sealed_porcelain_parent' "$GUARD_ROOT/git-guard/src/block/checkout_tests.rs" 2>"$DEVNULL"
    rg -qF 'read_ppid_of_selects_the_client_process' "$GUARD_ROOT/git-guard/src/block/checkout_tests.rs" 2>"$DEVNULL"
}

# --- Regression 31: a brokered child's parent is attested, not probed ---

@test "regression: the guard that launched Git attests a brokered child's parent" {
    # REQ-GGUARD-239. SO_PEERCRED on a socketpair names the process that
    # CREATED the pair, which is the guard. Every brokered request therefore
    # resolved the guard's own parentage, the 064/183/184/236 exemptions never
    # fired, and a non-root `git merge --no-ff` died on its internal
    # `git stash create`. The sender now comes from per-message credentials.
    local r="$GUARD_ROOT/git-guard/src/execbroker/request.rs"
    run rg -n 'PeerCredentials' "$r"
    assert_failure
    rg -qF 'ControlMessageOwned::ScmCredentials(cred) => senders.push(cred.pid())' "$r"
    rg -qF 'request carries no sender credentials' "$r"
    local e="$GUARD_ROOT/git-guard/src/execbroker/mod.rs"
    rg -qF 'setsockopt(&server, sockopt::PassCred, &true)' "$e"
    # The sender must be a DIRECT child of the Git this guard forked, and the
    # attestation is bound to the repository that Git was validated for.
    rg -qF 'crate::child::read_ppid_of(Some(sender)) == Some(*git_pid)' "$e"
    rg -qF 'crate::lineage::SealedParent::attest(op, request_gd.as_deref(), git_dir)' "$e"
    # Only a Git the requester cannot control is vouched for: confined or root.
    local x="$GUARD_ROOT/git-guard/src/exec.rs"
    rg -qF 'if privileged || wsgit_target.is_some() {' "$x"
    rg -qF 'exec_channel.bind_launched(pid, sub);' "$x"
    # A brokered request never falls back to the typed /proc probe, and a
    # nested repository never carries the same-repository exemptions.
    local l="$GUARD_ROOT/git-guard/src/lineage.rs"
    rg -qF 'Issuer::Typed => crate::child::typed_parent_is_sealed_git_running(ops),' "$l"
    rg -qF 'ops.contains(&p.op) && (nested_ok || p.scope == ParentScope::SameRepo)' "$l"
    rg -qF 'if !privileged {' "$l"
    # No destructive porcelain is ever an attested parent.
    run rg -n '"reset"|"clean"|"gc"|"prune"|"checkout"|"commit"' "$l"
    assert_failure
    # Executing evidence: real second processes, and engine decisions.
    local s="$GUARD_ROOT/git-guard/src/execbroker/sender_tests.rs"
    rg -qF 'so_peercred_on_a_socketpair_names_the_creator_not_the_sender' "$s"
    rg -qF 'recv_packet_names_the_process_that_sent_the_message' "$s"
    rg -qF 'only_a_direct_child_of_the_launched_git_gets_its_parent_op' "$s"
    local t="$GUARD_ROOT/git-guard/src/lineage/tests.rs"
    rg -qF 'merge_parent_authorizes_the_internal_stash_snapshot' "$t"
    rg -qF 'an_unattested_brokered_request_authorizes_nothing' "$t"
    rg -qF 'repo_scope_binds_the_request_to_the_parent_repository' "$t"
}

@test "regression: worktree add children run only inside a new, empty worktree" {
    # REQ-GGUARD-241. Git names the new worktree only through GIT_DIR, which the
    # broker drops. Without the validated hint, `reset --hard` would resolve to
    # the caller's checkout and destroy uncommitted work.
    local e="$GUARD_ROOT/git-guard/src/execbroker/mod.rs"
    rg -qF 'crate::worktree_add::resolve_target(&req.argv, &req.env, gd)' "$e"
    rg -qF 'if chdir(&wt.root).is_err() {' "$e"
    # The hint never reaches real Git, and `worktree` is not a general parent.
    run rg -n 'GIT_DIR_HINT' "$e"
    assert_failure
    run rg -n '^    "worktree",' "$GUARD_ROOT/git-guard/src/lineage.rs"
    assert_failure
    # Both ends agree on the hint name.
    rg -qF '"WORKSPACE_GUARD_GIT_DIR_HINT"' "$GUARD_ROOT/git-guard/src/execbroker/worktree_add.rs"
    rg -qF '"WORKSPACE_GUARD_GIT_DIR_HINT"' "$GUARD_ROOT/src/exec_client/main.rs"
    # The typed verbs stay on the block list, and the guest gate is wired in.
    local y="$GUARD_ROOT/config/git_guard_subcommands.yaml"
    rg -qF '  - reset' "$y"
    rg -qF '  - update-ref' "$y"
    rg -qF '  - symbolic-ref' "$y"
    rg -qF 'bash scripts/podman/e2e-worktree.sh' "$GUARD_ROOT/scripts/podman/e2e-host-exec.sh"
}

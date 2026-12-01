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

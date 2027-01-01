#!/usr/bin/env bash
# 29-deploy-guard.bats: fixture tests for the release deploy pipeline.
# guard-preflight runs against fake CI/host/release trees; deploy-guard is
# exercised only up to argument and privilege validation (the real run needs
# root, the sealed CI toolchain and a clean main checkout).

load lib/harness

PREFLIGHT="$GUARD_ROOT/scripts/guard-preflight"
DEPLOY="$GUARD_ROOT/scripts/deploy-guard"
P=/usr/lib/workspace-guard/inline-scan

setup() {
    guard_setup
    CI="$TEST_TMPDIR/ci"
    HOST="$TEST_TMPDIR/host"
    REL="$TEST_TMPDIR/release"
    AUDIT="$TEST_TMPDIR/audit.log"
    mkdir -p "$CI/scripts" "$HOST/usr/lib/workspace-guard" "$REL/res"
    printf 'exec %s "$@"\n' "$P" > "$CI/scripts/consumer"
    : > "$HOST$P"
    : > "$AUDIT"
    ci_index
    export CI_DIR="$CI" GUARD_PREFLIGHT_HOST_ROOT="$HOST" GUARD_AUDIT_LOG="$AUDIT"
    unset GUARD_PREFLIGHT_OVERRIDE
}

teardown() { guard_teardown; }

# The deployed CI is a git checkout; the preflight lists its tracked files.
ci_index() {
    git -C "$CI" init -q
    git -C "$CI" add -A
}

@test "preflight: passes with a notice when no CI is deployed" {
    run env CI_DIR="$TEST_TMPDIR/absent" bash "$PREFLIGHT" "$REL"
    assert_success
    assert_output --partial "no deployed CI"
}

@test "preflight: passes when the release provides every referenced path" {
    printf '%s\n' "$P" > "$REL/res/provided-host-paths.txt"
    run bash "$PREFLIGHT" "$REL"
    assert_success
    assert_output --partial "OK: release keeps every host path"
}

@test "preflight: refuses a release that drops a used host path" {
    printf '# empty\n' > "$REL/res/provided-host-paths.txt"
    run bash "$PREFLIGHT" "$REL"
    [ "$status" -eq 1 ]
    assert_output --partial "drops host paths"
    assert_output --partial "$P"
    [ ! -s "$AUDIT" ]
}

@test "preflight: a path absent on the host is not dropped" {
    rm -f "$HOST$P"
    run bash "$PREFLIGHT" "$REL"
    assert_success
    assert_output --partial "absent on host"
}

@test "preflight: markdown references are ignored" {
    rm -f "$CI/scripts/consumer"
    printf 'see %s\n' "$P" > "$CI/README.md"
    git -C "$CI" rm -q --cached scripts/consumer
    ci_index
    run bash "$PREFLIGHT" "$REL"
    assert_success
    assert_output --partial "(0 checked)"
}

@test "preflight: manifest entries outside the prefix are a usage error" {
    printf '/etc/passwd\n' > "$REL/res/provided-host-paths.txt"
    run bash "$PREFLIGHT" "$REL"
    [ "$status" -eq 2 ]
}

@test "preflight: override needs a 20+ char reason" {
    run env GUARD_PREFLIGHT_OVERRIDE=short bash "$PREFLIGHT" "$REL"
    [ "$status" -eq 1 ]
    assert_output --partial "at least 20 characters"
    [ ! -s "$AUDIT" ]
}

@test "preflight: override is audited before the release proceeds" {
    run env GUARD_PREFLIGHT_OVERRIDE="consumer redeploy follows in five minutes" \
        GUARD_PREFLIGHT_REV=abc123 bash "$PREFLIGHT" "$REL"
    assert_success
    run cat "$AUDIT"
    assert_output --partial "preflight-override"
    assert_output --partial "rev=abc123"
    assert_output --partial "dropped=$P"
    assert_output --partial "reason=consumer redeploy follows in five minutes"
}

@test "preflight: override aborts when the audit sink is missing" {
    rm -f "$AUDIT"
    run env GUARD_PREFLIGHT_OVERRIDE="consumer redeploy follows in five minutes" \
        bash "$PREFLIGHT" "$REL"
    [ "$status" -eq 3 ]
}

@test "preflight: the shipped manifest covers what the live guard installs" {
    local m="$GUARD_ROOT/res/provided-host-paths.txt"
    grep -qx '/usr/lib/workspace-guard/inline-scan' "$m"
    grep -qx '/usr/lib/workspace-guard/sealed/bash' "$m"
}

@test "deploy-guard: rejects unknown arguments" {
    run bash "$DEPLOY" --bogus
    assert_failure
    assert_output --partial "unknown argument: --bogus"
}

@test "deploy-guard: --rev needs a value" {
    run bash "$DEPLOY" --rev
    assert_failure
    assert_output --partial "--rev requires a commit argument"
    run bash "$DEPLOY" --rev=
    assert_failure
    assert_output --partial "--rev requires a commit argument"
}

@test "deploy-guard: refuses non-root before touching the host" {
    [ "$(id -u)" != 0 ] || skip "needs a non-root user"
    run bash "$DEPLOY" --rev HEAD --install-lock
    assert_failure
    assert_output --partial "run as root"
}

@test "deploy-guard: pins the orchestrator to the reviewed HEAD blob" {
    grep -q 'show "\$head:scripts/deploy-guard"' "$DEPLOY"
    grep -q 'merge-base --is-ancestor' "$DEPLOY"
    grep -q 'GUARD_PREFLIGHT_REV=\$rev' "$DEPLOY"
}

@test "deploy-guard: the provisioned remote is set only after the owner build" {
    # A provisioned remote puts the candidate in git-guard scope. An in-scope
    # agent git call then runs the wsgit ACL migration, whose mask lands in the
    # group permission bits: root-owned 0755 becomes 0775, the shell guard's
    # trusted tier rejects it, and every installer is body-scanned and dies on
    # chattr-strip. The scratch build tree must stay out of scope.
    local build_line remote_line
    build_line="$(_line 'deploy-guard-candidate.sh" build')"
    remote_line="$(_line 'remote set-url origin')"
    [ -n "$build_line" ]
    [ -n "$remote_line" ]
    [ "$remote_line" -gt "$build_line" ]
}

# First line number of a fixed string in the orchestrator.
_line() { grep -n -m1 -F -- "$1" "$DEPLOY" | cut -d: -f1; }

# Run the orchestrator's identity resolver against fixture paths.
_resolve_identity() {
    run bash -c '
        set -euo pipefail
        SOURCE_ROOT="$1"; IDENTITY_INSTALLED="$2"
        source <(sed -n "/^die()/p;/^resolve_identity_src()/,/^}/p" "$3")
        resolve_identity_src
    ' _ "$TEST_TMPDIR/checkout" "$TEST_TMPDIR/installed-identity" "$DEPLOY"
}

@test "deploy-guard: carries host-local config in as regular files, after the gates" {
    grep -qF 'for local_cfg in host-provision.yaml home-lock-users.yaml' "$DEPLOY"
    grep -qF 'host-local config is not a regular file' "$DEPLOY"
    grep -qF -- '-- "$identity_src" "$CANDIDATE/config/agent-git-identity"' "$DEPLOY"
    local build carry
    build="$(_line 'deploy-guard-candidate.sh" build')"
    carry="$(_line 'for local_cfg in ')"
    [ -n "$build" ] && [ -n "$carry" ] && [ "$build" -lt "$carry" ]
}

@test "deploy-guard identity: the checkout's copy wins" {
    mkdir -p "$TEST_TMPDIR/checkout/config"
    printf 'user.email=a@b.c\n' > "$TEST_TMPDIR/checkout/config/agent-git-identity"
    printf 'user.email=old@b.c\n' > "$TEST_TMPDIR/installed-identity"
    _resolve_identity
    assert_success
    [ "$output" = "$TEST_TMPDIR/checkout/config/agent-git-identity" ]
}

@test "deploy-guard identity: keeps the installed one when the checkout has none" {
    mkdir -p "$TEST_TMPDIR/checkout/config"
    printf 'user.email=old@b.c\n' > "$TEST_TMPDIR/installed-identity"
    _resolve_identity
    assert_success
    assert_output --partial "keeping the installed identity"
    assert_output --partial "$TEST_TMPDIR/installed-identity"
}

@test "deploy-guard identity: none anywhere stops with the fix, never the example" {
    mkdir -p "$TEST_TMPDIR/checkout/config"
    printf 'user.email=agent@example.local\n' > "$TEST_TMPDIR/checkout/config/agent-git-identity.example"
    _resolve_identity
    assert_failure
    assert_output --partial "cp $TEST_TMPDIR/checkout/config/agent-git-identity.example"
    assert_output --partial "agent git identity missing; nothing was changed"
    [ ! -e "$TEST_TMPDIR/checkout/config/agent-git-identity" ]
}

@test "deploy-guard identity: a symlinked checkout copy is refused" {
    mkdir -p "$TEST_TMPDIR/checkout/config"
    printf 'user.email=old@b.c\n' > "$TEST_TMPDIR/installed-identity"
    ln -s "$TEST_TMPDIR/installed-identity" "$TEST_TMPDIR/checkout/config/agent-git-identity"
    _resolve_identity
    assert_failure
    assert_output --partial "not a regular file"
}

@test "deploy-guard: host checks run before the build, the build before the installers" {
    local identity created check build install
    identity="$(_line 'identity_src=$(resolve_identity_src)')"
    created="$(_line 'trap cleanup EXIT INT TERM')"
    check="$(_line 'install-git-guard" check-host')"
    build="$(_line 'deploy-guard-candidate.sh" build')"
    install="$(_line 'scripts/install-shell-guard"')"
    [ -n "$identity" ] && [ -n "$created" ] && [ -n "$check" ] && [ -n "$build" ] && [ -n "$install" ]
    [ "$identity" -lt "$created" ]
    [ "$check" -lt "$build" ]
    [ "$build" -lt "$install" ]
    grep -qF 'host is not ready for the guard install (see above); nothing was changed' "$DEPLOY"
}

# Run the orchestrator's cleanup against fixture release directories.
# $1 = published, $2 = verified, $3 = remove_tree body.
_cleanup_release() {
    mkdir -p "$TEST_TMPDIR/current" "$TEST_TMPDIR/old"
    printf 'new\n' > "$TEST_TMPDIR/current/rev"
    printf 'old\n' > "$TEST_TMPDIR/old/rev"
    run bash -c '
        set -euo pipefail
        CURRENT="$1/current"; OLD="$1/old"; CAND_PARENT="$1/candidate"
        source <(sed -n "/^cleanup_failed=0/,/^}/p;/^cleanup() {/,/^}/p" "$2")
        immutable() { return 0; }
        eval "remove_tree() { $5; }"
        published=$3; verified=$4
        trap cleanup EXIT
        exit 7
    ' _ "$TEST_TMPDIR" "$DEPLOY" "$1" "$2" "$3"
    [ "$status" -eq 7 ]
}

@test "deploy-guard: a failed install puts the old release back" {
    _cleanup_release 1 0 'rm -rf -- "$1"'
    [ "$(cat "$TEST_TMPDIR/current/rev")" = old ]
    [ ! -e "$TEST_TMPDIR/old" ]
}

@test "deploy-guard: a failure after both installers verified keeps the new release" {
    _cleanup_release 1 1 'rm -rf -- "$1"'
    [ "$(cat "$TEST_TMPDIR/current/rev")" = new ]
    [ ! -e "$TEST_TMPDIR/old" ]
}

@test "deploy-guard: the old release survives when the failed one cannot be removed" {
    _cleanup_release 1 0 'return 1'
    assert_output --partial "cleanup failed: remove the failed release"
    [ "$(cat "$TEST_TMPDIR/old/rev")" = old ]
}

@test "deploy-guard: the shell installer runs inside the git swap" {
    grep -qF 'git_inst+=(GUARD_NEXT_INSTALLER="$CURRENT/scripts/install-shell-guard")' "$DEPLOY"
    local install verified drop
    install="$(_line '"${git_inst[@]}" /bin/bash')"
    verified="$(_line 'verified=1')"
    drop="$(grep -n -F 'remove_tree "$OLD"' "$DEPLOY" | sed -n '$p' | cut -d: -f1)"
    [ "$install" -lt "$verified" ]
    [ "$verified" -lt "$drop" ]
}

# Run the orchestrator's ssh-socket resolver against a fixture /proc tree.
# $1 = SUDO_USER, $2 = SSH_AUTH_SOCK, $3 = HOME, $4 = ancestor socket (empty = none).
_resolve_ssh_sock() {
    run bash -c '
        set -euo pipefail
        DEPLOY="$1"; sudo_user="$2"; sock="$3"; home="$4"; ancestor="$5"
        TEST_TMPDIR="$6"
        proc_root="$TEST_TMPDIR/proc"
        mkdir -p "$proc_root/$$"
        printf "PPid:\t424242\n" > "$proc_root/$$/status"
        if [ -n "$ancestor" ]; then
            mkdir -p "$proc_root/424242"
            printf "SSH_AUTH_SOCK=%s\0HOME=%s\0" "$ancestor" "$home" \
                > "$proc_root/424242/environ"
        fi
        source <(sed -n "/^die()/p;/^resolve_ssh_sock()/,/^}/p" "$DEPLOY")
        export SUDO_USER="$sudo_user" SSH_AUTH_SOCK="$sock" HOME="$home"
        export GUARD_PROC_ROOT="$proc_root"
        resolve_ssh_sock
    ' _ "$DEPLOY" "$1" "$2" "$3" "$4" "$TEST_TMPDIR"
}

@test "deploy-guard ssh: restores the operator socket sudo stripped" {
    _resolve_ssh_sock agent "" /root /run/user/1000/workspace-guard/agent.sock
    assert_success
    assert_output --partial "/run/user/1000/workspace-guard/agent.sock"
    assert_output --partial "restored SSH_AUTH_SOCK from ancestor pid=424242"
}

@test "deploy-guard ssh: passes the socket into the owner git env" {
    grep -qF 'owner_git_env+=(SSH_AUTH_SOCK="$ssh_sock")' "$DEPLOY"
    grep -qF 'runuser -u "$owner" -- env "${owner_git_env[@]}" git -C "$SOURCE_ROOT"' "$DEPLOY"
}

@test "deploy-guard ssh: allows agent keys past IdentitiesOnly for the fetch" {
    grep -qF "owner_git_env+=(GIT_SSH_COMMAND='ssh -o IdentitiesOnly=no')" "$DEPLOY"
}

@test "deploy-guard ssh: an inherited socket is kept without a proc walk" {
    _resolve_ssh_sock "" /run/user/1000/keyring/ssh "$TEST_TMPDIR/agent-home" ""
    assert_success
    [ "$output" = /run/user/1000/keyring/ssh ]
}

@test "deploy-guard ssh: warns instead of inventing a socket" {
    _resolve_ssh_sock agent "" /root ""
    assert_success
    [ "$output" = "deploy-guard: WARNING: SUDO_USER=agent but no ancestor SSH_AUTH_SOCK; the root remote call will resolve the provisioned agent socket" ]
}

# The provisioned resolver is exercised against a real bound unix socket, not a
# path string: -S is the whole decision, so a regular file must not satisfy it.
_provisioned_sock() {
    run bash -c '
        set -euo pipefail
        DEPLOY="$1"; agent_root="$2"; owner="$3"; make_socket="$4"
        sock="$agent_root/$owner/agent.sock"
        mkdir -p "$agent_root/$owner"
        agent_pid=""
        if [ "$make_socket" = live ]; then
            /usr/bin/ssh-agent -D -a "$sock" > "$agent_root/agent.out" 2>&1 &
            agent_pid=$!
            waited=0
            while [ ! -S "$sock" ]; do
                [ "$waited" -lt 100 ] || { echo "socket never appeared" >&2; exit 1; }
                sleep 0.1
                waited=$((waited + 1))
            done
        elif [ "$make_socket" = regular ]; then
            : > "$sock"
        fi
        source <(sed -n "/^die()/p;/^resolve_provisioned_sock()/,/^}/p" "$DEPLOY")
        export GUARD_AGENT_ROOT="$agent_root"
        rc=0
        resolve_provisioned_sock "$owner" || rc=$?
        if [ -n "$agent_pid" ]; then
            stop_rc=0
            kill "$agent_pid" 2>&1 || stop_rc=$?
            [ "$stop_rc" -eq 0 ] || echo "agent stop rc=$stop_rc" >&2
        fi
        exit "$rc"
    ' _ "$DEPLOY" "$1" "$2" "$3"
}

@test "deploy-guard ssh: a live provisioned socket is resolved for the root remote call" {
    _provisioned_sock "$TEST_TMPDIR/agents" agent live
    assert_success
    assert_output --partial "$TEST_TMPDIR/agents/agent/agent.sock"
    assert_output --partial "using provisioned agent socket"
}

@test "deploy-guard ssh: an absent provisioned socket names the service to start" {
    _provisioned_sock "$TEST_TMPDIR/agents" agent absent
    assert_success
    assert_output --partial "no provisioned socket at $TEST_TMPDIR/agents/agent/agent.sock"
    assert_output --partial "start workspace-guard-ssh-agent@agent.service"
    refute_output --partial "using provisioned agent socket"
}

@test "deploy-guard ssh: a regular file at the socket path is not accepted" {
    _provisioned_sock "$TEST_TMPDIR/agents" agent regular
    assert_success
    assert_output --partial "no provisioned socket at"
    refute_output --partial "using provisioned agent socket"
}

@test "deploy-guard ssh: the provisioned socket goes to the root remote env only" {
    grep -qF 'remote_sock=$(resolve_provisioned_sock "$owner")' "$DEPLOY"
    grep -qF 'root_remote_env+=(SSH_AUTH_SOCK="$remote_sock"' "$DEPLOY"
    grep -qF 'owner_git_env+=(SSH_AUTH_SOCK="$ssh_sock")' "$DEPLOY"
}

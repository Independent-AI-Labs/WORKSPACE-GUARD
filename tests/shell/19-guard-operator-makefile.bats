#!/usr/bin/env bash
# 19-guard-operator-makefile.bats: guard-% operator target wiring regressions.

load lib/harness

setup()    { guard_setup; }
teardown() { guard_teardown; }

@test "guard Makefile uses guard-% pattern with script mode arg" {
    local mk="$GUARD_ROOT/Makefile"
    grep -q '^guard-%:' "$mk"
    grep -q 'SCRIPT_BASH)" scripts/guard-operator.sh' "$mk"
    ! grep -q "guard-operator.sh \$@" "$mk"
}

@test "all recipes use the guarded bash" {
    local mk="$GUARD_ROOT/Makefile"
    grep -q '^SCRIPT_BASH := bash$' "$mk"
    ! grep -qE '^(SHELL|SCRIPT_BASH) := /bin/bash\.real$' "$mk"
}

@test "guard Makefile does not declare empty phony guard-refresh" {
    local mk="$GUARD_ROOT/Makefile"
    grep -q '^\.PHONY: guard-%' "$mk"
    ! grep -qE '^\.PHONY:.*guard-refresh' "$mk"
}

@test "guard-refresh invokes operator refresh mode" {
    run make -n guard-refresh
    assert_success
    assert_output --partial "guard-operator.sh 'refresh'"
}

@test "guard build removes stale binaries before invoking the local git installer" {
    local recipe
    recipe="$(make -n build-guard 2>&1)"
    [[ "$recipe" == *'rm -f '*'/target/release/workspace-guard'* ]]
    [[ "$recipe" == *'scripts/install-git-guard build-only'* ]]
    [[ "${recipe%%install-git-guard build-only*}" == *'rm -f '* ]]
}

@test "deploy-guard runs the release orchestrator via guard-root-exec" {
    local recipe
    recipe="$(make -n deploy-guard 2>&1)"
    [[ "$recipe" == *'scripts/guard-root-exec scripts/deploy-guard'* ]]
    [[ "$recipe" != *'--rev'* ]]
    [[ "$recipe" != *'--install-lock'* ]]
    recipe="$(make -n deploy-guard REV=abc123 INSTALL_LOCK=true 2>&1)"
    [[ "$recipe" == *'--rev "abc123"'* ]]
    [[ "$recipe" == *'--install-lock'* ]]
}

@test "deploy-guard refuses to run as non-root" {
    [ "$(id -u)" != 0 ] || skip "needs a non-root user"
    run make deploy-guard
    assert_failure
    assert_output --partial "deploy-guard needs root"
}

@test "working-tree install targets are removed and point at deploy-guard" {
    local t
    for t in install-guard install-guard-stack install-guard-host-exec \
             reconcile-guard-host-exec install-shell-guard install-lock install-yaml-edit; do
        run make "$t"
        assert_failure
        assert_output --partial "make $t is removed"
        assert_output --partial "sudo make deploy-guard"
    done
}

@test "no Makefile recipe installs from the working tree" {
    local mk="$GUARD_ROOT/Makefile"
    ! grep -q 'guard-root-exec scripts/install-shell-guard' "$mk"
    ! grep -q 'guard-root-exec scripts/install-git-guard install-host-exec' "$mk"
    ! grep -q 'guard-root-exec scripts/install-lock-runtime' "$mk"
    ! grep -q 'target/release/workspace-yaml-edit" "$(YAML_EDIT)"' "$mk"
}

@test "guard-operator does not trigger the alternate rc shell rule" {
    ! grep -qE '(^|[[:space:]])rc(=|[[:space:]])' "$GUARD_ROOT/scripts/guard-operator.sh"
}

@test "guard-operator wires shell guard into up/refresh/down/check" {
    local op="$GUARD_ROOT/scripts/guard-operator.sh"
    grep -q '_shell_guard_up_needed' "$op"
    grep -q 'make -C "$REPO_ROOT" deploy-guard' "$op"
    grep -q 'uninstall-shell-guard' "$op"
    grep -q 'shell-guard-check' "$op"
    ! grep -qE 'make -C "\$REPO_ROOT" (install-shell-guard|install-guard-host-exec|install-guard-stack|reconcile-guard-host-exec)' "$op"
}

@test "guard-operator shell guard step activates now that scripts exist" {
    run bash -n "$GUARD_ROOT/scripts/guard-operator.sh"
    assert_success
    [ -x "$GUARD_ROOT/scripts/install-shell-guard" ]
    [ -x "$GUARD_ROOT/scripts/uninstall-shell-guard" ]
    [ -x "$GUARD_ROOT/scripts/shell-guard-check" ]
    run bash -c '
        REPO_ROOT="'"$GUARD_ROOT"'"
        source <(sed -n "/^_shell_guard_available/,/^}/p" "'"$GUARD_ROOT"'/scripts/guard-operator.sh")
        _shell_guard_available
    '
    assert_success
}

@test "guard-up deploys the guard stack when git guard needs install" {
    run bash -c '
        REPO_ROOT="'"$GUARD_ROOT"'"
        MARKER=/nonexistent-guard-up-marker
        require_root() { :; }
        _user_mgmt_enabled() { return 1; }
        _guard_needs_install() { return 0; }
        _shell_guard_up_needed() { return 1; }
        _exec_policy_stage() { echo "EXEC_POLICY_STAGE_CALLED"; }
        make() { echo "MAKE $*"; }
        source <(sed -n "/^_deploy_guard()/,/^}/p;/^guard_up()/,/^}/p" "'"$GUARD_ROOT"'/scripts/guard-operator.sh")
        guard_up
    '
    assert_success
    assert_output --partial "MAKE -C $GUARD_ROOT deploy-guard"
    assert_output --partial "EXEC_POLICY_STAGE_CALLED"
}

@test "guard-up deploys when only the shell guard needs install" {
    run bash -c '
        REPO_ROOT="'"$GUARD_ROOT"'"
        MARKER=/nonexistent-guard-up-marker
        require_root() { :; }
        _user_mgmt_enabled() { return 1; }
        _guard_needs_install() { return 1; }
        _shell_guard_up_needed() { return 0; }
        _exec_policy_stage() { :; }
        make() { echo "MAKE $*"; }
        source <(sed -n "/^_deploy_guard()/,/^}/p;/^guard_up()/,/^}/p" "'"$GUARD_ROOT"'/scripts/guard-operator.sh")
        guard_up
    '
    assert_success
    assert_output --partial "MAKE -C $GUARD_ROOT deploy-guard"
}

@test "guard-up runs full host provision and skips a healthy redeploy" {
    run bash -c '
        REPO_ROOT="'"$GUARD_ROOT"'"
        MARKER=/nonexistent-guard-up-marker
        require_root() { :; }
        _user_mgmt_enabled() { return 0; }
        _guard_needs_install() { return 1; }
        _shell_guard_up_needed() { return 1; }
        _exec_policy_stage() { echo "EXEC_POLICY_STAGE_CALLED"; }
        make() { echo "MAKE $*"; }
        source <(sed -n "/^_deploy_guard()/,/^}/p;/^guard_up()/,/^}/p" "'"$GUARD_ROOT"'/scripts/guard-operator.sh")
        guard_up
    '
    assert_success
    assert_output --partial "MAKE -C $GUARD_ROOT provision-host"
    refute_output --partial "deploy-guard"
    assert_output --partial "already healthy"
    assert_output --partial "EXEC_POLICY_STAGE_CALLED"
}

@test "guard-refresh redeploys through deploy-guard" {
    run bash -c '
        REPO_ROOT="'"$GUARD_ROOT"'"
        require_root() { :; }
        _exec_policy_stage() { echo "EXEC_POLICY_STAGE_CALLED"; }
        make() { echo "MAKE $*"; }
        source <(sed -n "/^_deploy_guard()/,/^}/p;/^guard_refresh()/,/^}/p" "'"$GUARD_ROOT"'/scripts/guard-operator.sh")
        guard_refresh
    '
    assert_success
    assert_output --partial "MAKE -C $GUARD_ROOT deploy-guard"
    assert_output --partial "EXEC_POLICY_STAGE_CALLED"
}

@test "guard Makefile declares shell guard install/uninstall/check targets" {
    local mk="$GUARD_ROOT/Makefile"
    grep -q '^deploy-guard:' "$mk"
    grep -q '^install-shell-guard: ## REMOVED' "$mk"
    grep -q '^uninstall-shell-guard:' "$mk"
    grep -q '^shell-guard-check:' "$mk"
    grep -q 'guard-root-exec scripts/deploy-guard' "$mk"
    grep -q 'guard-root-exec scripts/uninstall-shell-guard' "$mk"
    grep -q 'SCRIPT_BASH) scripts/shell-guard-check' "$mk"
    grep -q '^build-shell-guard:' "$mk"
}

@test "non-root guard checks use the read-only host-exec checker" {
    local mk="$GUARD_ROOT/Makefile"
    local op="$GUARD_ROOT/scripts/guard-operator.sh"
    local checker="$GUARD_ROOT/scripts/check-guard-host-exec-readonly"
    grep -q '^guard-check:' "$mk"
    grep -q 'scripts/check-guard-host-exec-readonly' "$mk"
    grep -q 'scripts/check-guard-host-exec-readonly' "$op"
    [ -x "$checker" ]
    ! grep -qE '(^|[[:space:]])(chattr|setcap|mv|rm)([[:space:]]|$)' "$checker"
    ! grep -qE '2>[[:space:]]*/dev/null|>[[:space:]]*/dev/null' "$checker"
}

@test "guard Makefile shell-guard-check uses guarded bash" {
    run make -n shell-guard-check
    assert_success
    assert_output --partial "bash scripts/shell-guard-check"
    refute_output --partial "/bin/bash.real"
}

@test "guard Makefile does not select an interpreter by uid" {
    local mk="$GUARD_ROOT/Makefile"
    ! grep -q '^ifeq ($(shell id -u),0)' "$mk"
}

@test "guard-operator shell check uses guarded bash and passes repo root" {
    local op="$GUARD_ROOT/scripts/guard-operator.sh"
    grep -q 'bash "$REPO_ROOT/scripts/shell-guard-check" "$REPO_ROOT"' "$op"
    ! grep -q '/bin/bash.real' "$op"
}

@test "guard test-shell target uses the isolated test harness" {
    local mk="$GUARD_ROOT/Makefile"
    grep -q 'scripts/podman/run-shell-tests.sh' "$mk"
    ! grep -q '#!/bin/bash.real' "$mk"
}

@test "guard-root-exec mirrors the repo so a staged script resolves its root" {
    [ "$(id -u)" = 0 ] || skip "guard-root-exec needs root"
    local fix="$BATS_TEST_TMPDIR/repo"
    mkdir -p "$fix/scripts/lib" "$fix/res"
    printf 'RES_MARKER=x\n' >"$fix/res/marker.yaml"
    printf 'LIB_OK=1\n' >"$fix/scripts/lib/probe-lib.sh"
    cat >"$fix/scripts/probe.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
_SELF="${BASH_SOURCE[0]}"
case "$_SELF" in /proc/self/fd/*) _SELF="${SHG_SCRIPT_PATH:-$_SELF}" ;; esac
SCRIPT_DIR="$(cd "$(dirname "$_SELF")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
source "$SCRIPT_DIR/lib/probe-lib.sh"
[ "$LIB_OK" = 1 ]
echo "ROOT=$REPO_ROOT"
echo "RES=$(cat "$REPO_ROOT/res/marker.yaml")"
EOF
    chmod +x "$fix/scripts/probe.sh"
    run bash "$GUARD_ROOT/scripts/guard-root-exec" "$fix/scripts/probe.sh"
    assert_success
    assert_output --partial "ROOT=/var/lib/workspace-guard"
    assert_output --partial "RES=RES_MARKER=x"
}

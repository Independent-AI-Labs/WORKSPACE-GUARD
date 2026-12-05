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
    # build-only compiles; it must not install anything from the checkout.
    [[ "$recipe" != *'install-host-exec'* ]]
    [[ "$recipe" != *'guard-release-exec'* ]]
}

@test "deploy-guard runs the orchestrator through the pinned deploy stage" {
    local recipe
    recipe="$(make -n deploy-guard 2>&1)"
    [[ "$recipe" == *'scripts/guard-deploy-stage scripts/deploy-guard'* ]]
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
    ! grep -q 'guard-root-exec' "$mk"
    ! grep -q 'guard-release-exec install-shell-guard' "$mk"
    ! grep -q 'guard-release-exec install-git-guard install-host-exec' "$mk"
    ! grep -q 'guard-release-exec install-lock-runtime' "$mk"
    ! grep -q 'target/release/workspace-yaml-edit" "$(YAML_EDIT)"' "$mk"
}

@test "install and uninstall Makefile targets execute from the published release" {
    local mk="$GUARD_ROOT/Makefile"
    grep -q 'guard-release-exec install-git-guard uninstall' "$mk"
    grep -q 'guard-release-exec uninstall-shell-guard' "$mk"
    grep -q 'guard-release-exec uninstall-lock-runtime' "$mk"
    # Building is not installing: build-only runs from the checkout, the same
    # way build-shell-guard does, so the guest gate can build the tree under
    # test without a published release of that same tree.
    ! grep -q 'guard-release-exec install-git-guard build-only' "$mk"
    grep -q 'scripts/install-git-guard build-only' "$mk"
}

@test "no script stages a checkout copy for root execution (HG-16)" {
    local s
    [ ! -e "$GUARD_ROOT/scripts/guard-root-exec" ]
    # The deploy stage is the sole exception and must pin provenance first.
    grep -q 'reviewed_sha' "$GUARD_ROOT/scripts/guard-deploy-stage"
    grep -q 'origin/$BRANCH' "$GUARD_ROOT/scripts/guard-deploy-stage"
    grep -q 'only scripts/deploy-guard may be staged' "$GUARD_ROOT/scripts/guard-deploy-stage"
    # No other script may install a checkout file into a root-owned stage dir.
    while IFS= read -r s; do
        case "$s" in
            */guard-deploy-stage) continue ;;
        esac
        ! grep -qE 'install -m 0?700 -o root -g root "\$(SCRIPT_ABS|SCRIPT|_probe|GUARD_E2E)' "$s"
    done < <(find "$GUARD_ROOT/scripts" -type f)
}

@test "root-mode installers gate on release provenance, not ownership" {
    local s
    for s in install-shell-guard uninstall-shell-guard; do
        grep -q 'guard_release_provenance' "$GUARD_ROOT/scripts/$s"
        ! grep -q 'is_trusted_tier' "$GUARD_ROOT/scripts/$s"
    done
    grep -q 'GUARD_RELEASE_ROOT="/var/lib/workspace-guard/deploy/current"' \
        "$GUARD_ROOT/scripts/lib/guard-release-provenance.sh"
    grep -q 'lsattr' "$GUARD_ROOT/scripts/lib/guard-release-provenance.sh"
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
    grep -q 'guard-deploy-stage scripts/deploy-guard' "$mk"
    grep -q 'guard-release-exec uninstall-shell-guard' "$mk"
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

@test "guard-release-exec refuses a bare name that is not in the release" {
    [ "$(id -u)" = 0 ] || skip "guard-release-exec needs root"
    run bash "$GUARD_ROOT/scripts/guard-release-exec" ../../etc/passwd
    assert_failure
    assert_output --partial "bare basename"
}

@test "guard-deploy-stage refuses any script other than the orchestrator" {
    [ "$(id -u)" = 0 ] || skip "guard-deploy-stage needs root"
    local fix="$BATS_TEST_TMPDIR/repo/scripts"
    mkdir -p "$fix"
    printf '#!/usr/bin/env bash\nexit 0\n' >"$fix/install-shell-guard"
    chmod +x "$fix/install-shell-guard"
    run bash "$GUARD_ROOT/scripts/guard-deploy-stage" "$fix/install-shell-guard"
    assert_failure
    assert_output --partial "only scripts/deploy-guard may be staged"
}

@test "hook entries use the canonical uv form the generator rewrites" {
    # The git guard strips PATH, so a hook runs with /bin:/usr/bin and a bare
    # `uv` never resolves. generate-hooks rewrites only the short form
    # `uv run python -m ci.` to the absolute deployed CI uv. A pre-expanded
    # long form silently skips that rewrite and ships an unresolvable hook.
    local cfg="$GUARD_ROOT/.pre-commit-config.yaml"
    ! grep -q 'entry: "uv run --project' "$cfg"
    grep -q 'entry: "uv run python -m ci.check_markdown_docs"' "$cfg"
}

@test "every uv hook entry carries the exact prefix the generator rewrites" {
    # generate-hooks matches the literal prefix `uv run python -m ci.` and
    # nothing else. Any other spelling ships a bare `uv` that cannot resolve
    # under the guard's stripped PATH. Checked entry by entry, not just once.
    local cfg="$GUARD_ROOT/.pre-commit-config.yaml" line
    while IFS= read -r line; do
        [[ "$line" == *'entry: "uv run python -m ci.'* ]] || {
            echo "non-rewritable uv entry: $line" >&2
            return 1
        }
    done < <(grep 'entry: "uv run' "$cfg")
}

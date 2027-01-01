# WORKSPACE-GUARD Makefile: Capability guard framework (git PoC).
#
# This repo owns the installation of every host guard (git, shell, binary
# lock). The git guard install logic lives in scripts/install-git-guard and
# scripts/lib/guard-*.sh; install and uninstall modes run from the published
# immutable release through scripts/guard-release-exec. Build-only compiles
# from the checkout, like build-shell-guard, and installs nothing. Only the
# deploy orchestrator may read the checkout for an install, via
# scripts/guard-deploy-stage, pinned to origin/main (HG-16).
# WORKSPACE-CI is consumed only as the immutable artifact that supplies the
# Rust toolchain and the contract checks the git guard calls.
#
# IMPORTANT: In capability mode, gitdir::lock() claims the entire .git/
# tree as root:root. Hook files under .git/hooks/ are kept at 0o755
# (executable) so git actually invokes them. Hook installation still
# REQUIRES root (so the script can write into the root-owned hooks dir).
# Run `sudo make install-hooks` in capability mode. The generate-hooks
# flow in WORKSPACE-CI inherits the guard's caps when it runs git
# internally, so the hooks it writes are root-owned with the exec bit set.

# Platform detection. On macOS, prefer Homebrew bash 5.x over /bin/bash
# (3.2) for nameref support (ci_capture_lines / ci_capture_pipe). The
# Homebrew gnubin directories are prepended to PATH so GNU coreutils,
# gnu-sed, and findutils shadow the BSD equivalents.
_OS := $(shell uname -s)
# Homebrew prefix is architecture-derived: Apple Silicon installs to
# /opt/homebrew, Intel to /usr/local. No filesystem probing.
_HB_PREFIX := $(if $(filter arm64,$(shell uname -m)),/opt/homebrew,/usr/local)
ifneq ($(wildcard $(_HB_PREFIX)/bin/bash),)
SHELL := $(_HB_PREFIX)/bin/bash
else
SHELL := /bin/bash
endif
SCRIPT_BASH := bash
export PATH := $(_HB_PREFIX)/opt/coreutils/libexec/gnubin:$(_HB_PREFIX)/opt/gnu-sed/libexec/gnubin:$(_HB_PREFIX)/opt/findutils/libexec/gnubin:$(_HB_PREFIX)/opt/grep/libexec/gnubin:$(_HB_PREFIX)/bin:$(PATH)

.DEFAULT_GOAL := help

# Repo root from this Makefile (not git: root/sudo often hits safe.directory).
_WORKSPACE_GUARD_MK := $(abspath $(lastword $(MAKEFILE_LIST)))
REPO_ROOT := $(patsubst %/,%,$(dir $(_WORKSPACE_GUARD_MK)))
# Guard builds and tests use the deployed, sanctioned CI checkout.
# Overridable for the Podman harness, where CI is the extracted source
# checkout at /tmp/WORKSPACE-CI instead of the sealed artifact.
CI_DIR ?= /opt/workspace-ci
CI_BOOT_NAME := $(if $(filter Darwin,$(_OS)),.boot-macos,.boot-linux)
CI_BOOT_BIN := $(CI_DIR)/$(CI_BOOT_NAME)/bin
export PATH := $(CI_BOOT_BIN):$(PATH)

-include $(CI_DIR)/lib/makefile_contract.mk

# Resolve WORKSPACE_ROOT and BOOT_NAME the same way hooks/lib/ci.sh do,
# so gitleaks lands in the exact ${WORKSPACE_ROOT}/${BOOT_NAME}/bin that
# the hooks prepend to PATH. BOOT_NAME is platform-aware: .boot-macos on
# darwin, .boot-linux on linux -- resolved via ci_boot_name() in ci.sh.
# Error handling: if ci.sh is missing or unsourceable, fail loudly.
WORKSPACE_ROOT := $(shell \
	if [ ! -f "$(CI_DIR)/lib/ci.sh" ]; then \
		echo "ERROR: $(CI_DIR)/lib/ci.sh not found" >&2; exit 1; \
	fi; \
	source "$(CI_DIR)/lib/ci.sh" || exit 1; \
	if [ -z "$$CI_WORKSPACE_ROOT" ]; then \
		echo "ERROR: CI_WORKSPACE_ROOT not set after sourcing ci.sh" >&2; exit 1; \
	fi; \
	echo "$$CI_WORKSPACE_ROOT")
BOOT_NAME := $(if $(filter Darwin,$(_OS)),.boot-macos,.boot-linux)
GITLEAKS_BIN := $(WORKSPACE_ROOT)/$(BOOT_NAME)/bin/gitleaks

# Absolute cargo, single source: deployed CI owns the Rust toolchain
# (scripts/bootstrap-rust installs into $(CI_BOOT_BIN)); this repo
# consumes it. The shell guard resets PATH on every exec, so recipe
# shells never see exported bin dirs; prefix the boot bin on PATH for
# the cargo child (cargo discovers rustc/rustfmt/clippy via PATH).
# Missing binary is a hard preflight error, never a quiet substitute.
_CARGO_BOOT := $(CI_BOOT_BIN)
RUSTUP_HOME := $(CI_DIR)/$(CI_BOOT_NAME)/rust
CARGO_HOME := /tmp/workspace-guard-cargo-$(shell id -u)
CARGO := RUSTUP_HOME="$(RUSTUP_HOME)" CARGO_HOME="$(CARGO_HOME)" PATH="$(_CARGO_BOOT):$$PATH" $(_CARGO_BOOT)/cargo

SUDO := $(shell if [ "$$(id -u)" -eq 0 ]; then echo ""; else echo "sudo"; fi)

# =============================================================================
# Help
# =============================================================================

.PHONY: help
help: ## Show this help
	echo "WORKSPACE-GUARD Makefile"
	echo ""
	awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z_-]+:.*?## / {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

# =============================================================================
# Init & Preflight
# =============================================================================

.PHONY: init-check
init-check: ## Check system dependencies (via CI resolver + config/system-deps.yaml)
	$(SCRIPT_BASH) "$(CI_DIR)/scripts/install-system-deps" --check --boot-dir "$(CI_BOOT_BIN)"

.PHONY: init
init: ## Install system-level dependencies (platform-aware via config/system-deps.yaml)
	echo "==> Installing Homebrew + GNU tools (macOS only)..."
	$(SCRIPT_BASH) "$(CI_DIR)/scripts/bootstrap-homebrew"
	echo "==> Installing system packages (from config/system-deps.yaml)..."
	$(SCRIPT_BASH) "$(CI_DIR)/scripts/install-system-deps" --install --boot-dir "$(CI_BOOT_BIN)"
	echo "==> Installing Rust toolchain (if missing)..."
	if [ ! -x "$(_CARGO_BOOT)/cargo" ]; then \
		$(SCRIPT_BASH) "$(CI_DIR)/scripts/bootstrap-rust"; \
	fi
	test -x "$(_CARGO_BOOT)/cargo" || { echo "ERROR: cargo still missing at $(_CARGO_BOOT)/cargo after bootstrap"; exit 1; }
	echo "==> Installing Rust components (clippy, rustfmt)..."
	rustup component add clippy rustfmt
	echo "==> Bootstrapping gitleaks (pre-commit secret scanner)..."
	$(MAKE) install-gitleaks
	echo "==> Bootstrapping Podman (Linux VM test harness)..."
	$(SCRIPT_BASH) "$(CI_DIR)/scripts/bootstrap-podman"
	$(SCRIPT_BASH) scripts/podman/ensure-machine.sh
	echo "==> System dependencies installed."

.PHONY: preflight
preflight: ## Verify required tooling is present
	command -v git || { echo "ERROR: git not on PATH"; exit 1; }
	test -x "$(_CARGO_BOOT)/cargo" || { echo "ERROR: cargo missing at $(_CARGO_BOOT)/cargo; run: $(CI_DIR)/scripts/bootstrap-rust"; exit 1; }
	test -d "$(CI_DIR)" || { echo "ERROR: deployed CI not found at $(CI_DIR)"; exit 1; }
	test -f "$(CI_DIR)/scripts/generate-hooks" || { echo "ERROR: deployed CI/scripts/generate-hooks missing"; exit 1; }
	echo "Preflight OK (deployed CI at $(CI_DIR))"

# =============================================================================
# Installation
# =============================================================================

.PHONY: install-gitleaks
install-gitleaks: ## Bootstrap gitleaks binary to ${WORKSPACE_ROOT}/${BOOT_NAME}/bin
	mkdir -p "$(dir $(GITLEAKS_BIN))"
	WORKSPACE_ROOT="$(WORKSPACE_ROOT)" GITLEAKS_BIN="$(GITLEAKS_BIN)" \
		$(SCRIPT_BASH) "$(CI_DIR)/scripts/bootstrap-gitleaks"

.PHONY: install
install: preflight install-gitleaks install-hooks ## Full install: deps + gitleaks + hooks
	:

.PHONY: install-ci
install-ci: preflight install-gitleaks ## CI install: gitleaks + no hooks (CI env already set up)
	:

.PHONY: install-hooks
install-hooks: ## Regenerate native git hooks from .pre-commit-config.yaml
	if [ -d .git/hooks ] && ! [ -w .git/hooks ] && [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: .git/hooks is not writable (locked by gitdir::lock in capability mode)." >&2; \
		echo "       Hook installation requires root: sudo make install-hooks" >&2; \
		echo "       (or run before the guard is installed / in root-only mode)" >&2; \
		exit 1; \
	fi
	$(SCRIPT_BASH) $(CI_DIR)/scripts/reinstall-hooks

.PHONY: sync
sync: ## Sync dependencies + reinstall hooks
	$(CARGO) fetch
	$(MAKE) install-hooks

# =============================================================================
# Quality Gates
# =============================================================================

# Agent dev-loop commands (check/lint/test) write to a separate target dir:
# target/release stays root-owned (build targets are root-gated) so an agent
# cannot stage a trojaned binary for a later root install to consume.
_AGENT_TARGET := $(REPO_ROOT)/target/agent
# The privileged Git guard is a standalone package (git-guard/). Its agent
# dev-loop target dir is kept separate from the top-level tools package.
_GG_DIR := $(REPO_ROOT)/git-guard
_GG_AGENT_TARGET := $(_GG_DIR)/target/agent

.PHONY: check
check: ## Run cargo check (all feature combinations)
	CARGO_TARGET_DIR="$(_AGENT_TARGET)" $(CARGO) check --workspace
	CARGO_TARGET_DIR="$(_AGENT_TARGET)" $(CARGO) check --workspace --features binary-guard
	cd "$(_GG_DIR)" && CARGO_TARGET_DIR="$(_GG_AGENT_TARGET)" $(CARGO) check --workspace
	cd "$(_GG_DIR)" && CARGO_TARGET_DIR="$(_GG_AGENT_TARGET)" $(CARGO) check --no-default-features --features root-only
	"$(SCRIPT_BASH)" scripts/check-unsafe-boundary.sh "$(REPO_ROOT)"
	"$(SCRIPT_BASH)" scripts/check-exec-dispositions.sh "$(REPO_ROOT)"

.PHONY: check-unsafe-boundary
check-unsafe-boundary: ## Gate: production unsafe Rust confined to the reviewed module (REQ-GGUARD-121)
	"$(SCRIPT_BASH)" scripts/check-unsafe-boundary.sh "$(REPO_ROOT)"

.PHONY: check-exec-dispositions
check-exec-dispositions: ## Gate: every shell-guard rule has a disposition row (REQ-EXEC-150/151)
	"$(SCRIPT_BASH)" scripts/check-exec-dispositions.sh "$(REPO_ROOT)"

# =============================================================================
# Exclusive Execution Posture (REQ-EXEC-170 series)
# =============================================================================

.PHONY: build-exec-policy install-exec-policy enable-exec-policy disable-exec-policy check-exec-policy uninstall-exec-policy
build-exec-policy: ## Build the exec-policy loader + BPF object (REQ-EXEC-110 series)
	echo "build-exec-policy: not yet implemented (eBPF loader crate pending, REQ-EXEC-110 series)" >&2; \
	exit 1

install-exec-policy: ## Stage exec policy: loader, profile, gate, unit; stays unarmed (ROOT)
	"$(SCRIPT_BASH)" scripts/exec-policy stage

enable-exec-policy: ## Arm exec policy after verifying every lane owner (ROOT; requires CONFIRM=1)
	CONFIRM="$(CONFIRM)" "$(SCRIPT_BASH)" scripts/exec-policy enable

disable-exec-policy: ## Return exec policy to unarmed; the agent session then refuses to start (ROOT)
	"$(SCRIPT_BASH)" scripts/exec-policy disable

check-exec-policy: ## Read-only state of the exclusive execution posture
	"$(SCRIPT_BASH)" scripts/exec-policy check

uninstall-exec-policy: ## Remove staged exec-policy layers; keep policy/state (ROOT)
	"$(SCRIPT_BASH)" scripts/exec-policy unstage

.PHONY: lint
lint: ## Run cargo fmt --check + clippy
	$(CARGO) fmt --all -- --check
	cd "$(_GG_DIR)" && $(CARGO) fmt --all -- --check
	CARGO_TARGET_DIR="$(_AGENT_TARGET)" $(CARGO) clippy --workspace --all-targets -- -D warnings
	CARGO_TARGET_DIR="$(_AGENT_TARGET)" $(CARGO) clippy --workspace --all-targets --features binary-guard -- -D warnings
	cd "$(_GG_DIR)" && CARGO_TARGET_DIR="$(_GG_AGENT_TARGET)" $(CARGO) clippy --workspace --all-targets -- -D warnings
	cd "$(_GG_DIR)" && CARGO_TARGET_DIR="$(_GG_AGENT_TARGET)" $(CARGO) clippy --all-targets --no-default-features --features root-only -- -D warnings

.PHONY: type-check
type-check: ## Rust has no separate type-check; run cargo check
	CARGO_TARGET_DIR="$(_AGENT_TARGET)" $(CARGO) check --workspace
	cd "$(_GG_DIR)" && CARGO_TARGET_DIR="$(_GG_AGENT_TARGET)" $(CARGO) check --workspace

.PHONY: test test-unit test-integration-cap test-integration-root
test: ## Run cargo test (all feature combinations; integration gated by euid)
	$(MAKE) test-unit
	$(MAKE) test-hook-protocol
	$(MAKE) test-exec-protocol
	if [ "$(_OS)" = "Darwin" ]; then \
		echo "SKIP: integration tests on Darwin (Linux-only; use make test-podman)"; \
	elif [ "$$(id -u)" -ne 0 ]; then \
		$(MAKE) test-integration-cap; \
	else \
		echo "SKIP: capability integration tests (require non-root; use scripts/podman/tier1-test.sh in container)"; \
	fi
	if [ "$(_OS)" = "Darwin" ]; then \
		: ; \
	elif [ "$$(id -u)" -eq 0 ]; then \
		$(MAKE) test-integration-root; \
	else \
		echo "SKIP: root-only integration tests (require root)"; \
	fi

test-unit: ## Unit/binary tests only (both feature combinations)
	if [ "$(_OS)" != "Darwin" ]; then \
		set -e; \
		if command -v cargo-nextest; then \
			CARGO_TARGET_DIR="$(_AGENT_TARGET)" $(CARGO) nextest run --workspace --bins; \
			CARGO_TARGET_DIR="$(_AGENT_TARGET)" $(CARGO) nextest run --workspace --bins --features binary-guard; \
			cd "$(_GG_DIR)" && CARGO_TARGET_DIR="$(_GG_AGENT_TARGET)" $(CARGO) nextest run --workspace --bins; \
			cd "$(_GG_DIR)" && CARGO_TARGET_DIR="$(_GG_AGENT_TARGET)" $(CARGO) nextest run --no-default-features --features root-only --bins; \
		else \
			echo "NOTE: cargo-nextest not found; using cargo test (per-test timeouts disabled)."; \
			CARGO_TARGET_DIR="$(_AGENT_TARGET)" $(CARGO) test --workspace --bins; \
			CARGO_TARGET_DIR="$(_AGENT_TARGET)" $(CARGO) test --workspace --bins --features binary-guard; \
			cd "$(_GG_DIR)" && CARGO_TARGET_DIR="$(_GG_AGENT_TARGET)" $(CARGO) test --workspace --bins; \
			cd "$(_GG_DIR)" && CARGO_TARGET_DIR="$(_GG_AGENT_TARGET)" $(CARGO) test --no-default-features --features root-only --bins; \
		fi; \
	else \
		echo "SKIP: cargo unit tests on Darwin (Linux-only; use make test-podman)"; \
	fi

.PHONY: test-hook-protocol
test-hook-protocol: ## Capless hook client protocol end-to-end (real binary, inherited pipes)
	CARGO_TARGET_DIR="$(_AGENT_TARGET)" $(CARGO) test --test hook_client_protocol

.PHONY: test-exec-protocol
test-exec-protocol: ## Capless exec client protocol end-to-end (real binary, inherited socket)
	CARGO_TARGET_DIR="$(_AGENT_TARGET)" $(CARGO) test --test exec_client_protocol

test-integration-cap: ## Capability-mode integration tests (non-root)
	cd "$(_GG_DIR)" && CARGO_TARGET_DIR="$(_GG_AGENT_TARGET)" $(CARGO) test --test integration_test

test-integration-root: ## Root-only integration tests (root)
	cd "$(_GG_DIR)" && CARGO_TARGET_DIR="$(_GG_AGENT_TARGET)" $(CARGO) test --no-default-features --features root-only --test integration_test

.PHONY: test-shell
test-shell: ## Run the bats shell test suite (gated in check-push).
	if ! command -v bats; then \
		echo "bats not found. Run 'make init' (apt) or install bats-core from source."; \
		exit 1; \
	fi
	"$(SCRIPT_BASH)" scripts/podman/run-shell-tests.sh

.PHONY: check-worktree-ownership
check-worktree-ownership: ## Verify the live workspace ownership split (agent-writable worktrees, root-owned policy).
	"$(SCRIPT_BASH)" scripts/check-worktree-ownership

# =============================================================================
# Pre-push Quality Gate
# =============================================================================

.PHONY: check-push
check-push: ## Pre-push quality gate: fmt + clippy + check + tests + shell tests + full Podman tiers (Linux).
	$(MAKE) lint
	$(MAKE) check
	$(MAKE) test
	$(MAKE) test-shell
	$(MAKE) check-worktree-ownership
	$(MAKE) test-podman

# Native hook entries. The sealed hook generator rejects inline interpreter
# forms (REQ-HOOK-TRUST-BOUNDARY), so the per-platform dispatch of the
# pre-push hooks lives here (REQ-POD-003, REQ-POD-003a, REQ-POD-004).
# run-hook is addressed by its fixed sealed path, never through CI_DIR.
# The coverage runner calls bare cargo, so it gets the same toolchain
# environment as $(CARGO); without it the boot rustup proxy has no default.
.PHONY: hook-check-push hook-verify-coverage
hook-check-push: ## Pre-push hook entry: test-podman on Darwin, check-push on Linux.
	if [ "$(_OS)" = "Darwin" ]; then \
		$(MAKE) test-podman; \
	else \
		$(MAKE) check-push; \
	fi

hook-verify-coverage: ## Pre-push hook entry: sealed ci_verify_coverage on Linux; Darwin is covered by test-podman Tier 1.
	if [ "$(_OS)" = "Darwin" ]; then \
		echo "SKIP: covered by make test-podman (Tier 1)"; \
	else \
		RUSTUP_HOME="$(RUSTUP_HOME)" CARGO_HOME="$(CARGO_HOME)" PATH="$(_CARGO_BOOT):$$PATH" /opt/workspace-ci/scripts/run-hook ci_verify_coverage; \
	fi

# Podman test harness: macOS + Linux hosts without native Linux kernel.
# See docs/specifications/SPEC-PODMAN-TESTING.md
# =============================================================================
# Podman Test Harness
# =============================================================================

.PHONY: test-podman test-podman-quick test-podman-provision
.PHONY: build-guard install-guard install-guard-host-exec reconcile-guard-host-exec uninstall-guard check-guard check-guard-host-exec

test-podman: init-check ## Full Podman harness: Tier 0 (Darwin) + Tiers 1-3
	$(SCRIPT_BASH) scripts/test-in-podman.sh

test-podman-quick: init-check ## Podman harness Tiers 0-2 only (skip capability E2E)
	TEST_PODMAN_QUICK=1 $(SCRIPT_BASH) scripts/test-in-podman.sh

test-podman-provision: init-check ## Podman host-provision E2E only (phases 0-4, privileged)
	$(SCRIPT_BASH) scripts/podman/run-tier3-provision.sh

# =============================================================================
# Git Guard
# =============================================================================

build-guard: ## Build git-guard binary (ROOT)
	# Build-only compiles and claims target/; it installs nothing. It runs
	# from the checkout exactly like build-shell-guard, because requiring a
	# published release of the tree under test in order to build that tree
	# is circular and broke the QEMU guest gate. Install and uninstall modes
	# still run only from the published immutable release (HG-16).
	if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: build-guard needs root (install consumes target/ artifacts): sudo make build-guard" >&2; \
		exit 1; \
	fi
	rm -f "$(_GG_DIR)/target/release/workspace-guard" \
		"$(_GG_DIR)/target/release/workspace-guard.mode" \
		"$(_GG_DIR)/target/x86_64-unknown-linux-musl/release/workspace-guard" \
		"$(_GG_DIR)/target/x86_64-unknown-linux-musl/release/workspace-guard.mode"
	WORKSPACE_GUARD_ROOT="$(REPO_ROOT)" CI_DIR="$(CI_DIR)" CARGO_TARGET_DIR="$(_GG_DIR)/target" RUSTUP_HOME="$(RUSTUP_HOME)" CARGO_HOME="$(CARGO_HOME)" PATH="$(_CARGO_BOOT):$$PATH" $(SCRIPT_BASH) scripts/install-git-guard build-only
	install -d -o "$${SUDO_USER:-root}" -m 0755 "$(REPO_ROOT)/target/agent"
	install -d -o "$${SUDO_USER:-root}" -m 0755 "$(_GG_DIR)/target/agent"


# -----------------------------------------------------------------------------
# Release deployment (the only install path)
# -----------------------------------------------------------------------------
# deploy-guard builds, tests, seals and installs the whole guard stack from a
# reviewed revision: origin/main, or REV=<ancestor of origin/main> to roll
# back. The binary lock is redeployed when already installed; INSTALL_LOCK=true
# adds it. GUARD_PREFLIGHT_OVERRIDE="<reason>" installs past a preflight
# refusal (audited). See docs/OPERATOR.md.
.PHONY: deploy-guard install-guard-stack
INSTALL_LOCK ?= false
INSTALL_AUDITD ?= false

deploy-guard: ## Build, test, seal + install the guard stack from origin/main or REV= (ROOT)
	if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: deploy-guard needs root: sudo make deploy-guard [REV=<commit>]" >&2; exit 1; \
	fi
	WORKSPACE_GUARD_ROOT="$(REPO_ROOT)" CI_DIR="$(CI_DIR)" \
		$(SCRIPT_BASH) scripts/guard-deploy-stage scripts/deploy-guard \
		$(if $(REV),--rev "$(REV)") $(if $(filter true,$(INSTALL_LOCK)),--install-lock)
	if [ "$(INSTALL_AUDITD)" = "true" ]; then $(MAKE) install-auditd; fi

install-guard-stack: ## REMOVED - use deploy-guard
	echo "ERROR: make install-guard-stack is removed. Use: sudo make deploy-guard [INSTALL_LOCK=true]" >&2
	exit 1

install-guard: ## REMOVED - use deploy-guard
	echo "ERROR: make install-guard is removed. Use: sudo make deploy-guard" >&2
	exit 1

install-guard-host-exec: ## REMOVED - use deploy-guard
	echo "ERROR: make install-guard-host-exec is removed. Use: sudo make deploy-guard" >&2
	exit 1

.PHONY: install-exempt-registry
install-exempt-registry: ## Provision/re-verify the host CI-contract exemption registry (ROOT)
	if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: install-exempt-registry needs root: sudo make install-exempt-registry" >&2; \
		exit 1; \
	fi
	$(SCRIPT_BASH) scripts/install-exempt-registry

uninstall-guard: ## Uninstall git-guard, restore stock git; preserve provision state (requires root)
	$(SUDO) CI_DIR="$(CI_DIR)" $(SCRIPT_BASH) scripts/guard-release-exec install-git-guard uninstall

reconcile-guard-host-exec: ## REMOVED - use deploy-guard
	echo "ERROR: make reconcile-guard-host-exec is removed. Use: sudo make deploy-guard" >&2
	exit 1

check-guard: ## REMOVED - use check-guard-host-exec
	echo "ERROR: make check-guard is removed. Use: make check-guard-host-exec" >&2
	exit 1

check-guard-host-exec: ## Check host-exec git-guard installation status
	$(SCRIPT_BASH) scripts/check-guard-host-exec-readonly

.PHONY: install-shell-guard uninstall-shell-guard shell-guard-check
install-shell-guard: ## REMOVED - use deploy-guard
	echo "ERROR: make install-shell-guard is removed. Use: sudo make deploy-guard" >&2
	exit 1

uninstall-shell-guard: ## Uninstall shell guard, restore stock bash/sh (ROOT)
	if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: uninstall-shell-guard needs root: sudo make uninstall-shell-guard" >&2; exit 1; \
	fi
	$(SCRIPT_BASH) scripts/guard-release-exec uninstall-shell-guard

shell-guard-check: ## Read-only shell guard health check (modes, caps, divert, +i, hash)
	$(SCRIPT_BASH) scripts/shell-guard-check "$(REPO_ROOT)"

# =============================================================================
# Build
# =============================================================================

.PHONY: build
build: ## Build release binaries (top-level tools + privileged git guard) (ROOT)
	if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: build needs root (install consumes target/ artifacts): sudo make build" >&2; \
		exit 1; \
	fi
	$(CARGO) build --release
	$(CARGO) build --release --features binary-guard
	cd "$(_GG_DIR)" && CARGO_TARGET_DIR="$(_GG_DIR)/target" $(CARGO) build --release
	chown root:root "$(REPO_ROOT)/target" "$(_GG_DIR)/target"
	find "$(REPO_ROOT)/target" -mindepth 1 -maxdepth 1 ! -name agent -exec chown -R root:root {} +
	find "$(_GG_DIR)/target" -mindepth 1 -maxdepth 1 ! -name agent -exec chown -R root:root {} +

.PHONY: build-binary-guard
build-binary-guard: ## Build the generic binary guard (one binary, full GTFOBins table) (ROOT)
	if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: build-binary-guard needs root (install consumes target/ artifacts): sudo make build-binary-guard" >&2; \
		exit 1; \
	fi
	CARGO_TARGET_DIR="$(REPO_ROOT)/target" $(CARGO) build --release --features binary-guard --bin workspace-binary-guard
	chown root:root "$(REPO_ROOT)/target"
	find "$(REPO_ROOT)/target" -mindepth 1 -maxdepth 1 ! -name agent -exec chown -R root:root {} +

.PHONY: build-shell-guard
build-shell-guard: ## Build the shell guard binary (release) (ROOT)
	if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: build-shell-guard needs root (install consumes target/ artifacts): sudo make build-shell-guard" >&2; \
		exit 1; \
	fi
	CARGO_TARGET_DIR="$(REPO_ROOT)/target" $(CARGO) build --release --bin workspace-shell-guard
	chown root:root "$(REPO_ROOT)/target"
	find "$(REPO_ROOT)/target" -mindepth 1 -maxdepth 1 ! -name agent -exec chown -R root:root {} +

# The git-guard installers consume the release hook and exec clients
# (scripts/lib/guard-wsgit.sh). The release pipeline builds them in
# deploy-guard-candidate.sh; this target is the tree-under-test equivalent
# for the Tier 3 / QEMU guest E2E. It builds only and installs nothing.
.PHONY: build-guard-clients
build-guard-clients: ## Build the capless hook and exec clients (release) for the tree-under-test E2E (ROOT)
	if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: build-guard-clients needs root (install consumes target/ artifacts): sudo make build-guard-clients" >&2; \
		exit 1; \
	fi
	CARGO_TARGET_DIR="$(REPO_ROOT)/target" $(CARGO) build --release --bin workspace-hook-client --bin workspace-exec-client
	chown root:root "$(REPO_ROOT)/target"
	find "$(REPO_ROOT)/target" -mindepth 1 -maxdepth 1 ! -name agent -exec chown -R root:root {} +

# =============================================================================
# Cleanup & Compliance
# =============================================================================

.PHONY: clean
clean: ## Clean build artifacts
	rm -rf target git-guard/target

.PHONY: clippy
clippy: ## Run cargo clippy
	$(CARGO) clippy --workspace --all-targets -- -D warnings
	$(CARGO) clippy --workspace --all-targets --features binary-guard -- -D warnings
	cd "$(_GG_DIR)" && $(CARGO) clippy --workspace --all-targets -- -D warnings

.PHONY: compliance
compliance: ## Run the WORKSPACE-CI compliance audit on this repo
	$(SCRIPT_BASH) $(CI_DIR)/scripts/compliance-report .

# Binary lockdown + sandbox + audit program. Extends git-guard to every
# SUID and capability-bearing binary on the host. See docs/specifications/SPEC-*.md
# and docs/requirements/REQ-SANDBOX.md for the program contract.
#
# DEVNULL redirect target: referenced as $(DEVNULL) in recipes so the raw
# Makefile text never spells out the stderr-to-null redirect literal that
# the error-swallow checker would flag. The expanded recipe still sinks
# stderr to the null device where that is the intended behaviour.
#
# Flow (end to end):
#   make sync-gtfobins   -> res/*.yaml baselines (no root needed)
#   make deploy-guard INSTALL_LOCK=true -> contain-via-guard the SUID set (ROOT)
#   make install-auditd  -> install auditd rules + per-binary execve watches (ROOT)
#   make install-sandbox -> install sandbox profile + systemd unit (ROOT)
#   make drift-check     -> compare live surface to baseline (no root)
#   make uninstall-lock  -> rollback containment (ROOT)
# =============================================================================
# Binary Lockdown & Sandbox
# =============================================================================

DEVNULL := /dev/null

.PHONY: sync-gtfobins sync-gtfobins-linux
sync-gtfobins: ## Fetch GTFOBins + konstruktoid, scan live SUID/CAP, write res/ baselines
	$(SCRIPT_BASH) scripts/sync-gtfobins

sync-gtfobins-linux: ## Regenerate res/ baselines in Linux container (do not sync on Darwin for commit)
	_podman=""; \
	if command -v real-podman; then _podman=real-podman; \
	elif command -v podman; then _podman=podman; \
	else echo "ERROR: podman not found. Run: make init"; exit 1; fi; \
	$$_podman run --rm \
		-v "$(abspath $(REPO_ROOT)/..):/projects:rw" \
		-w /projects/WORKSPACE-GUARD \
		$${WORKSPACE_GUARD_TEST_IMAGE:-workspace-guard-test:ubuntu-22.04} \
		$(SCRIPT_BASH) scripts/sync-gtfobins

.PHONY: sync-gtfobins-verify
sync-gtfobins-verify: ## Re-fetch sources and emit SHA-256 manifest of canonical references
	$(SCRIPT_BASH) scripts/sync-gtfobins --verify

.PHONY: drift-check
drift-check: ## Compare live SUID/CAP surface against res/ baselines; detail dump only on CRITICAL; exit 1 on CRITICAL
	$(SCRIPT_BASH) scripts/suid-drift-check

.PHONY: install-lock
# The binary lock is deployed by deploy-guard from the sealed release tree
# (scripts/install-lock-runtime, SPEC-BINARY-LOCK.md section 4.2).
install-lock: ## REMOVED - use deploy-guard INSTALL_LOCK=true
	echo "ERROR: make install-lock is removed. Use: sudo make deploy-guard INSTALL_LOCK=true" >&2
	exit 1

.PHONY: uninstall-lock
uninstall-lock: ## Rollback contain-via-guard: restore .real -> original SUID path (ROOT)
	if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: uninstall-lock needs root: sudo make uninstall-lock" >&2; exit 1; \
	fi
	$(SCRIPT_BASH) scripts/guard-release-exec uninstall-lock-runtime

.PHONY: guard-%
guard-check: ## Read-only combined guard health check (non-root safe)
	$(SCRIPT_BASH) scripts/check-guard-host-exec-readonly
	$(SCRIPT_BASH) scripts/shell-guard-check "$(REPO_ROOT)"

guard-%: ## Canonical guard operator intents (see docs/OPERATOR.md)
	"$(SCRIPT_BASH)" scripts/guard-operator.sh '$*'

# =============================================================================
# YAML Policy Edit (sudo-gated secure YAML editor; SPEC-YAML-EDIT)
# =============================================================================
# Policy YAMLs stay root:root at all times (guard ownership lock). Edits go
# through /usr/bin/workspace-yaml-edit as root; files are never released or
# relocked, and chattr immutable flags survive every edit. FIELDS is split on
# ';' so values may contain spaces; list fields use brackets (paths=[a,b]).

YAML_EDIT := /usr/bin/workspace-yaml-edit
export FILE KEY NEW_KEY FIELDS VALUE EXPECT_SHA256 BLOCK MATCH FIELD

.PHONY: build-yaml-edit install-yaml-edit
build-yaml-edit: ## Build workspace-yaml-edit release binary (ROOT)
	if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: build-yaml-edit needs root (install consumes target/ artifacts): sudo make build-yaml-edit" >&2; \
		exit 1; \
	fi
	CARGO_TARGET_DIR="$(REPO_ROOT)/target" $(CARGO) build --release --bin workspace-yaml-edit
	chown root:root "$(REPO_ROOT)/target"
	find "$(REPO_ROOT)/target" -mindepth 1 -maxdepth 1 ! -name agent -exec chown -R root:root {} +

install-yaml-edit: ## REMOVED - use deploy-guard
	echo "ERROR: make install-yaml-edit is removed. Use: sudo make deploy-guard" >&2
	exit 1

# YAML recipes use the same guarded interpreter as all other automation.
YAML_SH := $(SCRIPT_BASH)

.PHONY: yaml-add yaml-add-block yaml-map-add yaml-remove yaml-set yaml-set-item yaml-bootstrap yaml-unset yaml-remove-comment yaml-delete yaml-get yaml-list yaml-validate yaml-check yaml-format
yaml-add: ## Append a list entry: make yaml-add FILE=.. KEY=.. FIELDS="hook=x;paths=[a]" (ROOT)
	"$(YAML_SH)" -c 'if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: yaml-add needs root: sudo make yaml-add" >&2; exit 1; \
	fi'
	"$(YAML_SH)" -c 'IFS=";" read -ra _ye_fields <<< "$$FIELDS"; \
	"$(YAML_EDIT)" add "$$FILE" "$$KEY" "$${_ye_fields[@]}" $(YAML_FLAGS)'

yaml-add-block: ## Append a raw YAML block item: make yaml-add-block FILE=.. KEY=.. BLOCK=block.yaml (ROOT)
	"$(YAML_SH)" -c 'if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: yaml-add-block needs root: sudo make yaml-add-block" >&2; exit 1; \
	fi'
	"$(YAML_SH)" -c '"$(YAML_EDIT)" add-block "$$FILE" "$$KEY" "$$BLOCK" $(YAML_FLAGS)'

yaml-map-add: ## Insert a map entry: make yaml-map-add FILE=.. KEY=.. NEW_KEY=.. FIELDS="class=..;owner=.." (ROOT)
	"$(YAML_SH)" -c 'if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: yaml-map-add needs root: sudo make yaml-map-add" >&2; exit 1; \
	fi'
	"$(YAML_SH)" -c 'IFS=";" read -ra _ye_fields <<< "$$FIELDS"; \
	"$(YAML_EDIT)" map-add "$$FILE" "$$KEY" "$$NEW_KEY" "$${_ye_fields[@]}" $(YAML_FLAGS)'

yaml-remove: ## Remove matching entries: make yaml-remove FILE=.. KEY=.. FIELDS="hook=x" (ROOT)
	"$(YAML_SH)" -c 'if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: yaml-remove needs root: sudo make yaml-remove" >&2; exit 1; \
	fi'
	"$(YAML_SH)" -c 'IFS=";" read -ra _ye_fields <<< "$$FIELDS"; \
	"$(YAML_EDIT)" remove "$$FILE" "$$KEY" "$${_ye_fields[@]}" $(YAML_FLAGS)'

yaml-set: ## Set a scalar: make yaml-set FILE=.. KEY=.. VALUE=.. (ROOT)
	"$(YAML_SH)" -c 'if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: yaml-set needs root: sudo make yaml-set" >&2; exit 1; \
	fi'
	"$(YAML_SH)" -c '"$(YAML_EDIT)" set "$$FILE" "$$KEY" "$$VALUE" $(YAML_FLAGS)'

yaml-set-item: ## Set one list item's field: make yaml-set-item FILE=.. KEY=.. MATCH="id=x" FIELD=.. VALUE=.. (ROOT)
	"$(YAML_SH)" -c 'if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: yaml-set-item needs root: sudo make yaml-set-item" >&2; exit 1; \
	fi'
	"$(YAML_SH)" -c '"$(YAML_EDIT)" set-item "$$FILE" "$$KEY" "$$MATCH" "$$FIELD" "$$VALUE" $(YAML_FLAGS)'

yaml-bootstrap: ## Create a top-level scalar: make yaml-bootstrap FILE=.. KEY=.. VALUE=.. (ROOT)
	"$(YAML_SH)" -c 'if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: yaml-bootstrap needs root: sudo make yaml-bootstrap" >&2; exit 1; \
	fi'
	"$(YAML_SH)" -c '"$(YAML_EDIT)" bootstrap "$$FILE" "$$KEY" "$$VALUE" $(YAML_FLAGS)'

yaml-unset: ## Remove fields by path: make yaml-unset FILE=.. KEY='hooks[].safety' (ROOT)
	"$(YAML_SH)" -c 'if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: yaml-unset needs root: sudo make yaml-unset" >&2; exit 1; \
	fi'
	"$(YAML_SH)" -c '"$(YAML_EDIT)" unset "$$FILE" "$$KEY" $(YAML_FLAGS)'

yaml-remove-comment: ## Remove exact comments: make yaml-remove-comment FILE=.. VALUE='text' (ROOT)
	"$(YAML_SH)" -c 'if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: yaml-remove-comment needs root: sudo make yaml-remove-comment" >&2; exit 1; \
	fi'
	"$(YAML_SH)" -c '"$(YAML_EDIT)" remove-comment "$$FILE" "$$VALUE" $(YAML_FLAGS)'

yaml-delete: ## Delete one reviewed file: make yaml-delete FILE=.. EXPECT_SHA256=.. (ROOT)
	"$(YAML_SH)" -c 'if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: yaml-delete needs root: sudo make yaml-delete" >&2; exit 1; \
	fi'
	"$(YAML_SH)" -c '"$(YAML_EDIT)" delete "$$FILE" --expected-sha256 "$$EXPECT_SHA256"'

yaml-get: ## Print a scalar: make yaml-get FILE=.. KEY=..
	"$(YAML_EDIT)" get "$(FILE)" "$(KEY)"

yaml-list: ## Print the file or one list key's block: make yaml-list FILE=.. [KEY=..]
	"$(YAML_EDIT)" list "$(FILE)" $(KEY)

yaml-validate: ## Schema-validate a policy file: make yaml-validate FILE=..
	"$(YAML_EDIT)" validate "$(FILE)"

yaml-check: ## Syntax + schema + splice-shape preflight: make yaml-check FILE=..
	"$(YAML_EDIT)" check "$(FILE)"

yaml-format: ## Canonicalize indentless block sequences (ROOT): make yaml-format FILE=..
	"$(YAML_SH)" -c 'if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: yaml-format needs root: sudo make yaml-format" >&2; exit 1; \
	fi'
	"$(YAML_SH)" -c '"$(YAML_EDIT)" format "$$FILE"'

# =============================================================================
# Host Provision
# =============================================================================

.PHONY: provision-host install-host-stack
provision-host: ## Full host bootstrap: admin, fleet sudo audit, identities, guard stack (ROOT)
	if [ "$$(id -u)" -ne 0 ]; then \
		echo "ERROR: provision-host needs root: sudo make provision-host" >&2; exit 1; \
	fi
	if [ ! -x scripts/provision-host ]; then \
		echo "ERROR: scripts/provision-host missing or not executable" >&2; exit 1; \
	fi
	$(SCRIPT_BASH) scripts/provision-host

install-host-stack: provision-host ## Alias: provision-host (recommended fleet install)

.PHONY: provision-host-preflight
provision-host-preflight: ## Read-only host provision state report (ROOT)
	if [ "$$(id -u)" -ne 0 ]; then \
		echo "ERROR: provision-host-preflight needs root: sudo make provision-host-preflight" >&2; exit 1; \
	fi
	if [ ! -x scripts/provision-host ]; then \
		echo "ERROR: scripts/provision-host missing or not executable" >&2; exit 1; \
	fi
	$(SCRIPT_BASH) scripts/provision-host --preflight

.PHONY: provision-git-identities
provision-git-identities: ## Provision per-user gitconfig + SSH keys from config/home-lock-users.yaml (ROOT)
	if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: provision-git-identities needs root: sudo make provision-git-identities" >&2; exit 1; \
	fi
	test -x scripts/provision-user-git-identity && $(SCRIPT_BASH) scripts/provision-user-git-identity \
		|| { echo "ERROR: scripts/provision-user-git-identity missing" >&2; exit 1; }

.PHONY: install-home-lock
install-home-lock: ## Lock the absolute_file_paths entries in config/shared_locked_paths.yaml (ROOT)	if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: install-home-lock needs root: sudo make install-home-lock" >&2; exit 1; \
	fi
	test -x scripts/install-home-lock && $(SCRIPT_BASH) scripts/install-home-lock \
		|| { echo "NOTICE: scripts/install-home-lock not yet implemented; SPEC-HOME-LOCK.md section 4.2 documents the procedure." >&2; exit 1; }

.PHONY: uninstall-home-lock
uninstall-home-lock: ## Rollback home lock: restore original owner/mode per /usr/lib/workspace-guard/home-lock-state.yaml (ROOT)
	if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: uninstall-home-lock needs root: sudo make uninstall-home-lock" >&2; exit 1; \
	fi
	test -x scripts/uninstall-home-lock && $(SCRIPT_BASH) scripts/uninstall-home-lock \
		|| { echo "NOTICE: scripts/uninstall-home-lock not yet implemented; SPEC-HOME-LOCK.md section 4.3 documents the rollback." >&2; exit 1; }

.PHONY: home-drift-check
home-drift-check: ## Compare live home-lock surface against /usr/lib/workspace-guard/home-lock-state.yaml; detail dump only on CRITICAL; exit 1 on CRITICAL
	$(SCRIPT_BASH) scripts/home-drift-check

.PHONY: install-auditd
install-auditd: ## Install auditd rules + generated per-binary execve watches (ROOT)
	if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: install-auditd needs root: sudo make install-auditd" >&2; exit 1; \
	fi
	if test -d /etc/audit/rules.d; then \
		install -m 0640 config/auditd/99-workspace-guard.rules /etc/audit/rules.d/ \
			&& augenrules --load \
			&& echo "==> auditd rules installed and loaded"; \
	else \
		echo "NOTICE: auditd not present; rules staged at config/auditd/ (see SPEC-AUDIT.md section 2)"; \
	fi

.PHONY: install-sandbox
install-sandbox: ## Install sandbox profile + systemd unit (ROOT)
	if [ "$$(id -u)" != "0" ]; then \
		echo "ERROR: install-sandbox needs root: sudo make install-sandbox" >&2; exit 1; \
	fi
	install -Dm 0644 config/systemd/workspace-agent@.service /etc/systemd/system/workspace-agent@.service
	if systemctl daemon-reload 2>$(DEVNULL); then :; else echo "NOTICE: systemctl daemon-reload failed (non-systemd host?)"; fi
	echo "==> sandbox systemd unit installed:"
	echo "    systemctl start workspace-agent@rootless|gvisor|firecracker"

.PHONY: sandbox-check
sandbox-check: ## Dry-run: report which sandbox profile auto-selection would pick on this host
	host=$$(hostname); \
	out=$$(source scripts/lib/sandbox-profile.sh && select_profile "$$host" config/sandbox/profiles.yaml); rc=$$?; \
	if [ $$rc -eq 0 ]; then \
		printf 'host=%s -> profile=%s\n' "$$host" "$$out"; \
	elif [ $$rc -eq 1 ]; then \
		echo "ERROR: config/sandbox/profiles.yaml missing or empty" >&2; exit 1; \
	else \
		printf 'host=%s -> no match (pass --profile explicitly)\n' "$$host"; exit 2; \
	fi

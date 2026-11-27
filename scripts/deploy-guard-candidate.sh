#!/bin/bash
# deploy-guard-candidate.sh: owner-side build step of make deploy-guard.
#
# deploy-guard runs this as the checkout owner (runuser) against a
# root-owned candidate clone. Only the candidate's target/ trees are
# owner-writable; sources and the compiled-in policy configs stay
# root-owned (build.rs refuses non-root-owned policy).
#
# Steps: the candidate's own gates (cargo test, bats via rootless Podman),
# then every release artifact the installers consume.
#
# No private mount namespace: rootless Podman joins the owner's existing
# pause-process namespace, which cannot see private mounts, so the
# candidate lives at a real, world-readable path instead.
#
# Usage: DEPLOY_GUARD_WORK=<candidate> deploy-guard-candidate.sh build
set -euo pipefail

readonly CI_ROOT=${CI_DIR:-/opt/workspace-ci}
readonly BOOT_BIN=$CI_ROOT/.boot-linux/bin
readonly RUST_HOME=$CI_ROOT/.boot-linux/rust

die() { printf 'deploy-guard-candidate: %s\n' "$*" >&2; exit 1; }

[[ ${1:-} == build && $# -eq 1 ]] || die "usage: DEPLOY_GUARD_WORK=<candidate> deploy-guard-candidate.sh build"
[[ $EUID -ne 0 ]] || die "build must run as the checkout owner, not root"
work=${DEPLOY_GUARD_WORK:-}
[[ $work == /* && -d $work && ! -L $work ]] || die "DEPLOY_GUARD_WORK must be an absolute real directory"
[[ ${work##*/} == WORKSPACE-GUARD ]] || die "candidate directory must be named WORKSPACE-GUARD (bats container layout)"
[[ -x $BOOT_BIN/cargo && -d $RUST_HOME ]] \
    || die "sealed Rust toolchain missing under $CI_ROOT (deploy WORKSPACE-CI first)"

cd "$work"
set -x
make CI_DIR="$CI_ROOT" test
make CI_DIR="$CI_ROOT" test-shell
export RUSTUP_HOME=$RUST_HOME
export CARGO_HOME=${CARGO_HOME:-/tmp/workspace-guard-cargo-$(id -u)}
export PATH=$BOOT_BIN:$PATH
CARGO_TARGET_DIR="$work/target" cargo build --release --locked
CARGO_TARGET_DIR="$work/target" cargo build --release --locked \
    --features binary-guard --bin workspace-binary-guard
WORKSPACE_GUARD_ROOT="$work" WORKSPACE_ROOT="$(dirname "$work")" \
    bash "$work/scripts/install-git-guard" build-only

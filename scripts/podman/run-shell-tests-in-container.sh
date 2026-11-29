#!/usr/bin/env bash
set -euo pipefail

for path in /tmp/WORKSPACE-GUARD/*; do
    [[ "$path" == /tmp/WORKSPACE-GUARD/target ]] || rm -rf "$path"
done
rm -f /tmp/WORKSPACE-GUARD/target/release/workspace-binary-guard
rm -rf /tmp/WORKSPACE-CI /tmp/workspace-guard.tar /tmp/ci.tar
mkdir -p /tmp/WORKSPACE-GUARD /tmp/WORKSPACE-CI
install -d -m 0700 /usr/lib/workspace-guard/sealed && cp /bin/bash /usr/lib/workspace-guard/sealed/bash
chmod 700 /usr/lib/workspace-guard/sealed/bash
tar --exclude=target -cf /tmp/workspace-guard.tar -C /projects/WORKSPACE-GUARD .
tar --no-same-owner -xf /tmp/workspace-guard.tar -C /tmp/WORKSPACE-GUARD
tar --exclude=.git --exclude=.venv --exclude=node_modules --exclude=.boot-linux --exclude=target -cf /tmp/ci.tar -C /projects/WORKSPACE-CI .
tar --no-same-owner -xf /tmp/ci.tar -C /tmp/WORKSPACE-CI
cd /tmp/WORKSPACE-GUARD
export CI_ROOT=/tmp/WORKSPACE-CI

# The target directory is a persistent volume shared by every revision that
# runs this suite, and the tar above preserves source mtimes. Cargo fingerprints
# by mtime, so a checkout whose files are older than the artifacts already in
# the volume is judged unchanged and the previous revision's binary is tested.
# That tested b548553's shell guard against this tree's audit tests with no
# indication that the binary came from a different revision.
# Hash the extracted source and, whenever it differs from what the volume last
# built, stamp every file so cargo re-fingerprints the whole tree.
_tree_id() {
    find . -path ./target -prune -o -type f -print0 \
        | sort -z \
        | xargs -0 sha256sum \
        | sha256sum \
        | awk '{print $1}'
}
tree_id="$(_tree_id)"
prev_id=""
if [[ -f target/.tree-id ]]; then
    prev_id="$(cat target/.tree-id)"
fi
if [[ "$tree_id" != "$prev_id" ]]; then
    echo "shell-tests: source tree changed; invalidating cargo fingerprints"
    find . -path ./target -prune -o -type f -exec touch {} +
    printf '%s\n' "$tree_id" > target/.tree-id
fi

CARGO_TARGET_DIR=target/agent cargo build --workspace --bins
if [ -n "${BATS_TEST_FILTER:-}" ]; then
    bats --filter "$BATS_TEST_FILTER" --timing tests/shell/
else
    bats --timing tests/shell/
fi

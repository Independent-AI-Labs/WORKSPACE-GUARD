#!/bin/bash
# guard-ssh-agent: run the provisioned per-user ssh-agent for the Git identity.
#
# The Git identity (`wsgit`) holds no capability and no private-key ACL, so it
# cannot read a root-owned 0600 key. This service loads the key once, as root,
# and grants `wsgit` connect access to the socket only. Key material never
# becomes wsgit-readable (REQ-GGUARD-193, SPEC-GIT-WSGIT 6.1).
#
# Runs as root under systemd. One instance per fleet user.
set -euo pipefail

USER_NAME="${1:?usage: guard-ssh-agent.sh <user>}"
WSGIT_USER="${GUARD_WSGIT_USER:-wsgit}"
KEY_ROOT="${GUARD_SSH_KEY_ROOT:-/usr/lib/workspace-guard/ssh-keys}"
AGENT_ROOT="/run/workspace-guard-agents"
SOCK_DIR="$AGENT_ROOT/$USER_NAME"
SOCK="$SOCK_DIR/agent.sock"
KEY="$KEY_ROOT/$USER_NAME/id_ed25519"
SETFACL=/usr/bin/setfacl

if [[ ! -f "$KEY" ]]; then
    echo "guard-ssh-agent: no provisioned key for $USER_NAME at $KEY" >&2
    exit 1
fi

install -d -m 0711 -o root -g root "$SOCK_DIR"
"$SETFACL" -m "u:${WSGIT_USER}:--x" "$SOCK_DIR"
rm -f "$SOCK"

/usr/bin/ssh-agent -D -a "$SOCK" &
AGENT_PID=$!

cleanup() {
    local stop_rc=0
    kill "$AGENT_PID" 2>&1 || stop_rc=$?
    if [[ $stop_rc -ne 0 ]]; then
        echo "guard-ssh-agent: agent stop returned rc=$stop_rc (already exited)" >&2
    fi
    rm -f "$SOCK"
}
trap cleanup EXIT

waited=0
while [[ ! -S "$SOCK" ]]; do
    if [[ "$waited" -ge 100 ]]; then
        echo "guard-ssh-agent: socket did not appear at $SOCK" >&2
        exit 1
    fi
    sleep 0.1
    waited=$((waited + 1))
done

# Connect access to a unix socket requires write permission. Read is not
# granted: wsgit can use the agent, not inspect the socket file.
"$SETFACL" -m "u:${WSGIT_USER}:-w-" "$SOCK"

SSH_AUTH_SOCK="$SOCK" /usr/bin/ssh-add "$KEY"
echo "guard-ssh-agent: $USER_NAME key loaded; $WSGIT_USER has connect access"

wait "$AGENT_PID"

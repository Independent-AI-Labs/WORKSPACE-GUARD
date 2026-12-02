#!/bin/bash
# guard-ssh-agent: run the provisioned per-user ssh-agent for the Git identity.
#
# The agent runs as `wsgit`, not root. OpenSSH ssh-agent checks the connecting
# peer with getpeereid and admits only its own uid or root, so a root-owned
# agent refuses wsgit outright and no ACL can override that (REQ-GGUARD-217).
#
# This service stays root because root must create the directory, set the ACL
# and read the 0600 key. Root is exempt from the peer check, so it loads the key
# into the wsgit-owned agent. Only the agent process drops to wsgit, with
# no_new_privs set so the setgid _ssh bit on ssh-agent grants nothing.
#
# The private key file stays 0600 root:root with no wsgit ACL. Key material
# resides in a wsgit-owned address space; that residual is S20, bounded by Yama
# (SPEC-GIT-WSGIT 6.1).
#
# One instance per fleet user.
set -euo pipefail

USER_NAME="${1:?usage: guard-ssh-agent.sh <user>}"
# Installed as a standalone copy, so it sources no repo lib. The installer writes
# the identity into its systemd unit from GUARD_WSGIT_USER, the single source.
WSGIT_USER="${GUARD_WSGIT_USER:?guard-ssh-agent requires GUARD_WSGIT_USER from its systemd unit}"
KEY_ROOT="${GUARD_SSH_KEY_ROOT:-/usr/lib/workspace-guard/ssh-keys}"
AGENT_ROOT="/run/workspace-guard-agents"
SOCK_DIR="$AGENT_ROOT/$USER_NAME"
SOCK="$SOCK_DIR/agent.sock"
KEY="$KEY_ROOT/$USER_NAME/id_ed25519"
SETFACL=/usr/bin/setfacl
SETPRIV=/usr/bin/setpriv

if [[ ! -f "$KEY" ]]; then
    echo "guard-ssh-agent: no provisioned key for $USER_NAME at $KEY" >&2
    exit 1
fi

WSGIT_GROUP="$(id -gn "$WSGIT_USER")"

install -d -m 0711 -o root -g root "$SOCK_DIR"
# The agent binds the socket, which needs write on the directory. Traverse alone
# gives EACCES at bind. The directory stays root-owned so wsgit cannot chmod it.
"$SETFACL" -m "u:${WSGIT_USER}:-wx" "$SOCK_DIR"
rm -f "$SOCK"

"$SETPRIV" --reuid "$WSGIT_USER" --regid "$WSGIT_GROUP" --clear-groups \
    --no-new-privs /usr/bin/ssh-agent -D -a "$SOCK" &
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

# The socket is wsgit-owned, so wsgit already has connect access. The explicit
# entry keeps the grant visible and revocable, and excludes every other uid.
"$SETFACL" -m "u:${WSGIT_USER}:-w-" "$SOCK"

SSH_AUTH_SOCK="$SOCK" /usr/bin/ssh-add "$KEY"
echo "guard-ssh-agent: $USER_NAME key loaded; agent runs as $WSGIT_USER"

wait "$AGENT_PID"

#!/bin/bash
# Create the SSH keys for executor -> router ONCE (run on WSL from the LAB folder, as root).
# They stay outside the images, in keys/ (in .gitignore), and are mounted read-only:
#   keys/executor_ed25519        executor's private key   (owner 10001 = the agents' user, 600)
#   keys/executor_ed25519.pub    put into the router's authorized keys (forced command)
#   keys/router_host_ed25519     the router's SSH host key (root, 600)
#   keys/known_hosts             the router's host key, pinned: the executor checks it
# Existing keys are never overwritten.
set -euo pipefail
cd "$(dirname "$0")/.."
ROUTER_MGMT_IP="10.10.30.254"
AGENT_UID=10001

if [[ -e keys/executor_ed25519 || -e keys/router_host_ed25519 ]]; then
    echo "keys/ already has keys: nothing changed. Delete keys/ first to make new ones." >&2
    exit 1
fi
umask 077
mkdir -p keys
ssh-keygen -q -t ed25519 -N "" -C "lab-executor" -f keys/executor_ed25519
ssh-keygen -q -t ed25519 -N "" -C "lab-router" -f keys/router_host_ed25519
echo "$ROUTER_MGMT_IP $(cut -d' ' -f1,2 keys/router_host_ed25519.pub)" > keys/known_hosts

chmod 755 keys                                   # the executor (uid 10001) must enter it
chown "$AGENT_UID:$AGENT_UID" keys/executor_ed25519
chmod 600 keys/executor_ed25519 keys/router_host_ed25519
chmod 644 keys/executor_ed25519.pub keys/router_host_ed25519.pub keys/known_hosts
echo "Keys created in keys/:"
ls -l keys

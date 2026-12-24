#!/bin/bash
# Run by the "setup" service (docker-compose.yml) at every "docker compose up", before the
# services that use keys/ or data/. Safe to run again: it never replaces, changes or deletes a
# key or a file in data/. Runs as root, with no network.
#   keys/: made with scripts/make_keys.sh only if NONE of the key files exist yet.
#          Some but not all of them, or a folder in place of one = stop with an error.
#   data/: owner 10001:10001 (the agents' user), its files too.
set -euo pipefail
cd "$(dirname "$0")/.."
KEY_FILES=(executor_ed25519 executor_ed25519.pub router_host_ed25519 router_host_ed25519.pub known_hosts)
AGENT_UID=10001

found=()
for f in "${KEY_FILES[@]}"; do
    if [[ -d "keys/$f" ]]; then
        echo "keys/$f is a folder, not a key: Docker made it when a service started without" \
             "setup (for example with --no-deps). Nothing was changed. If it is empty, remove" \
             "it with: rmdir keys/$f, then start again." >&2
        exit 1
    fi
    if [[ -e "keys/$f" ]]; then
        found+=("$f")
    fi
done
if (( ${#found[@]} == 0 )); then
    bash scripts/make_keys.sh            # the same keys as by hand; prints names only, never a key
elif (( ${#found[@]} < ${#KEY_FILES[@]} )); then
    echo "keys/ has only some of the keys (${found[*]}). Nothing was changed: put the missing" \
         "ones back, or move keys/ away to make all new keys." >&2
    exit 1
else
    echo "keys/: all ${#KEY_FILES[@]} key files exist, nothing changed."
fi
chown -R "$AGENT_UID:$AGENT_UID" data
echo "data/: owner $AGENT_UID:$AGENT_UID."

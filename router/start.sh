#!/bin/bash
set -e # Exit if something fails (the container stops, so nothing is forwarded unfiltered)

# Set interface variables (pinned with interface_name in docker-compose.yml)
LAB_ETH="eth0"
MGM_ETH="eth1"
KALI_ETH="eth2"

# check_if IFACE IP: stop if IP is not on IFACE, because the firewall rules use these names
check_if() {
    if ! ip -4 -o addr show dev "$1" 2>/dev/null | grep -qw "$2"; then
        echo "ERROR: $2 is not on $1. Check interface_name in docker-compose.yml." >&2
        ip -br addr >&2
        exit 1
    fi
}
check_if "$LAB_ETH"  10.10.10.254
check_if "$MGM_ETH"  10.10.30.254
check_if "$KALI_ETH" 10.10.20.254

# Remove internet access
ip route del default 2>/dev/null || true

# Checks, save_state and restore_state (shared with fw_action, the executor's SSH command)
source /usr/local/sbin/fw_lib.sh

# The executor's fixed address on mgmt-net (from docker-compose.yml): the only SSH client
load_net MGMT "$MGM_ETH"
if ! host_in MGMT "${EXECUTOR_IP:-}"; then
    echo "ERROR: EXECUTOR_IP '${EXECUTOR_IP:-}' is not a host address of mgmt-net." >&2
    exit 1
fi

nft -D EXECUTOR_IP="$EXECUTOR_IP" -f /etc/lab/firewall.nft
echo "Firewall loaded."
# Then the blocks saved before the last stop (a broken file: a warning, firewall.nft only)
restore_state

# SSH for the executor only: management address, key only, forced command fw_action
HOST_KEY=/etc/ssh/keys/router_host_ed25519
EXECUTOR_KEY=/etc/ssh/executor.pub
if [[ -f "$HOST_KEY" && -f "$EXECUTOR_KEY" ]]; then
    install -d -m 755 /etc/ssh/authorized /run/sshd
    key=$(head -n 1 "$EXECUTOR_KEY")
    if [[ "$key" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+(\ .*)?$ ]]; then
        printf 'restrict,from="%s",command="/usr/local/sbin/fw_action" %s\n' "$EXECUTOR_IP" "$key" \
            > /etc/ssh/authorized/root
        chmod 600 /etc/ssh/authorized/root
        /usr/sbin/sshd -t -o AllowUsers="root@$EXECUTOR_IP"
        /usr/sbin/sshd -o AllowUsers="root@$EXECUTOR_IP"
        echo "SSH started on 10.10.30.254 for the executor ($EXECUTOR_IP) only."
    else
        echo "WARNING: $EXECUTOR_KEY is not an ed25519 public key: no SSH, the executor cannot act." >&2
    fi
else
    echo "WARNING: SSH keys missing (run scripts/make_keys.sh): no SSH, the executor cannot act." >&2
fi

# Second sshd: the router as a TARGET (user "router", password), public address only.
# Its log goes to ./logs/ssh/router (0644 first, so the sensor can read it).
install -d -m 755 /run/sshd /var/log/router-ssh
touch /var/log/router-ssh/sshd.log && chmod 0644 /var/log/router-ssh/sshd.log
if /usr/sbin/sshd -t -f /etc/ssh/sshd_public_config \
   && /usr/sbin/sshd -f /etc/ssh/sshd_public_config -E /var/log/router-ssh/sshd.log; then
    echo "SSH target started on 10.10.20.254:22 (user router, password)."
else
    echo "WARNING: the public sshd did not start." >&2
fi

# Export nft set + counters as JSON for the agents (read-only info)
/usr/local/bin/export_state.sh /var/lib/router-state 10 &
echo "State export started."

# Rotate Suricata's logs (eve.json grows without limit otherwise). copytruncate keeps the
# same file, so Suricata needs no restart; the agents' reader notices the truncation.
( while sleep 600; do logrotate -s /var/lib/router-state/.logrotate.status /etc/logrotate.d/suricata-lab \
      || echo "logrotate failed" >&2; done ) &
echo "Log rotation started (every 10 min, files over 100 MB)."

rm -f /var/run/suricata.pid
# Suricata listens on the INSIDE interface: it sees traffic after DNAT (real client IP).
# It also listens on the OUTSIDE interface, so scans of the public IP are visible too
# (most of those packets are dropped by the router and never reach the inside).
echo "Starting Suricata on $LAB_ETH (inside) and $KALI_ETH (outside) ..."
suricata -i "$LAB_ETH" -i "$KALI_ETH" -k none &
SURICATA_PID=$!

# When the router stops (docker stop: SIGTERM), save the current blocks first
stop_router() {
    echo "Router stopping: saving the current blocks ..."
    save_state && echo "Blocks saved to $STATE_FILE." || echo "WARNING: blocks could not be saved." >&2
    kill -TERM "$SURICATA_PID" 2>/dev/null || true
    wait "$SURICATA_PID" 2>/dev/null || true
    exit 0
}
trap stop_router TERM INT
wait "$SURICATA_PID"

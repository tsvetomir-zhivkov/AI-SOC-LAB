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

nft -f /etc/lab/firewall.nft
echo "Firewall loaded."

# Export nft set + counters as JSON for the agents (read-only info)
/usr/local/bin/export_state.sh /var/lib/router-state 10 &
echo "State export started."

rm -f /var/run/suricata.pid
# Suricata listens on the INSIDE interface: it sees traffic after DNAT (real client IP).
# It also listens on the OUTSIDE interface, so scans of the public IP are visible too
# (most of those packets are dropped by the router and never reach the inside).
echo "Starting Suricata on $LAB_ETH (inside) and $KALI_ETH (outside) ..."
exec suricata -i "$LAB_ETH" -i "$KALI_ETH" -k none

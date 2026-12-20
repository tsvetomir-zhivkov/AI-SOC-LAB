#!bin/bash
set -e # Exit if something fails

# Set interface variables
LAB_ETH="eth0"
MGM_ETH="eth1"
KALI_ETH="eth2"

# Remove internet access
ip route del default 2>/dev/null || true

nft -f /etc/lab/firewall.nft
echo "Firewall loaded."

rm -f /var/run/suricata.pid
echo "Starting Suricata on $LAB_ETH ..."
exec suricata -i "$LAB_ETH" -k none
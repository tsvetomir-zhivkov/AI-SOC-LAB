#!bin/bash
set -e

/usr/sbin/sshd
python3 -m http.server 80 --directory /srv > /dev/null 2>&1 &

rm -f /var/run/suricata.pid

echo "Starting Suricata on eth0 (logs in /var/log/suricata)..."

exec suricata -i eth0 -k none
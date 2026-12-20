#!bin/bash
set -e

ip route del default 2>/dev/null || true
ip route add 10.10.30.0/24 via 10.10.10.254

# Start SSH server
/usr/sbin/sshd -E /var/log/ssh/sshd.log
# Start the web server
python3 -m http.server 80 --directory /srv > /dev/null 2>&1 &

exec sleep infinity
#!/bin/bash
set -e

ip route del default 2>/dev/null || true
# Everything goes via the router; the clients have no route to 10.10.20.0/24
ip route add default via 10.10.10.254

# Start SSH server
/usr/sbin/sshd -E /var/log/ssh/sshd.log
# Start the web server
python3 -m http.server 80 --directory /srv > /dev/null 2>&1 &

exec sleep infinity
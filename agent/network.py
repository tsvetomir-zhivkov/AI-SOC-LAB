"""Our private network in one place. Change the values here; the other Python files import them.

NETWORK_TEXT describes the network for the AI (sensor prompts and the commander).
It never mentions the attacker network.
"""
PRIVATE_NET = "10.10.10.0/24"
MGMT_NET = "10.10.30.0/24"
ROUTER_INSIDE_IP = "10.10.10.254"
ROUTER_PUBLIC_IP = "10.10.20.254"
ROUTER_MGMT_IP = "10.10.30.254"
HOSTS = {
    "client1": {"ip": "10.10.10.10", "public_port": 2201, "port": 22},
    "client2": {"ip": "10.10.10.20", "public_port": 2202, "port": 22},
}

_hosts = ", ".join(f"{name} {h['ip']}" for name, h in HOSTS.items())
_forwards = ", ".join(f"{h['public_port']} -> {name} ({h['ip']}) port {h['port']}"
                      for name, h in HOSTS.items())
NETWORK_TEXT = (
    f"Our network: the private network {PRIVATE_NET} sits behind a NAT router "
    f"(inside address {ROUTER_INSIDE_IP}, public address {ROUTER_PUBLIC_IP}).\n"
    f"Our hosts: {_hosts}.\n"
    f"From outside, only these ports of the public address {ROUTER_PUBLIC_IP} are forwarded: "
    f"{_forwards}.\n"
    f"Also one of our hosts: the router itself (host name \"router\"): its own SSH on the public "
    f"address {ROUTER_PUBLIC_IP} port 22 is open. "
    f"Everything else to the router is dropped. The router keeps the real source IP.\n"
    f"Our own machines are in {PRIVATE_NET}; any other source address, except the router's own, "
    f"is outside and unknown.\n"
    f"Suricata watches the router's inside and outside interfaces, so one connection can appear "
    f"twice: to {ROUTER_PUBLIC_IP} and to the real host. Treat that as one connection."
)

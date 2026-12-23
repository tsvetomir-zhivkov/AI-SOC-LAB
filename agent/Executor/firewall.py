"""Hard limits and the router's firewall. Plain code: these limits are never prompt text
and can never be "learned away" by trust.

    block_ip            only for addresses in the attacker network 10.10.20.0/24
    block_port          the same addresses, one port 1-65535
    isolate_host        only for the hosts in network.py
    quarantine_network  only the whole private network (network.PRIVATE_NET)
    never               the router, Docker's gateways, the management network
    always              a timeout between MIN_MINUTES and MAX_MINUTES (quarantine: until undone)

Every change goes over SSH to the router (root@<ROUTER_MGMT_IP>). The key can only run the
router's fw_action script, which checks every value again. The router's host key is pinned
(known_hosts). ssh gets an argument list and a timeout, never a shell.
"""
import ipaddress
import os
import subprocess

from dotenv import load_dotenv

import network

load_dotenv()
ROUTER = f"root@{network.ROUTER_MGMT_IP}"
SSH_KEY = os.environ.get("ROUTER_SSH_KEY", "../keys/executor_ed25519")
KNOWN_HOSTS = os.environ.get("ROUTER_KNOWN_HOSTS", "../keys/known_hosts")
SSH_TIMEOUT = 15                                              # seconds for the whole call
DRY_RUN = os.environ.get("EXECUTOR_DRY_RUN", "0") == "1"   # 1 = print commands, change nothing

LAB_NET = ipaddress.ip_network(network.PRIVATE_NET)
ATTACKER_NET = ipaddress.ip_network("10.10.20.0/24")
MGMT_NET = ipaddress.ip_network(network.MGMT_NET)
PROTECTED = {ipaddress.ip_address(a) for a in (
    network.ROUTER_INSIDE_IP, network.ROUTER_PUBLIC_IP, network.ROUTER_MGMT_IP,   # the router's three cards
    str(LAB_NET[1]), "10.10.20.1", str(MGMT_NET[1]),                     # Docker's gateways
)}
LAB_CLIENTS = {h["ip"]: name for name, h in network.HOSTS.items()}   # ip -> host name
ACTIONS = ("block_ip", "block_port", "isolate_host", "quarantine_network")
MIN_MINUTES, MAX_MINUTES = 5, 240


def check_target(ip, action):
    """Return the target as text if `action` may ever be used on it. Raise ValueError if not."""
    if action == "quarantine_network":                  # no IP: always the whole private network
        if ip != str(LAB_NET):
            raise ValueError(f"quarantine_network is only allowed for {LAB_NET}, not for {ip!r}")
        return str(LAB_NET)
    if not isinstance(ip, str):                         # no ints, None or other odd types
        raise ValueError("the target must be an IP address as text")
    addr = ipaddress.ip_address(ip)                     # raises ValueError for non-IPs
    if addr in PROTECTED:
        raise ValueError(f"{addr} is protected (router or gateway)")
    if addr.version != 4:
        raise ValueError(f"{addr} is not IPv4 (the lab is IPv4 only)")
    if addr in MGMT_NET:
        raise ValueError(f"{addr} is on the management network")
    if action in ("block_ip", "block_port"):
        if addr not in ATTACKER_NET:
            raise ValueError(f"{action} is only allowed in {ATTACKER_NET}, not for {addr}")
    elif action == "isolate_host":
        if str(addr) not in LAB_CLIENTS:
            raise ValueError(f"isolate_host is only allowed for {', '.join(LAB_CLIENTS)}, not for {addr}")
    else:
        raise ValueError(f"unknown action {action!r}")
    return str(addr)


def check_port(port):
    """A port 1-65535 as an int (bool and text are refused). Raise ValueError if not."""
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError(f"the port must be a number from 1 to 65535, not {port!r}")
    return port


def clamp_minutes(minutes):
    """Every block expires: between MIN_MINUTES and MAX_MINUTES, whatever was asked."""
    try:
        minutes = int(minutes)
    except (TypeError, ValueError):
        minutes = 60
    return max(MIN_MINUTES, min(MAX_MINUTES, minutes))


def ssh_command(*args):
    """The ssh argument list for one request to the router's fw_action."""
    return ["ssh", "-F", "/dev/null", "-i", SSH_KEY,
            "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={KNOWN_HOSTS}",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5",
            "-o", "LogLevel=ERROR", ROUTER, "--", *[str(a) for a in args]]


def _router(*args):
    """Send one request to the router over SSH. Returns (ok, output); never raises."""
    cmd = ssh_command(*args)
    if DRY_RUN:
        print(f"  [dry run] {' '.join(cmd)}")
        return True, ""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=SSH_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as err:
        return False, f"ssh failed: {err}"
    return result.returncode == 0, (result.stdout + result.stderr).strip()


def block(ip, minutes, action):
    """Add ip to the router's 'blocked' set; removed automatically after `minutes`.
    `action` (block_ip or isolate_host) is required, so its hard limits are checked here again."""
    if action not in ("block_ip", "isolate_host"):
        raise ValueError(f"block() is not for {action!r}")
    ip = check_target(ip, action)
    return _router(action, ip, clamp_minutes(minutes))


def unblock(ip):
    ip = str(ipaddress.ip_address(ip))
    return _router("unblock_ip", ip)


def block_port(ip, port, minutes):
    """One source IP may not reach one public port of the router, for `minutes`."""
    ip = check_target(ip, "block_port")
    return _router("block_port", ip, check_port(port), clamp_minutes(minutes))


def unblock_port(ip, port):
    ip = str(ipaddress.ip_address(ip))
    return _router("unblock_port", ip, check_port(port))


def quarantine():
    """Cut the whole private network off from the outside (until unquarantine)."""
    return _router("quarantine", check_target(str(LAB_NET), "quarantine_network"))


def unquarantine():
    return _router("unquarantine")


def blocked():
    """The router's blocked IPs, blocked ports and quarantine, as nft prints them."""
    return _router("list")


def _sets(output):
    """Split the 'list' output into its three sets: {"blocked": text, "blocked_ports": ..., ...}."""
    parts, name = {}, None
    for line in output.splitlines():
        words = line.split()
        if len(words) >= 2 and words[0] == "set":
            name = words[1]
        elif name:
            parts[name] = parts.get(name, "") + " " + line.replace(",", " ")
    return parts


def is_blocked(ip):
    if DRY_RUN:
        return False                                    # nothing is really blocked in a dry run
    ok, output = blocked()
    return ok and str(ipaddress.ip_address(ip)) in _sets(output).get("blocked", "").split()


def is_port_blocked(ip, port):
    if DRY_RUN:
        return False
    ok, output = blocked()
    words = _sets(output).get("blocked_ports", "").split()
    ip, port = str(ipaddress.ip_address(ip)), str(check_port(port))
    return ok and any(words[i:i + 3] == [ip, ".", port] for i in range(len(words)))


def is_quarantined():
    if DRY_RUN:
        return False
    ok, output = blocked()
    return ok and str(LAB_NET) in _sets(output).get("quarantine", "").split()

import ipaddress
import os
import subprocess

from dotenv import load_dotenv

load_dotenv()
ROUTER = os.environ.get("ROUTER_CONTAINER", "lab-router")
DRY_RUN = os.environ.get("EXECUTOR_DRY_RUN", "0") == "1"   # 1 = print commands, change nothing

LAB_NET = ipaddress.ip_network("10.10.10.0/24")
ATTACKER_NET = ipaddress.ip_network("10.10.20.0/24")
MGMT_NET = ipaddress.ip_network("10.10.30.0/24")
PROTECTED = {ipaddress.ip_address(a) for a in (
    "10.10.10.254", "10.10.20.254", "10.10.30.254",   # the router's three cards
    "10.10.10.1", "10.10.20.1", "10.10.30.1",          # Docker's gateways
)}
MIN_MINUTES, MAX_MINUTES = 5, 240

def check_target(ip):
    """Return the IP as text if it may ever be blocked. Raise ValueError if not."""
    addr = ipaddress.ip_address(ip)                     # raises ValueError for non-IPs
    if addr in PROTECTED:
        raise ValueError(f"{addr} is protected (router or gateway)")
    if addr in MGMT_NET:
        raise ValueError(f"{addr} is on the management network")
    if addr not in LAB_NET and addr not in ATTACKER_NET:
        raise ValueError(f"{addr} is outside the lab networks")
    return str(addr)

def clamp_minutes(minutes):
    """Every block expires: between MIN_MINUTES and MAX_MINUTES, whatever was asked."""
    try:
        minutes = int(minutes)
    except (TypeError, ValueError):
        minutes = 60
    return max(MIN_MINUTES, min(MAX_MINUTES, minutes))

def _nft(*args):
    """Run one nft command inside the router container. Returns (ok, output)."""
    cmd = ["docker", "exec", ROUTER, "nft", *args]
    if DRY_RUN:
        print(f"  [dry run] {' '.join(cmd)}")
        return True, ""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as err:
        return False, str(err)
    return result.returncode == 0, (result.stdout + result.stderr).strip()

def block(ip, minutes):
    """Add ip to the router's 'blocked' set. It's removed automatically after `minutes`."""
    ip = check_target(ip)
    minutes = clamp_minutes(minutes)
    return _nft("add", "element", "inet", "lab", "blocked", f"{{ {ip} timeout {minutes}m }}")

def unblock(ip):
    ip = str(ipaddress.ip_address(ip))
    return _nft("delete", "element", "inet", "lab", "blocked", f"{{ {ip} }}")

def blocked():
    """The router's current block list, as nft prints it."""
    return _nft("list", "set", "inet", "lab", "blocked")

def is_blocked(ip):
    if DRY_RUN:
        return False                                    # nothing is really blocked in a dry run
    ok, output = blocked()
    return ok and str(ipaddress.ip_address(ip)) in output.replace(",", " ").split()
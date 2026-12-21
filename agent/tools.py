"""Read-only tools for the commander / investigator. They only READ logs, never change anything.

Paths come from environment variables, so the same code works on WSL and in a container:
  EVE_PATH     Suricata eve.json            (default ../logs/eve.json)
  SSH_LOG_DIR  folder with <host>/sshd.log  (default ../ssh-logs)
"""
import ipaddress
import json
import os
import re
from collections import deque

from untrusted import clean

EVE_PATH = os.environ.get("EVE_PATH", "../logs/eve.json")
SSH_LOG_DIR = os.environ.get("SSH_LOG_DIR", "../ssh-logs")
HOST_NAME = re.compile(r"^[a-z0-9-]{1,32}$")


def clip(value, limit=200):
    return clean(value, limit)


def recent_events(ip, limit=20, path=None):
    ip = str(ipaddress.ip_address(ip))
    limit = max(1, min(int(limit), 50))

    with open(path or EVE_PATH, "r", encoding="utf-8", errors="replace") as f:
        last_lines = deque(f, maxlen=5000)

    matches = []
    for line in reversed(last_lines):
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(e, dict) or ip not in (e.get("src_ip"), e.get("dest_ip")):
            continue

        item = {
            "time": clip(e.get("timestamp"), 40),
            "type": clip(e.get("event_type"), 20),
            "src": clip(f'{e.get("src_ip")}:{e.get("src_port")}', 60),
            "dest": clip(f'{e.get("dest_ip")}:{e.get("dest_port")}', 60),
            "proto": clip(e.get("proto"), 10),
            "app": clip(e.get("app_proto"), 20),
        }
        if isinstance(e.get("alert"), dict):
            item["alert"] = clip(e["alert"].get("signature"))
        if isinstance(e.get("http"), dict):
            item["http"] = clip(f'{e["http"].get("http_method")} {e["http"].get("url")} '
                                f'UA={e["http"].get("http_user_agent")}')
        if isinstance(e.get("ssh"), dict):
            item["ssh_client"] = clip((e["ssh"].get("client") or {}).get("software_version"))
        if isinstance(e.get("flow"), dict):
            item["flow"] = {k: e["flow"].get(k) for k in ("pkts_toserver", "pkts_toclient", "state")}
        matches.append(item)
        if len(matches) >= limit:
            break
    return matches


def auth_events(ip, host=None, limit=20):
    """Recent sshd log lines that mention `ip`, newest first, from one or all clients."""
    ip = str(ipaddress.ip_address(ip))
    limit = max(1, min(int(limit), 50))
    if not os.path.isdir(SSH_LOG_DIR):
        return {"error": "no ssh logs available"}
    available = sorted(h for h in os.listdir(SSH_LOG_DIR) if HOST_NAME.match(h))
    if host is not None and host not in available:     # only known folders: no path tricks
        return {"error": f"unknown host, choose one of {available}"}
    pattern = re.compile(rf"(?:from|for|by|user \S+) {re.escape(ip)}(?: |$)")
    matches = []
    for h in [host] if host else available:
        path = os.path.join(SSH_LOG_DIR, h, "sshd.log")
        if not os.path.exists(path):
            continue
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            last_lines = deque(f, maxlen=3000)
        for line in reversed(last_lines):
            if pattern.search(line) or f" {ip} port " in line:
                matches.append({"host": h, "line": clip(line.strip(), 200)})
                if len(matches) >= limit:
                    return matches
    return matches


# The description the model sees. Its quality decides how well the model uses the tool.
TOOL_DEFINITIONS = [
    {
        "type": "function",
        "function": {
            "name": "recent_events",
            "description": "Get the most recent network events (alerts, flows, HTTP, SSH, DNS) "
                           "where the given IP address is the source or the destination.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {"type": "string", "description": "IPv4 or IPv6 address"},
                    "limit": {"type": "integer", "description": "How many events to obtain, 1 to 50"},
                },
                "required": ["ip"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "auth_events",
            "description": "Get recent SSH server log lines (failed/accepted logins, disconnects) "
                           "that mention the given IP, from the lab clients' sshd logs.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {"type": "string", "description": "IPv4 or IPv6 address"},
                    "host": {"type": "string", "description": "Optional: client1 or client2"},
                    "limit": {"type": "integer", "description": "How many lines, 1 to 50"},
                },
                "required": ["ip"],
            },
        },
    },
]

TOOLS = {"recent_events": recent_events, "auth_events": auth_events}

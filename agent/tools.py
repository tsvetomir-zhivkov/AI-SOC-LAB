"""Read-only tools for the commander / investigator. They only READ logs, never change anything.

Paths come from environment variables, so the same code works on WSL and in a container:
  EVE_PATH     Suricata eve.json            (default ../logs/suricata/eve.json)
  SSH_LOG_DIR  folder with <host>/sshd.log  (default ../logs/ssh)
"""
import ipaddress
import json
import os
import re

import db
import http_rules
import network
from untrusted import clean

EVE_PATH = os.environ.get("EVE_PATH", "../logs/suricata/eve.json")
SSH_LOG_DIR = os.environ.get("SSH_LOG_DIR", "../logs/ssh")
HOST_NAME = re.compile(r"^[a-z0-9-]{1,32}$")
TAIL_BYTES = 8 * 1024 * 1024       # only the end of a log is read (eve.json can be huge)
EVENT_TYPES = ("alert", "http", "dns", "flow", "ssh")


def tail_lines(path, max_lines, max_bytes=TAIL_BYTES):
    """The last `max_lines` complete lines of a file, reading at most `max_bytes` from its end."""
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        f.seek(max(0, size - max_bytes))
        data = f.read(max_bytes)
    lines = data.decode("utf-8", errors="replace").splitlines()
    if size > max_bytes and lines:
        lines = lines[1:]                  # the first line was cut in the middle
    return lines[-max_lines:]


def clip(value, limit=200):
    return clean(value, limit)


def recent_events(ip, limit=20, event_type=None, suspicious_only=False):
    """The latest eve.json events for an IP. The file is always EVE_PATH: no path argument,
    so neither the model nor injected text can point this tool at another file.
    event_type: only events of this type. suspicious_only: only http requests that
    http_rules.flag() finds suspicious, with their reasons."""
    ip = str(ipaddress.ip_address(ip))
    limit = max(1, min(int(limit), 50))
    if event_type is not None and event_type not in EVENT_TYPES:
        raise ValueError(f"event_type must be one of {', '.join(EVENT_TYPES)}")
    if not isinstance(suspicious_only, bool):
        raise ValueError("suspicious_only must be true or false")
    if suspicious_only and event_type not in (None, "http"):
        raise ValueError("suspicious_only works only with event_type http")
    if suspicious_only:
        event_type = "http"
    last_lines = tail_lines(EVE_PATH, 5000)

    matches = []
    for line in reversed(last_lines):
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(e, dict) or ip not in (e.get("src_ip"), e.get("dest_ip")):
            continue
        if event_type is not None and e.get("event_type") != event_type:
            continue
        reasons = http_rules.flag(e) if suspicious_only else []
        if suspicious_only and not reasons:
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
        if reasons:
            item["reasons"] = reasons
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
        last_lines = tail_lines(path, 3000)
        for line in reversed(last_lines):
            if pattern.search(line) or f" {ip} port " in line:
                matches.append({"host": h, "line": clip(line.strip(), 200)})
                if len(matches) >= limit:
                    return matches
    return matches


def ip_history(ip, days=7):
    """What our own database knows about an IP (profile, findings, decisions, actions, verdicts)."""
    return db.ip_history(ip, days)     # validates the IP, clips to 3000 characters


# The description the model sees. Its quality decides how well the model uses the tool.
TOOL_DEFINITIONS = [
    {
        "type": "function",
        "function": {
            "name": "recent_events",
            "description": "Get the most recent network events (alerts, flows, HTTP, SSH, DNS) "
                           "where the given IP address is the source or the destination. "
                           "A finding shows only some of the requests or events: to see more of one "
                           "kind, set event_type, and for web attacks set suspicious_only to get only "
                           "the HTTP requests that pattern rules flag (with their reasons).",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {"type": "string", "description": "IPv4 or IPv6 address"},
                    "limit": {"type": "integer", "description": "How many events to obtain, 1 to 50"},
                    "event_type": {"type": "string", "enum": list(EVENT_TYPES),
                                   "description": "Optional: only events of this type"},
                    "suspicious_only": {"type": "boolean",
                                        "description": "Optional, HTTP only: only requests flagged as "
                                                       "suspicious (path traversal, SQL injection, XSS, "
                                                       "long URL, scanner user agent)"},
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
                    "host": {"type": "string", "description": "Optional: " + " or ".join(network.HOSTS)},
                    "limit": {"type": "integer", "description": "How many lines, 1 to 50"},
                },
                "required": ["ip"],
            },
        },
    },
]

TOOL_DEFINITIONS.append({
    "type": "function",
    "function": {
        "name": "ip_history",
        "description": "Long-term memory: what our own SOC database knows about an IP over the "
                       "last days: profile, findings by source, earlier decisions, executed "
                       "actions and the human analyst's verdicts.",
        "parameters": {
            "type": "object",
            "properties": {
                "ip": {"type": "string", "description": "IPv4 or IPv6 address"},
                "days": {"type": "integer", "description": "How many days back, 1 to 90 (default 7)"},
            },
            "required": ["ip"],
        },
    },
})

TOOLS = {"recent_events": recent_events, "auth_events": auth_events, "ip_history": ip_history}

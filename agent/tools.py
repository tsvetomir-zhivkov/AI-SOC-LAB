import ipaddress
import json 
from collections import deque

from summarize import clip

EVE_PATH = "../logs/eve.json"

def recent_events(ip, limit=20, path=EVE_PATH):
    ip = str(ipaddress.ip_address(ip))
    limit = max(1, min(int(limit), 50))

    with open(path, "r", encoding="utf-8", errors="replace") as f:
        last_lines = deque(f, maxlen=5000)

    matches = []
    for line in reversed(last_lines):
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue

        if ip not in (e.get("src_ip"), e.get("dest_ip")):
            continue
        
        item = {
            "time": e.get("timestamp"),
            "type": e.get("event_type"),
            "src": f'{e.get("src_ip")}:{e.get("src_port")}',
            "dest": f'{e.get("dest_ip")}:{e.get("dest_port")}',
            "proto": e.get("proto"),
            "app": e.get("app_proto"),
        }

        if "alert" in e:
            item["alert"] = clip(e["alert"].get("signature"))
        if "http" in e:
            item["http"] = clip(f'{e["http"].get("http_method")} {e["http"].get("url")} '
                                f'UA={e["http"].get("http_user_agent")}')
        if "ssh" in e:
            item["ssh_client"] = clip(e["ssh"].get("client", {}).get("software_version"))
        if "flow" in e:
            item["flow"] = {k: e["flow"].get(k) for k in ("pkts_toserver", "pkts_toclient", "state")}
        matches.append(item)
        if len(matches) >= limit:
            break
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
    }
]

TOOLS = {"recent_events": recent_events}
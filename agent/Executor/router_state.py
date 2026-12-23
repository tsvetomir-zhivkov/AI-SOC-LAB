"""The router's block list, read from router-state/blocked.json (written every 10 s by the
router's export_state.sh). Read-only information for the sensors.

    parse_blocked(data, file_time)   {ip: {"packets": n, "since": epoch}}
    blocked_ips()                    the same, cached for CACHE_SECONDS; {} if unknown
"""
import json
import os
import time

from untrusted import safe_int, safe_ip

STATE_DIR = os.environ.get("ROUTER_STATE_DIR", "../router-state")
CACHE_SECONDS = 10
STALE_AFTER = 120          # older file = the export stopped: treat the list as unknown

_cache = {"at": 0.0, "blocks": {}}


def parse_blocked(data, file_time):
    """{ip: {"packets": n, "since": epoch}} from `nft -j list set inet lab blocked` output."""
    out = {}
    items = data.get("nftables", []) if isinstance(data, dict) else []
    for item in items if isinstance(items, list) else []:
        s = item.get("set") if isinstance(item, dict) else None
        if not isinstance(s, dict) or s.get("name") != "blocked":
            continue
        for e in s.get("elem", []) or []:
            if isinstance(e, dict) and isinstance(e.get("elem"), dict):
                e = e["elem"]                      # element with timeout/counter
            if isinstance(e, dict):
                ip, timeout, expires = e.get("val"), e.get("timeout"), e.get("expires")
                counter = e.get("counter") if isinstance(e.get("counter"), dict) else {}
                packets = safe_int(counter.get("packets"))
            else:                                  # a plain address
                ip, timeout, expires, packets = e, None, None, 0
            ip = safe_ip(ip)
            if not ip:
                continue
            age = (safe_int(timeout) - safe_int(expires)) if timeout is not None and expires is not None else 0
            out[ip] = {"packets": packets, "since": file_time - max(0, age)}
    return out


def read_blocked(path=None):
    """(blocks, file_time) or (None, 0) if the file cannot be read (logged)."""
    path = path or os.path.join(STATE_DIR, "blocked.json")
    try:
        file_time = os.path.getmtime(path)
        with open(path, encoding="utf-8") as f:
            return parse_blocked(json.load(f), file_time), file_time
    except (OSError, ValueError) as err:
        print(f"cannot read {path}: {str(err)[:200]}", flush=True)
        return None, 0


def blocked_ips(now=None):
    """The IPs blocked right now (cached). {} when unknown or stale: then nothing is skipped,
    so a broken export can only cost LLM calls, never hide an attack."""
    now = time.time() if now is None else now
    if now - _cache["at"] >= CACHE_SECONDS:
        blocks, file_time = read_blocked()
        _cache["at"] = now
        _cache["blocks"] = blocks if blocks is not None and now - file_time <= STALE_AFTER else {}
    return _cache["blocks"]

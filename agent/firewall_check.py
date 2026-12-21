"""Firewall check (rules only, NO LLM): are the router's blocks really working?

Every 10 s it reads router-state/blocked.json (written by the router's export_state.sh):
  - the per-IP counter of the "blocked" set rising = the block is dropping traffic (works)
And it watches recent events (read-only):
  - eve.json flow/alert events and the clients' sshd logs
  - traffic from/to a blocked IP that still CROSSES the router after the block started
    -> HIGH finding "block not effective"
Usage: python firewall_check.py      (paths from $ROUTER_STATE_DIR, $EVE_PATH, $SSH_LOG_DIR)
"""
import datetime
import ipaddress
import json
import os
import time

from auth_sensor import parse_line
from emit import make_emitter
from eve_reader import follow, parse
from heartbeat import beat
from untrusted import clean, safe_int, safe_ip
from windows import Cooldown

SENSOR = "firewall-check"
STATE_DIR = os.environ.get("ROUTER_STATE_DIR", "../router-state")
EVE_PATH = os.environ.get("EVE_PATH", "../logs/eve.json")
SSH_LOG_DIR = os.environ.get("SSH_LOG_DIR", "../ssh-logs")
CHECK_EVERY = 10
GRACE = 5                 # seconds after the block starts; packets already in flight are OK
STALE_AFTER = 60          # the router export runs every 10 s; older = something is wrong
LAB_NET = ipaddress.ip_network("10.10.10.0/24")


def in_lab(ip):
    try:
        return ipaddress.ip_address(ip) in LAB_NET
    except ValueError:
        return False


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


def event_time(ts):
    """Epoch seconds from a Suricata timestamp, or None."""
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.datetime.strptime(str(ts), fmt).timestamp()
        except ValueError:
            continue
    return None


def leak_from_event(event, blocks):
    """(blocked_ip, description) if this eve event shows traffic passing a block, else None."""
    etype = event.get("event_type")
    src, dst = safe_ip(event.get("src_ip")), safe_ip(event.get("dest_ip"))
    for blocked, other in ((src, dst), (dst, src)):
        if blocked not in blocks or not other or in_lab(blocked) == in_lab(other):
            continue                               # not blocked, or did not cross the router
        since = blocks[blocked]["since"] + GRACE
        if etype == "flow":
            flow = event.get("flow") if isinstance(event.get("flow"), dict) else {}
            end = event_time(flow.get("end"))
            # replies prove the traffic went through (the inside sensor also sees dropped requests)
            if end and end > since and safe_int(flow.get("pkts_toclient")) > 0:
                return blocked, (f"flow {src}:{event.get('src_port')} -> {dst}:{event.get('dest_port')} "
                                 f"ended {clean(flow.get('end'), 40)}, "
                                 f"{safe_int(flow.get('pkts_toclient'))} reply packets")
        elif etype == "alert" and not in_lab(blocked):
            t = event_time(event.get("timestamp"))
            if t and t > since:
                sig = (event.get("alert") or {}).get("signature") if isinstance(event.get("alert"), dict) else ""
                return blocked, f"alert inside the lab after the block: {clean(sig, 100)}"
    return None


def drain(gen, limit):
    """Up to `limit` new lines from a follow() generator, without waiting."""
    lines = []
    for _ in range(limit):
        line = next(gen)
        if line is None:
            break
        lines.append(line)
    return lines


def main():
    emit = make_emitter(SENSOR)
    blocks = {}                 # ip -> {"since", "first_packets", "packets", "working"}
    leak_cooldown = Cooldown(300)
    eve = follow(EVE_PATH, poll=0.2)
    ssh = {}
    if os.path.isdir(SSH_LOG_DIR):
        for host in sorted(os.listdir(SSH_LOG_DIR)):
            path = os.path.join(SSH_LOG_DIR, host, "sshd.log")
            if os.path.isdir(os.path.join(SSH_LOG_DIR, host)):
                ssh[host] = follow(path, poll=0.2)
    print(f"Firewall check: state {STATE_DIR}, events {EVE_PATH}, ssh logs {sorted(ssh)}", flush=True)
    next_check, last_stale_msg = 0.0, 0.0

    def leak(ip, what):
        if leak_cooldown.ready(ip, time.time()):
            emit(source="firewall", severity="high", attack_type="block_failure",
                 suggested_action="ask_human", src_ip=ip, confidence=0.9,
                 title=f"Block not effective: traffic from/to blocked {ip} still passes the router",
                 evidence=f"{what}; block counter {blocks[ip]['packets']} packets")

    while True:
        beat()
        now = time.time()
        if now >= next_check:
            next_check = now + CHECK_EVERY
            path = os.path.join(STATE_DIR, "blocked.json")
            try:
                file_time = os.path.getmtime(path)
                with open(path, encoding="utf-8") as f:
                    current = parse_blocked(json.load(f), file_time)
            except (OSError, ValueError) as err:   # fail safe: keep the last known state
                print(f"cannot read {path}: {str(err)[:200]}", flush=True)
                current = None
                file_time = 0
            if current is not None:
                if now - file_time > STALE_AFTER and now - last_stale_msg > 60:
                    last_stale_msg = now
                    print(f"WARNING: {path} is {int(now - file_time)} s old (router export stopped?)", flush=True)
                for ip in [ip for ip in blocks if ip not in current]:
                    print(f"{ip}: no longer blocked", flush=True)
                    del blocks[ip]
                for ip, info in current.items():
                    b = blocks.get(ip)
                    if b is None or abs(b["since"] - info["since"]) > 30:     # a new block
                        b = blocks[ip] = {"since": info["since"], "first_packets": info["packets"],
                                          "packets": info["packets"], "working": False}
                        print(f"{ip}: blocked since {datetime.datetime.fromtimestamp(b['since']):%H:%M:%S}", flush=True)
                    rising = info["packets"] > b["packets"]
                    if rising:
                        print(f"{ip}: block counter rising {b['packets']} -> {info['packets']} (block works)", flush=True)
                    b["packets"] = info["packets"]
                    if rising and not b["working"]:
                        b["working"] = True
                        emit(source="firewall", severity="low", attack_type="benign",
                             suggested_action="ignore", src_ip=ip, confidence=0.9,
                             count=info["packets"] - b["first_packets"],
                             title=f"Block on {ip} is working: router drops its traffic",
                             evidence=f"blocked-set counter rose from {b['first_packets']} to "
                                      f"{info['packets']} packets")

        for line in drain(eve, 2000):
            if blocks and ('"event_type":"flow"' in line or '"event_type":"alert"' in line):
                event = parse(line)
                hit = leak_from_event(event, blocks) if event else None
                if hit:
                    leak(*hit)
        for host, gen in ssh.items():
            for line in drain(gen, 500):
                parsed = parse_line(line) if blocks else None
                if parsed and parsed[2] in blocks and time.time() > blocks[parsed[2]]["since"] + GRACE:
                    leak(parsed[2], f"sshd on {host}: {parsed[0]} login as '{parsed[1]}' after the block")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")

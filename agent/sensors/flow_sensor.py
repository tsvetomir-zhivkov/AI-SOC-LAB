"""Flow sensor (LLM): Suricata flow events -> group per source IP in code -> LLM -> findings.

Batch: 60 s. Per source IP: distinct destination ports and hosts, connections, unanswered
connections, bytes sent and received by the source, protocols and the time span. These numbers are FACTS for the LLM, not decisions.
Note: Suricata writes a flow event when the flow ends or times out, so a scan of closed or
dropped ports shows up about 1-2 minutes after it happened.
Usage: python flow_sensor.py [path/to/eve.json]     (default: $EVE_PATH)
"""
import datetime
import os
import sys
from collections import Counter, defaultdict

from ai_sensor import COMMON_RULES, run_batch
from eve_reader import IFACE_NAME, eve_batches, event_time, is_spoofed
from heartbeat import beat
from llm import MODEL
from untrusted import clean, safe_int, safe_ip, safe_port
from usage import log_dropped

SENSOR = "flow"
SOURCE = "suricata_flow"
EVE_PATH = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("EVE_PATH", "../logs/suricata/eve.json")
WINDOW = 60

SYSTEM_PROMPT = """You read summarized network flows from Suricata and write findings.

Each group is one source IP: distinct destination ports and hosts, connections, unanswered
connections (no reply packets), bytes, protocols and the time span.
A flow shows who talked to whom and how much. It does not show what was said, so do not
claim more than the numbers prove.

Ask for each source:
1. What is the pattern?
   - many different ports: port scan
   - the same port on several hosts: host sweep
   - many connections to one forwarded port: possible password guessing
   - much data in one direction: possible data transfer
2. Did it get answers? Mostly unanswered means the router stopped it. Answered connections
   to a client matter more.
3. Is the source outside, or one of our own clients? A client that scans, or opens
   connections to the outside, may be compromised.

Use the time span: 40 connections in 5 seconds and 40 in an hour are not the same.
A few connections to port 2201 or 2202 are normal use.
If a group is marked spoofed, the source address is fake: say so, and do not blame that machine.
In the evidence, give the numbers: ports, hosts, connections, unanswered, bytes and time span.
""" + COMMON_RULES


def iso(epoch):
    return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).isoformat(timespec="seconds")

# Group the flows by (src_ip, spoofed). Each group has distinct destination ports and hosts,
# connections, unanswered connections, bytes sent and received, protocols and the time span.
def group_flows(events):
    """One summary dict per source IP (faked and real traffic apart), most distinct ports first."""
    per_src = defaultdict(lambda: {"pairs": set(), "hosts": set(), "flows": 0,
                                   "sent": 0, "received": 0,
                                   "unanswered": 0, "protos": Counter(), "starts": [], "ends": [],
                                   "cards": set()})
    for e in events:
        src = safe_ip(e.get("src_ip"))
        if not src:
            continue
        flow = e.get("flow") if isinstance(e.get("flow"), dict) else {}
        s = per_src[(src, is_spoofed(e))]
        if isinstance(e.get("in_iface"), str) and IFACE_NAME.match(e["in_iface"]):
            s["cards"].add(e["in_iface"])
        dst, port = safe_ip(e.get("dest_ip")), safe_port(e.get("dest_port"))
        s["flows"] += 1
        if dst:
            s["hosts"].add(dst)
        if port is not None:
            s["pairs"].add((dst, port))
        s["sent"] += safe_int(flow.get("bytes_toserver"))        # from the source to the target
        s["received"] += safe_int(flow.get("bytes_toclient"))    # the answer back to the source
        if safe_int(flow.get("pkts_toclient")) == 0:
            s["unanswered"] += 1
        s["protos"][clean(e.get("proto"), 10)] += 1
        for key, field in (("starts", "start"), ("ends", "end")):
            t = event_time(flow.get(field))
            if t:
                s[key].append(t)

    groups = []
    for (src, spoofed), s in per_src.items():
        ports = sorted({p for _, p in s["pairs"]})
        hosts = sorted(s["hosts"])
        first, last = (min(s["starts"]) if s["starts"] else None), (max(s["ends"]) if s["ends"] else None)
        groups.append({
            "src_ip": src,
            "dst_ip": hosts[0] if len(hosts) == 1 else None,
            "dst_port": ports[0] if len(ports) == 1 else None,
            "count": s["flows"],
            "connections": s["flows"],
            "unanswered_connections": s["unanswered"],
            "distinct_dst_ports": len(ports),
            "distinct_host_port_pairs": len(s["pairs"]),
            "dst_ports_sample": ports[:15],
            "dst_port_range": f"{ports[0]}-{ports[-1]}" if ports else None,
            "distinct_dst_hosts": len(hosts),
            "dst_hosts": hosts[:5],
            "bytes_sent": s["sent"],
            "bytes_received": s["received"],
            "protocols": dict(s["protos"].most_common(4)),
            "first_seen": iso(first) if first else None,
            "last_seen": iso(last) if last else None,
            "time_span_s": round(last - first, 1) if first and last else None,
            "in_iface": sorted(s["cards"]),
            "spoofed": spoofed,
        })
    return sorted(groups, key=lambda g: (-g["distinct_dst_ports"], -g["connections"]))


def main():
    print(f"Flow sensor: watching {EVE_PATH} with model {MODEL}, batches of {WINDOW} s.", flush=True)
    def on_drop(n):
        log_dropped(SENSOR, n, "flow batch full")
    for batch in eve_batches(EVE_PATH, {"flow"}, window_seconds=WINDOW, on_drop=on_drop):
        beat()
        if not batch:
            continue
        groups = group_flows(batch)
        if not groups:
            continue
        print(f"\n{len(batch)} flows from {len(groups)} sources -> asking the model ...", flush=True)
        run_batch(SENSOR, SOURCE, SYSTEM_PROMPT, "flows",
                  f"{len(batch)} flow events in the last {WINDOW} s from {len(groups)} source groups "
                  "(flows are logged when they end or time out).", groups)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")

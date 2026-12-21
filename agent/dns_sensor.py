"""DNS sensor (rules only, NO LLM): odd names, many NXDOMAIN, high query rate per client.

Few DNS events exist until the lab has a DNS server / outbound traffic: that is expected.
Usage: python dns_sensor.py [path/to/eve.json]     (default: $EVE_PATH)
"""
import math
import os
import sys
import time
from collections import Counter

from emit import make_emitter
from eve_reader import eve_batches
from heartbeat import beat
from untrusted import clean, safe_ip
from windows import Cooldown, Window

# ---- Thresholds ---------------------------------------------------------------------------
CONFIG = {
    "window_seconds": 120,
    "max_name_length": 100,      # whole name, e.g. tunneling puts data in very long names
    "max_label_length": 50,      # one part between dots
    "entropy_min_length": 20,    # only check randomness for labels at least this long
    "entropy_threshold": 3.8,    # bits per character; normal words are around 2.5-3.5
    "nxdomain_limit": 10,        # NXDOMAIN answers per client in the window
    "query_limit": 200,          # queries per client in the window
    "cooldown_seconds": 300,
}
# ------------------------------------------------------------------------------------------

SENSOR = "dns"
EVE_PATH = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("EVE_PATH", "../logs/eve.json")


def entropy(text):
    """Shannon entropy in bits per character (random strings score high)."""
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def name_reasons(name, cfg=CONFIG):
    """Why a single DNS name looks odd (empty list = looks normal)."""
    reasons = []
    labels = [label for label in name.split(".") if label]
    if len(name) > cfg["max_name_length"]:
        reasons.append(f"long name ({len(name)} chars)")
    if any(len(label) > cfg["max_label_length"] for label in labels):
        reasons.append("long label")
    for label in labels:
        if len(label) >= cfg["entropy_min_length"] and entropy(label) >= cfg["entropy_threshold"]:
            reasons.append(f"random-looking label (entropy {entropy(label):.1f})")
            break
    return reasons


def parse(event):
    """(client_ip, is_query, rcode, [names]) from a Suricata dns event (formats v2 and v3)."""
    dns = event.get("dns") if isinstance(event.get("dns"), dict) else {}
    kind = str(dns.get("type", "")).lower()
    is_query = kind in ("query", "request", "")
    client = safe_ip(event.get("src_ip") if is_query else event.get("dest_ip"))
    names = []
    for q in (dns.get("queries") or [])[:10]:            # v3: a list of queries
        if isinstance(q, dict) and q.get("rrname"):
            names.append(clean(q["rrname"], 300).lower())
    if dns.get("rrname"):                                # v2: one name
        names.append(clean(dns["rrname"], 300).lower())
    return client, is_query, str(dns.get("rcode", "")).upper(), names


def main():
    emit = make_emitter(SENSOR)
    cfg = CONFIG
    queries, nxdomains = Window(cfg["window_seconds"]), Window(cfg["window_seconds"])
    cooldown = Cooldown(cfg["cooldown_seconds"])
    print(f"DNS sensor (rules only): watching {EVE_PATH}, thresholds {cfg}", flush=True)

    for batch in eve_batches(EVE_PATH, {"dns"}, window_seconds=10):
        beat()
        now = time.time()
        for event in batch:
            client, is_query, rcode, names = parse(event)
            if not client:
                continue
            when = clean(event.get("timestamp"), 40)
            if is_query:
                queries.add(client, 1, now)
            if rcode == "NXDOMAIN":
                nxdomains.add(client, names[0] if names else "?", now)
            for name in names if is_query else []:
                reasons = name_reasons(name)
                if reasons and cooldown.ready((client, "name", name), now):
                    emit(source="suricata_dns", severity="medium", attack_type="dns_abuse",
                         title=f"Suspicious DNS name queried by {client}",
                         src_ip=client, dst_ip=safe_ip(event.get("dest_ip")), dst_port=53,
                         first_seen=when, last_seen=when,
                         evidence=f"{', '.join(reasons)}: {clean(name, 200)}")

        for client in nxdomains.keys(now):
            failed = nxdomains.items(client, now)
            if len(failed) >= cfg["nxdomain_limit"] and cooldown.ready((client, "nx"), now):
                emit(source="suricata_dns", severity="medium", attack_type="dns_abuse",
                     title=f"Many NXDOMAIN answers for {client}", src_ip=client, count=len(failed),
                     evidence=f"{len(failed)} NXDOMAIN in {cfg['window_seconds']} s, "
                              f"e.g. {sorted(set(failed))[:5]}")
        for client in queries.keys(now):
            n = len(queries.items(client, now))
            if n >= cfg["query_limit"] and cooldown.ready((client, "rate"), now):
                emit(source="suricata_dns", severity="low", attack_type="dns_abuse",
                     title=f"High DNS query rate from {client}", src_ip=client, count=n,
                     evidence=f"{n} queries in {cfg['window_seconds']} s")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")

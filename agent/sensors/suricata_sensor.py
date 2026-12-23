"""Alerts sensor (LLM): Suricata alert events -> group in code -> LLM -> findings.

Batch: 10 s. Groups per (src_ip, dst_ip, signature) with count and distinct ports.
Usage: python sensors/suricata_sensor.py [path/to/eve.json]     (default: $EVE_PATH)
"""
import os
import sys

from ai_sensor import run_batch
from eve_reader import eve_batches, IFACE_NAME, is_spoofed
from heartbeat import beat
from llm import MODEL
from prompts import ALERTS_PROMPT as SYSTEM_PROMPT
from untrusted import clean
from llm_usage import log_dropped

SENSOR = "alerts"
SOURCE = "suricata_alert"
EVE_PATH = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("EVE_PATH", "../logs/suricata/eve.json")
WINDOW = 10

# Group the alerts by (src_ip, dst_ip, signature_id, spoofed). Each group has count and distinct ports.
def groups_for(alerts):
    """summarize()'s groups, with the key names the findings use."""
    groups = []
    for g in summarize(alerts):
        ports = g.pop("dest_ports", [])
        g["dst_ip"] = g.pop("dest_ip", None)
        g["dst_ports"] = ports
        g["dst_port"] = ports[0] if len(ports) == 1 else None
        groups.append(g)
    return groups


def main():
    print(f"Alerts sensor: watching {EVE_PATH} with model {MODEL}, batches of {WINDOW} s.", flush=True)
    def on_drop(n):
        log_dropped(SENSOR, n, "alert batch full")
    for batch in eve_batches(EVE_PATH, {"alert"}, window_seconds=WINDOW, on_drop=on_drop):
        beat()
        if not batch:
            continue                                  # no LLM call for an empty batch
        groups = groups_for(batch)
        print(f"\n{len(batch)} alerts in {len(groups)} groups -> asking the model ...", flush=True)
        run_batch(SENSOR, SOURCE, SYSTEM_PROMPT, "alerts",
                  f"{len(batch)} Suricata alerts in the last {WINDOW} s, in {len(groups)} groups.",
                  groups)

# Clip and clean untrusted text, without control characters and at most `limit` characters.
def clip(value, limit=200):
    """Untrusted text, without control characters and at most `limit` characters."""
    return clean(value, limit)

# Summarize and group alerts by (src_ip, dst_ip, signature_id, spoofed). Each group has count and distinct ports.
def summarize(alerts, max_groups=20):
    groups = {}
    for a in alerts:
        alert = a.get("alert") if isinstance(a.get("alert"), dict) else {}
        spoofed = is_spoofed(a)
        # Faked and real traffic never share a group (spoofed is a code fact)
        key = (a.get("src_ip"), a.get("dest_ip"), alert.get("signature_id"), spoofed)
        g = groups.get(key)
        if g is None:
            g = {
                "src_ip": a.get("src_ip"),                      # Source IP
                "dest_ip": a.get("dest_ip"),                    # Destination IP
                "signature": clip(alert.get("signature")),      # Alert description
                "signature_id": alert.get("signature_id"),      # Alert ID
                "severity": alert.get("severity"),              # Severity
                "proto": a.get("proto"),                        # Used protocol
                "count": 0,                                     # How many times the alert has occurred
                "dest_ports": set(),                            # Set of attacked ports
                "distinct_dest_ports": 0,                       # How many ports were affected
                "first_seen": a.get("timestamp"),               # When is the alert first seen
                "last_seen": a.get("timestamp"),                # When is the alert last seen
                "in_iface": set(),                              # Router card(s) Suricata saw it on
                "spoofed": spoofed,                             # Inside source seen outside = faked
            }
            groups[key] = g
        g["count"] += 1
        if a.get("dest_port") is not None:
            g["dest_ports"].add(a["dest_port"])
        g["last_seen"] = a.get("timestamp")
        if isinstance(a.get("in_iface"), str) and IFACE_NAME.match(a["in_iface"]):
            g["in_iface"].add(a["in_iface"])

    # Sort alerts by severity and count
    result = sorted(groups.values(), key=lambda g: (
        g["severity"] if isinstance(g["severity"], int) else 9, -g["count"]))
    if len(result) > max_groups:
        log_dropped(SENSOR, len(result) - max_groups, f"more than {max_groups} alert groups")
    for g in result:
        ports = sorted(g["dest_ports"])
        g["distinct_dest_ports"] = len(ports)
        g["dest_ports"] = ports[:15]
        g["in_iface"] = sorted(g["in_iface"])
    return result[:max_groups]



if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")

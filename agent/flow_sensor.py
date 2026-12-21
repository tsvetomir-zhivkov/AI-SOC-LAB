"""Flow sensor (rules only, NO LLM): port scans, host sweeps, connection floods, big transfers.

Per source IP, over the last WINDOW seconds of Suricata flow events, it counts:
distinct destination ports, distinct destination hosts, connections, bytes.
A finding is sent only when a threshold in CONFIG is crossed (once per cooldown).

Note: Suricata writes a flow event when the flow ENDS or times out, so a scan of
closed/dropped ports shows up about 1-2 minutes after it happened.
Usage: python flow_sensor.py [path/to/eve.json]     (default: $EVE_PATH)
"""
import os
import sys
import time

from emit import make_emitter
from eve_reader import eve_batches
from heartbeat import beat
from untrusted import clean, safe_int, safe_ip, safe_port
from windows import Cooldown, Window

# ---- Thresholds: all in one place --------------------------------------------------------
CONFIG = {
    "window_seconds": 180,       # look back this far (flow events arrive late, see above)
    "port_scan_ports": 20,       # distinct destination (host, port) pairs
    "sweep_hosts": 3,            # distinct destination hosts (the lab has only 3 targets)
    "connections": 300,          # flows started in the window
    "bytes": 50_000_000,         # bytes in both directions in the window
    "cooldown_seconds": 300,     # one finding per source and kind every 5 minutes
}
# ------------------------------------------------------------------------------------------

SENSOR = "flow"
EVE_PATH = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("EVE_PATH", "../logs/eve.json")


class FlowTracker:
    """Keeps recent flows per source IP and says which thresholds are crossed."""

    def __init__(self, config=CONFIG):
        self.cfg = config
        self.window = Window(config["window_seconds"])
        self.cooldown = Cooldown(config["cooldown_seconds"])

    def add(self, event, now):
        src = safe_ip(event.get("src_ip"))
        if not src:
            return
        flow = event.get("flow") if isinstance(event.get("flow"), dict) else {}
        self.window.add(src, {
            "dst": safe_ip(event.get("dest_ip")),
            "port": safe_port(event.get("dest_port")),
            "bytes": safe_int(flow.get("bytes_toserver")) + safe_int(flow.get("bytes_toclient")),
            "start": clean(flow.get("start"), 40) or None,
            "end": clean(flow.get("end"), 40) or None,
        }, now)

    def check(self, now):
        """List of finding fields (dicts) for every threshold crossed right now."""
        out, c = [], self.cfg
        for src in self.window.keys(now):
            flows = self.window.items(src, now)
            pairs = {(f["dst"], f["port"]) for f in flows if f["port"] is not None}
            hosts = {f["dst"] for f in flows if f["dst"]}
            total = sum(f["bytes"] for f in flows)
            starts = [f["start"] for f in flows if f["start"]]
            ends = [f["end"] for f in flows if f["end"]]
            base = dict(source="suricata_flow", src_ip=src, count=len(flows),
                        dst_ip=next(iter(hosts)) if len(hosts) == 1 else None,
                        first_seen=min(starts) if starts else None,
                        last_seen=max(ends) if ends else None, confidence=0.9)
            win = c["window_seconds"]
            ports = sorted({p for _, p in pairs})

            if len(pairs) >= c["port_scan_ports"] and self.cooldown.ready((src, "scan"), now):
                out.append({**base, "severity": "high" if len(pairs) >= 100 else "medium",
                            "attack_type": "port_scan", "suggested_action": "ask_human",
                            "title": f"Port scan from {src}: {len(pairs)} ports in {win} s",
                            "evidence": f"{len(pairs)} distinct host:port pairs on {len(hosts)} host(s) "
                                        f"{sorted(hosts)[:5]}; ports {ports[:10]}...{ports[-3:]}"})
            if len(hosts) >= c["sweep_hosts"] and self.cooldown.ready((src, "sweep"), now):
                out.append({**base, "severity": "medium", "attack_type": "host_sweep",
                            "title": f"Host sweep from {src}: {len(hosts)} hosts in {win} s",
                            "evidence": f"contacted hosts {sorted(hosts)[:10]}"})
            if len(flows) >= c["connections"] and self.cooldown.ready((src, "rate"), now):
                out.append({**base, "severity": "medium", "attack_type": "recon",
                            "title": f"High connection rate from {src}: {len(flows)} flows in {win} s",
                            "evidence": f"{len(flows)} flows to {len(hosts)} host(s), {len(ports)} port(s)"})
            if total >= c["bytes"] and self.cooldown.ready((src, "bytes"), now):
                out.append({**base, "severity": "medium", "attack_type": "data_transfer",
                            "title": f"Large transfer by {src}: {total // 1_000_000} MB in {win} s",
                            "evidence": f"{total} bytes in {len(flows)} flows to {sorted(hosts)[:5]}"})
        return out


def main():
    emit = make_emitter(SENSOR)
    tracker = FlowTracker()
    print(f"Flow sensor (rules only): watching {EVE_PATH}, thresholds {CONFIG}", flush=True)
    for batch in eve_batches(EVE_PATH, {"flow"}, window_seconds=10):
        beat()
        now = time.time()
        for event in batch:
            tracker.add(event, now)
        for fields in tracker.check(now):
            emit(**fields)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")

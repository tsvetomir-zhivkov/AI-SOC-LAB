"""Follow a growing log file (eve.json, sshd.log) and hand out new lines or event batches.

Shared by every sensor. It handles:
  - partial lines: Suricata may still be writing a line when we read it
  - rotation: the file is replaced (new inode) or truncated -> reopen from the start
  - start position: from the end (only new events) or from the start
  - idle: yields None regularly, so callers can do periodic work (heartbeat, timers)
"""
import ipaddress
import json
import os
import re
import time

import network

MAX_LINE = 1_000_000      # longer lines are dropped (protects memory against junk)
MAX_BATCH = 5000          # events kept per batch; extra events in one window are dropped


def follow(path, from_start=False, poll=0.5):
    """Yield complete lines from `path` as they appear; yield None while idle."""
    last_wait_msg = 0.0
    while True:
        # Wait until the file exists (Suricata creates eve.json on start)
        while not os.path.exists(path):
            if time.time() - last_wait_msg > 60:
                print(f"Waiting for {path} ...", flush=True)
                last_wait_msg = time.time()
            from_start = True                 # a new file: read it all
            time.sleep(poll)
            yield None

        try:
            f = open(path, "r", encoding="utf-8", errors="replace")
        except OSError as err:
            print(f"Cannot open {path}: {err}", flush=True)
            time.sleep(5)
            yield None
            continue

        with f:
            inode = os.fstat(f.fileno()).st_ino
            if not from_start:
                f.seek(0, os.SEEK_END)
            buffer, skipping = "", False
            while True:
                chunk = f.readline(65536)
                if chunk:
                    if skipping:                      # inside an over-long line: drop it
                        skipping = not chunk.endswith("\n")
                        continue
                    buffer += chunk
                    if buffer.endswith("\n"):
                        yield buffer
                        buffer = ""
                    elif len(buffer) > MAX_LINE:
                        buffer, skipping = "", True
                    continue

                # Nothing new: has the file been rotated or truncated?
                try:
                    st = os.stat(path)
                    rotated = st.st_ino != inode or st.st_size < f.tell()
                except FileNotFoundError:
                    rotated = True
                if rotated:
                    print(f"{path} was rotated, reopening", flush=True)
                    from_start = True
                    break
                time.sleep(poll)
                yield None


def parse(line):
    """One JSON event as a dict, or None if the line is not a JSON object."""
    try:
        event = json.loads(line)
    except (json.JSONDecodeError, RecursionError):
        return None
    return event if isinstance(event, dict) else None


def eve_batches(path, event_types, window_seconds=10, from_start=False, on_drop=None):
    """Every `window_seconds`, yield the list of new events with one of `event_types`.

    The list may be empty: callers use the regular yield as their clock.
    One eve.json can feed several readers, each with its own event types.
    Events beyond MAX_BATCH in one window are dropped; on_drop(count) is told how many.
    """
    types = set(event_types)
    needles = [f'"event_type":"{t}"' for t in types]   # cheap text check before json parsing
    batch, dropped, window_start = [], 0, time.time()
    for line in follow(path, from_start):
        if line and any(n in line for n in needles):
            event = parse(line)
            if event and event.get("event_type") in types:
                if len(batch) < MAX_BATCH:
                    batch.append(event)
                else:
                    dropped += 1
        if time.time() - window_start >= window_seconds:
            if dropped and on_drop:
                on_drop(dropped)
            yield batch
            batch, dropped, window_start = [], 0, time.time()


# ---------------------------------------------------------------- spoofing (code facts)

OUTSIDE_IFACE = os.environ.get("OUTSIDE_IFACE", "eth2")       # the router's outside card
INSIDE_NETS = [ipaddress.ip_network(n) for n in (network.PRIVATE_NET, network.MGMT_NET, "127.0.0.0/8")]
IFACE_NAME = re.compile(r"^[a-z0-9.-]{1,15}$")


def is_spoofed(event):
    """True if an inside source address was seen on the OUTSIDE card: it is faked.
    (Real inside traffic never leaves through the outside card with an inside address.)"""
    if event.get("in_iface") != OUTSIDE_IFACE:
        return False
    try:
        src = ipaddress.ip_address(str(event.get("src_ip")))
    except ValueError:
        return False
    return any(src in net for net in INSIDE_NETS)


def iface_facts(events):
    """Code facts for a group of events: {"in_iface": [cards], "spoofed": any spoofed}."""
    cards = sorted({e.get("in_iface") for e in events
                    if isinstance(e.get("in_iface"), str) and IFACE_NAME.match(e["in_iface"])})
    return {"in_iface": cards, "spoofed": any(is_spoofed(e) for e in events)}


def alert_batches(path, window_seconds=10, from_start=False):
    """Kept for older code: only non-empty batches of alert events."""
    for batch in eve_batches(path, {"alert"}, window_seconds, from_start):
        if batch:
            yield batch


def event_time(ts):
    """Epoch seconds from a Suricata timestamp ("2026-12-21T10:00:00.123456+0000"), or None."""
    import datetime
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.datetime.strptime(str(ts), fmt).timestamp()
        except ValueError:
            continue
    return None

"""Follow a growing log file (eve.json, sshd.log) and hand out new lines or event batches.

Shared by every sensor. It handles:
  - partial lines: Suricata may still be writing a line when we read it
  - rotation: the file is replaced (new inode) or truncated -> reopen from the start
  - start position: from the end (only new events) or from the start
  - idle: yields None regularly, so callers can do periodic work (heartbeat, timers)
"""
import json
import os
import time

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


def eve_batches(path, event_types, window_seconds=10, from_start=False):
    """Every `window_seconds`, yield the list of new events with one of `event_types`.

    The list may be empty: callers use the regular yield as their clock.
    One eve.json can feed several readers, each with its own event types.
    """
    types = set(event_types)
    needles = [f'"event_type":"{t}"' for t in types]   # cheap text check before json parsing
    batch, window_start = [], time.time()
    for line in follow(path, from_start):
        if line and any(n in line for n in needles):
            event = parse(line)
            if event and event.get("event_type") in types and len(batch) < MAX_BATCH:
                batch.append(event)
        if time.time() - window_start >= window_seconds:
            yield batch
            batch, window_start = [], time.time()


def alert_batches(path, window_seconds=10, from_start=False):
    """Kept for older code: only non-empty batches of alert events."""
    for batch in eve_batches(path, {"alert"}, window_seconds, from_start):
        if batch:
            yield batch

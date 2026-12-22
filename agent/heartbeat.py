"""Heartbeat for container health checks.

Programs call beat() in their main loop. Docker runs `python heartbeat.py --check`,
which fails if the last beat is too old (the program is stuck or dead).
"""
import os
import sys
import time

PATH = os.environ.get("HEARTBEAT_FILE", "/tmp/heartbeat")
MAX_AGE = int(os.environ.get("HEARTBEAT_MAX_AGE", "300"))   # longer than the slowest LLM step (60 s x 3)
_last = 0.0


def beat():
    """Touch the heartbeat file (at most every 5 s). Errors are ignored."""
    global _last
    now = time.time()
    if now - _last < 5:
        return
    _last = now
    try:
        with open(PATH, "w") as f:
            f.write(str(int(now)))
    except OSError:
        pass


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        try:
            age = time.time() - os.path.getmtime(PATH)
        except OSError:
            sys.exit(1)
        sys.exit(0 if age < MAX_AGE else 1)
    print(__doc__)

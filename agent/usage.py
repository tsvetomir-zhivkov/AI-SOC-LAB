"""Log every LLM call with the sensor name and token usage, so the cost is visible.
Also log what did NOT happen: skipped calls, dropped events and findings made without AI.

Each record is printed and published to the "llm_usage" Redis stream, with a "kind":
    call      one LLM call (tokens, seconds)
    skipped   an LLM call that was not made (limit reached, 429 pause, API error)
    dropped   events or groups that never reached an LLM (batch full, blocked IP, ...)
    fallback  findings written by simple code rules instead of the LLM
See the totals with:  python llm_cost.py
"""
import datetime
from collections import defaultdict

from redis_bus import publish

STREAM = "llm_usage"
_totals = defaultdict(int)        # tokens used by this process, per sensor


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def _publish(record):
    try:
        publish(STREAM, record)
    except Exception as err:          # cost logging must never stop a sensor
        print(f"  [llm] usage not published: {str(err)[:200]}", flush=True)


def log_usage(sensor, model, usage, seconds=None):
    """Record one LLM call: tokens from the OpenAI-style usage object (may be None) and time taken."""
    prompt = int(getattr(usage, "prompt_tokens", 0) or 0)
    completion = int(getattr(usage, "completion_tokens", 0) or 0)
    total = int(getattr(usage, "total_tokens", 0) or (prompt + completion))
    _totals[sensor] += total
    record = {"kind": "call", "time": _now(), "sensor": sensor, "model": str(model)[:80],
              "prompt_tokens": prompt, "completion_tokens": completion, "total_tokens": total,
              "seconds": None if seconds is None else round(float(seconds), 2)}
    took = "" if seconds is None else f" {seconds:.1f}s"
    print(f"  [llm] {sensor} {model}: in={prompt} out={completion} total={total}{took} "
          f"(this process: {_totals[sensor]})", flush=True)
    _publish(record)


def log_skip(sensor, reason):
    """An LLM call that was not made."""
    print(f"  [llm] {sensor}: call SKIPPED: {reason}", flush=True)
    _publish({"kind": "skipped", "time": _now(), "sensor": sensor, "reason": str(reason)[:200]})


def log_dropped(sensor, count, reason):
    """`count` events/groups that never reached an LLM."""
    if count <= 0:
        return
    print(f"  [llm] {sensor}: {count} DROPPED: {reason}", flush=True)
    _publish({"kind": "dropped", "time": _now(), "sensor": sensor, "count": int(count),
              "reason": str(reason)[:200]})


def log_fallback(sensor, count, reason):
    """`count` findings written by code rules instead of the LLM."""
    print(f"  [llm] {sensor}: {count} finding(s) made WITHOUT AI ({reason})", flush=True)
    _publish({"kind": "fallback", "time": _now(), "sensor": sensor, "count": int(count),
              "reason": str(reason)[:200]})

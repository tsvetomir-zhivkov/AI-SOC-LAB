"""Log every LLM call with the sensor name and token usage, so the cost is visible.
Also log what did NOT happen: skipped calls, dropped events and findings made without AI.

Each record is printed and published to the "llm_usage" Redis stream, with a "kind":
    call      one LLM call (tokens, cached tokens, seconds)
    failed    one try of an LLM call that failed (timeout, 429, 5xx, max_tokens, ...)
    skipped   an LLM call that was not made (limit reached, 429 pause, API error)
    dropped   events or groups that never reached an LLM (batch full, blocked IP, ...)
    fallback  findings written by simple code rules instead of the LLM
See the totals with:  python LLM/llm_cost.py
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
    """Record one LLM call: tokens from Claude's usage object (may be None) and time taken.
    "in" is the WHOLE prompt: uncached + read from the cache + written to the cache."""
    uncached = int(getattr(usage, "input_tokens", 0) or 0)
    cached = int(getattr(usage, "cache_read_input_tokens", 0) or 0)
    cache_write = int(getattr(usage, "cache_creation_input_tokens", 0) or 0)
    prompt = uncached + cached + cache_write
    completion = int(getattr(usage, "output_tokens", 0) or 0)
    total = prompt + completion
    _totals[sensor] += total
    record = {"kind": "call", "time": _now(), "sensor": sensor, "model": str(model)[:80],
              "prompt_tokens": prompt, "completion_tokens": completion, "total_tokens": total,
              "cached_tokens": cached, "cache_write_tokens": cache_write,
              "seconds": None if seconds is None else round(float(seconds), 2)}
    took = "" if seconds is None else f" {seconds:.1f}s"
    print(f"  [llm] {sensor} {model}: in={prompt} (cached={cached}, cache_write={cache_write}) "
          f"out={completion} total={total}{took} (this process: {_totals[sensor]})", flush=True)
    _publish(record)


def log_failed(sensor, model, attempt, tries, seconds, reason):
    """One try of an LLM call that failed: which try, after how long, and why."""
    print(f"  [llm] {sensor} {model}: try {attempt} of {tries} failed after {seconds:.0f} s: {reason}",
          flush=True)
    _publish({"kind": "failed", "time": _now(), "sensor": sensor, "model": str(model)[:80],
              "try": int(attempt), "tries": int(tries), "seconds": round(float(seconds), 2),
              "reason": str(reason)[:200]})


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

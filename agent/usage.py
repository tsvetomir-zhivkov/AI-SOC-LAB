"""Log every LLM call with the sensor name and token usage, so the cost is visible.

Each call is printed and also published to the "llm_usage" Redis stream.
See the totals with:  python llm_cost.py
"""
import datetime
from collections import defaultdict

from redis_bus import publish

STREAM = "llm_usage"
_totals = defaultdict(int)        # tokens used by this process, per sensor


def log_usage(sensor, model, usage):
    """Record one LLM call. `usage` is the OpenAI-style usage object (may be None)."""
    prompt = int(getattr(usage, "prompt_tokens", 0) or 0)
    completion = int(getattr(usage, "completion_tokens", 0) or 0)
    total = int(getattr(usage, "total_tokens", 0) or (prompt + completion))
    _totals[sensor] += total
    record = {"time": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
              "sensor": sensor, "model": str(model)[:80], "prompt_tokens": prompt,
              "completion_tokens": completion, "total_tokens": total}
    print(f"  [llm] {sensor} {model}: in={prompt} out={completion} total={total} "
          f"(this process: {_totals[sensor]})", flush=True)
    try:
        publish(STREAM, record)
    except Exception as err:          # cost logging must never stop a sensor
        print(f"  [llm] usage not published: {str(err)[:200]}", flush=True)

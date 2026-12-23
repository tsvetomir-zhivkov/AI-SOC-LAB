"""Show LLM usage per sensor from the "llm_usage" Redis stream: calls and tokens, and what
did NOT happen: skipped calls (limit, 429, API error), dropped events, findings made without AI.

Usage: python LLM/llm_cost.py [minutes]     (default: everything still in the stream)
Run:  docker compose exec commander python LLM/llm_cost.py 60
"""
import datetime
import json
import sys
from collections import Counter, defaultdict

from redis_bus import r

minutes = int(sys.argv[1]) if len(sys.argv) > 1 else None
start = "-"
if minutes:
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=minutes)
    start = str(int(since.timestamp() * 1000))         # stream ids start with a ms timestamp

calls = defaultdict(lambda: [0, 0, 0, 0, 0.0])         # calls, in, out, total, seconds
other = defaultdict(Counter)                           # sensor -> skipped / dropped / fallback
reasons = Counter()                                    # (kind, reason) -> count
for _id, fields in r.xrange("llm_usage", min=start, max="+"):
    try:
        u = json.loads(fields["data"])
        sensor = str(u["sensor"])[:30]
        kind = u.get("kind", "call")                   # older records have no kind: calls
        if kind == "call":
            t = calls[(sensor, str(u["model"])[:40])]
            t[0] += 1
            t[1] += int(u["prompt_tokens"]); t[2] += int(u["completion_tokens"]); t[3] += int(u["total_tokens"])
            t[4] += float(u.get("seconds") or 0)
        elif kind in ("skipped", "dropped", "fallback"):
            n = 1 if kind == "skipped" else int(u.get("count") or 0)
            other[sensor][kind] += n
            reasons[(kind, str(u.get("reason", ""))[:70])] += n
    except (KeyError, ValueError, TypeError):
        continue

print(f"{'sensor':16} {'model':28} {'calls':>6} {'in':>9} {'out':>8} {'total':>9} {'avg s':>6}")
for (sensor, model), (n, tin, tout, tot, secs) in sorted(calls.items()):
    print(f"{sensor:16} {model:28} {n:6} {tin:9} {tout:8} {tot:9} {secs / n:6.1f}")
if not calls:
    print("(no LLM calls recorded)")

print(f"\n{'sensor':16} {'skipped calls':>14} {'dropped':>9} {'made without AI':>16}")
for sensor, c in sorted(other.items()):
    print(f"{sensor:16} {c['skipped']:14} {c['dropped']:9} {c['fallback']:16}")
if not other:
    print("(nothing skipped, dropped or made without AI)")
for (kind, reason), n in reasons.most_common(10):
    print(f"  {n:6}  {kind:8}  {reason}")

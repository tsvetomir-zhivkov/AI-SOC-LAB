"""Show LLM token usage per sensor, from the "llm_usage" Redis stream.

Usage: python llm_cost.py [minutes]     (default: everything still in the stream)
Run on WSL:  .venv/bin/python llm_cost.py 60
"""
import datetime
import json
import sys
from collections import defaultdict

from redis_bus import r

minutes = int(sys.argv[1]) if len(sys.argv) > 1 else None
start = "-"
if minutes:
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=minutes)
    start = str(int(since.timestamp() * 1000))         # stream ids start with a ms timestamp

totals = defaultdict(lambda: [0, 0, 0, 0])             # calls, in, out, total
for _id, fields in r.xrange("llm_usage", min=start, max="+"):
    try:
        u = json.loads(fields["data"])
        t = totals[(str(u["sensor"])[:30], str(u["model"])[:40])]
        t[0] += 1
        t[1] += int(u["prompt_tokens"]); t[2] += int(u["completion_tokens"]); t[3] += int(u["total_tokens"])
    except (KeyError, ValueError, TypeError):
        continue

print(f"{'sensor':16} {'model':28} {'calls':>6} {'in':>9} {'out':>8} {'total':>9}")
for (sensor, model), (calls, tin, tout, tot) in sorted(totals.items()):
    print(f"{sensor:16} {model:28} {calls:6} {tin:9} {tout:8} {tot:9}")
if not totals:
    print("(no LLM calls recorded)")

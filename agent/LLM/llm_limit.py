"""One shared LLM budget for ALL agents (free-tier limits count per Google/Antropic project).

Settings (.env; empty or 0 = no limit):
    LLM_MAX_PER_MINUTE=15        calls per minute, all agents together
    LLM_MAX_PER_DAY=1000         calls per day (UTC day; Google resets at midnight Pacific)
    LLM_COMMANDER_SAME_PROJECT=1 1 = the commander's key is in the same project (shares the budget)
    LLM_SHARE_HIGH=0.8           ssh and alerts sensors may use up to this share of the budget
    LLM_SHARE_LOW=0.5            flow, http and dns: up to this share

Priority: commander first, then ssh and alerts, then the rest. A lower priority may only
call while the counter is under its share, so the last part of every minute (and day) stays
free for the more important callers. When upgrading to a paid plan, only change .env.

A 429 answer starts a shared PAUSE for as long as the server asks (Retry-After or
"retryDelay"): nobody in the same project calls the LLM until it is over.

Counters live in Redis. INCR is atomic, so several containers can never overspend together:
a caller that goes over the limit takes its count back (DECR). If Redis is down, calls are
allowed: the API's own 429 still protects us.
"""
import datetime
import math
import os
import re
import time

import redis

import redis_bus
from heartbeat import beat

PREFIX = "llm_limit:"


def _number(name, default):
    try:
        return float(os.environ.get(name) or default)
    except ValueError:
        return float(default)


def priority(sensor):
    """0 = commander, 1 = ssh and alerts, 2 = everything else."""
    if sensor == "commander":
        return 0
    if sensor == "alerts" or str(sensor).startswith("ssh"):
        return 1
    return 2


def _scope(sensor):
    """Which budget a caller uses: the shared project, or the commander's own project."""
    same = os.environ.get("LLM_COMMANDER_SAME_PROJECT", "1") != "0"
    return "commander" if sensor == "commander" and not same else "shared"


def caps(sensor):
    """(per minute, per day) this caller may reach; None = no limit."""
    scope = _scope(sensor)
    minute = _number("COMMANDER_MAX_PER_MINUTE" if scope == "commander" else "LLM_MAX_PER_MINUTE", 0)
    day = _number("COMMANDER_MAX_PER_DAY" if scope == "commander" else "LLM_MAX_PER_DAY", 0)
    prio = priority(sensor)
    same = scope == "shared" and os.environ.get("LLM_COMMANDER_SAME_PROJECT", "1") != "0"
    if prio == 0:
        share = 1.0
    elif prio == 1:
        share = _number("LLM_SHARE_HIGH", 0.8) if same else 1.0   # no commander to keep room for
    else:
        share = _number("LLM_SHARE_LOW", 0.5)
    return tuple(None if limit <= 0 else max(0, math.floor(limit * share)) for limit in (minute, day))


def _keys(scope, now):
    day = datetime.datetime.fromtimestamp(now, datetime.timezone.utc).strftime("%Y%m%d")
    return (f"{PREFIX}{scope}:minute:{int(now // 60)}", f"{PREFIX}{scope}:day:{day}",
            f"{PREFIX}{scope}:pause")


def try_acquire(sensor, now=None, client=None):
    """(True, "ok") and one call counted, or (False, reason). Never raises."""
    c = client or redis_bus.r
    now = time.time() if now is None else now
    minute_key, day_key, pause_key = _keys(_scope(sensor), now)
    per_minute, per_day = caps(sensor)
    try:
        pause = c.ttl(pause_key)
        if pause is not None and pause > 0:
            return False, f"paused {pause} s after a 429 from the API"
        taken = []
        for key, cap, ttl, name in ((minute_key, per_minute, 120, "per-minute"),
                                    (day_key, per_day, 2 * 86400, "per-day")):
            if cap is None:
                continue
            count = c.incr(key)
            c.expire(key, ttl)
            taken.append(key)
            if count > cap:
                for k in taken:
                    c.decr(k)
                return False, f"{name} limit reached ({cap} for {sensor}, priority {priority(sensor)})"
        return True, "ok"
    except redis.RedisError as err:
        return True, f"limiter unavailable ({str(err)[:80]}): call allowed"


def wait_seconds(sensor, now=None, client=None):
    """How long until a refused caller can sensibly try again."""
    c = client or redis_bus.r
    now = time.time() if now is None else now
    try:
        pause = c.ttl(_keys(_scope(sensor), now)[2])
    except redis.RedisError:
        pause = 0
    if pause is not None and pause > 0:
        return pause + 1
    return 61 - (now % 60)                    # the next minute


def acquire_waiting(sensor, max_wait, client=None):
    """Wait (up to `max_wait` s) for a slot. For the commander, which must decide. (ok, reason)"""
    deadline = time.time() + max_wait
    while True:
        ok, reason = try_acquire(sensor, client=client)
        if ok:
            return True, reason
        left = deadline - time.time()
        if left <= 0:
            return False, reason
        print(f"  [limit] {sensor}: {reason}; waiting ...", flush=True)
        end = time.time() + min(left, wait_seconds(sensor, client=client))
        while time.time() < end:              # keep the heartbeat alive while waiting
            beat()
            time.sleep(min(5, max(0.1, end - time.time())))


def pause(sensor, seconds, client=None):
    """Start (or extend) the shared pause after a 429. Never shortens a longer pause."""
    c = client or redis_bus.r
    seconds = max(1, min(int(math.ceil(seconds)), 3600))
    key = _keys(_scope(sensor), time.time())[2]
    try:
        current = c.ttl(key)
        if current is None or current < seconds:
            c.set(key, "1", ex=seconds)
    except redis.RedisError as err:
        print(f"  [limit] could not store the pause: {str(err)[:100]}", flush=True)
    return seconds


_RETRY_DELAY = re.compile(r"retry[_ ]?delay\W{0,4}(\d+(?:\.\d+)?)\s*s", re.I)


def retry_after(err, default=60):
    """Seconds the server asked us to wait, from a 429 error (header or Gemini's body)."""
    response = getattr(err, "response", None)
    headers = getattr(response, "headers", None) or {}
    try:
        value = headers.get("retry-after")
        if value:
            return max(1.0, float(value))
    except (TypeError, ValueError):
        pass
    for text in (getattr(err, "body", None), str(err)):
        match = _RETRY_DELAY.search(str(text or ""))
        if match:
            return max(1.0, float(match.group(1)))
    return float(default)

"""Executor: turns the commander's decisions into actions. No AI here: fixed rules in code.

For each decision:
  1. hard limits (firewall.py): the router, gateways and the management network are refused
  2. trust (trust.py): has this kind of decision earned the right to run without you?
       no  -> it waits for you:  python approvals.py approve <id>  /  deny <id>
       yes -> it acts alone; if you undo it (approvals.py unblock <ip>), it loses trust
"""
import datetime
import json
import os
import time

from redis_bus import listen, r
import firewall
import trust

AUDIT_LOG = "actions.jsonl"
APPROVAL_TIMEOUT = int(os.environ.get("APPROVAL_TIMEOUT_MINUTES", "30")) * 60
AUTO_MAX_PER_HOUR = 5          # more automatic actions than this in an hour = something is wrong
PENDING = "pending_approvals"  # Redis hash: approval id -> request waiting for you
AUTO = "auto_actions"          # Redis hash: ip -> what the executor did alone (so you can undo it)
ACTIONS = {"block_ip", "isolate_host"}
auto_times = []                # when recent automatic actions happened


def now_iso():
    return datetime.datetime.now().isoformat(timespec="seconds")


def audit(event, **details):
    """Append one line to the audit log, and print it."""
    record = {"time": now_iso(), "event": event, **details}
    with open(AUDIT_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")
    print(f"  [{event}] " + ", ".join(f"{k}={v}" for k, v in details.items()))


def execute(action, ip, minutes, source):
    """Both actions use the router's block list: block_ip cuts off an attacker,
    isolate_host cuts a lab client off from the other networks."""
    try:
        ok, output = firewall.block(ip, minutes)       # hard limits are checked again inside
    except ValueError as err:
        ok, output = False, f"refused by hard limit: {err}"
    audit("executed" if ok else "execution_failed", action=action, target=ip,
          minutes=minutes, by=source, output=output[:300])
    return ok


def already_handled(action, ip):
    """A reason to skip, if the same action on the same target is active or waiting."""
    if firewall.is_blocked(ip) or r.hexists(AUTO, ip):
        return "target is already blocked"
    for raw in r.hvals(PENDING):
        p = json.loads(raw)
        if p["action"] == action and p["target"] == ip:
            return f"already waiting for your approval (#{p['id']})"
    return None


def auto_allowed():
    hour_ago = time.time() - 3600
    auto_times[:] = [t for t in auto_times if t > hour_ago]
    return len(auto_times) < AUTO_MAX_PER_HOUR


def ask_human(record, reason):
    approval_id = str(r.incr("approval_counter"))
    record = {**record, "id": approval_id, "status": "waiting", "created": time.time()}
    r.hset(PENDING, approval_id, json.dumps(record))
    audit("approval_requested", id=approval_id, action=record["action"], target=record["target"],
          minutes=record["minutes"], category=record["category"], reason=reason)
    print(f"\n  >>> APPROVAL NEEDED #{approval_id}: {record['action']} {record['target']} "
          f"for {record['minutes']} min\n      {record['decision'].get('incident')}\n"
          f"      python approvals.py approve {approval_id}    or    "
          f"python approvals.py deny {approval_id}\n")


def handle_decision(message_id, decision):
    action, ip = decision.get("action"), decision.get("target_ip")
    if action in ("none", "monitor"):
        audit("ignored", id=message_id, action=action)
        return
    if action not in ACTIONS:
        audit("rejected", id=message_id, action=action, reason="unknown action")
        return
    try:
        ip = firewall.check_target(ip)                  # step 1: hard limits
    except (ValueError, TypeError) as err:
        audit("rejected", id=message_id, action=action, target=ip, reason=str(err))
        return
    duplicate = already_handled(action, ip)
    if duplicate:
        audit("skipped_duplicate", action=action, target=ip, reason=duplicate)
        return

    minutes = firewall.clamp_minutes(decision.get("duration_minutes"))
    cat = trust.category(decision)
    trusted, why = trust.is_trusted(cat)                # step 2: earned autonomy
    if trusted and decision.get("needs_human", False):
        trusted, why = False, "the AI itself asked for a human"   # it may always ask, never skip
    if trusted and not auto_allowed():
        trusted, why = False, f"more than {AUTO_MAX_PER_HOUR} automatic actions in the last hour"
    record = {"action": action, "target": ip, "minutes": minutes,
              "category": cat, "decision": decision}

    if not trusted:
        ask_human(record, why)
        return
    if execute(action, ip, minutes, source=f"auto ({why})"):
        auto_times.append(time.time())
        r.hset(AUTO, ip, json.dumps({**record, "created": time.time()}))
        audit("acted_alone", category=cat, target=ip, reason=why,
              undo=f"python approvals.py unblock {ip}")


def check_pending():
    """Carry out what you approved, expire what nobody answered, forget finished auto actions."""
    for raw in r.hvals(PENDING):
        p = json.loads(raw)
        if p["status"] == "approved":
            r.hdel(PENDING, p["id"])
            execute(p["action"], p["target"], p["minutes"], source=f"you (#{p['id']})")
        elif time.time() - p["created"] > APPROVAL_TIMEOUT:
            r.hdel(PENDING, p["id"])
            audit("expired", id=p["id"], action=p["action"], target=p["target"],
                  reason="no answer in time: nothing was done, nothing learned")

    for ip, raw in r.hgetall(AUTO).items():
        a = json.loads(raw)
        if time.time() - a["created"] > a["minutes"] * 60:
            r.hdel(AUTO, ip)                 # the block has expired: nothing left to undo


def main():
    mode = "DRY RUN (no real changes)" if firewall.DRY_RUN else f"router {firewall.ROUTER}"
    print(f"Executor: listening for decisions. Acting on {mode}. Ctrl+C to stop.")
    for item in listen("decisions"):
        if item:
            message_id, decision = item
            try:
                handle_decision(message_id, decision)
            except Exception as err:          # fail safe: an error means no action
                audit("error", id=message_id, error=str(err)[:300])
        try:
            check_pending()                  # runs every few seconds, even when nothing arrives
        except Exception as err:
            audit("error", where="check_pending", error=str(err)[:300])


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")
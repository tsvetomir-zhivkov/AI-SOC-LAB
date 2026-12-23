"""Executor: turns the commander's decisions into actions. No AI here: fixed rules in code.

From the "decisions" stream it reads ONLY a decision_id (consumer group "executor": Redis
remembers what was read, so nothing is lost while the executor is stopped). The decision
itself is loaded from SQLite, and every id is handled once. Then:

  1. hard limits (firewall.py): block_ip and block_port only 10.10.20.0/24, isolate_host only
     the two clients, quarantine_network only the whole private network; never the router,
     gateways or the management network
  2. grounding: the target must appear in a NON-spoofed finding linked to the decision
     (quarantine_network: at least one non-spoofed finding is linked)
  3. duplicate check: already blocked, or already waiting for you
  4. trust (trust.py): has this kind of decision earned the right to run without you?
       isolate_host, quarantine_network and test decisions: never;  needs_human: never
       at most AUTO_MAX_PER_HOUR automatic actions per hour (counted in the database)
       1 in SPOT_CHECK_EVERY trusted decisions still asks you, so trust stays up to date
     no  -> it waits for you:  python administrator/approvals.py approve <id>  /  deny <id>
     yes -> it acts alone; if you undo it (approvals.py unblock / unblock_port), it loses trust
An approved request is carried out within APPROVED_TIMEOUT, or it expires.
Every change goes over SSH to the router (firewall.py). If SSH fails, the action is
"execution_failed" and nothing else happens.
"""
import os
import textwrap

from pydantic import ValidationError

import db
import firewall
import trust
from heartbeat import beat
from redis_bus import ack, listen_group
from schemas import Decision

APPROVAL_TIMEOUT = 5 * 60      # you answer within 5 min: the ONE place (approvals.py, web page)
APPROVED_TIMEOUT = int(os.environ.get("APPROVED_TIMEOUT_MINUTES", "10")) * 60   # we execute
STUCK_EXECUTING = 120          # seconds; "executing" left over from a crash
AUTO_MAX_PER_HOUR = 5          # more automatic actions than this in an hour = something is wrong
SPOT_CHECK_EVERY = 5           # every 5th trusted decision asks you anyway
STREAM, GROUP = "decisions", "executor"
CONSUMER = os.environ.get("EXECUTOR_NAME", "executor-1")
DECISION_FIELDS = ("incident", "risk", "confidence", "reasoning", "action", "target_ip",
                   "duration_minutes", "needs_human", "port")
# How you undo each action (approvals.py)
UNDO = {"block_ip": "unblock {target}", "isolate_host": "unblock {target}",
        "block_port": "unblock_port {target} {port}", "quarantine_network": "unquarantine"}


def audit(event, **details):
    """Write one row to the audit log (table actions), and print it."""
    db.add_action(event, details)
    print(f"  [{event}] " + ", ".join(f"{k}={v}" for k, v in details.items()), flush=True)


def execute(action, ip, minutes, source, port=None):
    """Carry out one action on the router over SSH (hard limits are checked again inside).
    block_ip cuts off an attacker, block_port one attacker from one public port, isolate_host
    a lab client from the other networks (not from the other client: they share one switch),
    quarantine_network the whole private network from the outside.
    Returns True only if the router confirmed it."""
    try:
        if action == "block_port":
            ok, output = firewall.block_port(ip, port, minutes)
        elif action == "quarantine_network":
            ok, output = firewall.quarantine()
        else:
            ok, output = firewall.block(ip, minutes, action)
    except ValueError as err:
        ok, output = False, f"refused by hard limit: {err}"
    details = {"action": action, "target": ip, "minutes": minutes, "by": source, "output": output[:300]}
    if port is not None:
        details["port"] = port
    audit("executed" if ok else "execution_failed", **details)
    return ok


def already_handled(action, ip, port=None):
    """A reason to skip, if the same action on the same target is active or waiting."""
    if action == "block_port":
        if firewall.is_port_blocked(ip, port) or db.active_auto_action(ip, port):
            return f"port {port} is already blocked for this target"
    elif action == "quarantine_network":
        if firewall.is_quarantined():
            return "the private network is already in quarantine"
    elif firewall.is_blocked(ip) or db.active_auto_action(ip):
        return "target is already blocked"
    p = db.open_approval_for(action, ip, port)
    if p:
        return f"already waiting for your approval (#{p['id']}, {p['status']})"
    return None


def auto_allowed():
    """Fewer than AUTO_MAX_PER_HOUR automatic actions in the last hour (from the database,
    so a restart does not reset the count)."""
    return db.count_auto_actions_since(db.iso_ago(3600)) < AUTO_MAX_PER_HOUR


def spot_check_due(category):
    """True for every SPOT_CHECK_EVERY-th trusted decision of a category."""
    return (db.count_trusted_in_category(category) + 1) % SPOT_CHECK_EVERY == 0


def describe(action, target, minutes, port=None):
    """One line for people: 'block_port 10.10.20.10 port 2201 for 30 min'."""
    where = f"{target} port {port}" if port is not None else target
    how_long = "until you undo it" if action == "quarantine_network" else f"for {minutes} min"
    return f"{action} {where} {how_long}"


def ask_human(record, reason, spot_check=False):
    approval_id = db.create_approval(record["decision_id"], record["action"], record["target"],
                                     record["minutes"], record["category"], record["decision"],
                                     spot_check=spot_check, port=record["port"])
    audit("approval_requested", id=approval_id, action=record["action"], target=record["target"],
          port=record["port"], minutes=record["minutes"], category=record["category"], reason=reason)
    print(f"\n  >>> APPROVAL NEEDED #{approval_id}: "
          f"{describe(record['action'], record['target'], record['minutes'], record['port'])}\n"
          f"      {record['decision'].get('incident')}\n"
          + textwrap.fill(record["decision"].get("reasoning") or "-", width=100,
                          initial_indent="      why: ", subsequent_indent="           ") + "\n"
          f"      python administrator/approvals.py approve {approval_id}    or    "
          f"python administrator/approvals.py deny {approval_id}\n", flush=True)


def parse_id(value):
    """A positive int decision id, or None. (bool is refused: int(True) would be 1.)"""
    if isinstance(value, bool):
        return None
    if isinstance(value, str) and value.isascii() and value.isdigit() and len(value) < 19:
        value = int(value)
    if isinstance(value, int) and 0 < value < 2 ** 63:      # SQLite INTEGER range
        return value
    return None


def handle_message(message_id, data):
    """One message from the stream. ONLY its decision_id is used; everything else comes
    from the database, so a forged or replayed message cannot choose an action or target."""
    decision_id = parse_id(data.get("decision_id")) if isinstance(data, dict) else None
    if decision_id is None:
        audit("rejected", message=str(message_id), reason="no valid decision_id in the message")
        return
    row = db.get_decision(decision_id)
    if row is None:
        audit("rejected", message=str(message_id), decision_id=decision_id, reason="unknown decision")
        return
    if not db.claim_decision(decision_id, message_id):
        audit("skipped_seen", message=str(message_id), decision_id=decision_id,
              reason="this decision was already handled")
        return
    handle_decision(decision_id, row)


def handle_decision(decision_id, row):
    """One decision row from the database (already claimed)."""
    fields = {k: row.get(k) for k in DECISION_FIELDS}
    fields["needs_human"] = True if row.get("needs_human") is None else bool(row.get("needs_human"))
    try:
        d = Decision.model_validate(fields)                 # validators run again
    except ValidationError as err:
        audit("rejected", decision_id=decision_id, reason=f"invalid decision: {str(err)[:200]}")
        return
    if d.action in ("none", "monitor"):
        audit("ignored", decision_id=decision_id, action=d.action)
        return
    target = str(firewall.LAB_NET) if d.action == "quarantine_network" else d.target_ip
    try:                                                      # step 1: hard limits
        ip = firewall.check_target(target, d.action)
        port = firewall.check_port(d.port) if d.action == "block_port" else None
    except (ValueError, TypeError) as err:
        audit("rejected", decision_id=decision_id, action=d.action, target=target, reason=str(err))
        return
    if d.action == "quarantine_network":                      # step 2: grounding
        grounded = db.has_real_finding(decision_id)
    else:
        grounded = db.target_in_findings(decision_id, ip, as_victim=(d.action == "isolate_host"),
                                         host=firewall.LAB_CLIENTS.get(ip))
    if not grounded:
        audit("rejected", decision_id=decision_id, action=d.action, target=ip,
              reason="the target is not in this decision's (non-spoofed) findings")
        return
    duplicate = already_handled(d.action, ip, port)           # step 3
    if duplicate:
        audit("skipped_duplicate", decision_id=decision_id, action=d.action, target=ip, reason=duplicate)
        return

    minutes = firewall.clamp_minutes(d.duration_minutes)
    if minutes != d.duration_minutes and d.action in ("block_ip", "block_port", "isolate_host"):
        print(f"  duration changed: {d.duration_minutes} -> {minutes} minutes "
              f"(allowed {firewall.MIN_MINUTES} to {firewall.MAX_MINUTES})", flush=True)
    decision = {**d.model_dump(), "decision_id": decision_id, "model": row.get("model"),
                "created_at": row.get("created_at")}
    cat = trust.category(decision)
    trusted, why = trust.is_trusted(cat)                      # step 4: earned autonomy
    spot_check = False
    if trusted and row.get("model") == trust.TEST_MODEL:
        trusted, why = False, "test decision: always asks"
    if trusted and d.needs_human:
        trusted, why = False, "the AI itself asked for a human"   # it may always ask, never skip
    if trusted and not auto_allowed():
        trusted, why = False, f"more than {AUTO_MAX_PER_HOUR} automatic actions in the last hour"
    if trusted and spot_check_due(cat):
        trusted, why, spot_check = False, f"spot check: 1 in {SPOT_CHECK_EVERY} trusted decisions asks you", True
    record = {"action": d.action, "target": ip, "port": port, "minutes": minutes,
              "category": cat, "decision": decision, "decision_id": decision_id}

    if not trusted:
        ask_human(record, why, spot_check=spot_check)
        return
    if execute(d.action, ip, minutes, source=f"auto ({why})", port=port):
        db.add_auto_action(decision_id, d.action, ip, minutes, cat, decision, port=port)
        audit("acted_alone", category=cat, target=ip, port=port, reason=why,
              undo="python administrator/approvals.py " + UNDO[d.action].format(target=ip, port=port))


def check_pending():
    """Carry out what you approved, expire what nobody answered or carried out in time."""
    approved_too_old = db.iso_ago(APPROVED_TIMEOUT)
    for p in db.approvals_with_status("approved"):
        if (p.get("decided_at") or p["created_at"]) < approved_too_old:
            if db.change_approval(p["id"], "approved", "expired", time_column="done_at"):
                audit("expired", id=p["id"], action=p["action"], target=p["target"],
                      reason=f"approved but not carried out within {APPROVED_TIMEOUT // 60} min: "
                             "nothing was done (approve a new request if it is still needed)")
            continue
        # approved -> executing first: if two executors run, only one gets rowcount 1
        if db.change_approval(p["id"], "approved", "executing", time_column="done_at"):
            ok = execute(p["action"], p["target"], p["minutes"], source=f"you (#{p['id']})",
                         port=p.get("port"))
            db.change_approval(p["id"], "executing", "executed" if ok else "execution_failed",
                               time_column="done_at")
    stuck = db.iso_ago(STUCK_EXECUTING)
    for p in db.approvals_with_status("executing"):          # left over from a crash
        if (p.get("done_at") or p["created_at"]) < stuck and \
                db.change_approval(p["id"], "executing", "execution_failed", time_column="done_at"):
            audit("execution_failed", id=p["id"], target=p["target"],
                  reason="the executor stopped while carrying it out; check: python administrator/approvals.py blocked")
    too_old = db.iso_ago(APPROVAL_TIMEOUT)
    for p in db.approvals_with_status("waiting"):
        if p["created_at"] < too_old and db.change_approval(p["id"], "waiting", "expired"):
            audit("expired", id=p["id"], action=p["action"], target=p["target"],
                  reason="no answer in time: nothing was done, nothing learned")

    db.expire_auto_actions()                 # blocks whose time is over: nothing left to undo


def main():
    mode = "DRY RUN (no real changes)" if firewall.DRY_RUN else f"router {firewall.ROUTER} over SSH"
    print(f"Executor: listening for decisions (group {GROUP}, consumer {CONSUMER}). "
          f"Acting on {mode}. Ctrl+C to stop.", flush=True)
    for item in listen_group(STREAM, GROUP, CONSUMER):
        beat()                               # health check of the container
        if item:
            message_id, data = item
            try:
                handle_message(message_id, data)
            except Exception as err:          # fail safe: an error means no action
                audit("error", message=str(message_id), error=str(err)[:300])
            finally:
                ack(STREAM, GROUP, message_id)   # handled (or refused): never again
        try:
            check_pending()                  # runs every few seconds, even when nothing arrives
        except Exception as err:
            audit("error", where="check_pending", error=str(err)[:300])


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")

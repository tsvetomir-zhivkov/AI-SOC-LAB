"""Your side of the process. Your answers here are what the AI earns trust from.

Usage:
    python approvals.py list                  what is waiting for you
    python approvals.py approve <id> [note]   allow it (the executor carries it out)
    python approvals.py deny <id> [note]      refuse it
    python approvals.py blocked               what the router blocks right now
    python approvals.py unblock <ip> [note]   remove a block (if the executor did it alone: "undone")
    python approvals.py trust                 how much trust each kind of decision has earned
"""
import ipaddress
import json
import sys
import time

from redis_bus import r
import firewall
import trust
from executor import AUTO, PENDING, audit


def show_list():
    items = [json.loads(raw) for raw in r.hvals(PENDING)]
    waiting = [p for p in items if p["status"] == "waiting"]
    if not waiting:
        print("Nothing is waiting for approval.")
    for p in sorted(waiting, key=lambda p: int(p["id"])):
        age = int((time.time() - p["created"]) / 60)
        d = p["decision"]
        print(f"#{p['id']}  {p['action']} {p['target']} for {p['minutes']} min   "
              f"[{d.get('risk')}, {p['category']}, {age} min ago]\n    {d.get('incident')}")


def answer(approval_id, verdict, note):
    raw = r.hget(PENDING, approval_id)
    if raw is None:
        print(f"No waiting request #{approval_id} (already handled or expired?)")
        return
    p = json.loads(raw)
    if p["status"] != "waiting":
        print(f"#{approval_id} is already {p['status']}.")
        return
    trust.record_outcome(p["decision"], verdict, via="cli", note=note)   # code writes the verdict
    if verdict == "approved":
        p["status"] = "approved"
        r.hset(PENDING, approval_id, json.dumps(p))   # the executor carries it out
    else:
        r.hdel(PENDING, approval_id)                 # denied: nothing to do
    audit(verdict, id=approval_id, action=p["action"], target=p["target"], note=note)
    trusted, why = trust.is_trusted(p["category"])
    print(f"#{approval_id} {verdict}. {p['category']}: "
          f"{'TRUSTED' if trusted else 'still asks you'} ({why})")


def unblock(ip, note):
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        sys.exit(f"Not an IP address: {ip}")
    ok, output = firewall.unblock(ip)
    raw = r.hget(AUTO, ip)
    if raw:                                          # it blocked this alone, and you reversed it
        r.hdel(AUTO, ip)
        a = json.loads(raw)
        trust.record_outcome(a["decision"], "undone", via="cli", note=note or "unblocked by hand")
        trusted, why = trust.is_trusted(a["category"])
        print(f"Recorded as a mistake. {a['category']}: "
              f"{'TRUSTED' if trusted else 'asks you again'} ({why})")
    audit("unblocked" if ok else "unblock_failed", target=ip, by="you", output=output[:300])
    print("Unblocked." if ok else f"Failed: {output}")


if __name__ == "__main__":
    args = sys.argv[1:]
    note = " ".join(args[2:])
    if args == ["list"]:
        show_list()
    elif len(args) >= 2 and args[0] in ("approve", "deny"):
        answer(args[1], "approved" if args[0] == "approve" else "denied", note)
    elif args == ["blocked"]:
        print(firewall.blocked()[1] or "(nothing shown)")
    elif len(args) >= 2 and args[0] == "unblock":
        unblock(args[1], note)
    elif args == ["trust"]:
        trust.report()
    else:
        print(__doc__)
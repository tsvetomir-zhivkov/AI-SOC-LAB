"""Your side of the process. Your answers here are what the AI earns trust from.

Run it inside the executor container (it has the router's SSH key):
    docker compose exec executor python administrator/approvals.py <command>

Commands:
    list                            what is waiting for you (and recent results)
    approve <id> [note]             allow it (the executor carries it out)
    deny <id> [note]                refuse it
    blocked                         what the router blocks right now (IPs, ports, quarantine)
    unblock <ip> [note]             remove an IP block or isolation (if the executor did it alone: "undone")
    unblock_port <ip> <port> [note] remove a port block (the same)
    unquarantine [note]             end the quarantine of the private network
    trust                           how much trust each kind of decision has earned
"""
import datetime
import ipaddress
import sys

import db
import firewall
import trust
from executor import APPROVAL_TIMEOUT, APPROVED_TIMEOUT, audit, describe
from untrusted import clean


def show_list():
    waiting = db.approvals_with_status("waiting")
    if not waiting:
        print("Nothing is waiting for approval.")
    now = datetime.datetime.now(datetime.timezone.utc)
    for p in waiting:
        age = int((now - datetime.datetime.fromisoformat(p["created_at"])).total_seconds() / 60)
        d = p["decision"]
        tags = [str(d.get("risk")), p["category"], f"{age} min ago"]
        if p.get("spot_check"):
            tags.append("SPOT CHECK of a trusted kind")
        if d.get("model") == trust.TEST_MODEL:
            tags.append("TEST")
        print(f"#{p['id']}  {describe(p['action'], p['target'], p['minutes'], p.get('port'))}   "
              f"[{', '.join(tags)}]\n    {clean(d.get('incident'), 200)}")
    for p in db.approvals_with_status("approved", "executing", "execution_failed")[-5:]:
        where = p["target"] if p.get("port") is None else f"{p['target']} port {p['port']}"
        print(f"#{p['id']}  {p['action']} {where}: {p['status'].upper()}")


def answer(approval_id, verdict, note):
    p = db.get_approval(approval_id)
    if p is None:
        print(f"No waiting request #{approval_id} (already handled or expired?)")
        return
    if p["status"] != "waiting":
        print(f"#{approval_id} is already {p['status']}.")
        return
    if p["created_at"] < db.iso_ago(APPROVAL_TIMEOUT):      # also when the executor is stopped
        print(f"#{approval_id} is older than {APPROVAL_TIMEOUT // 60} min: too late. "
              f"Nothing was changed and nothing is learned.")
        return
    # waiting -> approved/denied only if nobody answered in the meantime (rowcount check)
    if not db.change_approval(p["id"], "waiting", verdict, note=note or None):
        print(f"#{approval_id} was answered a moment ago: your answer is not applied twice.")
        return
    counted = trust.record_outcome(p["decision"], verdict, via="cli", note=note,
                                   approval_id=p["id"])           # code writes the verdict
    # approved: the executor carries it out; denied: nothing to do
    audit(verdict, id=approval_id, action=p["action"], target=p["target"], note=note)
    if verdict == "approved":
        print(f"#{approval_id} approved: the executor carries it out within "
              f"{APPROVED_TIMEOUT // 60} min, or it expires (is the executor running?).")
    if counted is None:
        print(f"#{approval_id} {verdict}. Test decision: not counted for trust.")
        return
    trusted, why = trust.is_trusted(p["category"])
    print(f"#{approval_id} {verdict}. {p['category']}: "
          f"{'TRUSTED' if trusted else 'still asks you'} ({why})")


def unblock(ip, note):
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        sys.exit(f"Not an IP address: {ip}")
    ok, output = firewall.unblock(ip)
    a = db.active_auto_action(ip) if ok else None     # failed: nothing was changed
    if a and db.undo_auto_action(a["id"]) and \
            trust.record_outcome(a["decision"], "undone", via="cli", note=note or "unblocked by hand"):
        trusted, why = trust.is_trusted(a["category"])
        print(f"Recorded as a mistake. {a['category']}: "
              f"{'TRUSTED' if trusted else 'asks you again'} ({why})")
    audit("unblocked" if ok else "unblock_failed", target=ip, by="you", output=output[:300])
    print("Unblocked." if ok else f"Failed: {output}\nNothing was changed, and nothing is recorded for trust.")


def unblock_port(ip, port, note):
    try:
        ip = str(ipaddress.ip_address(ip))
        port = firewall.check_port(int(port))
    except ValueError as err:
        sys.exit(f"Not valid: {err}")
    ok, output = firewall.unblock_port(ip, port)
    a = db.active_auto_action(ip, port) if ok else None     # failed: nothing was changed
    if a and db.undo_auto_action(a["id"]) and \
            trust.record_outcome(a["decision"], "undone", via="cli", note=note or "port unblocked by hand"):
        trusted, why = trust.is_trusted(a["category"])
        print(f"Recorded as a mistake. {a['category']}: "
              f"{'TRUSTED' if trusted else 'asks you again'} ({why})")
    audit("port_unblocked" if ok else "port_unblock_failed", action="block_port", target=ip, port=port,
          by="you", note=note, output=output[:300])
    print("Port unblocked." if ok else f"Failed: {output}\nNothing was changed, and nothing is recorded for trust.")


def unquarantine(note):
    """quarantine_network never runs alone, so there is no trust to correct here."""
    ok, output = firewall.unquarantine()
    audit("unquarantined" if ok else "unquarantine_failed", action="quarantine_network",
          target=str(firewall.LAB_NET), by="you", note=note, output=output[:300])
    print("Quarantine ended." if ok else f"Failed: {output}")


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
    elif len(args) >= 3 and args[0] == "unblock_port":
        unblock_port(args[1], args[2], " ".join(args[3:]))
    elif len(args) >= 1 and args[0] == "unquarantine":
        unquarantine(" ".join(args[1:]))
    elif args == ["trust"]:
        trust.report()
    else:
        print(__doc__)
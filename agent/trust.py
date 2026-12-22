import datetime
import ipaddress

import db
import network

# Your verdicts are stored in the database table "outcomes"
MIN_CASES = 10         # at least this many answers from you in a category
MIN_APPROVAL = 0.95    # and at least this share of them approved
CLEAN_STREAK = 5       # and none of the last this-many denied or undone
WINDOW = 30            # count only the newest answers, so old results fade out
NEVER_AUTO = {"isolate_host", "quarantine_network"}   # these ALWAYS ask you, whatever the history
TEST_MODEL = "test-script"            # decisions from send_test_decisions.py: never count
GOOD = {"approved"}                    # you agreed
BAD = {"denied", "undone"}             # you refused it, or reversed something it did alone


def category(decision):
    """What kind of decision this is. Trust is earned separately for each kind."""
    if decision.get("action") == "quarantine_network":
        return "quarantine_network:lab"                # no target IP: always the private network
    try:
        ip = ipaddress.ip_address(decision.get("target_ip") or "")
        net = ("attacker" if ip in ipaddress.ip_network("10.10.20.0/24")
               else "lab" if ip in ipaddress.ip_network(network.PRIVATE_NET) else "other")
    except ValueError:
        net = "invalid"
    return f'{decision.get("action")}:{net}'        # e.g. "block_ip:attacker"


def record_outcome(decision, verdict, via, note="", approval_id=None):
    """Write your answer. Called only by approvals.py, at the moment you answer.
    Returns the record, or None for a test decision (not counted)."""
    if verdict not in GOOD | BAD:
        raise ValueError(f"unknown verdict {verdict!r}")
    if decision.get("model") == TEST_MODEL:
        return None                                    # tests never earn or lose trust
    record = {"time": datetime.datetime.now().isoformat(timespec="seconds"),
              "category": category(decision), "verdict": verdict, "via": via,
              "confidence": decision.get("confidence"), "risk": decision.get("risk"),
              "target": decision.get("target_ip"), "incident": decision.get("incident"),
              "note": (note or "")[:500]}
    db.add_outcome(record, approval_id=approval_id)
    return record


def load_outcomes():
    return db.load_outcomes()


def is_trusted(cat):
    """(True/False, reason). Calculated fresh from your answers every time."""
    action = str(cat).split(":")[0]
    if action in NEVER_AUTO:
        return False, f"{action} always asks you (it can never become trusted)"
    answers = [o for o in load_outcomes() if o["category"] == cat][-WINDOW:]
    if len(answers) < MIN_CASES:
        return False, f"only {len(answers)} of {MIN_CASES} answers needed so far"
    rate = sum(o["verdict"] in GOOD for o in answers) / len(answers)
    if rate < MIN_APPROVAL:
        return False, f"approval rate {rate:.0%}, needs {MIN_APPROVAL:.0%}"
    if any(o["verdict"] in BAD for o in answers[-CLEAN_STREAK:]):
        return False, f"one of the last {CLEAN_STREAK} was denied or undone"
    return True, f"{len(answers)} answers, {rate:.0%} approved"


def calibration():
    """How often you agreed, by the confidence the model claimed. Honest models match."""
    buckets = {}
    for o in load_outcomes():
        c = o.get("confidence")
        if not isinstance(c, (int, float)):
            continue
        low = min(int(c * 10), 9) / 10                 # 0.93 -> bucket 0.9
        good, total = buckets.get(low, (0, 0))
        buckets[low] = (good + (o["verdict"] in GOOD), total + 1)
    return dict(sorted(buckets.items()))


def report():
    """Print trust per category, and how honest the model's confidence has been."""
    outcomes = load_outcomes()
    if not outcomes:
        print("No answers recorded yet.")
    for cat in sorted({o["category"] for o in outcomes}):
        trusted, reason = is_trusted(cat)
        print(f"{cat:22} {'TRUSTED' if trusted else 'asks you':9} {reason}")
    if outcomes:
        print("\nWhen the model said ... you agreed:")
        for low, (good, total) in calibration().items():
            print(f"  {low:.1f}-{low + 0.1:.1f}   {good} of {total}  ({good / total:.0%})")


if __name__ == "__main__":
    report()
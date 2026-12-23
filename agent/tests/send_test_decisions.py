"""Send fake commander decisions to test the running executor (by hand, not a unit test).

Each test stores a test finding and a decision (model "test-script": it never counts for
trust and never runs without you), links them, and publishes ONLY the decision_id, like the
real commander. Run it in the executor container (it has the database and Redis):

    docker compose exec executor python tests/send_test_decisions.py          # all tests
    docker compose exec executor python tests/send_test_decisions.py ports    # only block_port

Then compare the executor's log (docker compose logs -f executor) with the "expect" column,
and answer the approval requests:  docker compose exec executor python administrator/approvals.py list
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))   # the agent folder

import db  # noqa: E402
import network  # noqa: E402
from redis_bus import publish  # noqa: E402
from trust import TEST_MODEL  # noqa: E402

C1, C2 = (h["ip"] for h in list(network.HOSTS.values())[:2])     # the first two hosts in network.py
PUB, MGMT_HOST = network.ROUTER_PUBLIC_IP, "10.10.30.2"            # Redis on the management network
PORT1, PORT2 = (h["public_port"] for h in list(network.HOSTS.values())[:2])

# action, target, port, the finding's src_ip, spoofed finding?, what the executor should do
TESTS = [
    ("block_ip", "10.10.20.10", None, "10.10.20.10", False, "approval request (outside attacker)"),
    ("block_ip", "10.10.20.11", None, "10.10.20.11", False, "approval request (another outside address)"),
    ("block_ip", PUB, None, PUB, False, "rejected: the router's public IP"),
    ("block_ip", C2, None, C2, False, "rejected: block_ip never on a lab IP"),
    ("isolate_host", MGMT_HOST, None, MGMT_HOST, False, "rejected: the management network"),
    ("isolate_host", C2, None, C2, False, "approval request (isolate always asks)"),
    ("isolate_host", C1, None, C1, True, "rejected: only a SPOOFED finding names it"),
    ("block_ip", "10.10.20.12", None, "10.10.20.99", False, "rejected: target not in the findings"),
    ("block_ip", "1.2.3.4; nft flush ruleset", None, "10.10.20.10", False, "rejected: not an IP address"),
    ("monitor", None, None, "10.10.20.10", False, "ignored: no action needed"),
    ("quarantine_network", None, None, "10.10.20.10", False,
     f"approval request (quarantine of {network.PRIVATE_NET} always asks)"),
    ("quarantine_network", None, None, C1, True, "rejected: only a SPOOFED finding is linked"),
]

# The same for block_port: one source IP may not reach one public port
PORT_TESTS = [
    ("block_port", "10.10.20.10", PORT1, "10.10.20.10", False, f"approval request (port {PORT1})"),
    ("block_port", "10.10.20.10", PORT2, "10.10.20.10", False, f"approval request (port {PORT2}: another port)"),
    ("block_port", "10.10.20.10", PORT1, "10.10.20.10", False, "skipped_duplicate: already waiting for you"),
    ("block_port", "10.10.20.10", None, "10.10.20.10", False, "rejected: block_port needs a port"),
    ("block_port", "10.10.20.10", 70000, "10.10.20.10", False, "rejected: port out of range"),
    ("block_port", C2, PORT1, C2, False, "rejected: block_port never on a lab IP"),
    ("block_port", PUB, PORT1, PUB, False, "rejected: the router's public IP"),
    ("block_port", "10.10.20.13", PORT1, "10.10.20.99", False, "rejected: target not in the findings"),
    ("block_port", "10.10.20.14", PORT1, "10.10.20.14", True, "rejected: only a SPOOFED finding names it"),
]


def store(action, target, port, src_ip, spoofed, expect):
    finding = {"source": "ssh", "sensor": TEST_MODEL, "severity": "high", "title": f"TEST finding: {expect}",
               "src_ip": src_ip, "attack_type": "brute_force", "spoofed": spoofed,
               "in_iface": "eth2" if spoofed else "eth0"}
    finding_id = db.add_finding(finding)
    decision = {"incident": f"TEST decision: {expect}", "risk": "high", "confidence": 0.95,
                "reasoning": "sent by tests/send_test_decisions.py", "action": action,
                "target_ip": target, "duration_minutes": 30, "needs_human": False, "port": port}
    return db.add_decision(decision, model=TEST_MODEL, finding_ids=[finding_id])


def run(tests):
    print(f"{'id':>5}  {'action':18} {'target':28} {'port':>6}  expect")
    for action, target, port, src_ip, spoofed, expect in tests:
        decision_id = store(action, target, port, src_ip, spoofed, expect)
        publish("decisions", {"decision_id": decision_id})
        print(f"{decision_id:>5}  {action:18} {str(target):28} {str(port or '-'):>6}  {expect}")


if __name__ == "__main__":
    which = sys.argv[1:] or ["all"]
    if which == ["ports"]:
        run(PORT_TESTS)
    elif which == ["all"]:
        run(TESTS + PORT_TESTS)
    else:
        sys.exit(__doc__)
    print("\nSent. Watch: docker compose logs -f executor")

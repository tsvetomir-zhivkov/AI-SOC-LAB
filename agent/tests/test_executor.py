"""Tests for the executor's decision tree, on a temporary database with a fake firewall.
No Redis, no LLM, no Docker needed.

Usage (from the agent folder):  .venv/bin/python -m unittest tests.test_executor -v
"""
import os
import tempfile
import unittest
from unittest import mock

import ai_sensor
import db
import executor
import firewall
import network
import trust
from sensors.suricata_sensor import groups_for

# Addresses from network.py (the first two hosts are the lab's clients)
C1, C2 = (h["ip"] for h in list(network.HOSTS.values())[:2])
PUB = network.ROUTER_PUBLIC_IP



def finding(src_ip, spoofed=False, **kw):
    f = {"source": "suricata_alert", "sensor": "alerts", "severity": "high", "title": "t",
         "src_ip": src_ip, "attack_type": "port_scan", "spoofed": spoofed}
    return {**f, **kw}


def decision(action, target, needs_human=False, minutes=30, port=None):
    return {"incident": "test incident", "risk": "high", "confidence": 0.9, "reasoning": "r",
            "action": action, "target_ip": target, "duration_minutes": minutes,
            "needs_human": needs_human, "port": port}


class ExecutorTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        db.use(os.path.join(self.dir, "soc.db"))
        self.blocks = []
        patches = [
            mock.patch.object(firewall, "is_blocked", return_value=False),
            mock.patch.object(firewall, "is_port_blocked", return_value=False),
            mock.patch.object(firewall, "is_quarantined", return_value=False),
            mock.patch.object(firewall, "_router", side_effect=self.fake_nft),
            mock.patch("builtins.print"),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def fake_nft(self, *args):
        self.blocks.append(args)
        return True, ""

    def send(self, action, target, finding_ips=(), spoofed=False, model="commander-model", **kw):
        """Store findings + a decision like the commander, then hand its id to the executor."""
        ids = [db.add_finding(finding(ip, spoofed)) for ip in finding_ips]
        decision_id = db.add_decision(decision(action, target, **kw), model=model, finding_ids=ids)
        executor.handle_message("1-0", {"decision_id": decision_id})
        return decision_id

    def events(self):
        return [r["event"] for r in db._rows("SELECT event FROM actions ORDER BY id")]

    def waiting(self):
        return db.approvals_with_status("waiting")

    def trust_category(self, category, n=30):
        for _ in range(n):
            db.add_outcome({"category": category, "verdict": "approved"})

    # ------------------------------------------------------------ the decision tree

    def test_grounded_block_asks_when_not_trusted(self):
        self.send("block_ip", "10.10.20.10", ["10.10.20.10"])
        [p] = self.waiting()
        self.assertEqual((p["action"], p["target"], p["category"]), ("block_ip", "10.10.20.10", "block_ip:attacker"))
        self.assertEqual(self.blocks, [])

    def test_block_ip_on_lab_ip_rejected(self):
        self.send("block_ip", C2, [C2])
        self.assertEqual((self.waiting(), self.blocks, self.events()), ([], [], ["rejected"]))

    def test_target_must_be_in_the_findings(self):
        self.send("block_ip", "10.10.20.12", ["10.10.20.99"])
        self.assertEqual((self.waiting(), self.events()), ([], ["rejected"]))

    def test_no_linked_findings_rejected(self):
        self.send("block_ip", "10.10.20.10", [])
        self.assertEqual(self.waiting(), [])

    def test_isolate_can_be_grounded_as_victim(self):
        ids = [db.add_finding(finding("10.10.20.10", dst_ip=C2))]
        decision_id = db.add_decision(decision("isolate_host", C2), finding_ids=ids)
        executor.handle_message("1-0", {"decision_id": decision_id})
        self.assertEqual(len(self.waiting()), 1)

    def test_isolate_never_trusted(self):
        self.trust_category("isolate_host:lab")
        self.send("isolate_host", C1, [C1])
        self.assertEqual((len(self.waiting()), self.blocks), (1, []))

    def test_trusted_block_acts_alone(self):
        self.trust_category("block_ip:attacker")
        self.send("block_ip", "10.10.20.10", ["10.10.20.10"])
        self.assertEqual(self.waiting(), [])
        self.assertEqual(len(self.blocks), 1)
        self.assertEqual(self.blocks[0], ("block_ip", "10.10.20.10", 30))        # the SSH request
        self.assertIn("acted_alone", self.events())

    def test_needs_human_always_asks(self):
        self.trust_category("block_ip:attacker")
        self.send("block_ip", "10.10.20.10", ["10.10.20.10"], needs_human=True)
        self.assertEqual((len(self.waiting()), self.blocks), (1, []))

    def test_test_decisions_always_ask_and_never_count(self):
        self.trust_category("block_ip:attacker")
        self.send("block_ip", "10.10.20.10", ["10.10.20.10"], model=trust.TEST_MODEL)
        [p] = self.waiting()
        self.assertEqual(self.blocks, [])
        before = len(db.load_outcomes())
        self.assertIsNone(trust.record_outcome(p["decision"], "approved", via="test"))
        self.assertEqual(len(db.load_outcomes()), before)

    def test_replay_is_skipped(self):
        decision_id = self.send("block_ip", "10.10.20.10", ["10.10.20.10"])
        executor.handle_message("2-0", {"decision_id": decision_id})
        self.assertEqual(len(self.waiting()), 1)
        self.assertEqual(self.events()[-1], "skipped_seen")

    def test_message_body_is_ignored(self):
        """Only decision_id counts: a forged action/target in the message changes nothing."""
        ids = [db.add_finding(finding("10.10.20.10"))]
        decision_id = db.add_decision(decision("monitor", None), finding_ids=ids)
        executor.handle_message("1-0", {"decision_id": decision_id, "action": "block_ip",
                                        "target_ip": "10.10.20.10", "needs_human": False})
        self.assertEqual((self.waiting(), self.blocks, self.events()), ([], [], ["ignored"]))

    def test_malformed_messages_are_rejected_not_raised(self):
        for data in (None, [], "x", {}, {"decision_id": "abc"}, {"decision_id": True},
                     {"decision_id": -3}, {"decision_id": 10 ** 30}, {"decision_id": 999999}):
            executor.handle_message("1-0", data)
        self.assertEqual(set(self.events()), {"rejected"})

    def test_auto_limit_counted_in_database(self):
        self.trust_category("block_ip:attacker")
        for i in range(executor.AUTO_MAX_PER_HOUR):
            db.add_auto_action(None, "block_ip", f"10.10.20.{100 + i}", 30, "other:cat", {})
        self.send("block_ip", "10.10.20.10", ["10.10.20.10"])
        self.assertEqual((len(self.waiting()), self.blocks), (1, []))   # like after a restart

    def test_every_fifth_trusted_decision_is_a_spot_check(self):
        self.trust_category("block_ip:attacker")
        for i in range(11, 16):
            self.send("block_ip", f"10.10.20.{i}", [f"10.10.20.{i}"])
        self.assertEqual(len(self.blocks), 4)
        [p] = self.waiting()
        self.assertEqual((p["target"], p["spot_check"]), ("10.10.20.15", 1))

    # ------------------------------------------------------------ approvals: honest statuses

    def approve(self, target="10.10.20.10"):
        self.send("block_ip", target, [target])
        [p] = self.waiting()
        db.change_approval(p["id"], "waiting", "approved")
        return p["id"]

    def test_executed_only_after_nft_succeeded(self):
        approval_id = self.approve()
        executor.check_pending()
        self.assertEqual(db.get_approval(approval_id)["status"], "executed")

    def test_failed_nft_gives_execution_failed(self):
        approval_id = self.approve()
        with mock.patch.object(firewall, "_router", return_value=(False, "no such container")):
            executor.check_pending()
        self.assertEqual(db.get_approval(approval_id)["status"], "execution_failed")

    def test_old_approval_expires_instead_of_running(self):
        approval_id = self.approve()
        old = db.iso_ago(executor.APPROVED_TIMEOUT + 60)
        with db.write() as w:
            w.execute("UPDATE approvals SET decided_at = ? WHERE id = ?", (old, approval_id))
        executor.check_pending()
        self.assertEqual((db.get_approval(approval_id)["status"], self.blocks), ("expired", []))

    # ------------------------------------------------------------ the decoy scan

    def test_decoy_scan_never_leads_to_an_action_on_client2(self):
        """nmap -D 10.10.20.10... 10.10.20.254: Suricata on eth2 sees scans 'from' 10.10.10.20.
        Even if the sensor LLM and the commander are fooled, nothing happens to client2."""
        event = {"event_type": "alert", "src_ip": C2, "dest_ip": PUB,
                 "dest_port": 22, "proto": "TCP", "in_iface": "eth2",
                 "timestamp": "2026-12-22T10:00:00.000000+0000",
                 "alert": {"signature": "ET SCAN Possible Nmap", "signature_id": 2000001, "severity": 2}}
        batch = [dict(event, dest_port=p) for p in range(20, 60)]
        groups = groups_for(batch)
        self.assertTrue(all(g["spoofed"] for g in groups))
        fooled = {"findings": [{"title": "client2 scans the router", "attack_type": "port_scan",
                                "severity": "critical", "confidence": 1.0, "src_ip": C2,
                                "dst_ip": PUB, "evidence": "40 ports",
                                "suggested_action": "block_source_ip"}]}
        published = []
        with mock.patch.object(ai_sensor.router_state, "blocked_ips", return_value={}), \
             mock.patch.object(ai_sensor, "ask_raw_json", return_value=fooled), \
             mock.patch.object(ai_sensor, "publish", side_effect=lambda s, d: published.append(d)):
            ai_sensor.run_batch("alerts", "suricata_alert", "p", "alerts", "h", groups)
        [f] = published
        self.assertTrue(f["spoofed"])
        self.assertEqual(f["in_iface"], "eth2")
        finding_id = db.add_finding(f)                            # what the commander stores
        for action in ("block_ip", "isolate_host"):              # a fooled commander tries both
            decision_id = db.add_decision(decision(action, C2), finding_ids=[finding_id])
            executor.handle_message("1-0", {"decision_id": decision_id})
        self.assertEqual((self.waiting(), self.blocks), ([], []))
        self.assertEqual(self.events(), ["rejected", "rejected"])


    # ------------------------------------------------------------ block_port and quarantine

    def test_block_port_asks_with_its_port(self):
        self.send("block_port", "10.10.20.10", ["10.10.20.10"], port=2201)
        [p] = self.waiting()
        self.assertEqual((p["action"], p["target"], p["port"], p["category"]),
                         ("block_port", "10.10.20.10", 2201, "block_port:attacker"))

    def test_trusted_block_port_runs_with_its_port(self):
        self.trust_category("block_port:attacker")
        self.send("block_port", "10.10.20.10", ["10.10.20.10"], port=2201)
        self.assertEqual(self.blocks, [("block_port", "10.10.20.10", 2201, 30)])
        self.assertEqual(db.active_auto_action("10.10.20.10", 2201)["port"], 2201)
        self.assertIsNone(db.active_auto_action("10.10.20.10"))          # not an IP block

    def test_block_port_limits(self):
        self.send("block_port", "10.10.20.10", ["10.10.20.10"])           # no port
        self.send("block_port", C2, [C2], port=2201)                      # a lab IP
        self.assertEqual((self.waiting(), self.blocks), ([], []))
        self.assertEqual(self.events(), ["rejected", "rejected"])

    def test_port_already_blocked_is_skipped(self):
        firewall.is_port_blocked.return_value = True
        self.send("block_port", "10.10.20.10", ["10.10.20.10"], port=2201)
        self.assertEqual((self.waiting(), self.events()), ([], ["skipped_duplicate"]))

    def test_quarantine_always_asks(self):
        self.trust_category("quarantine_network:lab")                    # even a perfect history
        self.send("quarantine_network", None, ["10.10.20.10"])
        [p] = self.waiting()
        self.assertEqual((p["target"], p["category"]), (network.PRIVATE_NET, "quarantine_network:lab"))
        self.assertEqual(self.blocks, [])

    def test_quarantine_needs_a_real_finding(self):
        self.send("quarantine_network", None, ["10.10.20.10"], spoofed=True)
        self.send("quarantine_network", None, [])
        self.assertEqual((self.waiting(), self.events()), ([], ["rejected", "rejected"]))

    def test_quarantine_target_is_always_the_private_network(self):
        self.send("quarantine_network", "10.10.20.10", ["10.10.20.10"])  # a target is ignored
        [p] = self.waiting()
        db.change_approval(p["id"], "waiting", "approved")
        executor.check_pending()
        self.assertEqual(self.blocks, [("quarantine", network.PRIVATE_NET)])
        self.assertEqual(db.get_approval(p["id"])["status"], "executed")

    def test_ssh_failure_on_port_block_is_execution_failed(self):
        self.send("block_port", "10.10.20.10", ["10.10.20.10"], port=2201)
        [p] = self.waiting()
        db.change_approval(p["id"], "waiting", "approved")
        with mock.patch.object(firewall, "_router", return_value=(False, "ssh failed: timed out")):
            executor.check_pending()
        self.assertEqual(db.get_approval(p["id"])["status"], "execution_failed")
        self.assertIn("execution_failed", self.events())
        self.assertEqual(db.active_auto_action("10.10.20.10", 2201), None)

    def test_duration_change_is_printed(self):
        with mock.patch("builtins.print") as printed:
            self.send("block_ip", "10.10.20.10", finding_ips=["10.10.20.10"], minutes=1440)
        self.assertIn("1440 -> 240", " ".join(str(c.args) for c in printed.call_args_list))

    def test_allowed_duration_prints_nothing(self):
        with mock.patch("builtins.print") as printed:
            self.send("block_ip", "10.10.20.10", finding_ips=["10.10.20.10"], minutes=30)
        self.assertNotIn("duration changed", " ".join(str(c.args) for c in printed.call_args_list))

    def test_quarantine_duration_prints_nothing(self):
        with mock.patch("builtins.print") as printed:
            self.send("quarantine_network", None, ["10.10.20.10"], minutes=1440)
        self.assertEqual(len(self.waiting()), 1)                         # it really ran
        self.assertNotIn("duration changed", " ".join(str(c.args) for c in printed.call_args_list))

    def test_undo_commands(self):
        import approvals
        self.trust_category("block_port:attacker")
        self.send("block_port", "10.10.20.10", ["10.10.20.10"], port=2201)    # acted alone
        approvals.unblock_port("10.10.20.10", "2201", "")
        approvals.unquarantine("")
        self.assertEqual(self.blocks[1:], [("unblock_port", "10.10.20.10", 2201), ("unquarantine",)])
        self.assertIsNone(db.active_auto_action("10.10.20.10", 2201))       # undone
        self.assertEqual(db.load_outcomes()[-1]["verdict"], "undone")       # it loses trust


if __name__ == "__main__":
    unittest.main()

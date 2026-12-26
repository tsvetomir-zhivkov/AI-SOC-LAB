"""Tests for Executor/executor.py: check_pending() (what happens to requests after they were
created) and main() (the loop: fail safe, ack every message). Temporary database, fake
firewall, fake stream: no Redis, no SSH.

Usage (from the agent folder):  .venv/bin/python -m unittest tests.test_executor_pending -v
"""
import datetime
import os
import shutil
import tempfile
import unittest
from unittest import mock

import db
import executor
import firewall


def ago(seconds):
    return (datetime.datetime.now(datetime.timezone.utc)
            - datetime.timedelta(seconds=seconds)).isoformat(timespec="seconds")


class PendingTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        db.use(os.path.join(self.dir, "soc.db"))
        self.ssh = []
        self.ok = True
        for p in (mock.patch.object(firewall, "_router", side_effect=self.fake_router),
                  mock.patch("builtins.print")):
            p.start()
            self.addCleanup(p.stop)

    def fake_router(self, *args):
        self.ssh.append(args)
        return self.ok, "" if self.ok else "nft: error"

    def approval(self, status, created=0, decided=None, done=None, action="block_ip",
                 target="10.10.20.10", port=None):
        aid = db.create_approval(None, action, target, 30, f"{action}:attacker", {}, port=port)
        with db.write() as w:
            w.execute("UPDATE approvals SET status=?, created_at=?, decided_at=?, done_at=? WHERE id=?",
                      (status, ago(created), None if decided is None else ago(decided),
                       None if done is None else ago(done), aid))
        return aid

    def status(self, aid):
        return db.get_approval(aid)["status"]

    def events(self):
        return [r["event"] for r in db._rows("SELECT event FROM actions ORDER BY id")]

    # ------------------------------------------------------------ approved requests

    def test_approved_is_carried_out_once(self):
        aid = self.approval("approved", created=60, decided=30)
        executor.check_pending()
        executor.check_pending()                                    # a second round: nothing again
        self.assertEqual(self.status(aid), "executed")
        self.assertEqual(self.ssh, [("block_ip", "10.10.20.10", 30)])

    def test_approved_port_block_sends_its_port(self):
        aid = self.approval("approved", decided=10, action="block_port", port=2201)
        executor.check_pending()
        self.assertEqual((self.status(aid), self.ssh), ("executed", [("block_port", "10.10.20.10", 2201, 30)]))

    def test_router_refuses(self):
        self.ok = False
        aid = self.approval("approved", decided=10)
        executor.check_pending()
        self.assertEqual(self.status(aid), "execution_failed")
        self.assertEqual(self.events(), ["execution_failed"])

    def test_hard_limit_is_checked_again_when_carrying_out(self):
        # a row that somehow names the router: refused by the hard limit, never sent over SSH
        aid = self.approval("approved", decided=10, target="10.10.20.254")
        executor.check_pending()
        self.assertEqual((self.status(aid), self.ssh), ("execution_failed", []))
        [row] = db._rows("SELECT details_json FROM actions")
        self.assertIn("refused by hard limit", row["details_json"])

    def test_approved_long_ago_expires_instead(self):
        aid = self.approval("approved", created=900, decided=executor.APPROVED_TIMEOUT + 60)
        executor.check_pending()
        self.assertEqual((self.status(aid), self.ssh), ("expired", []))

    def test_executing_left_from_a_crash(self):
        stuck = self.approval("executing", created=600, done=executor.STUCK_EXECUTING + 10)
        busy = self.approval("executing", created=600, done=10, target="10.10.20.11")
        executor.check_pending()
        self.assertEqual((self.status(stuck), self.status(busy)), ("execution_failed", "executing"))
        self.assertEqual(self.ssh, [])                              # never carried out twice

    def test_waiting_expires_after_5_minutes(self):
        old = self.approval("waiting", created=executor.APPROVAL_TIMEOUT + 5)
        new = self.approval("waiting", created=60, target="10.10.20.11")
        executor.check_pending()
        self.assertEqual((self.status(old), self.status(new)), ("expired", "waiting"))
        self.assertEqual(db.load_outcomes(), [])                    # nothing learned from silence

    def test_final_states_are_never_touched(self):
        ids = {s: self.approval(s, created=10_000, decided=10_000, done=10_000, target=f"10.10.20.{n}")
               for n, s in enumerate(("executed", "execution_failed", "denied", "expired"), 20)}
        executor.check_pending()
        self.assertEqual({s: self.status(i) for s, i in ids.items()}, {s: s for s in ids})
        self.assertEqual(self.ssh, [])

    def test_automatic_blocks_expire_in_the_database(self):
        a = db.add_auto_action(None, "block_ip", "10.10.20.10", 5, "block_ip:attacker", {})
        b = db.add_auto_action(None, "block_ip", "10.10.20.11", 60, "block_ip:attacker", {})
        with db.write() as w:
            w.execute("UPDATE auto_actions SET expires_at = ? WHERE id = ?", (ago(1), a))
        executor.check_pending()
        rows = {r["id"]: r["status"] for r in db._rows("SELECT id, status FROM auto_actions")}
        self.assertEqual(rows, {a: "expired", b: "active"})
        self.assertIsNone(db.active_auto_action("10.10.20.10"))


class HelpersTest(unittest.TestCase):
    def test_describe(self):
        self.assertEqual(executor.describe("block_ip", "10.10.20.10", 30), "block_ip 10.10.20.10 for 30 min")
        self.assertEqual(executor.describe("block_port", "10.10.20.10", 30, 2201),
                         "block_port 10.10.20.10 port 2201 for 30 min")
        self.assertEqual(executor.describe("quarantine_network", "10.10.10.0/24", 60),
                         "quarantine_network 10.10.10.0/24 until you undo it")

    def test_parse_id_odd_values(self):
        for value in ("١٢", "1e3", " 5", "5 ", "0x10", 1.0, [], {}, "9" * 19, -3, True, False):
            with self.subTest(value=value):
                self.assertIsNone(executor.parse_id(value))
        self.assertEqual(executor.parse_id("0007"), 7)

    def test_every_action_has_an_undo_command(self):
        self.assertEqual(set(executor.UNDO), set(firewall.ACTIONS))


class MainLoopTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        db.use(os.path.join(self.dir, "soc.db"))
        self.acked = []
        for p in (mock.patch.object(executor, "ack", side_effect=lambda s, g, m: self.acked.append(m)),
                  mock.patch.object(executor, "beat"), mock.patch("builtins.print")):
            p.start()
            self.addCleanup(p.stop)

    def run_main(self, items):
        with mock.patch.object(executor, "listen_group", return_value=iter(items)):
            executor.main()

    def test_every_message_is_acked_even_after_an_error(self):
        with mock.patch.object(executor, "handle_message", side_effect=[RuntimeError("boom"), None]):
            self.run_main([("1-0", {"decision_id": 1}), None, ("2-0", {"decision_id": 2})])
        self.assertEqual(self.acked, ["1-0", "2-0"])
        [row] = db._rows("SELECT event, details_json FROM actions")
        self.assertEqual(row["event"], "error")
        self.assertIn("boom", row["details_json"])

    def test_check_pending_runs_on_idle_rounds_and_its_errors_do_not_stop_the_loop(self):
        with mock.patch.object(executor, "check_pending", side_effect=[OSError("db locked"), None, None]) as cp:
            self.run_main([None, None, None])
        self.assertEqual(cp.call_count, 3)
        self.assertEqual([r["event"] for r in db._rows("SELECT event FROM actions")], ["error"])

    def test_unknown_decision_id_is_rejected(self):
        self.run_main([("1-0", {"decision_id": 999})])
        [row] = db._rows("SELECT event, details_json FROM actions")
        self.assertEqual(row["event"], "rejected")
        self.assertIn("unknown decision", row["details_json"])


if __name__ == "__main__":
    unittest.main()

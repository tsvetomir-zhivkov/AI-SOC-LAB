"""The approval time (5 minutes): approvals.answer() and the executor use the same setting.
On a temporary database. No Redis, no SSH, and the executor is not running.

Usage (from the agent folder):  .venv/bin/python -m unittest tests.test_approval_time -v
"""
import os
import shutil
import tempfile
import unittest
from unittest import mock

import approvals
import db
import executor
import firewall

DECISION = {"incident": "SSH brute force", "risk": "high", "confidence": 0.9,
            "reasoning": "many failures", "action": "block_ip", "target_ip": "10.10.20.10",
            "duration_minutes": 30, "needs_human": True}


class ApprovalTimeTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        db.use(os.path.join(self.dir, "soc.db"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.addCleanup(db.use, os.path.join(self.dir, "closed.db"))
        self.printed = mock.patch("builtins.print").start()
        no_ssh = mock.patch.object(firewall, "_router", side_effect=AssertionError("no SSH here"))
        no_ssh.start()
        self.addCleanup(mock.patch.stopall)

    def request(self, minutes_old):
        """A waiting request that was created minutes_old minutes ago."""
        did = db.add_decision(DECISION, model="test-model")
        approval_id = db.create_approval(did, "block_ip", "10.10.20.10", 30, "block_ip:attacker",
                                         {**DECISION, "decision_id": did, "model": "test-model"})
        with db.write() as w:
            w.execute("UPDATE approvals SET created_at = ? WHERE id = ?",
                      (db.iso_ago(minutes_old * 60), approval_id))
        return approval_id

    def text(self):
        return " ".join(str(a) for call in self.printed.call_args_list for a in call.args)

    def test_one_setting_of_5_minutes(self):
        self.assertEqual(executor.APPROVAL_TIMEOUT, 5 * 60)
        self.assertIs(approvals.APPROVAL_TIMEOUT, executor.APPROVAL_TIMEOUT)

    def test_4_minutes_can_be_approved(self):
        approval_id = self.request(4)
        approvals.answer(str(approval_id), "approved", "")
        self.assertEqual(db.get_approval(approval_id)["status"], "approved")
        self.assertEqual([o["verdict"] for o in db.load_outcomes()], ["approved"])

    def test_6_minutes_is_refused_by_answer_without_the_executor(self):
        approval_id = self.request(6)
        before = db.load_outcomes()
        for verdict in ("approved", "denied"):
            with self.subTest(verdict=verdict):
                approvals.answer(str(approval_id), verdict, "")
                self.assertEqual(db.get_approval(approval_id)["status"], "waiting")
                self.assertEqual(db.load_outcomes(), before)          # trust is not affected
        self.assertIn("too late", self.text())

    def test_executor_expires_6_minutes_but_not_4(self):
        old, young = self.request(6), self.request(4)
        executor.check_pending()
        self.assertEqual(db.get_approval(old)["status"], "expired")
        self.assertEqual(db.get_approval(young)["status"], "waiting")


if __name__ == "__main__":
    unittest.main()

"""Tests for the human's tools: administrator/approvals.py, administrator/memory.py and the
DB/db.py command line. ALWAYS on a temporary database (never data/soc.db), fake firewall.

Usage (from the agent folder):  .venv/bin/python -m unittest tests.test_admin_tools -v
"""
import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import approvals
import db
import firewall
import memory
import trust

AGENT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FOLDERS = ("", "LLM", "DB", "Commander", "Executor", "sensors", "prompts", "administrator")
DECISION = {"incident": "SSH brute force", "risk": "high", "confidence": 0.9, "action": "block_ip",
            "target_ip": "10.10.20.10", "model": "claude", "needs_human": True}


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        db.use(os.path.join(self.dir, "soc.db"))
        self.ssh = []
        p = mock.patch.object(firewall, "_router", side_effect=lambda *a: (self.ssh.append(a) or (True, "ok")))
        p.start()
        self.addCleanup(p.stop)

    def out(self, func, *args):
        """What func(*args) prints."""
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            func(*args)
        return buf.getvalue()

    def outcomes(self):
        return [(o["category"], o["verdict"]) for o in db.load_outcomes()]


class ListTest(Base):
    def test_nothing_waiting(self):
        self.assertIn("Nothing is waiting", self.out(approvals.show_list))

    def test_tags_and_results(self):
        db.create_approval(None, "block_ip", "10.10.20.10", 30, "block_ip:attacker", DECISION)
        db.create_approval(None, "block_port", "10.10.20.11", 30, "block_port:attacker",
                           {**DECISION, "model": trust.TEST_MODEL}, spot_check=True, port=2201)
        done = db.create_approval(None, "block_ip", "10.10.20.12", 30, "block_ip:attacker", DECISION)
        db.change_approval(done, "waiting", "approved")
        text = self.out(approvals.show_list)
        self.assertIn("#1  block_ip 10.10.20.10 for 30 min", text)
        self.assertIn("block_port 10.10.20.11 port 2201 for 30 min", text)
        self.assertIn("SPOT CHECK", text)
        self.assertIn("TEST", text)
        self.assertIn(f"#{done}  block_ip 10.10.20.12: APPROVED", text)

    def test_attacker_text_in_the_incident_is_cleaned(self):
        db.create_approval(None, "block_ip", "10.10.20.10", 30, "block_ip:attacker",
                           {**DECISION, "incident": "evil\x1b[2J\x1b]0;owned\x07 title"})
        self.assertNotIn("\x1b", self.out(approvals.show_list))


class AnswerTest(Base):
    def test_unknown_or_bad_ids(self):
        for value in ("999", "abc", "-1", ""):
            with self.subTest(value=value):
                self.assertIn("No waiting request", self.out(approvals.answer, value, "approved", ""))

    def test_approve_records_one_outcome_with_the_note(self):
        aid = db.create_approval(None, "block_ip", "10.10.20.10", 30, "block_ip:attacker", DECISION)
        text = self.out(approvals.answer, str(aid), "approved", "looks right")
        self.assertIn("approved", text)
        [o] = db.load_outcomes()
        self.assertEqual((o["category"], o["verdict"], o["via"], o["note"], o["approval_id"], o["target"]),
                         ("block_ip:attacker", "approved", "cli", "looks right", aid, "10.10.20.10"))
        self.assertEqual(db.get_approval(aid)["note"], "looks right")
        self.assertEqual(self.ssh, [])             # approve never does SSH itself: the executor does

    def test_test_decision_is_not_counted(self):
        aid = db.create_approval(None, "block_ip", "10.10.20.10", 30, "block_ip:attacker",
                                 {**DECISION, "model": trust.TEST_MODEL})
        self.assertIn("not counted", self.out(approvals.answer, str(aid), "denied", ""))
        self.assertEqual(db.load_outcomes(), [])


class UnblockTest(Base):
    def auto(self, target="10.10.20.10", port=None, action="block_ip"):
        decision = {**DECISION, "action": action, "target_ip": target}
        return db.add_auto_action(None, action, target, 30, trust.category(decision), decision, port=port)

    def test_undoing_an_automatic_block_is_a_mistake_for_trust(self):
        for _ in range(12):
            db.add_outcome({"category": "block_ip:attacker", "verdict": "approved"})
        self.assertTrue(trust.is_trusted("block_ip:attacker")[0])
        auto_id = self.auto()
        text = self.out(approvals.unblock, "10.10.20.10", "false positive")
        self.assertIn("Recorded as a mistake", text)
        self.assertEqual(self.ssh, [("unblock_ip", "10.10.20.10")])
        self.assertEqual(db._one("SELECT status FROM auto_actions WHERE id=?", (auto_id,))["status"], "undone")
        self.assertEqual(self.outcomes()[-1], ("block_ip:attacker", "undone"))
        self.assertFalse(trust.is_trusted("block_ip:attacker")[0])

    def test_unblocking_what_you_approved_changes_no_trust(self):
        text = self.out(approvals.unblock, "10.10.20.10", "")
        self.assertEqual((text.strip().splitlines()[-1], self.outcomes()), ("Unblocked.", []))
        self.assertNotIn("mistake", text)

    def test_undo_counts_only_once(self):
        self.auto()
        self.out(approvals.unblock, "10.10.20.10", "")
        self.out(approvals.unblock, "10.10.20.10", "")
        self.assertEqual(self.outcomes(), [("block_ip:attacker", "undone")])

    def test_unblock_port_only_undoes_that_port(self):
        self.auto(port=2201, action="block_port")
        self.auto(port=2202, action="block_port")
        self.out(approvals.unblock_port, "10.10.20.10", "2202", "")
        self.assertEqual(self.ssh, [("unblock_port", "10.10.20.10", 2202)])
        active = [r["port"] for r in db._rows("SELECT port FROM auto_actions WHERE status='active'")]
        self.assertEqual(active, [2201])

    def test_an_ip_unblock_does_not_undo_a_port_block(self):
        self.auto(port=2201, action="block_port")
        self.out(approvals.unblock, "10.10.20.10", "")
        self.assertEqual(self.outcomes(), [])

    def test_bad_values_stop_before_ssh(self):
        for func, args in ((approvals.unblock, ("10.10.20.10; reboot", "")),
                           (approvals.unblock_port, ("10.10.20.10", "0", "")),
                           (approvals.unblock_port, ("10.10.20.10", "22x", "")),
                           (approvals.unblock_port, ("nope", "22", ""))):
            with self.subTest(args=args), self.assertRaises(SystemExit):
                func(*args)
        self.assertEqual(self.ssh, [])

    def test_router_failure_is_reported(self):
        with mock.patch.object(firewall, "_router", return_value=(False, "ssh: connect timed out")):
            self.assertIn("Failed: ssh: connect timed out", self.out(approvals.unblock, "10.10.20.10", ""))
        self.assertEqual(db._rows("SELECT event FROM actions"), [{"event": "unblock_failed"}])

    def test_unquarantine(self):
        self.assertIn("Quarantine ended.", self.out(approvals.unquarantine, "all clear"))
        self.assertEqual(self.ssh, [("unquarantine",)])
        [row] = db._rows("SELECT event, target FROM actions")
        self.assertEqual((row["event"], row["target"]), ("unquarantined", "10.10.10.0/24"))


class MemoryTest(Base):
    def test_lessons_are_stripped_clipped_and_in_order(self):
        memory.add("  first lesson  ")
        memory.add("x" * 400)
        self.assertEqual(memory.recent(), ["first lesson", "x" * 300])
        self.assertEqual(memory.recent(1), ["x" * 300])


class CommandLineTest(unittest.TestCase):
    """The real scripts, started like a person would, on a temporary database."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.env = {**os.environ, "DB_PATH": os.path.join(self.dir, "soc.db"),
                    "PYTHONPATH": os.pathsep.join(os.path.join(AGENT, f) for f in FOLDERS),
                    "REDIS_URL": "redis://127.0.0.1:1/0", "EXECUTOR_DRY_RUN": "1"}

    def run_script(self, *args):
        return subprocess.run([sys.executable, *args], cwd=AGENT, env=self.env,
                              capture_output=True, text=True, timeout=30)

    def test_db_stats_and_ip(self):
        r = self.run_script("DB/db.py", "stats")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("findings", r.stdout)
        self.assertIn('"ip": "10.10.20.10"', self.run_script("DB/db.py", "ip", "10.10.20.10").stdout)
        bad = self.run_script("DB/db.py", "ip", "not-an-ip")
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("Not an IP address", bad.stderr)

    def test_approvals_cli(self):
        self.assertIn("Commands:", self.run_script("administrator/approvals.py").stdout)
        self.assertIn("Nothing is waiting", self.run_script("administrator/approvals.py", "list").stdout)
        self.assertIn("No answers recorded yet", self.run_script("administrator/approvals.py", "trust").stdout)
        r = self.run_script("administrator/approvals.py", "approve", "1")
        self.assertIn("No waiting request #1", r.stdout)

    def test_memory_cli(self):
        self.assertIn("Saved.", self.run_script("administrator/memory.py", "add", "scans", "are", "noise").stdout)
        self.assertEqual(self.run_script("administrator/memory.py", "list").stdout.strip(), "1. scans are noise")


if __name__ == "__main__":
    unittest.main()

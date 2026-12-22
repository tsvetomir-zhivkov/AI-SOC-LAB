"""Tests for db.py on a temporary database. No Redis, no LLM needed.

Usage (from the agent folder):  python -m unittest tests.test_db -v
"""
import json
import multiprocessing
import os
import tempfile
import unittest

import db


def _writer(path, n, name):
    """Runs in another process: many small writes, like the executor and the commander."""
    db.use(path)
    for i in range(n):
        db.add_action("concurrency_test", {"target": "10.10.20.10", "writer": name, "i": i})
        db.add_finding({"source": "ssh", "severity": "low", "title": f"{name} {i}",
                        "src_ip": "10.10.20.10"})


class DbTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "soc.db")
        db.use(self.path)

    def test_port_is_stored_and_matched(self):
        d = db.add_decision({"incident": "x", "action": "block_port", "target_ip": "10.10.20.10",
                             "port": 2201, "needs_human": False})
        self.assertEqual(db.get_decision(d)["port"], 2201)
        db.create_approval(d, "block_port", "10.10.20.10", 30, "block_port:attacker", {}, port=2201)
        self.assertIsNotNone(db.open_approval_for("block_port", "10.10.20.10", 2201))
        self.assertIsNone(db.open_approval_for("block_port", "10.10.20.10", 22))
        db.add_auto_action(d, "block_port", "10.10.20.10", 30, "block_port:attacker", {}, port=2201)
        self.assertIsNone(db.active_auto_action("10.10.20.10"))          # an IP block has no port
        self.assertEqual(db.active_auto_action("10.10.20.10", 2201)["port"], 2201)

    def test_migration_to_version_3_adds_the_port(self):
        db.conn()
        c = db.conn()
        for table in db.PORT_TABLES:                                       # make it a v2 database
            c.execute(f"ALTER TABLE {table} DROP COLUMN port")
        c.execute("DELETE FROM schema_version WHERE version = 3")
        db.use(self.path)                                                  # open it again
        for table in db.PORT_TABLES:
            cols = {row[1] for row in db.conn().execute(f"PRAGMA table_info({table})")}
            self.assertIn("port", cols)
        versions = {row[0] for row in db.conn().execute("SELECT version FROM schema_version")}
        self.assertIn(3, versions)

    def test_schema_created(self):
        stats = db.stats()
        for table in ("findings", "decisions", "decision_findings", "approvals", "auto_actions",
                      "actions", "outcomes", "lessons", "ip_profiles"):
            self.assertIn(table, stats)
        mode = db.conn().execute("PRAGMA journal_mode").fetchone()[0]
        self.assertEqual(mode, "wal")

    def test_approval_only_once(self):
        a = db.create_approval(None, "block_ip", "10.10.20.10", 30, "block_ip:attacker", {"x": 1})
        self.assertTrue(db.change_approval(a, "waiting", "approved"))
        self.assertFalse(db.change_approval(a, "waiting", "approved"))     # second answer refused
        self.assertFalse(db.change_approval(a, "waiting", "denied"))
        self.assertTrue(db.change_approval(a, "approved", "executed"))
        self.assertFalse(db.change_approval(a, "approved", "executed"))    # never executed twice
        self.assertEqual(db.get_approval(a)["decision"], {"x": 1})

    def test_auto_action_undo_once(self):
        a = db.add_auto_action(None, "block_ip", "10.10.20.10", 30, "block_ip:attacker", {})
        self.assertEqual(db.active_auto_action("10.10.20.10")["id"], a)
        self.assertTrue(db.undo_auto_action(a))
        self.assertFalse(db.undo_auto_action(a))
        self.assertIsNone(db.active_auto_action("10.10.20.10"))

    def test_decision_links_and_history(self):
        f = db.add_finding({"source": "ssh", "severity": "high", "title": "brute force",
                            "src_ip": "10.10.20.10"}, stream_id="1-0")
        self.assertEqual(db.add_finding({"source": "ssh", "severity": "high", "title": "dup",
                                         "src_ip": "10.10.20.10"}, stream_id="1-0"), f)
        d = db.add_decision({"incident": "x", "action": "block_ip", "target_ip": "10.10.20.10",
                             "needs_human": True}, model="m", finding_ids=[f])
        self.assertEqual(db.recent_decisions(5)[-1]["id"], d)
        self.assertEqual(db.recent_decisions(5)[-1]["n_findings"], 1)
        self.assertIn("1 findings", db.ip_summary_line("10.10.20.10"))
        for i in range(200):
            db.add_finding({"source": "ssh", "severity": "low", "title": "t" * 150,
                            "src_ip": "10.10.20.10"})
        h = db.ip_history("10.10.20.10")
        self.assertLessEqual(len(json.dumps(h, default=str)), db.MAX_HISTORY_CHARS)

    def test_bad_ip_refused(self):
        with self.assertRaises(ValueError):
            db.ip_history("10.10.20.10' OR '1'='1")

    def test_outcomes_shape(self):
        db.add_outcome({"category": "block_ip:attacker", "verdict": "approved", "confidence": 0.9})
        o = db.load_outcomes()[0]
        self.assertEqual((o["category"], o["verdict"]), ("block_ip:attacker", "approved"))
        self.assertIn("time", o)

    def test_two_writers_at_once(self):
        db.stats()                                  # create the schema first
        ctx = multiprocessing.get_context("spawn")
        procs = [ctx.Process(target=_writer, args=(self.path, 300, f"w{i}")) for i in range(2)]
        for p in procs:
            p.start()
        for p in procs:
            p.join(120)
        self.assertEqual([p.exitcode for p in procs], [0, 0])   # nobody hit "database is locked"
        self.assertEqual(db.stats()["actions"], 600)


if __name__ == "__main__":
    unittest.main()

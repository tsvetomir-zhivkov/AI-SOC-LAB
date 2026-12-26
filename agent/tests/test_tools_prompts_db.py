"""Tests for three things the other test files do not cover yet:
  - Commander/tools.py: tail_lines() and recent_events() on odd log files
  - prompts/prompts.py + network.py: the fixed rules for every prompt text
  - DB/db.py: the read-only mode of the SSH sensors, the ip_profiles view, ip_history's limit

Usage (from the agent folder):  .venv/bin/python -m unittest tests.test_tools_prompts_db -v
"""
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from unittest import mock

import db
import network
import prompts
import tools

ATTACKER = "10.10.20.10"


class TailTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.path = os.path.join(self.dir, "log")

    def write(self, text, mode="w"):
        with open(self.path, mode, encoding="utf-8", errors="surrogateescape") as f:
            f.write(text)

    def test_last_lines(self):
        self.write("".join(f"line {i}\n" for i in range(100)))
        self.assertEqual(tools.tail_lines(self.path, 3), ["line 97", "line 98", "line 99"])

    def test_the_cut_first_line_is_left_out(self):
        self.write("A" * 50 + "\n" + "second\nthird\n")
        self.assertEqual(tools.tail_lines(self.path, 10, max_bytes=20), ["second", "third"])

    def test_broken_utf8_does_not_crash(self):
        with open(self.path, "wb") as f:
            f.write(b"ok\n\xff\xfe bad bytes\n")
        self.assertEqual(tools.tail_lines(self.path, 5)[1], "\ufffd\ufffd bad bytes")


class RecentEventsTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.path = os.path.join(self.dir, "eve.json")
        p = mock.patch.object(tools, "EVE_PATH", self.path)
        p.start()
        self.addCleanup(p.stop)

    def write(self, lines):
        with open(self.path, "w") as f:
            f.write("\n".join(lines) + "\n")

    def test_junk_lines_are_skipped(self):
        good = json.dumps({"event_type": "alert", "src_ip": ATTACKER, "dest_ip": "10.10.10.10",
                           "alert": {"signature": "LAB ping"}})
        self.write(["not json", "[1, 2]", '"text"', "{broken", good, json.dumps({"src_ip": None})])
        [e] = tools.recent_events(ATTACKER)
        self.assertEqual(e["alert"], "LAB ping")

    def test_newest_first_and_limit_clamped(self):
        self.write([json.dumps({"event_type": "flow", "src_ip": ATTACKER, "dest_port": n,
                                "timestamp": str(n)}) for n in range(80)])
        events = tools.recent_events(ATTACKER, limit=500)
        self.assertEqual(len(events), 50)                       # at most 50, whatever is asked
        self.assertEqual(events[0]["dest"], f"None:79")
        self.assertEqual(len(tools.recent_events(ATTACKER, limit=-3)), 1)

    def test_attacker_text_is_clipped_and_cleaned(self):
        self.write([json.dumps({"event_type": "http", "src_ip": ATTACKER,
                                "http": {"http_method": "GET", "url": "/" + "A" * 5000 + "\x1b[2J",
                                         "http_user_agent": "x\ny"}})])
        [e] = tools.recent_events(ATTACKER)
        self.assertLessEqual(len(e["http"]), 203)
        self.assertNotIn("\n", json.dumps(e).replace("\\n", "\n").split('"http"')[1][:250])

    def test_bad_arguments(self):
        self.write([])
        for kwargs in ({"ip": "../../etc/passwd"}, {"ip": ATTACKER, "event_type": "file"},
                       {"ip": ATTACKER, "suspicious_only": "yes"}, {"ip": ATTACKER, "limit": "many"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                tools.recent_events(**kwargs)

    def test_missing_log_is_an_error_for_the_model(self):
        with self.assertRaises(OSError):            # run_tool turns it into {"error": ...}
            tools.recent_events(ATTACKER)

    def test_tool_definitions_match_the_functions(self):
        for d in tools.TOOL_DEFINITIONS:
            with self.subTest(tool=d["name"]):
                self.assertIn(d["name"], tools.TOOLS)
                self.assertTrue(d["strict"])
                self.assertFalse(d["input_schema"]["additionalProperties"])
                names = " ".join(d["input_schema"]["properties"]).lower()
                for word in ("path", "file", "dir", "command"):
                    self.assertNotIn(word, names)


class PromptRulesTest(unittest.TestCase):
    """The user's fixed decisions about prompt texts."""

    def all_prompts(self):
        return {name: getattr(prompts, name) for name in dir(prompts)
                if name.isupper() and isinstance(getattr(prompts, name), str)}

    def test_no_prompt_names_the_attacker_network(self):
        for name, text in self.all_prompts().items():
            with self.subTest(prompt=name):
                self.assertNotIn("10.10.20.0", text)
                self.assertNotIn("10.10.20.10", text)
        self.assertNotIn("10.10.20.0", network.NETWORK_TEXT)

    def test_every_sensor_prompt_ends_with_the_common_rules(self):
        for name in ("ALERTS_PROMPT", "FLOW_PROMPT", "DNS_PROMPT", "HTTP_PROMPT", "SSH_PROMPT"):
            with self.subTest(prompt=name):
                self.assertTrue(getattr(prompts, name).endswith(prompts.COMMON_RULES))

    def test_commander_prompt_names_every_protected_address(self):
        for ip in (network.ROUTER_INSIDE_IP, network.ROUTER_PUBLIC_IP, network.ROUTER_MGMT_IP,
                   network.MGMT_NET, "10.10.10.1", "10.10.30.1", *(h["ip"] for h in network.HOSTS.values())):
            with self.subTest(ip=ip):
                self.assertIn(ip, prompts.COMMANDER_PROMPT)

    def test_prompts_tell_the_short_limits(self):
        self.assertIn("80 characters", prompts.COMMON_RULES)
        self.assertIn("250 characters", prompts.COMMON_RULES)
        self.assertIn("80 characters", prompts.SHORTER)

    def test_prompts_have_no_control_characters(self):
        for name, text in self.all_prompts().items():
            with self.subTest(prompt=name):
                self.assertFalse([c for c in text if ord(c) < 32 and c != "\n"])


class DatabaseModesTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "soc.db")
        db.use(self.path)
        self.addCleanup(db.use, self.path)

    def finding(self, n=0, **kw):
        return {"source": "ssh", "sensor": "ssh-client1", "severity": "high", "title": f"t{n}",
                "src_ip": ATTACKER, "dst_ip": "10.10.10.10", "failed_logins": 4, **kw}

    def test_read_only_mode_reads_but_never_writes(self):
        db.add_finding(self.finding())
        db.use(self.path)
        with mock.patch.object(db, "READ_ONLY", True):
            self.assertEqual(db.ssh_failed_since(ATTACKER, "2000-01-01"), 4)
            with self.assertRaises(sqlite3.OperationalError):
                db.add_finding(self.finding())
        db.use(self.path)
        self.assertEqual(db.stats()["findings"], 1)

    def test_read_only_mode_never_creates_a_database(self):
        db.use(os.path.join(self.dir, "missing.db"))
        with mock.patch.object(db, "READ_ONLY", True), self.assertRaises(sqlite3.OperationalError):
            db.conn()
        self.assertFalse(os.path.exists(os.path.join(self.dir, "missing.db")))

    def test_ip_profile_view(self):
        f1 = db.add_finding(self.finding(1))
        d = db.add_decision({"action": "block_ip", "target_ip": ATTACKER, "incident": "x"}, finding_ids=[f1])
        db.add_action("executed", {"action": "block_ip", "target": ATTACKER})
        db.add_outcome({"category": "block_ip:attacker", "verdict": "approved", "target": ATTACKER})
        p = db.ip_profile(ATTACKER)
        self.assertEqual((p["n_findings"], p["n_decisions"], p["n_blocks"], p["last_action"], p["last_verdict"]),
                         (1, 1, 1, "executed block_ip", "approved"))
        self.assertEqual(db.ip_profile("10.10.10.10")["n_findings"], 1)     # as a destination too
        self.assertIsNone(db.ip_profile("10.10.20.99"))
        self.assertIn("1 findings, 1 decisions", db.ip_summary_line(ATTACKER))
        self.assertIsNone(db.ip_summary_line("10.10.20.99"))
        self.assertTrue(d)

    def test_ip_history_stays_under_the_limit_and_keeps_the_newest(self):
        for n in range(40):
            db.add_finding(self.finding(n, title=f"t{n} " + "<>" * 60))
            db.add_decision({"action": "monitor", "target_ip": ATTACKER, "incident": "i" * 150})
            db.add_action("executed", {"action": "block_ip", "target": ATTACKER, "note": "n" * 100})
        h = db.ip_history(ATTACKER)
        self.assertLessEqual(db._escaped_len(h), db.MAX_HISTORY_CHARS)
        if h["recent_findings"]:
            self.assertTrue(h["recent_findings"][0]["title"].startswith("t39"))
        self.assertEqual(h["profile"]["n_findings"], 40)

    def test_ip_history_days_are_clamped(self):
        self.assertEqual(db.ip_history(ATTACKER, days=0)["days"], 1)
        self.assertEqual(db.ip_history(ATTACKER, days=10_000)["days"], 90)
        with self.assertRaises(ValueError):
            db.ip_history("10.10.20.10' OR 1=1 --")

    def test_sql_text_in_data_is_just_text(self):
        evil = "x'); DROP TABLE findings; --"
        db.add_finding(self.finding(title=evil, evidence=evil))
        self.assertEqual(db._rows("SELECT title FROM findings")[0]["title"], evil)
        self.assertEqual(db.stats()["findings"], 1)

    def test_same_stream_id_is_stored_once(self):
        a = db.add_finding(self.finding(), stream_id="5-0")
        b = db.add_finding(self.finding(), stream_id="5-0")
        self.assertEqual((a, db.stats()["findings"]), (b, 1))

    def test_foreign_keys_are_enforced(self):
        with self.assertRaises(sqlite3.IntegrityError):
            db.add_decision({"action": "monitor"}, finding_ids=[12345])
        self.assertEqual(db.stats()["decisions"], 0)               # rolled back as a whole

    def test_wal_mode(self):
        self.assertEqual(db.conn().execute("PRAGMA journal_mode").fetchone()[0], "wal")


if __name__ == "__main__":
    unittest.main()

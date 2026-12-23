"""Test: ip_history fits in the commander's tool result even when the text is full of < and >.

Usage (from the agent folder):  .venv/bin/python -m unittest tests.test_ip_history -v
"""
import json
import os
import tempfile
import unittest

import db
from agent_loop import tool_content
from untrusted import clean

IP = "10.10.20.10"


class IpHistoryEscapedTest(unittest.TestCase):
    def setUp(self):
        db.use(os.path.join(tempfile.mkdtemp(), "soc.db"))

    def test_titles_full_of_angle_brackets_still_reach_the_ai(self):
        for i in range(10):
            db.add_finding({"source": "http", "sensor": "http", "severity": "high",
                            "title": "<" * 150, "src_ip": IP, "attack_type": "xss"})
        data = json.loads(tool_content(db.ip_history(IP)))
        self.assertNotIn("error", data)                                  # the history, not an error
        history = data["untrusted_data"]
        self.assertEqual(history["ip"], IP)
        findings = history["recent_findings"]
        self.assertGreater(len(findings), 0)
        self.assertLess(len(findings), 5)                                # some had to go
        for f in findings:                                               # whole titles, never cut
            self.assertEqual(f["title"], clean("<" * 150, 120))          # as clean() made it


if __name__ == "__main__":
    unittest.main()

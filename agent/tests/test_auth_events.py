"""Tests for auth_events: one host per call (required, only client1, client2 or router),
newest lines first.

Usage (from the agent folder):  .venv/bin/python -m unittest tests.test_auth_events -v
"""
import os
import tempfile
import unittest
from unittest import mock

import tools

IP = "10.10.20.10"


def write_log(folder, host, n):
    """`n` sshd lines for IP on `host`, oldest first, like sshd writes them."""
    os.makedirs(os.path.join(folder, host))
    with open(os.path.join(folder, host, "sshd.log"), "w") as f:
        for i in range(n):
            f.write(f"Failed password for root from {IP} port {40000 + i} ssh2 {host}-{i}\n")


def last_word(lines):
    return [l["line"].split()[-1] for l in lines]


class AuthEventsTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        write_log(self.dir, "client1", 30)
        write_log(self.dir, "router", 3)
        patch = mock.patch.object(tools, "SSH_LOG_DIR", self.dir)
        patch.start()
        self.addCleanup(patch.stop)

    def test_host_is_required(self):
        schema = next(t for t in tools.TOOL_DEFINITIONS if t["name"] == "auth_events")["input_schema"]
        self.assertIn("host", schema["required"])
        with self.assertRaises(TypeError):
            tools.auth_events(IP)                                         # no host: not allowed

    def test_only_the_three_hosts(self):
        tool = next(t for t in tools.TOOL_DEFINITIONS if t["name"] == "auth_events")
        self.assertEqual(tool["input_schema"]["properties"]["host"]["enum"],
                         ["client1", "client2", "router"])
        self.assertIn("call it once for each host in the same step", tool["description"])
        for bad in ("client3", "../client1", "", None):
            self.assertIn("error", tools.auth_events(IP, host=bad))

    def test_newest_lines_first(self):
        self.assertEqual(last_word(tools.auth_events(IP, host="client1", limit=3)),
                         ["client1-29", "client1-28", "client1-27"])
        self.assertEqual(last_word(tools.auth_events(IP, host="router")),
                         ["router-2", "router-1", "router-0"])

    def test_one_host_only(self):
        lines = tools.auth_events(IP, host="router", limit=50)
        self.assertEqual({l["host"] for l in lines}, {"router"})

    def test_known_host_without_a_log(self):
        self.assertIn("error", tools.auth_events(IP, host="client2"))     # no client2 folder here


if __name__ == "__main__":
    unittest.main()

"""Tests for Executor/router_state.py: reading router-state/blocked.json, written every 10 s
by the router's export_state.sh. The sensors use it to skip IPs that are blocked right now.

Usage (from the agent folder):  .venv/bin/python -m unittest tests.test_router_state -v
"""
import json
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

import router_state


def nft_set(elems, name="blocked"):
    return {"nftables": [{"metainfo": {"version": "1.0.9"}},
                         {"set": {"family": "inet", "name": name, "table": "lab",
                                  "type": "ipv4_addr", "elem": elems}}]}


class ParseTest(unittest.TestCase):
    def test_elements_with_timeout_and_counter(self):
        data = nft_set([{"elem": {"val": "10.10.20.10", "timeout": 1800, "expires": 1700,
                                  "counter": {"packets": 12, "bytes": 720}}}])
        self.assertEqual(router_state.parse_blocked(data, 1000.0),
                         {"10.10.20.10": {"packets": 12, "since": 900.0}})   # blocked 100 s ago

    def test_plain_addresses(self):
        self.assertEqual(router_state.parse_blocked(nft_set(["10.10.20.11"]), 50.0),
                         {"10.10.20.11": {"packets": 0, "since": 50.0}})

    def test_junk_is_skipped(self):
        data = nft_set(["not an ip", {"elem": {"val": "1.2.3.4; rm -rf /"}}, 7, None,
                        {"elem": {"val": "10.10.20.12", "counter": "lots"}}])
        self.assertEqual(list(router_state.parse_blocked(data, 0)), ["10.10.20.12"])

    def test_other_sets_and_odd_shapes_give_nothing(self):
        for data in (nft_set(["10.10.20.10"], name="blocked_ports"), {"nftables": "x"}, [], None,
                     {"nftables": [{"set": "x"}, 5]}, {}):
            with self.subTest(data=data):
                self.assertEqual(router_state.parse_blocked(data, 0), {})

    def test_negative_age_never_moves_since_into_the_future(self):
        data = nft_set([{"elem": {"val": "10.10.20.10", "timeout": 60, "expires": 600}}])
        self.assertEqual(router_state.parse_blocked(data, 100.0)["10.10.20.10"]["since"], 100.0)


class FileTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        for p in (mock.patch.object(router_state, "STATE_DIR", self.dir),
                  mock.patch.dict(router_state._cache, {"at": 0.0, "blocks": {}}),
                  mock.patch("builtins.print")):
            p.start()
            self.addCleanup(p.stop)
        self.path = os.path.join(self.dir, "blocked.json")

    def write(self, data, age=0):
        with open(self.path, "w") as f:
            f.write(data if isinstance(data, str) else json.dumps(data))
        t = time.time() - age
        os.utime(self.path, (t, t))

    def test_fresh_file(self):
        self.write(nft_set(["10.10.20.10"]))
        self.assertEqual(list(router_state.blocked_ips()), ["10.10.20.10"])

    def test_stale_file_means_unknown(self):
        self.write(nft_set(["10.10.20.10"]), age=router_state.STALE_AFTER + 30)
        self.assertEqual(router_state.blocked_ips(), {})

    def test_missing_or_broken_file_means_unknown(self):
        self.assertEqual(router_state.blocked_ips(), {})
        router_state._cache["at"] = 0.0
        self.write("{half a fi")
        self.assertEqual(router_state.read_blocked(), (None, 0))
        self.assertEqual(router_state.blocked_ips(), {})

    def test_cached_for_ten_seconds(self):
        self.write(nft_set(["10.10.20.10"]))
        now = time.time()
        self.assertIn("10.10.20.10", router_state.blocked_ips(now))
        self.write(nft_set([]))
        self.assertIn("10.10.20.10", router_state.blocked_ips(now + 5))        # still cached
        self.assertEqual(router_state.blocked_ips(now + router_state.CACHE_SECONDS), {})


if __name__ == "__main__":
    unittest.main()

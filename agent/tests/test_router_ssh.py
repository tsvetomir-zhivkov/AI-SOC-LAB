"""Tests for the router's forced SSH command (router/fw_action) and the saved blocks
(router/fw_lib.sh: save_state, restore_state). They run the real bash scripts with a fake
`nft` and a fake `ip` in PATH, so no router, no root and no Docker are needed (bash and jq are).

Usage (from the agent folder):  .venv/bin/python -m unittest tests.test_router_ssh -v
"""
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest

ROUTER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "router")
FW_ACTION = os.path.join(ROUTER, "fw_action")
FW_LIB = os.path.join(ROUTER, "fw_lib.sh")

FAKE_IP = """#!/bin/bash
# ip -4 -o addr show dev IFACE
case "$*" in
  *eth0*) echo "2: eth0    inet 10.10.10.254/24 brd 10.10.10.255 scope global eth0" ;;
  *eth1*) echo "3: eth1    inet 10.10.30.254/24 brd 10.10.30.255 scope global eth1" ;;
  *eth2*) echo "4: eth2    inet 10.10.20.254/24 brd 10.10.20.255 scope global eth2" ;;
esac
"""
FAKE_NFT = """#!/bin/bash
# Logs every call; "-j list set inet lab NAME" prints $NFT_DIR/NAME.json; "-f -" logs stdin
echo "nft $*" >> "$NFT_DIR/log"
if [[ "$1" == "-j" ]]; then cat "$NFT_DIR/${@: -1}.json"; exit 0; fi
if [[ "$1" == "-f" ]]; then cat >> "$NFT_DIR/log"; fi
exit "${NFT_FAIL:-0}"
"""


def nft_set(name, elems):
    return json.dumps({"nftables": [{"metainfo": {"version": "1.0.9"}},
                                     {"set": {"family": "inet", "name": name, "table": "lab", "elem": elems}}]})


@unittest.skipUnless(shutil.which("bash") and shutil.which("jq"), "needs bash and jq")
class RouterScriptTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        bin_dir = os.path.join(self.dir, "bin")
        os.mkdir(bin_dir)
        for name, text in (("ip", FAKE_IP), ("nft", FAKE_NFT)):
            path = os.path.join(bin_dir, name)
            with open(path, "w") as f:
                f.write(text)
            os.chmod(path, 0o755)
        self.state = os.path.join(self.dir, "blocks.json")
        self.env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "NFT_DIR": self.dir, "FW_STATE_FILE": self.state}
        self.sets({"blocked": [], "blocked_ports": [], "quarantine": []})

    def sets(self, content):
        for name, elems in content.items():
            with open(os.path.join(self.dir, f"{name}.json"), "w") as f:
                f.write(nft_set(name, elems))

    def log(self):
        path = os.path.join(self.dir, "log")
        if not os.path.exists(path):
            return ""
        with open(path) as f:
            return f.read()

    def action(self, request, **env):
        return subprocess.run(["bash", FW_ACTION], env={**self.env, "SSH_ORIGINAL_COMMAND": request, **env},
                              capture_output=True, text=True, timeout=10)

    def lib(self, call, **env):
        return subprocess.run(["bash", "-c", f'source "{FW_LIB}"; {call}'], env={**self.env, **env},
                              capture_output=True, text=True, timeout=10)

    # ------------------------------------------------------------ fw_action

    def test_allowed_requests(self):
        cases = {
            "block_ip 10.10.20.10 30": "nft add element inet lab blocked { 10.10.20.10 timeout 30m }",
            "isolate_host 10.10.10.10 60": "nft add element inet lab blocked { 10.10.10.10 timeout 60m }",
            "unblock_ip 10.10.20.10": "nft delete element inet lab blocked { 10.10.20.10 }",
            "unblock_ip 10.10.10.20": "nft delete element inet lab blocked { 10.10.10.20 }",
            "block_port 10.10.20.10 2201 30": "nft add element inet lab blocked_ports { 10.10.20.10 . 2201 timeout 30m }",
            "unblock_port 10.10.20.10 2201": "nft delete element inet lab blocked_ports { 10.10.20.10 . 2201 }",
            "quarantine 10.10.10.0/24": "nft add element inet lab quarantine { 10.10.10.0/24 }",
            "unquarantine": "nft flush set inet lab quarantine",
            "list": "nft list set inet lab quarantine",
        }
        for request, expected in cases.items():
            with self.subTest(request=request):
                if os.path.exists(os.path.join(self.dir, "log")):
                    os.remove(os.path.join(self.dir, "log"))
                result = self.action(request)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(expected, self.log())

    def test_refused_requests_never_reach_nft(self):
        refused = [
            "", "ls", "bash", "block_ip", "block_ip 10.10.20.10", "block_ip 10.10.20.10 30 extra",
            "block_ip 10.10.20.10 30; nft flush ruleset", "block_ip $(id) 30", "block_ip 10.10.20.10  30",
            "block_ip 10.10.10.10 30",              # a lab IP
            "block_ip 10.10.20.254 30", "block_ip 10.10.20.1 30", "block_ip 10.10.20.0 30",
            "block_ip 10.10.20.255 30", "block_ip 10.10.30.2 30", "block_ip 8.8.8.8 30",
            "block_ip 010.10.20.10 30", "block_ip 10.10.20.256 30",
            "block_ip 10.10.20.10 4", "block_ip 10.10.20.10 241", "block_ip 10.10.20.10 030",
            "isolate_host 10.10.20.10 30", "isolate_host 10.10.10.254 30", "isolate_host 10.10.10.1 30",
            "block_port 10.10.20.10 0 30", "block_port 10.10.20.10 65536 30", "block_port 10.10.10.10 22 30",
            "block_port 10.10.20.10 2201", "unblock_port 10.10.20.10",
            "quarantine 10.10.20.0/24", "quarantine 10.10.10.0/25", "quarantine 0.0.0.0/0", "quarantine",
            "unquarantine now", "list all", "BLOCK_IP 10.10.20.10 30", "block_ip\t10.10.20.10 30",
            "block_ip 10.10.20.10 30\nunquarantine",
        ]
        for request in refused:
            with self.subTest(request=request):
                result = self.action(request)
                self.assertEqual(result.returncode, 1)
                self.assertIn("refused", result.stderr)
        self.assertNotIn("add", self.log())
        self.assertNotIn("delete", self.log())
        self.assertNotIn("flush", self.log())

    def test_every_change_saves_the_blocks(self):
        self.sets({"blocked": [{"elem": {"val": "10.10.20.10", "timeout": 1800, "expires": 1799, "counter": {}}},
                               {"elem": {"val": "10.10.20.11", "counter": {}}}],
                   "blocked_ports": [{"elem": {"val": {"concat": ["10.10.20.12", 2201]}, "timeout": 600,
                                               "expires": 500, "counter": {}}}],
                   "quarantine": [{"prefix": {"addr": "10.10.10.0", "len": 24}}]})
        self.assertEqual(self.action("block_ip 10.10.20.10 30").returncode, 0)
        with open(self.state) as f:
            saved = json.load(f)
        self.assertEqual(saved["version"], 1)
        self.assertEqual(saved["blocked"], [{"ip": "10.10.20.10", "remaining": 1799},
                                            {"ip": "10.10.20.11", "remaining": None}])
        self.assertEqual(saved["ports"], [{"ip": "10.10.20.12", "port": 2201, "remaining": 500}])
        self.assertEqual(saved["quarantine"], ["10.10.10.0/24"])

    def test_list_does_not_save(self):
        self.action("list")
        self.assertFalse(os.path.exists(self.state))

    # ------------------------------------------------------------ restore_state

    def write_state(self, data):
        with open(self.state, "w") as f:
            f.write(data if isinstance(data, str) else json.dumps(data))

    def test_restore_with_the_remaining_time(self):
        self.write_state({"version": 1, "saved_at": int(time.time()) - 100,
                          "blocked": [{"ip": "10.10.20.10", "remaining": 1800},
                                      {"ip": "10.10.20.11", "remaining": None},
                                      {"ip": "10.10.20.12", "remaining": 50},      # expired meanwhile
                                      {"ip": "10.10.10.10", "remaining": 600}],    # an isolated client
                          "ports": [{"ip": "10.10.20.13", "port": 2201, "remaining": 1000}],
                          "quarantine": ["10.10.10.0/24"]})
        result = self.lib("restore_state")
        self.assertIn("Saved blocks restored: 5", result.stdout, result.stderr)
        log = self.log()
        self.assertRegex(log, r"add element inet lab blocked \{ 10\.10\.20\.10 timeout 1[67]\d\ds \}")
        self.assertIn("add element inet lab blocked { 10.10.20.11 }", log)          # permanent
        self.assertNotIn("10.10.20.12", log)
        self.assertRegex(log, r"blocked_ports \{ 10\.10\.20\.13 \. 2201 timeout \d+s \}")
        self.assertIn("add element inet lab quarantine { 10.10.10.0/24 }", log)
        self.assertEqual(log.count("nft -f -"), 1)                                  # ONE batch

    def test_broken_or_invalid_file_restores_nothing(self):
        now = int(time.time())
        bad = ["{oops", "[]", json.dumps({"version": 2, "saved_at": now, "blocked": [], "ports": [], "quarantine": []}),
               json.dumps({"version": 1, "saved_at": now, "blocked": [{"ip": "10.10.30.2", "remaining": None}],
                           "ports": [], "quarantine": []}),
               json.dumps({"version": 1, "saved_at": now, "blocked": [{"ip": "10.10.20.10 } ; flush ruleset {",
                                                                        "remaining": None}],
                           "ports": [], "quarantine": []}),
               json.dumps({"version": 1, "saved_at": now, "blocked": [], "ports": [],
                           "quarantine": ["0.0.0.0/0"]}),
               json.dumps({"version": 1, "saved_at": now, "blocked": [{"ip": "10.10.20.10", "remaining": "1h"}],
                           "ports": [], "quarantine": []})]
        for data in bad:
            with self.subTest(data=data[:60]):
                self.write_state(data)
                result = self.lib("restore_state")
                self.assertEqual(result.returncode, 0)
                self.assertIn("WARNING: saved blocks NOT restored", result.stderr)
        self.assertEqual(self.log(), "")                                            # nft never called

    def test_nft_refusing_the_batch_is_a_warning(self):
        self.write_state({"version": 1, "saved_at": int(time.time()),
                          "blocked": [{"ip": "10.10.20.10", "remaining": None}], "ports": [], "quarantine": []})
        result = self.lib("restore_state", NFT_FAIL="1")
        self.assertIn("WARNING: saved blocks NOT restored", result.stderr)

    def test_no_saved_file(self):
        result = self.lib("restore_state")
        self.assertIn("No saved blocks", result.stdout)
        self.assertEqual(self.log(), "")


if __name__ == "__main__":
    unittest.main()

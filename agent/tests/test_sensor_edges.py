"""Edge cases for the sensors' grouping code (no LLM), the LLM budget split (llm_limit.caps),
the cost report (LLM/llm_cost.py) and the health check (heartbeat.py).

Usage (from the agent folder):  .venv/bin/python -m unittest tests.test_sensor_edges -v
"""
import json
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import http_rules
import llm_limit
import redis_bus
from sensors import auth_sensor, dns_sensor, flow_sensor, suricata_sensor
from windows import Window

AGENT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ATTACKER = "10.10.20.10"


def flow(src=ATTACKER, port=22, iface="eth0", answered=True, **kw):
    return {"event_type": "flow", "src_ip": src, "dest_ip": "10.10.10.10", "dest_port": port,
            "proto": "TCP", "in_iface": iface,
            "flow": {"pkts_toclient": 1 if answered else 0, "bytes_toserver": 100, "bytes_toclient": 50,
                     "start": "2026-12-21T10:00:00.000000+0000", "end": "2026-12-21T10:00:30.000000+0000"},
            **kw}


class FlowTest(unittest.TestCase):
    def test_faked_and_real_traffic_from_one_address_stay_apart(self):
        groups = flow_sensor.group_flows([flow("10.10.10.20", iface="eth2"),        # spoofed (decoy)
                                          flow("10.10.10.20", iface="eth0")])       # real, inside
        self.assertEqual(sorted(g["spoofed"] for g in groups), [False, True])

    def test_numbers(self):
        events = [flow(port=p, answered=p % 2 == 0) for p in range(1, 21)] + [flow(src="bad ip")]
        [g] = flow_sensor.group_flows(events)
        self.assertEqual((g["connections"], g["distinct_dst_ports"], g["unanswered_connections"]), (20, 20, 10))
        self.assertEqual((g["bytes_sent"], g["bytes_received"], g["time_span_s"]), (2000, 1000, 30.0))
        self.assertEqual((g["dst_port_range"], len(g["dst_ports_sample"]), g["dst_port"]), ("1-20", 15, None))

    def test_odd_flow_fields(self):
        [g] = flow_sensor.group_flows([{"src_ip": ATTACKER, "flow": "x", "dest_port": "http"},
                                       {"src_ip": ATTACKER, "flow": {"bytes_toserver": "lots"}}])
        self.assertEqual((g["connections"], g["bytes_sent"], g["first_seen"]), (2, 0, None))


class AlertTest(unittest.TestCase):
    def alert(self, src=ATTACKER, sid=1, severity=2, port=22, iface="eth0"):
        return {"src_ip": src, "dest_ip": "10.10.10.10", "dest_port": port, "in_iface": iface,
                "timestamp": "t", "alert": {"signature_id": sid, "signature": f"rule {sid}", "severity": severity}}

    def test_spoofed_alerts_get_their_own_group(self):
        groups = suricata_sensor.groups_for([self.alert("10.10.10.20", iface="eth2"),
                                             self.alert("10.10.10.20", iface="eth0")])
        self.assertEqual(sorted(g["spoofed"] for g in groups), [False, True])

    def test_ports_are_capped_but_counted(self):
        [g] = suricata_sensor.groups_for([self.alert(port=p) for p in range(100)])
        self.assertEqual((g["distinct_dest_ports"], len(g["dst_ports"]), g["dst_port"], g["count"]),
                         (100, 15, None, 100))

    def test_alert_without_an_alert_block(self):
        [g] = suricata_sensor.groups_for([{"src_ip": ATTACKER, "alert": "x"}])
        self.assertEqual((g["signature"], g["count"]), ("", 1))


class DnsTest(unittest.TestCase):
    def test_tunnel_like_names_come_first(self):
        tunnel = "a9x7qz3k1m5v8w2r4t6y0u.p8l3n7b2c5x9z1q4w6e.evil.example"
        events = [{"src_ip": "10.10.10.10", "dest_ip": "10.10.10.53", "timestamp": "t",
                   "dns": {"type": "query", "rrname": n}} for n in ("www.example.com", tunnel, "a.b")]
        [g] = dns_sensor.group_dns(events)
        self.assertEqual(g["names"][0]["name"], tunnel)
        self.assertTrue(g["names"][0]["notes"])
        self.assertEqual(g["names"][-1]["notes"], [])

    def test_answer_counts_for_the_client_not_the_server(self):
        [g] = dns_sensor.group_dns([{"src_ip": "10.10.10.53", "dest_ip": "10.10.10.10",
                                     "dns": {"type": "answer", "rcode": "NXDOMAIN", "rrname": "x.y"}}])
        self.assertEqual((g["src_ip"], g["nxdomain_answers"], g["queries"]), ("10.10.10.10", 1, 0))

    @unittest.expectedFailure      # KNOWN PROBLEM (reported, not fixed): an odd "queries" value
    def test_odd_queries_value_does_not_crash(self):  # raises TypeError and stops the sensor
        dns_sensor.group_dns([{"src_ip": "10.10.10.10", "dns": {"type": "query", "queries": 5}}])


class HttpRulesTest(unittest.TestCase):
    def flag(self, url="/", agent="Mozilla/5.0"):
        return http_rules.flag({"http": {"url": url, "http_user_agent": agent}})

    def test_attacks(self):
        cases = {"/%252e%252e%252fetc%252fpasswd": "path_traversal",         # double encoded
                 "/..%5c..%5cwin.ini": "path_traversal",
                 "/item?id=1%20UNION/**/SELECT%20password": "sql_injection",
                 "/login?u=admin'--": "sql_injection",
                 "/q?x=1+or+1=1": "sql_injection",
                 "/s?q=%3Cscript%3Ealert(1)%3C/script%3E": "xss",
                 "/s?q=<svg/onload=alert(1)>": "xss",
                 "/" + "a" * 600: "long_url"}
        for url, reason in cases.items():
            with self.subTest(url=url[:50]):
                self.assertIn(reason, self.flag(url))

    def test_scanner_agents(self):
        self.assertEqual(self.flag(agent="Mozilla/5.00 (Nikto/2.1.6)"), ["scanner_user_agent"])
        self.assertEqual(self.flag(agent="sqlmap/1.7"), ["scanner_user_agent"])

    def test_normal_requests_are_not_flagged(self):
        for url in ("/", "/index.html", "/search?q=select a color", "/docs/v1.2/readme", "/a?b=c&d=e"):
            with self.subTest(url=url):
                self.assertEqual(self.flag(url), [])

    def test_odd_http_values(self):
        self.assertEqual(http_rules.flag({"http": "x"}), [])
        self.assertEqual(http_rules.flag({}), [])
        self.assertEqual(http_rules.flag({"http": {"url": None, "http_user_agent": None}}), [])


class SshTest(unittest.TestCase):
    def test_lines(self):
        cases = {
            "Failed password for invalid user admin from 10.10.20.10 port 4444 ssh2": ("failed", "admin", ATTACKER),
            "Failed password for root from 10.10.20.10 port 4444 ssh2": ("failed", "root", ATTACKER),
            "Accepted password for lab from 10.10.20.10 port 4444 ssh2": ("accepted", "lab", ATTACKER),
            "Accepted publickey for lab from 2001:db8::5 port 22 ssh2": ("accepted", "lab", "2001:db8::5"),
            "Failed password for a b c from 10.10.20.10 port 1 ssh2": ("failed", "a b c", ATTACKER),
            "Connection closed by 10.10.20.10 port 4444 [preauth]": None,
            "Failed password for root from not-an-ip port 22 ssh2": None,
            "": None,
        }
        for line, expected in cases.items():
            with self.subTest(line=line):
                self.assertEqual(auth_sensor.parse_line(line), expected)

    def test_user_name_is_cleaned_and_clipped(self):
        kind, user, ip = auth_sensor.parse_line(
            "Failed password for invalid user \x1b[2J" + "u" * 100 + " from 10.10.20.10 port 1 ssh2")
        self.assertNotIn("\x1b", user)
        self.assertLessEqual(len(user), 35)

    def test_success_first_and_failed_before_from_the_database(self):
        events = [(100.0, "failed", "root", ATTACKER), (101.0, "failed", "root", ATTACKER),
                  (102.0, "accepted", "lab", ATTACKER)]
        history = Window(600)
        history.add(ATTACKER, 50.0, 50.0)                            # one failure seen earlier here
        groups = auth_sensor.group_logins(events, history, "client2", "10.10.10.20",
                                          db_lookup=lambda ip, start: 7)   # 7 on another client
        self.assertEqual([g["user"] for g in groups], ["lab", "root"])
        self.assertEqual({g["failed_before"] for g in groups}, {7})
        self.assertEqual((groups[0]["host"], groups[0]["dst_ip"], groups[0]["dst_port"]), ("client2", "10.10.10.20", 22))

    def test_unreadable_database_falls_back_to_the_own_memory(self):
        history = Window(600)
        for t in (10.0, 20.0, 30.0):
            history.add(ATTACKER, t, t)
        [g] = auth_sensor.group_logins([(100.0, "failed", "root", ATTACKER)], history, "client1",
                                       "10.10.10.10", db_lookup=lambda ip, start: None)
        self.assertEqual(g["failed_before"], 3)


class CapsTest(unittest.TestCase):
    def caps(self, sensor, **env):
        base = {"LLM_MAX_PER_MINUTE": "10", "LLM_MAX_PER_DAY": "1000", "LLM_SHARE_HIGH": "0.8",
                "LLM_SHARE_LOW": "0.5", "LLM_COMMANDER_SAME_PROJECT": "1",
                "COMMANDER_MAX_PER_MINUTE": "", "COMMANDER_MAX_PER_DAY": ""}
        with mock.patch.dict(os.environ, {**base, **env}):
            return llm_limit.caps(sensor)

    def test_shares_of_one_budget(self):
        self.assertEqual(self.caps("commander"), (10, 1000))
        self.assertEqual(self.caps("ssh-client1"), (8, 800))
        self.assertEqual(self.caps("alerts"), (8, 800))
        self.assertEqual(self.caps("flow"), (5, 500))

    def test_commander_in_its_own_project(self):
        env = {"LLM_COMMANDER_SAME_PROJECT": "0", "COMMANDER_MAX_PER_MINUTE": "3"}
        self.assertEqual(self.caps("commander", **env), (3, None))
        self.assertEqual(self.caps("ssh-router", **env), (10, 1000))   # no room kept for it
        self.assertEqual(self.caps("dns", **env), (5, 500))

    def test_zero_empty_or_junk_means_no_limit(self):
        self.assertEqual(self.caps("flow", LLM_MAX_PER_MINUTE="0", LLM_MAX_PER_DAY=""), (None, None))
        self.assertEqual(self.caps("flow", LLM_MAX_PER_MINUTE="lots"), (None, 500))

    def test_retry_after_from_a_429(self):
        err = mock.Mock(response=mock.Mock(headers={"retry-after": "17"}), body=None)
        self.assertEqual(llm_limit.retry_after(err), 17.0)
        err = mock.Mock(response=None, body={"error": {"details": [{"retryDelay": "42s"}]}})
        self.assertEqual(llm_limit.retry_after(err), 42.0)
        self.assertEqual(llm_limit.retry_after(Exception("no hint")), 60.0)


class FakeStream:
    def __init__(self, records):
        self.records = records

    def xrange(self, stream, min="-", max="+"):
        self.asked = (stream, min, max)
        return [(f"{i}-0", {"data": r if isinstance(r, str) else json.dumps(r)})
                for i, r in enumerate(self.records)]


class CostReportTest(unittest.TestCase):
    def test_totals_and_junk_records(self):
        fake = FakeStream([
            {"kind": "call", "sensor": "flow", "model": "m", "prompt_tokens": 100, "completion_tokens": 20,
             "total_tokens": 120, "seconds": 2.0},
            {"kind": "call", "sensor": "flow", "model": "m", "prompt_tokens": 50, "completion_tokens": 10,
             "total_tokens": 60, "seconds": 4.0},
            {"kind": "skipped", "sensor": "dns", "reason": "per-minute limit"},
            {"kind": "dropped", "sensor": "dns", "count": 5, "reason": "blocked"},
            "not json", {"kind": "call", "sensor": "x"}, {"kind": "call", "sensor": "y", "model": "m",
                                                          "prompt_tokens": "many"},
        ])
        out = mock.MagicMock()
        with mock.patch.object(redis_bus, "r", fake), mock.patch.object(sys, "argv", ["llm_cost.py", "60"]), \
                mock.patch("builtins.print", out):
            runpy.run_path(os.path.join(AGENT, "LLM", "llm_cost.py"), run_name="__main__")
        text = "\n".join(" ".join(str(a) for a in c.args) for c in out.call_args_list)
        flow_line = next(line for line in text.splitlines() if line.startswith("flow"))
        self.assertEqual(flow_line.split()[2:], ["2", "150", "30", "180", "3.0"])
        dns_line = next(line for line in text.splitlines() if line.startswith("dns"))
        self.assertEqual(dns_line.split()[1:], ["1", "5", "0"])
        self.assertNotEqual(fake.asked[1], "-")                      # "60" = only the last hour


class HeartbeatTest(unittest.TestCase):
    def check(self, path, max_age="300"):
        env = {**os.environ, "HEARTBEAT_FILE": path, "HEARTBEAT_MAX_AGE": max_age}
        return subprocess.run([sys.executable, os.path.join(AGENT, "heartbeat.py"), "--check"],
                              env=env, timeout=30).returncode

    def test_fresh_old_and_missing(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        path = os.path.join(d, "hb")
        self.assertEqual(self.check(path), 1)                         # no beat yet: unhealthy
        with open(path, "w") as f:
            f.write("1")
        self.assertEqual(self.check(path), 0)
        old = time.time() - 301
        os.utime(path, (old, old))
        self.assertEqual(self.check(path), 1)                         # stuck program: unhealthy


if __name__ == "__main__":
    unittest.main()

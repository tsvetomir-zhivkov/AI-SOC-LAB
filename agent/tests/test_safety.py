"""Tests for the hard limits, trust, the Redis bus, the tool loop, the LLM limiter, the code
rules and the commander's batching. No real Redis, no LLM, no Docker needed.

Usage (from the agent folder):  .venv/bin/python -m unittest tests.test_safety -v
"""
import os
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from pydantic import ValidationError

import redis

import db
import firewall
import network
import llm_limit
import redis_bus
import trust
from agent_loop import run_tool
from schemas import Decision
from tools import TOOL_DEFINITIONS

# Addresses from network.py (the first two hosts are the lab's clients)
H1, H2 = list(network.HOSTS)[:2]
C1, C2 = network.HOSTS[H1]["ip"], network.HOSTS[H2]["ip"]
PUB, INSIDE = network.ROUTER_PUBLIC_IP, network.ROUTER_INSIDE_IP
MGMT_GW, MGMT_HOST = "10.10.30.1", "10.10.30.2"      # Docker's gateway and Redis on mgmt-net
NOT_A_HOST = "10.10.10.30"



class CheckTargetTest(unittest.TestCase):
    def test_allowed(self):
        self.assertEqual(firewall.check_target("10.10.20.10", "block_ip"), "10.10.20.10")
        self.assertEqual(firewall.check_target(C2, "isolate_host"), C2)

    def test_refused(self):
        cases = [
            (C2, "block_ip"),        # block_ip never on a lab IP
            ("10.10.20.10", "isolate_host"),    # isolate only the two clients
            (NOT_A_HOST, "isolate_host"),    # not a client
            (PUB, "block_ip"), (INSIDE, "isolate_host"),   # the router
            ("10.10.20.1", "block_ip"), (MGMT_GW, "block_ip"),           # gateways
            (MGMT_HOST, "block_ip"), (MGMT_HOST, "isolate_host"),       # mgmt-net (Redis)
            ("8.8.8.8", "block_ip"),            # outside the lab
            ("::ffff:10.10.20.10", "block_ip"), ("fe80::1", "block_ip"),      # IPv6 forms
            ("010.010.020.010", "block_ip"),    # leading zeros
            (" 10.10.20.10", "block_ip"), ("10.10.20.10/32", "block_ip"),
            ("10.10.20.10; nft flush ruleset", "block_ip"), ("", "block_ip"),
            (168432650, "block_ip"),            # 10.10.20.10 as an int
            (None, "block_ip"), (["10.10.20.10"], "block_ip"),
            ("10.10.20.10", "drop_all"), ("10.10.20.10", None),               # unknown actions
        ]
        for ip, action in cases:
            with self.subTest(ip=ip, action=action), self.assertRaises(ValueError):
                firewall.check_target(ip, action)

    def test_block_needs_the_action(self):
        with mock.patch.object(firewall, "_router") as nft, self.assertRaises(ValueError):
            firewall.block(C2, 30, "block_ip")
        nft.assert_not_called()

    def test_minutes_clamped(self):
        self.assertEqual([firewall.clamp_minutes(m) for m in (0, 1440, "x", 30)], [5, 240, 60, 30])


class NewActionsLimitTest(unittest.TestCase):
    """block_port and quarantine_network: the hard limits and the SSH call."""

    def test_block_port_targets(self):
        self.assertEqual(firewall.check_target("10.10.20.10", "block_port"), "10.10.20.10")
        for ip in (C2, PUB, "10.10.20.1", MGMT_HOST, "8.8.8.8", "010.010.020.010"):
            with self.subTest(ip=ip), self.assertRaises(ValueError):
                firewall.check_target(ip, "block_port")

    def test_ports(self):
        self.assertEqual(firewall.check_port(2201), 2201)
        for port in (0, 65536, -1, True, "22", 22.0, None):
            with self.subTest(port=port), self.assertRaises(ValueError):
                firewall.check_port(port)

    def test_quarantine_only_the_whole_private_network(self):
        self.assertEqual(firewall.check_target(network.PRIVATE_NET, "quarantine_network"), network.PRIVATE_NET)
        for target in (None, "10.10.10.0/25", "10.10.20.0/24", C1, "10.10.10.0/24 ", "0.0.0.0/0"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                firewall.check_target(target, "quarantine_network")

    def test_ssh_is_an_argument_list_with_a_pinned_host_key(self):
        cmd = firewall.ssh_command("block_port", "10.10.20.10", 2201, 30)
        self.assertEqual(cmd[0], "ssh")
        self.assertEqual(cmd[-6:], [firewall.ROUTER, "--", "block_port", "10.10.20.10", "2201", "30"])
        for option in ("BatchMode=yes", "StrictHostKeyChecking=yes", "IdentitiesOnly=yes",
                       f"UserKnownHostsFile={firewall.KNOWN_HOSTS}"):
            self.assertIn(option, cmd)
        with mock.patch.object(firewall.subprocess, "run",
                               return_value=SimpleNamespace(returncode=0, stdout="", stderr="")) as run, \
             mock.patch.object(firewall, "DRY_RUN", False):
            self.assertEqual(firewall.block_port("10.10.20.10", 2201, 30), (True, ""))
        args, kw = run.call_args
        self.assertIsInstance(args[0], list)
        self.assertNotIn("shell", kw)
        self.assertEqual(kw["timeout"], firewall.SSH_TIMEOUT)

    def test_ssh_failure_is_false_never_an_exception(self):
        import subprocess
        failures = [OSError("no ssh"), subprocess.TimeoutExpired("ssh", 15),
                    SimpleNamespace(returncode=1, stdout="", stderr="refused: not a valid request")]
        for failure in failures:
            kw = {"side_effect": failure} if isinstance(failure, Exception) else {"return_value": failure}
            with self.subTest(failure=failure), mock.patch.object(firewall.subprocess, "run", **kw), \
                    mock.patch.object(firewall, "DRY_RUN", False):
                self.assertFalse(firewall.quarantine()[0])

    def test_list_output_is_read_per_set(self):
        out = """table inet lab {
	set blocked {
		elements = { 10.10.20.10 counter packets 0 bytes 0 timeout 30m expires 29m }
	}
}
table inet lab {
	set blocked_ports {
		elements = { 10.10.20.11 . 2201 counter packets 0 bytes 0 timeout 30m expires 29m }
	}
}
table inet lab {
	set quarantine {
		elements = { 10.10.10.0/24 }
	}
}"""
        with mock.patch.object(firewall, "_router", return_value=(True, out)), \
                mock.patch.object(firewall, "DRY_RUN", False):
            self.assertTrue(firewall.is_blocked("10.10.20.10"))
            self.assertFalse(firewall.is_blocked("10.10.20.11"))            # only a port block
            self.assertTrue(firewall.is_port_blocked("10.10.20.11", 2201))
            self.assertFalse(firewall.is_port_blocked("10.10.20.11", 22))
            self.assertFalse(firewall.is_port_blocked("10.10.20.10", 2201))
            self.assertTrue(firewall.is_quarantined())

    def test_block_port_decision_needs_a_port(self):
        base = dict(incident="i", risk="high", confidence=0.9, reasoning="r", needs_human=False)
        self.assertEqual(Decision(**base, action="block_port", target_ip="10.10.20.10", port=2201).port, 2201)
        for bad in ({"target_ip": "10.10.20.10"}, {"port": 2201}, {"target_ip": "10.10.20.10", "port": 0}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                Decision(**base, action="block_port", **bad)

    def test_quarantine_never_trusted(self):
        trusted, why = trust.is_trusted("quarantine_network:lab")
        self.assertFalse(trusted)
        self.assertEqual(trust.category({"action": "quarantine_network", "target_ip": None}),
                         "quarantine_network:lab")


class DecisionSchemaTest(unittest.TestCase):
    BASE = dict(incident="i", risk="high", confidence=0.9, reasoning="r", action="block_ip",
                needs_human=False)

    def test_text_cleaned(self):
        d = Decision(**{**self.BASE, "incident": "a\x1b[2Jb", "target_ip": "10.10.20.10"})
        self.assertNotIn("\x1b", d.incident)

    def test_too_long_text_is_rejected_not_cut(self):
        for field, limit in (("incident", 200), ("reasoning", 1500)):
            with self.assertRaises(ValidationError):
                Decision(**{**self.BASE, field: "x" * (limit + 1)})

    def test_target_must_be_an_ip(self):
        for bad in ("10.10.20.10; rm", "nope", "10.10.20"):
            with self.assertRaises(Exception):
                Decision(**{**self.BASE, "target_ip": bad})
        self.assertIsNone(Decision(**{**self.BASE, "target_ip": None}).target_ip)


class TrustTest(unittest.TestCase):
    def setUp(self):
        db.use(os.path.join(tempfile.mkdtemp(), "soc.db"))

    def answers(self, *verdicts, cat="block_ip:attacker"):
        for v in verdicts:
            db.add_outcome({"category": cat, "verdict": v})

    def test_needs_ten_answers(self):
        self.answers(*["approved"] * 9)
        self.assertFalse(trust.is_trusted("block_ip:attacker")[0])
        self.answers("approved")
        self.assertTrue(trust.is_trusted("block_ip:attacker")[0])

    def test_recent_denial_removes_trust(self):
        self.answers(*["approved"] * 29, "denied")
        self.assertFalse(trust.is_trusted("block_ip:attacker")[0])

    def test_undo_removes_trust(self):
        self.answers(*["approved"] * 20, "undone")
        self.assertFalse(trust.is_trusted("block_ip:attacker")[0])

    def test_old_denial_fades_out(self):
        self.answers("denied", *["approved"] * 30)
        self.assertTrue(trust.is_trusted("block_ip:attacker")[0])

    def test_approval_rate(self):
        self.answers("denied", *["approved"] * 15)      # 15/16 = 94% < 95%
        self.assertFalse(trust.is_trusted("block_ip:attacker")[0])

    def test_isolate_never_trusted(self):
        self.answers(*["approved"] * 30, cat="isolate_host:lab")
        trusted, why = trust.is_trusted("isolate_host:lab")
        self.assertFalse(trusted)
        self.assertIn("always asks", why)

    def test_categories_are_separate(self):
        self.answers(*["approved"] * 30, cat="block_ip:other")
        self.assertFalse(trust.is_trusted("block_ip:attacker")[0])


class FakeRedis:
    """Just enough of redis-py for the bus and the limiter."""

    def __init__(self, replies=()):
        self.replies, self.acked, self.kv, self.ttls = list(replies), [], {}, {}

    def xread(self, streams, block=None, count=None):
        return self.replies.pop(0) if self.replies else None

    def xgroup_create(self, *a, **kw):
        return True

    def xreadgroup(self, group, consumer, streams, count=None, block=None):
        start = list(streams.values())[0]
        if start != ">":
            return []                            # no backlog in these tests
        return self.replies.pop(0) if self.replies else None

    def xack(self, stream, group, message_id):
        self.acked.append(message_id)

    def incr(self, key):
        self.kv[key] = self.kv.get(key, 0) + 1
        return self.kv[key]

    def decr(self, key):
        self.kv[key] -= 1

    def expire(self, key, ttl):
        pass

    def ttl(self, key):
        return self.ttls.get(key, -2)

    def set(self, key, value, ex=None):
        self.ttls[key] = ex


BAD_AND_GOOD = [[("decisions", [
    ("1-0", {"data": "{not json"}),
    ("2-0", {"other": "x"}),
    ("3-0", None),
    ("4-0", {"data": "[1, 2]"}),
    ("5-0", {"data": '{"decision_id": 7}'}),
])]]


class BusTest(unittest.TestCase):
    def setUp(self):
        p = mock.patch("builtins.print")
        p.start()
        self.addCleanup(p.stop)

    def take(self, gen, n):
        out = []
        while len(out) < n:
            item = next(gen)
            if item:
                out.append(item)
        return out

    def test_listen_skips_malformed_messages(self):
        gen = redis_bus.listen("decisions", client=FakeRedis([list(BAD_AND_GOOD[0])]))
        self.assertEqual(self.take(gen, 1), [("5-0", {"decision_id": 7})])

    def test_group_acks_malformed_and_yields_good(self):
        fake = FakeRedis([list(BAD_AND_GOOD[0])])
        gen = redis_bus.listen_group("decisions", "executor", "t", client=fake)
        self.assertEqual(self.take(gen, 1), [("5-0", {"decision_id": 7})])
        self.assertEqual(fake.acked, ["1-0", "2-0", "3-0", "4-0"])   # the good one: caller acks

    def test_redis_error_is_retried_not_raised(self):
        fake = FakeRedis([list(BAD_AND_GOOD[0])])
        calls = {"n": 0}
        real = fake.xread

        def flaky(*a, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                raise redis.ConnectionError("down")
            return real(*a, **kw)
        fake.xread = flaky
        with mock.patch.object(redis_bus, "RETRY_SECONDS", 0):
            gen = redis_bus.listen("decisions", client=fake)
            self.assertEqual(self.take(gen, 1)[0][0], "5-0")


class RunToolTest(unittest.TestCase):
    def call(self, name, arguments):
        return SimpleNamespace(function=SimpleNamespace(name=name, arguments=arguments))

    def test_only_schema_arguments_pass(self):
        seen = {}

        def recent_events(ip, limit=20, **kw):
            seen.update(ip=ip, limit=limit, extra=kw)
            return []
        with mock.patch("builtins.print"):
            run_tool(self.call("recent_events", '{"ip": "10.10.20.10", "path": "/dev/zero"}'),
                     {"recent_events": recent_events}, TOOL_DEFINITIONS)
        self.assertEqual(seen, {"ip": "10.10.20.10", "limit": 20, "extra": {}})

    def test_real_tool_has_no_path(self):
        import inspect
        import tools
        self.assertNotIn("path", inspect.signature(tools.recent_events).parameters)

    def test_bad_arguments(self):
        for args in ("not json", "[1]", "null"):
            self.assertIn("error", run_tool(self.call("recent_events", args),
                                            {"recent_events": lambda **k: []}, TOOL_DEFINITIONS))
        self.assertIn("error", run_tool(self.call("rm_rf", "{}"), {}, TOOL_DEFINITIONS))


class LimiterTest(unittest.TestCase):
    ENV = {"LLM_MAX_PER_MINUTE": "10", "LLM_MAX_PER_DAY": "100", "LLM_COMMANDER_SAME_PROJECT": "1",
           "LLM_SHARE_HIGH": "0.8", "LLM_SHARE_LOW": "0.5"}

    def setUp(self):
        p = mock.patch.dict(os.environ, self.ENV)
        p.start()
        self.addCleanup(p.stop)
        self.fake = FakeRedis()

    def calls_allowed(self, sensor, now):
        n = 0
        while llm_limit.try_acquire(sensor, now=now, client=self.fake)[0]:
            n += 1
        return n

    def test_priorities_share_the_minute(self):
        now = 1_000_000 * 60.0
        self.assertEqual(self.calls_allowed("flow", now), 5)        # low: up to 50 %
        self.assertEqual(self.calls_allowed("ssh-client1", now), 3)  # high: up to 80 %
        self.assertEqual(self.calls_allowed("commander", now), 2)    # commander: the rest
        self.assertEqual(self.calls_allowed("commander", now + 60), 10)   # next minute

    def test_day_limit(self):
        with mock.patch.dict(os.environ, {"LLM_MAX_PER_MINUTE": "0", "LLM_MAX_PER_DAY": "4"}):
            self.assertEqual(self.calls_allowed("commander", 0.0), 4)

    def test_pause_after_429_blocks_everyone(self):
        llm_limit.pause("flow", 37, client=self.fake)
        ok, why = llm_limit.try_acquire("commander", client=self.fake)
        self.assertFalse(ok)
        self.assertIn("429", why)

    def test_retry_after(self):
        err = SimpleNamespace(response=SimpleNamespace(headers={"retry-after": "12"}), body=None)
        self.assertEqual(llm_limit.retry_after(err), 12.0)
        gemini = SimpleNamespace(response=None, body=[{"error": {"details": [{"retryDelay": "37s"}]}}])
        self.assertEqual(llm_limit.retry_after(gemini), 37.0)
        self.assertEqual(llm_limit.retry_after(SimpleNamespace(response=None, body=None)), 60.0)

    def test_redis_down_allows_the_call(self):
        broken = mock.Mock()
        broken.ttl.side_effect = redis.ConnectionError("down")
        self.assertTrue(llm_limit.try_acquire("flow", client=broken)[0])


class SshDatabaseTest(unittest.TestCase):
    """failed_before counts failures on BOTH clients, from the database."""

    def test_failed_before_across_clients(self):
        from sensors import auth_sensor
        from windows import Window
        db.use(os.path.join(tempfile.mkdtemp(), "soc.db"))
        db.add_finding({"source": "ssh", "sensor": "ssh-client1", "severity": "high", "title": "bf",
                        "src_ip": "10.10.20.10", "host": H1, "failed_logins": 25})
        now = time.time()
        groups = auth_sensor.group_logins([(now, "accepted", "lab", "10.10.20.10")], Window(600),
                                          H2, C2, db_lookup=auth_sensor.failed_before_db)
        self.assertEqual((groups[0]["failed_before"], groups[0]["host"]), (25, H2))


class CommanderTest(unittest.TestCase):
    def setUp(self):
        import commander
        self.c = commander

    def test_when_to_decide(self):
        low = {"severity": "low"}
        self.assertFalse(self.c.should_decide([low], 100, 110, 115)[0])      # busy, young
        self.assertTrue(self.c.should_decide([low], 100, 140, 146)[0])       # 45 s after the first
        self.assertTrue(self.c.should_decide([low], 100, 100, 116)[0])       # 15 s quiet
        self.assertTrue(self.c.should_decide([{"severity": "critical"}], 100, 100, 100)[0])
        self.assertFalse(self.c.should_decide([], 0, 0, 1000)[0])

    def test_earlier_findings_one_line_per_ip(self):
        fs = [{"src_ip": "10.10.20.10", "source": "ssh", "attack_type": "brute_force", "severity": "high"}] * 50
        fs += [{"src_ip": C2, "source": "suricata_alert", "attack_type": "port_scan",
                "severity": "medium", "spoofed": True}]
        lines = self.c.ip_lines(fs)
        self.assertEqual(len(lines), 2)
        self.assertIn("50 findings", lines[0])
        self.assertIn("SPOOFED", lines[1])

    def test_prompt_size_is_limited(self):
        big = {"src_ip": "10.10.20.10", "source": "ssh", "severity": "low", "title": "t" * 150,
               "evidence": "e" * 500, "attack_type": "brute_force"}
        with mock.patch.object(self.c, "known_ips", return_value=[]):
            text = self.c.build_prompt([big] * 200, [big] * 200, [{"incident": "x" * 150}] * 10,
                                       ["lesson " * 40] * 20)
        self.assertLess(len(text), 14000)
        self.assertIn("left out to keep the prompt short", text)


if __name__ == "__main__":
    unittest.main()

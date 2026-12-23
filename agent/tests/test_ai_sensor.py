"""Tests for the shared AI step (ai_sensor.py). A fake LLM and a fake Redis: no network.

Usage (from the agent folder):  .venv/bin/python -m unittest tests.test_ai_sensor -v
"""
import unittest
from unittest import mock

from pydantic import ValidationError

import ai_sensor
from schemas import Finding


def item(**kw):
    """One finding as the LLM would write it."""
    base = dict(title="Port scan", attack_type="port_scan", severity="high", confidence=0.9,
                src_ip="10.10.20.10", dst_ip="10.10.20.254", evidence="500 ports",
                suggested_action="block_source_ip")
    return {**base, **kw}


class SchemaTest(unittest.TestCase):
    def test_ai_fields_match_the_model(self):
        code_only = set(Finding.model_fields) - set(ai_sensor.AI_FIELDS)
        self.assertEqual(code_only, {*ai_sensor.CODE_SET, *ai_sensor.CODE_FACTS})

    def test_llm_schema_has_only_ai_fields(self):
        props = ai_sensor.ai_json_schema()["$defs"]["Finding"]["properties"]
        self.assertEqual(set(props), set(ai_sensor.AI_FIELDS))

    def test_long_text_is_rejected_not_cut(self):
        for field, n in (("title", 151), ("evidence", 501)):
            with self.assertRaises(ValidationError):
                Finding.model_validate(item(**{field: "t" * n}))
        f = Finding.model_validate(item(title="t" * 150, evidence="e" * 500))
        self.assertEqual((len(f.title), len(f.evidence)), (150, 500))   # kept whole


class CheckFindingsTest(unittest.TestCase):
    def test_code_overwrites_facts(self):
        raw = {"findings": [item(source="ssh", sensor="evil", time="1999")]}
        [f] = ai_sensor.check_findings(raw, "suricata_flow", "flow")
        self.assertEqual((f.source, f.sensor), ("suricata_flow", "flow"))
        self.assertNotEqual(f.time, "1999")

    def test_one_bad_finding_does_not_drop_the_others(self):
        raw = {"findings": [item(src_ip="10.10.20.10; rm -rf /"), item(src_ip="10.10.20.11"),
                            "not an object", item(severity="apocalyptic")]}
        found = ai_sensor.check_findings(raw, "suricata_flow", "flow")
        self.assertEqual([f.src_ip for f in found], ["10.10.20.11"])

    def test_garbage_answer(self):
        for raw in (None, [], {"findings": "x"}, {"other": 1}):
            self.assertEqual(ai_sensor.check_findings(raw, "ssh", "s"), [])

    def test_too_many_findings_are_capped(self):
        raw = {"findings": [item()] * 100}
        self.assertEqual(len(ai_sensor.check_findings(raw, "ssh", "s")), ai_sensor.MAX_FINDINGS)


class FactsTest(unittest.TestCase):
    GROUPS = [{"src_ip": "10.10.20.10", "user": "root", "count": 7, "host": "client1", "dst_port": 22,
               "first_seen": "2026-12-21T10:00:00+00:00", "last_seen": "2026-12-21T10:00:20+00:00"},
              {"src_ip": "10.10.20.10", "user": "lab", "count": 3, "host": "client1", "dst_port": 22,
               "first_seen": "2026-12-21T10:00:05+00:00", "last_seen": "2026-12-21T10:00:30+00:00"}]

    def test_facts_set_by_code_and_merged(self):
        raw = {"findings": [item(src_ip="10.10.20.10", dst_ip=None, count=999, host="evil")]}
        [f] = ai_sensor.check_findings(raw, "ssh", "ssh-client1", ai_sensor.facts_from_groups(self.GROUPS))
        self.assertEqual((f.count, f.host, f.dst_port), (10, "client1", 22))      # LLM's 999 ignored
        self.assertEqual((f.first_seen, f.last_seen),
                         ("2026-12-21T10:00:00+00:00", "2026-12-21T10:00:30+00:00"))

    def test_invented_ip_dropped(self):
        raw = {"findings": [item(src_ip="10.10.20.99")]}
        self.assertEqual(ai_sensor.check_findings(raw, "ssh", "s", ai_sensor.facts_from_groups(self.GROUPS)), [])


class SummaryTest(unittest.TestCase):
    def test_summary_is_clipped_and_says_so(self):
        groups = [{"src_ip": f"10.10.20.{i}", "note": "x" * 100} for i in range(200)]
        text = ai_sensor.build_summary("flows", "200 groups", groups)
        self.assertLessEqual(len(text), ai_sensor.MAX_SUMMARY_CHARS)
        self.assertIn("clipped:", text)
        self.assertIn("UNTRUSTED", text)

    def test_small_summary_not_clipped(self):
        text = ai_sensor.build_summary("flows", "1 group", [{"src_ip": "10.10.20.10"}])
        self.assertNotIn("clipped:", text)


GROUPS = [{"src_ip": "10.10.20.10", "dst_ip": "10.10.20.254", "count": 500, "distinct_dst_ports": 500}]


class RunBatchTest(unittest.TestCase):
    def setUp(self):
        # no real router state and no real Redis in unit tests
        patches = [mock.patch.object(ai_sensor.router_state, "blocked_ips", return_value={}),
                   mock.patch.object(ai_sensor, "log_dropped"), mock.patch.object(ai_sensor, "log_fallback")]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def run_batch(self, groups=GROUPS, **kw):
        return ai_sensor.run_batch("flow", "suricata_flow", "prompt", "flows", "header",
                                   [dict(g) for g in groups], **kw)

    def test_publishes_valid_findings(self):
        with mock.patch.object(ai_sensor, "ask_raw_json", return_value={"findings": [item()]}), \
             mock.patch.object(ai_sensor, "publish") as pub:
            out = self.run_batch()
        self.assertEqual(len(out), 1)
        stream, data = pub.call_args.args
        self.assertEqual((stream, data["source"], data["sensor"]), ("findings", "suricata_flow", "flow"))
        self.assertIs(data["made_without_ai"], False)

    def test_llm_error_is_logged_not_raised(self):
        with mock.patch.object(ai_sensor, "ask_raw_json", side_effect=TimeoutError("slow")), \
             mock.patch.object(ai_sensor, "publish") as pub:
            self.assertEqual(self.run_batch(), [])          # no code rule given: nothing
        pub.assert_not_called()

    def test_redis_error_is_logged_not_raised(self):
        with mock.patch.object(ai_sensor, "ask_raw_json", return_value={"findings": [item()]}), \
             mock.patch.object(ai_sensor, "publish", side_effect=ConnectionError("down")):
            self.assertEqual(self.run_batch(), [])

    def test_no_llm_means_blind(self):
        """Limit reached, no fallback: nothing is published, the groups are logged as dropped."""
        from llm import LLMUnavailable
        with mock.patch.object(ai_sensor, "ask_raw_json", side_effect=LLMUnavailable("per-minute limit")), \
             mock.patch.object(ai_sensor, "publish") as pub, \
             mock.patch("builtins.print") as out:
            self.assertEqual(self.run_batch(), [])
        pub.assert_not_called()
        self.assertEqual(ai_sensor.log_dropped.call_args.args[:2], ("flow", 1))   # the group: dropped
        self.assertIn("NO AI: flow is blind", out.call_args_list[0].args[0])

    def test_blocked_ips_get_no_llm_call(self):
        ai_sensor.router_state.blocked_ips.return_value = {"10.10.20.10": {"packets": 1, "since": 0}}
        with mock.patch.object(ai_sensor, "ask_raw_json") as ask, \
             mock.patch.object(ai_sensor, "publish") as pub:
            self.assertEqual(self.run_batch(), [])
        ask.assert_not_called()
        pub.assert_not_called()
        ai_sensor.log_dropped.assert_called_once()

    def test_too_long_is_asked_again_after_the_good_one_is_published(self):
        """One good and one too-long finding: the good one is published BEFORE the second
        AI call; the shortened one is published after it."""
        groups = GROUPS + [{"src_ip": "10.10.20.11", "dst_ip": "10.10.20.254", "count": 3}]
        answers = [{"findings": [item(), item(src_ip="10.10.20.11", evidence="e" * 600)]},
                   {"findings": [item(src_ip="10.10.20.11", evidence="short")]}]
        events = []

        def fake_ask(system, message, schema, sensor):
            events.append("ask")
            return answers[events.count("ask") - 1]

        with mock.patch.object(ai_sensor, "ask_raw_json", side_effect=fake_ask) as ask, \
             mock.patch.object(ai_sensor, "publish",
                               side_effect=lambda stream, data: events.append(data["src_ip"])):
            out = self.run_batch(groups=groups)
        self.assertEqual(events, ["ask", "10.10.20.10", "ask", "10.10.20.11"])
        self.assertIn(ai_sensor.SHORTER, ask.call_args_list[1].args[1])   # the second call asks to shorten
        self.assertEqual([f.src_ip for f in out], ["10.10.20.10", "10.10.20.11"])
        self.assertEqual(out[1].evidence, "short")



if __name__ == "__main__":
    unittest.main()

"""Tests for Commander/commander.py main(): the real loop, with a FAKE stream, a FAKE clock,
a FAKE decide() (no LLM) and a temporary database (no Redis).

Checks: findings are validated and stored, when the commander decides, that only the
decision_id is published, the retry after LLMUnavailable, and giving up after 3 LLMFailed.

Usage (from the agent folder):  .venv/bin/python -m unittest tests.test_commander_main -v
"""
import os
import shutil
import tempfile
import unittest
from types import SimpleNamespace as NS
from unittest import mock

import commander
import db
from llm import LLMFailed, LLMUnavailable
from schemas import Decision

DECISION = Decision(incident="SSH brute force", risk="high", confidence=0.9, reasoning="r",
                    action="block_ip", target_ip="10.10.20.10", duration_minutes=30, needs_human=True)


def finding(n=1, severity="high", src_ip="10.10.20.10", **kw):
    return {"title": f"finding {n}", "attack_type": "brute_force", "severity": severity,
            "confidence": 0.8, "src_ip": src_ip, "dst_ip": "10.10.10.10", "evidence": "e",
            "suggested_action": "block_source_ip", "source": "ssh", "sensor": "ssh-client1", **kw}


class CommanderMainTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        db.use(os.path.join(self.dir, "soc.db"))
        self.clock = [1_000_000.0]
        self.seen = []                 # (number of new findings, number of earlier) per decide()
        self.answers = []              # what decide() does: a Decision or an exception
        self.published = []
        for p in (mock.patch.object(commander, "time", NS(time=lambda: self.clock[0])),
                  mock.patch.object(commander, "decide", side_effect=self.fake_decide),
                  mock.patch.object(commander, "publish",
                                    side_effect=lambda s, d: self.published.append((s, d))),
                  mock.patch.object(commander, "beat"), mock.patch("builtins.print")):
            p.start()
            self.addCleanup(p.stop)

    def fake_decide(self, new, earlier, past):
        self.seen.append(([f["title"] for f in new], [f["title"] for f in earlier]))
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    def run_main(self, steps):
        """steps: (seconds to wait first, stream item or None)."""
        def listen(stream):
            self.assertEqual(stream, "findings")
            for n, (wait, item) in enumerate(steps):
                self.clock[0] += wait
                yield item if item is None else (f"{n}-0", item)
        with mock.patch.object(commander, "listen", side_effect=listen):
            commander.main()

    def stored(self, table):
        return db._rows(f"SELECT * FROM {table} ORDER BY rowid")

    # ------------------------------------------------------------ the normal path

    def test_finding_stored_then_one_decision_after_quiet(self):
        self.answers = [DECISION]
        self.run_main([(0, finding()), (2, None), (4, None), (10, None)])
        self.assertEqual(len(self.seen), 1)                       # decided once, after 5 s quiet
        [f] = self.stored("findings")
        self.assertEqual((f["stream_id"], f["src_ip"], f["sensor"]), ("0-0", "10.10.20.10", "ssh-client1"))
        [d] = self.stored("decisions")
        self.assertEqual((d["action"], d["target_ip"], d["needs_human"]), ("block_ip", "10.10.20.10", 1))
        self.assertEqual(self.stored("decision_findings"), [{"decision_id": d["id"], "finding_id": f["id"]}])
        self.assertEqual(self.published, [("decisions", {"decision_id": d["id"]})])   # ONLY the id

    def test_no_decision_before_5_seconds_of_quiet(self):
        self.run_main([(0, finding(1)), (3, finding(2)), (3, finding(3)), (4, None)])
        self.assertEqual(self.seen, [])

    def test_at_most_20_seconds_after_the_first_finding(self):
        self.answers = [DECISION]
        steps = [(0, finding(0))] + [(4, finding(n)) for n in range(1, 6)]   # never 5 s quiet
        self.run_main(steps)
        self.assertEqual(len(self.seen), 1)
        self.assertEqual(len(self.seen[0][0]), 6)                 # at 20 s: all six together

    def test_critical_decides_at_once(self):
        self.answers = [DECISION]
        self.run_main([(0, finding(1)), (0, finding(2, severity="critical"))])
        self.assertEqual(self.seen, [(["finding 1", "finding 2"], [])])

    def test_30_waiting_decide_at_once(self):
        self.answers = [DECISION]
        self.run_main([(0, finding(n)) for n in range(30)])
        self.assertEqual(len(self.seen[0][0]), 30)

    def test_invalid_finding_is_skipped_and_not_stored(self):
        bad = [finding(severity="urgent"), finding(src_ip="1.2.3.4; rm"), {"title": "only a title"},
               finding(title="x" * 151), finding(source="ssh", extra_field=1)]
        self.run_main([(0, b) for b in bad] + [(10, None)])
        self.assertEqual((self.stored("findings"), self.seen), ([], []))

    def test_earlier_findings_are_short_term_memory_for_15_minutes(self):
        self.answers = [DECISION, DECISION, DECISION]
        self.run_main([(0, finding(1)), (6, None),                 # decision 1
                       (60, finding(2)), (6, None),                # decision 2 sees finding 1
                       (16 * 60, finding(3)), (6, None)])          # 16 min later: forgotten
        self.assertEqual([earlier for _, earlier in self.seen],
                         [[], ["finding 1"], []])

    # ------------------------------------------------------------ the LLM is not there

    def test_unavailable_keeps_the_findings_and_tries_again_after_30_s(self):
        self.answers = [LLMUnavailable("limit"), DECISION]
        self.run_main([(0, finding(1)), (6, None),                 # try 1: no slot
                       (5, finding(2)),                            # arrives while waiting
                       (10, None),                                 # 21 s: too early to try again
                       (16, None)])                                # 37 s: try 2, both findings
        self.assertEqual([new for new, _ in self.seen], [["finding 1"], ["finding 1", "finding 2"]])
        [d] = self.stored("decisions")
        self.assertEqual(len(db._rows("SELECT * FROM decision_findings WHERE decision_id = ?", (d["id"],))), 2)

    def test_three_failed_calls_give_up_without_a_decision(self):
        self.answers = [LLMFailed("400"), LLMFailed("400"), LLMFailed("400")]
        self.run_main([(0, finding(1)), (6, None), (31, None), (31, None),
                       (31, None), (31, None)])                    # after giving up: no 4th call
        self.assertEqual(len(self.seen), 3)
        self.assertEqual((len(self.stored("findings")), self.stored("decisions"), self.published),
                         (1, [], []))                              # the finding stays stored

    def test_failure_count_starts_again_for_new_findings(self):
        self.answers = [LLMFailed("x"), LLMFailed("x"), DECISION, LLMFailed("x"), DECISION]
        self.run_main([(0, finding(1)), (6, None), (31, None), (31, None),   # fail, fail, ok
                       (0, finding(2)), (6, None), (31, None)])              # fail, ok (not given up)
        self.assertEqual(len(self.stored("decisions")), 2)

    def test_other_errors_drop_the_batch_but_never_stop_the_loop(self):
        self.answers = [RuntimeError("the agent used all its steps"), DECISION]
        self.run_main([(0, finding(1)), (6, None), (0, finding(2)), (6, None)])
        self.assertEqual([new for new, _ in self.seen], [["finding 1"], ["finding 2"]])

    def test_publish_failure_keeps_the_stored_decision(self):
        self.answers = [DECISION]
        with mock.patch.object(commander, "publish", side_effect=ConnectionError("redis down")):
            self.run_main([(0, finding()), (6, None)])
        self.assertEqual(len(self.stored("decisions")), 1)

    def test_past_decisions_are_loaded_from_the_database_at_start(self):
        old_id = db.add_decision({**DECISION.model_dump(), "incident": "old incident"}, model="m")
        self.answers = [DECISION]
        with mock.patch.object(commander, "decide", side_effect=self.fake_decide) as decide:
            self.run_main([(0, finding()), (6, None)])
        past = list(decide.call_args.args[2])
        self.assertEqual(past[0]["incident"], "old incident")
        self.assertTrue(old_id)


if __name__ == "__main__":
    unittest.main()

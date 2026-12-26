"""Tests for Commander/agent_loop.py: the tool loop of the commander, with a FAKE chat()
(no LLM, no Redis). Checks how tool calls, tool results and bad answers are handled.

Usage (from the agent folder):  .venv/bin/python -m unittest tests.test_agent_loop -v
"""
import json
import unittest
from types import SimpleNamespace as NS
from unittest import mock

import agent_loop
from schemas import Decision

GOOD = {"incident": "SSH brute force", "risk": "high", "confidence": 0.9, "reasoning": "r",
        "action": "block_ip", "target_ip": "10.10.20.10", "duration_minutes": 30,
        "needs_human": True, "port": None}
DEFS = [{"name": "ip_history", "input_schema": {"properties": {"ip": {}, "days": {}}}},
        {"name": "auth_events", "input_schema": {"properties": {"ip": {}, "host": {}}}}]


def text_reply(data):
    return NS(content=[NS(type="text", text=data if isinstance(data, str) else json.dumps(data))])


def tool_reply(*calls):
    return NS(content=[NS(type="tool_use", id=f"tu{i}", name=name, input=args)
                       for i, (name, args) in enumerate(calls)])


class AgentLoopTest(unittest.TestCase):
    def setUp(self):
        self.calls = []                 # the kwargs of every chat() call
        self.replies = []
        self.tools = {"ip_history": mock.Mock(return_value={"ip": "10.10.20.10", "n": 1}),
                      "auth_events": mock.Mock(return_value=[{"line": "Failed password"}])}
        for p in (mock.patch.object(agent_loop, "chat", side_effect=self.fake_chat),
                  mock.patch.object(agent_loop, "beat"), mock.patch("builtins.print")):
            p.start()
            self.addCleanup(p.stop)

    def fake_chat(self, sensor, **kwargs):
        # copy the list: run_agent keeps appending to the same messages list
        self.calls.append({**kwargs, "messages": list(kwargs["messages"]), "sensor": sensor})
        return self.replies.pop(0)

    def run_agent(self, max_steps=6):
        messages = [{"role": "system", "content": "SYSTEM"}, {"role": "user", "content": "findings"}]
        return agent_loop.run_agent(None, "m", messages, DEFS, self.tools, Decision,
                                    max_steps=max_steps, sensor="commander"), messages

    def test_direct_answer(self):
        self.replies = [text_reply(GOOD)]
        decision, _ = self.run_agent()
        self.assertEqual(decision.target_ip, "10.10.20.10")
        call = self.calls[0]
        self.assertEqual(call["system"], "SYSTEM")                       # sent as system, not a message
        self.assertEqual([m["role"] for m in call["messages"]], ["user"])
        self.assertEqual(call["sensor"], "commander")
        self.assertEqual(call["output_config"]["format"]["type"], "json_schema")

    def test_tool_call_then_answer(self):
        self.replies = [tool_reply(("ip_history", {"ip": "10.10.20.10"})), text_reply(GOOD)]
        decision, messages = self.run_agent()
        self.assertEqual(decision.action, "block_ip")
        self.tools["ip_history"].assert_called_once_with(ip="10.10.20.10")
        result = messages[2]["content"][0]
        self.assertEqual((messages[2]["role"], result["type"], result["tool_use_id"]),
                         ("user", "tool_result", "tu0"))
        self.assertEqual(json.loads(result["content"]),
                         {"untrusted_data": {"ip": "10.10.20.10", "n": 1}})

    def test_several_tool_calls_answered_in_one_message(self):
        self.replies = [tool_reply(("auth_events", {"ip": "10.10.20.10", "host": "client1"}),
                                   ("auth_events", {"ip": "10.10.20.10", "host": "router"})),
                        text_reply(GOOD)]
        _, messages = self.run_agent()
        self.assertEqual([r["tool_use_id"] for r in messages[2]["content"]], ["tu0", "tu1"])
        self.assertEqual(self.tools["auth_events"].call_count, 2)

    def test_invalid_answer_is_sent_back_once_and_then_fixed(self):
        self.replies = [text_reply({**GOOD, "action": "nuke_everything"}), text_reply(GOOD)]
        decision, messages = self.run_agent()
        self.assertEqual(decision.action, "block_ip")
        self.assertEqual(len(self.calls), 2)
        self.assertIn("That was not valid", messages[2]["content"])
        self.assertIn("ONLY the corrected JSON", messages[2]["content"])

    def test_not_json_is_also_sent_back(self):
        self.replies = [text_reply("I think we should block it."), text_reply(GOOD)]
        self.assertEqual(self.run_agent()[0].risk, "high")

    def test_too_long_incident_is_rejected_not_cut(self):
        self.replies = [text_reply({**GOOD, "incident": "x" * 201}), text_reply(GOOD)]
        self.assertEqual(self.run_agent()[0].incident, "SSH brute force")

    def test_gives_up_after_max_steps(self):
        self.replies = [tool_reply(("ip_history", {"ip": "10.10.20.10"}))] * 3
        with self.assertRaises(RuntimeError):
            self.run_agent(max_steps=3)
        self.assertEqual(len(self.calls), 3)

    def test_thinking_blocks_stay_in_the_history(self):
        thinking = NS(type="thinking", thinking="hmm", signature="sig")
        reply = tool_reply(("ip_history", {"ip": "10.10.20.10"}))
        reply.content.insert(0, thinking)
        self.replies = [reply, text_reply(GOOD)]
        _, messages = self.run_agent()
        self.assertIs(messages[1]["content"][0], thinking)


class RunToolTest(unittest.TestCase):
    def call(self, name, args):
        return NS(name=name, input=args, id="x")

    def test_unknown_tool(self):
        self.assertEqual(agent_loop.run_tool(self.call("read_file", {}), {}, DEFS),
                         {"error": "unknown tool read_file"})

    def test_tool_that_is_not_in_the_definitions(self):
        tools = {"secret": lambda: "x"}
        self.assertIn("error", agent_loop.run_tool(self.call("secret", {}), tools, DEFS))

    def test_arguments_must_be_an_object(self):
        tools = {"ip_history": mock.Mock()}
        self.assertEqual(agent_loop.run_tool(self.call("ip_history", ["10.10.20.10"]), tools, DEFS),
                         {"error": "arguments must be a JSON object"})
        tools["ip_history"].assert_not_called()

    def test_tool_error_is_returned_short(self):
        tools = {"ip_history": mock.Mock(side_effect=ValueError("bad " * 200))}
        result = agent_loop.run_tool(self.call("ip_history", {"ip": "x"}), tools, DEFS)
        self.assertLessEqual(len(result["error"]), 300)

    def test_missing_required_argument_is_an_error_not_a_crash(self):
        def ip_history(ip, days=7):
            return ip
        result = agent_loop.run_tool(self.call("ip_history", {"days": 3}), {"ip_history": ip_history}, DEFS)
        self.assertIn("error", result)


if __name__ == "__main__":
    unittest.main()

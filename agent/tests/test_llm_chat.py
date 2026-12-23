"""chat() in llm.py, with a fake client: never calls the real API."""
import unittest
from types import SimpleNamespace
from unittest import mock

import anthropic
import httpx2 as httpx

import llm


def api_error(cls, status):
    """An SDK status error, as the client would raise it."""
    request = httpx.Request("POST", "https://api.anthropic.com/v1/messages")
    response = httpx.Response(status, request=request, json={"error": {"type": "x", "message": "m"}})
    return cls("m", response=response, body=None)


def timeout_error():
    return anthropic.APITimeoutError(request=httpx.Request("POST", "https://api.anthropic.com/v1/messages"))


def reply(stop_reason="end_turn", text='{"ok": true}'):
    usage = SimpleNamespace(input_tokens=10, cache_read_input_tokens=90, cache_creation_input_tokens=0,
                            output_tokens=5)
    return SimpleNamespace(stop_reason=stop_reason, usage=usage,
                           content=[SimpleNamespace(type="text", text=text)])


class ChatTest(unittest.TestCase):
    def setUp(self):
        self.fake = SimpleNamespace(messages=SimpleNamespace(create=mock.Mock()))
        llm._settings[id(self.fake)] = {"effort": "low", "max_tokens": 4000}
        self.acquire = mock.patch.object(llm.llm_limit, "try_acquire", return_value=(True, "ok")).start()
        mock.patch.object(llm, "_sleep").start()                       # no real waiting
        mock.patch.object(llm.llm_limit, "pause", return_value=60).start()
        self.failed = mock.patch.object(llm, "log_failed").start()
        mock.patch.object(llm, "log_usage").start()
        mock.patch.object(llm, "log_skip").start()
        self.addCleanup(mock.patch.stopall)

    def call(self, **kw):
        return llm.chat("alerts", model="claude-haiku-5-5", use_client=self.fake,
                        messages=[{"role": "user", "content": "x"}], **kw)

    def test_request_shape(self):
        self.fake.messages.create.return_value = reply()
        self.call(system="fixed prompt", output_config={"format": {"type": "json_schema", "schema": {}}})
        kw = self.fake.messages.create.call_args.kwargs
        self.assertEqual(kw["max_tokens"], 4000)
        self.assertEqual(kw["output_config"]["effort"], "low")
        self.assertIn("format", kw["output_config"])
        self.assertEqual(kw["system"][0]["cache_control"], {"type": "ephemeral"})
        self.assertNotIn("temperature", kw)

    def test_commander_gets_8000_tokens(self):
        with mock.patch.dict("os.environ", {"COMMANDER_MODEL": "m", "COMMANDER_EFFORT": "medium"}):
            c, _ = llm.make_client("COMMANDER")
        self.assertEqual(llm._settings[id(c)], {"effort": "medium", "max_tokens": 8000})

    def test_bad_effort_stops_the_start(self):
        with mock.patch.dict("os.environ", {"LLM_MODEL": "m", "LLM_EFFORT": "fast"}):
            with self.assertRaises(ValueError):
                llm.make_client("LLM")

    def test_timeout_is_retried_and_every_try_counts(self):
        self.fake.messages.create.side_effect = [timeout_error(), timeout_error(), reply()]
        self.call()
        self.assertEqual(self.fake.messages.create.call_count, 3)
        self.assertEqual(self.acquire.call_count, 3)                   # each try asked the limiter

    def test_three_tries_at_most(self):
        self.fake.messages.create.side_effect = [timeout_error()] * 5
        with self.assertRaises(llm.LLMUnavailable):
            self.call()
        self.assertEqual(self.fake.messages.create.call_count, 3)

    def test_5xx_is_retried(self):
        self.fake.messages.create.side_effect = [api_error(anthropic.OverloadedError, 529), reply()]
        self.call()
        self.assertEqual(self.fake.messages.create.call_count, 2)

    def test_400_is_not_retried(self):
        self.fake.messages.create.side_effect = [api_error(anthropic.BadRequestError, 400), reply()]
        with self.assertRaises(llm.LLMUnavailable):
            self.call()
        self.assertEqual(self.fake.messages.create.call_count, 1)

    def test_429_pauses_and_a_sensor_is_then_refused(self):
        self.fake.messages.create.side_effect = [api_error(anthropic.RateLimitError, 429), reply()]
        self.acquire.side_effect = [(True, "ok"), (False, "paused 60 s after a 429 from the API")]
        with self.assertRaises(llm.LLMUnavailable):
            self.call()
        llm.llm_limit.pause.assert_called_once()
        self.assertEqual(self.fake.messages.create.call_count, 1)

    def test_max_tokens_is_a_failed_call(self):
        self.fake.messages.create.return_value = reply(stop_reason="max_tokens")
        with self.assertRaises(llm.LLMUnavailable):
            self.call()
        self.assertEqual(self.fake.messages.create.call_count, 1)

    def test_log_line_names_model_seconds_and_try(self):
        self.fake.messages.create.side_effect = [timeout_error(), reply()]
        self.call()
        sensor, model, attempt, tries, _seconds, reason = self.failed.call_args.args
        self.assertEqual((sensor, model, attempt, tries, reason),
                         ("alerts", "claude-haiku-5-5", 1, 3, "APITimeoutError"))
        with mock.patch("builtins.print") as out, mock.patch("llm_usage._publish"):
            import llm_usage as usage
            usage.log_failed("alerts", "claude-haiku-5-5", 1, 3, 60.2, "APITimeoutError")
        self.assertEqual(out.call_args.args[0].strip(),
                         "[llm] alerts claude-haiku-5-5: try 1 of 3 failed after 60 s: APITimeoutError")

    def test_cached_tokens_count_in_the_prompt(self):
        import llm_usage as usage
        with mock.patch("builtins.print") as out, mock.patch("llm_usage._publish") as pub:
            usage.log_usage("alerts", "claude-haiku-5-5", reply().usage, seconds=1.0)
        record = pub.call_args.args[0]
        self.assertEqual((record["prompt_tokens"], record["cached_tokens"]), (100, 90))
        self.assertIn("in=100 (cached=90", out.call_args.args[0])

    def test_ask_raw_json_returns_the_dict(self):
        with mock.patch.object(llm, "chat", return_value=reply(text='{"findings": []}')) as chat:
            self.assertEqual(llm.ask_raw_json("sys", "data", {"type": "object", "properties": {}},
                                              sensor="alerts"), {"findings": []})
        fmt = chat.call_args.kwargs["output_config"]["format"]
        self.assertEqual(fmt["type"], "json_schema")


if __name__ == "__main__":
    unittest.main()

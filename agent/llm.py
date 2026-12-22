"""The LLM client (OpenAI-compatible; currently Gemini). EVERY call goes through chat():

  - the shared limiter (llm_limit.py) is asked first: a sensor whose budget is used up is
    refused at once (LLMUnavailable), the commander waits for a slot
  - no fast retries (max_retries=0): a 429 starts a shared pause for as long as the server
    asks, and the call counts as failed
  - every call is logged with its tokens; every skipped call is logged too
"""
import json
import os
import time

from dotenv import load_dotenv
from openai import BadRequestError, OpenAI, RateLimitError
from pydantic import ValidationError

import llm_limit
from usage import log_skip, log_usage

load_dotenv()


class LLMUnavailable(RuntimeError):
    """No LLM answer now: limit reached, 429 pause, or the API failed. Callers fall back."""


def make_client(prefix):
    # timeout: a hanging API must not freeze a sensor; max_retries=0: no fast retries
    new_client = OpenAI(base_url=os.environ[f"{prefix}_BASE_URL"],
                        api_key=os.environ.get(f"{prefix}_API_KEY", "not-needed"),
                        timeout=None, max_retries=0)
    return new_client, os.environ[f"{prefix}_MODEL"]


client, MODEL = make_client("LLM")


_LIMITS = {"minLength", "maxLength", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum",
           "multipleOf", "minItems", "maxItems", "pattern", "default"}


def claude_schema(node):
    """The JSON form the way Claude wants it: no extra fields, every field required, no limits.
    The limits are not lost: Pydantic still checks them when the answer arrives."""
    if isinstance(node, list):
        return [claude_schema(n) for n in node]
    if not isinstance(node, dict):
        return node
    out = {k: claude_schema(v) for k, v in node.items() if k not in _LIMITS}
    if out.get("type") == "object":
        out["additionalProperties"] = False
        out["required"] = list(out.get("properties", {}))
    return out


def chat(sensor, model=None, use_client=None, wait=0, **kwargs):
    """One chat completion, within the shared limits. Returns the reply.

    wait > 0: wait up to that many seconds for a slot (and through a 429 pause), the
    commander's way. wait = 0: refuse at once, the sensors' way (they fall back to code rules).
    Raises LLMUnavailable when no answer can be had; other API errors also become LLMUnavailable.
    """
    model = model or MODEL
    use_client = use_client or client

    if "claude" in model:
        kwargs.pop("temperature", None)      # newer Claude models refuse temperature=0
        form = kwargs.get("response_format") or {}
        if form.get("type") == "json_schema":
            kwargs["response_format"] = {"type": "json_schema", "json_schema": {
                "name": form["json_schema"].get("name", "answer"), "strict": True,
                "schema": claude_schema(form["json_schema"]["schema"])}}

    deadline = time.time() + wait
    while True:
        if wait > 0:
            ok, reason = llm_limit.acquire_waiting(sensor, max(0, deadline - time.time()))
        else:
            ok, reason = llm_limit.try_acquire(sensor)
        if not ok:
            log_skip(sensor, reason)
            raise LLMUnavailable(reason)
        started = time.time()
        try:
            reply = use_client.chat.completions.create(model=model, **kwargs)
        except RateLimitError as err:
            seconds = llm_limit.pause(sensor, llm_limit.retry_after(err))
            log_skip(sensor, f"429 from the API: everyone in this project pauses {seconds} s")
            if wait > 0 and time.time() + seconds < deadline:
                continue                      # the commander waits out the pause, then tries once more
            raise LLMUnavailable(f"429, paused {seconds} s") from err
        except BadRequestError:
            raise                             # the caller may change the request (JSON mode)
        except Exception as err:              # timeout, connection, 5xx: no fast retry
            log_skip(sensor, f"API error: {type(err).__name__}: {str(err)[:120]}")
            raise LLMUnavailable(f"API error: {type(err).__name__}") from err
        log_usage(sensor, model, getattr(reply, "usage", None), seconds=time.time() - started)
        return reply


# Text to JSON
def extract_json(text):
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("the reply contains no JSON object")
    return json.loads(text[start : end + 1])


def ask_json(system_prompt, user_message, schema, retries=1, sensor="unknown"):
    """Ask for JSON matching `schema` (a Pydantic model); returns the validated model."""
    messages = [{"role": "system", "content": system_prompt},
                {"role": "user", "content": user_message}]
    response_format = {"type": "json_schema",
                       "json_schema": {"name": "triage", "schema": schema.model_json_schema(), "strict": True}}
    for attempt in range(retries + 1):
        reply = chat(sensor, messages=messages, temperature=0, response_format=response_format)
        text = reply.choices[0].message.content or ""
        try:
            return schema.model_validate(extract_json(text))
        except (ValueError, ValidationError) as err:
            print(f" [attempt {attempt + 1}] invalid answer: {str(err)[:200]}")
            messages.append({"role": "assistant", "content": text[:4000]})
            messages.append({"role": "user", "content": f"That was not valid: {str(err)[:500]}\n"
                                                        "Reply again with only the corrected JSON object."})
    raise RuntimeError("the model did not return valid JSON")


def ask_raw_json(system_prompt, user_message, json_schema, sensor="unknown", retries=1):
    """Ask for one JSON object shaped like `json_schema`; return it as a dict (NOT validated).

    The caller validates each item on its own (ai_sensor.check_findings), so one bad finding
    does not throw away the whole answer. If the API refuses the strict schema format, we
    fall back to plain JSON mode once (the prompt itself also describes the exact format).
    Raises LLMUnavailable when the limit is reached or the API fails.
    """
    messages = [{"role": "system", "content": system_prompt},
                {"role": "user", "content": user_message}]
    response_format = {"type": "json_schema",
                       "json_schema": {"name": "findings", "schema": json_schema, "strict": True}}
    for attempt in range(retries + 1):
        try:
            reply = chat(sensor, messages=messages, temperature=0, response_format=response_format)
        except BadRequestError as err:
            if response_format.get("type") != "json_schema":
                raise LLMUnavailable(f"request refused: {str(err)[:120]}") from err
            print(f" [{sensor}] strict JSON schema refused by the API ({str(err)[:120]}), "
                  "using plain JSON mode", flush=True)
            response_format = {"type": "json_object"}
            try:
                reply = chat(sensor, messages=messages, temperature=0, response_format=response_format)
            except BadRequestError as err2:
                raise LLMUnavailable(f"request refused: {str(err2)[:120]}") from err2
        text = reply.choices[0].message.content or ""
        try:
            return extract_json(text)
        except ValueError as err:
            print(f" [{sensor}] attempt {attempt + 1}: reply is not JSON: {str(err)[:200]}", flush=True)
            messages.append({"role": "assistant", "content": text[:4000]})
            messages.append({"role": "user", "content": "That was not valid JSON. Reply again with ONLY the JSON object."})
    raise LLMUnavailable("the model did not return JSON")

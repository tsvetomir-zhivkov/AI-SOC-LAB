"""The LLM client: the official anthropic SDK (Claude). EVERY call goes through chat():

  - the shared limiter (llm_limit.py) is asked before EVERY try: a sensor whose budget is
    used up is refused at once (LLMUnavailable), the commander waits for a slot
  - at most TRIES tries, and a new try only after a timeout, a connection error, a 429 or a
    5xx error (the SDK's own retries are off, so every try is counted in the limiter)
  - a 429 starts a shared pause for as long as the server asks
  - max_tokens is always set (MAX_TOKENS per client); an answer that stops at max_tokens, or
    a refusal, is a failed call
  - the fixed part of every request (tools + system prompt) is cached (cache_control)
  - every call is logged with its tokens (cached ones too), every failed try and every
    skipped call too
"""
import json
import os
import time

import anthropic
from anthropic import transform_schema
from dotenv import load_dotenv

import llm_limit
from heartbeat import beat
from llm_usage import log_failed, log_skip, log_usage

load_dotenv()

TIMEOUT = 60                                   # seconds per try
TRIES = 3                                      # tries in total per call
MAX_TOKENS = {"LLM": 4000, "COMMANDER": 8000}  # per client (.env prefix): sensors, commander
EFFORTS = ("low", "medium", "high", "xhigh", "max")
_settings = {}                                 # id(client) -> {"effort": ..., "max_tokens": ...}


class LLMUnavailable(RuntimeError):
    """No LLM answer now: limit reached, 429 pause, or the API failed. Callers fall back."""


class LLMFailed(LLMUnavailable):
    """The API answered, but waiting will not help: a 400 or another error that is not worth
    another try, an answer cut at max_tokens, a refusal, or an answer that is not JSON."""


def make_client(prefix):
    """(client, model) from <prefix>_API_KEY, <prefix>_MODEL and <prefix>_EFFORT in .env."""
    effort = os.environ.get(f"{prefix}_EFFORT") or None        # empty: the model's default
    if effort is not None and effort not in EFFORTS:
        raise ValueError(f"{prefix}_EFFORT must be one of {', '.join(EFFORTS)}, not {effort!r}")
    # timeout: a hanging API must not freeze a sensor; max_retries=0: chat() makes the tries
    new_client = anthropic.Anthropic(api_key=os.environ.get(f"{prefix}_API_KEY"),
                                     timeout=TIMEOUT, max_retries=0)
    _settings[id(new_client)] = {"effort": effort, "max_tokens": MAX_TOKENS.get(prefix, 4000)}
    return new_client, os.environ[f"{prefix}_MODEL"]


client, MODEL = make_client("LLM")


def json_format(schema):
    """output_config.format for structured outputs. transform_schema moves the limits the API
    refuses (minimum, maximum, maxLength, ...) into the field descriptions; the callers still
    check every answer against the full limits in schemas.py."""
    return {"type": "json_schema", "schema": transform_schema(schema)}


def answer_text(reply):
    """The text of a reply (with structured outputs: the JSON)."""
    return "".join(b.text for b in reply.content if getattr(b, "type", None) == "text")


def _retryable(err):
    """Only a timeout, a connection error, a 429 or a 5xx is worth another try."""
    return isinstance(err, (anthropic.APIConnectionError, anthropic.RateLimitError,
                            anthropic.InternalServerError))   # timeouts are connection errors

def _sleep(seconds):
    end = time.time() + seconds
    while time.time() < end:                  # keep the heartbeat alive while waiting
        beat()
        time.sleep(min(1, max(0.05, end - time.time())))

def chat(sensor, model=None, use_client=None, wait=0, system=None, **kwargs):
    """One Messages API call, within the shared limits. Returns the reply (a Message).

    wait > 0: wait up to that many seconds for a slot (and through a 429 pause), the
    commander's way. wait = 0: refuse at once, the sensors' way.
    Raises LLMUnavailable when no answer can be had.
    """
    model = model or MODEL
    use_client = use_client or client
    settings = _settings.get(id(use_client), {"effort": "medium", "max_tokens": 4000})
    if settings["effort"]:
        kwargs["output_config"] = {**kwargs.get("output_config", {}), "effort": settings["effort"]}
    if isinstance(system, str):               # the fixed part: tools + system prompt are cached
        kwargs["system"] = [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}]
    elif system is not None:
        kwargs["system"] = system

    deadline = time.time() + wait
    for attempt in range(1, TRIES + 1):
        if wait > 0:
            ok, reason = llm_limit.acquire_waiting(sensor, max(0, deadline - time.time()))
        else:
            ok, reason = llm_limit.try_acquire(sensor)
        if not ok:
            log_skip(sensor, reason)
            raise LLMUnavailable(reason)
        started = time.time()
        try:
            reply = use_client.messages.create(model=model, max_tokens=settings["max_tokens"], **kwargs)
        except Exception as err:
            log_failed(sensor, model, attempt, TRIES, time.time() - started, type(err).__name__)
            if isinstance(err, anthropic.RateLimitError):
                seconds = llm_limit.pause(sensor, llm_limit.retry_after(err))
                log_skip(sensor, f"429 from the API: everyone in this project pauses {seconds} s")
            if not _retryable(err):
                raise LLMFailed(f"API error: {type(err).__name__}") from err
            if attempt == TRIES:
                raise LLMUnavailable(f"{TRIES} tries failed, the last with {type(err).__name__}") from err
            if not isinstance(err, anthropic.RateLimitError):
                _sleep(2 * attempt)           # short wait; after a 429 the shared pause decides
            continue
        seconds = time.time() - started
        log_usage(sensor, model, getattr(reply, "usage", None), seconds=seconds)
        if reply.stop_reason in ("max_tokens", "refusal"):
            log_failed(sensor, model, attempt, TRIES, seconds, f"stop_reason {reply.stop_reason}")
            raise LLMFailed(f"the answer stopped: {reply.stop_reason}")
        return reply
    raise LLMUnavailable("no try left")       # not reached: the loop returns or raises


# Text to JSON
def extract_json(text):
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("the reply contains no JSON object")
    return json.loads(text[start : end + 1])


def ask_raw_json(system_prompt, user_message, json_schema, sensor="unknown"):
    """Ask for one JSON object shaped like `json_schema`; return it as a dict (NOT validated).

    Structured outputs make the answer JSON in that shape; the caller still validates each
    item on its own with the full limits (ai_sensor.check_findings), so one bad finding does
    not throw away the whole answer. Raises LLMUnavailable when the limit is reached or the
    API fails.
    """
    reply = chat(sensor, system=system_prompt,
                 messages=[{"role": "user", "content": user_message}],
                 output_config={"format": json_format(json_schema)})
    try:
        return json.loads(answer_text(reply))
    except ValueError as err:
        raise LLMFailed(f"the reply is not JSON: {str(err)[:120]}") from err

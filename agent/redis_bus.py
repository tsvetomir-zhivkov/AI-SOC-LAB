"""Redis is only the message bus. Every message is UNTRUSTED: a malformed one is logged and
skipped, never a crash. A Redis error is logged and retried, never a crash.

    publish(stream, data)                    one JSON object per message (field "data")
    listen(stream)                           new messages only (sensors, commander)
    listen_group(stream, group, consumer)    Redis remembers what was read: nothing is lost
                                             while the reader is stopped (executor)
    ack(stream, group, message_id)           "done with this one" for listen_group
"""
import json
import os
import time

import redis
from dotenv import load_dotenv

load_dotenv()

r = redis.Redis.from_url(os.environ.get("REDIS_URL", "redis://localhost:6379/0"),
                         decode_responses=True, socket_timeout=30)
RETRY_SECONDS = 5


def publish(stream, data):
    return r.xadd(stream, {"data": json.dumps(data)}, maxlen=10000, approximate=True)   # Length-based deletion


def decode(stream, message_id, fields):
    """The message's JSON object, or None (logged) if it is malformed."""
    try:
        data = json.loads(fields["data"])
    except (KeyError, TypeError, ValueError, RecursionError) as err:
        print(f"[bus] {stream} {message_id}: malformed message skipped ({type(err).__name__})", flush=True)
        return None
    if not isinstance(data, dict):
        print(f"[bus] {stream} {message_id}: not a JSON object, skipped", flush=True)
        return None
    return data


def _redis_error(stream, err):
    print(f"[bus] {stream}: Redis error, retrying in {RETRY_SECONDS} s: {str(err)[:200]}", flush=True)
    time.sleep(RETRY_SECONDS)


def listen(stream, last_id="$", block_ms=5000, client=None):
    """Yield (message_id, data) for new messages; None every few seconds while idle."""
    c = client or r
    while True:
        try:
            reply = c.xread({stream: last_id}, block=block_ms, count=100)
        except redis.RedisError as err:
            _redis_error(stream, err)
            yield None
            continue
        if not reply:
            yield None
            continue
        for _stream_name, messages in reply:
            for message_id, fields in messages:
                last_id = message_id
                data = decode(stream, message_id, fields)
                if data is not None:
                    yield message_id, data


def ensure_group(stream, group, client=None):
    """Create the consumer group once (at the end of the stream); 'already exists' is fine."""
    c = client or r
    try:
        c.xgroup_create(stream, group, id="$", mkstream=True)
    except redis.ResponseError as err:
        if "BUSYGROUP" not in str(err):
            raise


def ack(stream, group, message_id, client=None):
    """Mark one message as done. Errors are logged: the message is then simply seen again
    after a restart, and the reader's own once-only check skips it."""
    c = client or r
    try:
        c.xack(stream, group, message_id)
    except redis.RedisError as err:
        print(f"[bus] {stream}: could not ack {message_id}: {str(err)[:200]}", flush=True)


def listen_group(stream, group, consumer, block_ms=5000, client=None):
    """Like listen(), but Redis remembers this group's position.

    First the messages this consumer received earlier but never acknowledged (it crashed),
    then new ones. Malformed messages are acknowledged and skipped here; the caller must
    call ack() for every message it gets.
    """
    c = client or r
    ready, backlog_from = False, "0"          # "0" = our pending (unacknowledged) messages
    while True:
        try:
            if not ready:
                ensure_group(stream, group, c)
                ready = True
            start = backlog_from if backlog_from is not None else ">"
            reply = c.xreadgroup(group, consumer, {stream: start}, count=100,
                                 block=None if backlog_from is not None else block_ms)
        except redis.RedisError as err:
            ready = False
            _redis_error(stream, err)
            yield None
            continue
        messages = [m for _name, msgs in (reply or []) for m in msgs]
        if backlog_from is not None and not messages:
            backlog_from = None               # backlog done: from now on only new messages
            continue
        if not messages:
            yield None
            continue
        for message_id, fields in messages:
            if backlog_from is not None:
                backlog_from = message_id     # continue the backlog after this one
            data = decode(stream, message_id, fields)
            if data is None:
                ack(stream, group, message_id, c)
                continue
            yield message_id, data

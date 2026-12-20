import json 
import os 

import redis
from dotenv import load_dotenv

load_dotenv()

r = redis.Redis.from_url(os.environ.get("REDIS_URL", "redis://localhost:6379/0"), decode_responses = True, socket_timeout=30)

def publish(stream, data):
    return r.xadd(stream, {"data": json.dumps(data)}, maxlen=10000, approximate=True)   # Length-based deletion

# Stream listen generator
def listen(stream, last_id="$",block_ms=5000):
    while True:
        reply = r.xread({stream: last_id}, block=block_ms, count=100)
        if not reply:
            yield None 
            continue
        for _stream_name, messages in reply:
            for message_id, fields in messages:
                last_id = message_id
                yield message_id, json.loads(fields["data"])
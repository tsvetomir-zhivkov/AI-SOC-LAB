import json, os

from dotenv import load_dotenv
from openai import OpenAI
from pydantic import ValidationError

from usage import log_usage

load_dotenv()

# Create the AI client
def make_client(prefix):
    # timeout/max_retries: a hanging API must not freeze a sensor forever
    new_client = OpenAI(base_url=os.environ[f"{prefix}_BASE_URL"], api_key=os.environ.get(f"{prefix}_API_KEY", "not-needed"),
                        timeout=60, max_retries=2)
    return new_client, os.environ[f"{prefix}_MODEL"]

client, MODEL = make_client("LLM")

# Text to JSON
def extract_json(text):
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("the reply contains no JSON object")
    return json.loads(text[start : end + 1])

# Ask AI
def ask_json(system_prompt, user_message, schema, retries=2, sensor="unknown"):
    """Ask for JSON matching `schema`; every call is logged with `sensor` and its token usage."""
    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_message}
    ]
    for attempt in range(retries + 1):
        reply = client.chat.completions.create(
            model=MODEL, 
            messages=messages, 
            temperature=0,
            response_format={
                "type": "json_schema",
                "json_schema": {
                    "name": "triage",
                    "schema": schema.model_json_schema(),
                    "strict": "True"
                }
            }    
        )
        log_usage(sensor, MODEL, getattr(reply, "usage", None))
        text = reply.choices[0].message.content or ""
        try:
            # Return answer validated to the schema
            return schema.model_validate(extract_json(text))
        except (ValueError, ValidationError) as err:
            print(f" [attempt {attempt + 1}] invalid answer: {str(err)[:200]}")
            # Add the reply to the next question
            messages.append({"role": "assistant", "content": text})
            messages.append({"role": "user", "content": f"That was not valid: {str(err)[:500]}\nReply again with only the corrected JSON object."})
    
    raise RuntimeError("the model did not return valid JSON")

import json, os

from dotenv import load_dotenv
from openai import OpenAI
from pydantic import ValidationError

load_dotenv()

client = OpenAI(base_url=os.environ["LLM_BASE_URL"], api_key=os.environ.get("LLM_API_KEY"))
MODEL = os.environ["LLM_MODEL"]

def extract_json(text):
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("the reply contains no JSON object")
    return json.loads(text[start : end + 1])

def ask_json(system_prompt, user_message, schema, retries=2):
    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_message}
    ]
    for attempt in range(retries + 1):
        reply = client.chat.completions.create(model=MODEL, messages=messages, temperature=0)
        text = reply.choices[0].message.content or ""
        try:
            return schema.model_validate(extract_json(text))
        except (ValueError, ValidationError) as err:
            print(f" [attempt {attempt + 1}] invalid answer: {str(err)[:200]}")
            messages.append({"role": "assistant", "content": text})
            messages.append({"role": "user", "content": f"That was not valid: {str(err)[:500]}\nReply again with only the corrected JSON object."})
    
    raise RuntimeError("the model did not return valid JSON")

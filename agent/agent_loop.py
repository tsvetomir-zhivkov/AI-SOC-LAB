"""A reusable agent loop: use tools while investigating, then give a validated JSON answer."""
import json

from pydantic import ValidationError

from llm import extract_json
from usage import log_usage


def run_tool(call, tools):
    """Run one tool the model asked for. Errors go back to the model as messages."""
    name = call.function.name
    if name not in tools:
        return {"error": f"unknown tool {name}"}
    try:
        args = json.loads(call.function.arguments or "{}")
        return tools[name](**args)
    except Exception as err:
        return {"error": str(err)[:300]}


def run_agent(client, model, messages, tool_definitions, tools, schema, max_steps=6, sensor="agent"):
    """Loop: the model calls tools until it answers; the answer must match `schema`."""
    for step in range(1, max_steps + 1):
        reply = client.chat.completions.create(
            model=model, 
            messages=messages, 
            tools=tool_definitions, 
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
        log_usage(sensor, model, getattr(reply, "usage", None))   # every call: tokens = cost
        message = reply.choices[0].message

        if message.tool_calls:  # the model wants data first
            messages.append(message.model_dump(exclude_none=True))
            for call in message.tool_calls:
                print(f"  step {step}: {call.function.name}({call.function.arguments})")
                result = run_tool(call, tools)
                # Tool results come from logs: mark them as untrusted data for the model
                content = json.dumps({"untrusted_data": result}, default=str)
                messages.append({"role": "tool", "tool_call_id": call.id,
                                 "content": content.replace("<", "\\u003c")[:8000]})
            continue

        text = message.content or ""  # no tool call: this should be the final answer
        try:
            return schema.model_validate(extract_json(text))
        except (ValueError, ValidationError) as err:
            print(f"  step {step}: invalid answer, asking the model to fix it")
            print(f"    error: {str(err)[:300]}")
            print(f"    reply: {text[:300]}")
            messages.append({"role": "assistant", "content": text})
            messages.append({"role": "user",
                             "content": f"That was not valid: {str(err)[:500]}\n"
                                        "Reply with ONLY the corrected JSON object."})
    raise RuntimeError("the agent used all its steps without a valid answer")
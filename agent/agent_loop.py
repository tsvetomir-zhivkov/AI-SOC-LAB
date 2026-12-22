"""A reusable agent loop: use tools while investigating, then give a validated JSON answer."""
import json

from pydantic import ValidationError

from heartbeat import beat
from llm import chat, extract_json

MAX_TOOL_RESULT = 4000        # characters per tool result sent back to the model
LLM_WAIT = 150                # seconds the commander may wait for a free LLM slot per step


def allowed_arguments(tool_definitions):
    """{tool name: set of argument names} from the tool schemas the model was shown."""
    out = {}
    for d in tool_definitions:
        fn = d.get("function", {})
        out[fn.get("name")] = set((fn.get("parameters") or {}).get("properties", {}))
    return out


def run_tool(call, tools, tool_definitions):
    """Run one tool the model asked for. Errors go back to the model as messages.

    Only the arguments named in the tool's schema are passed on: anything else the model
    invents (for example a file path) is dropped and logged, never reaches the function.
    """
    name = call.function.name
    allowed = allowed_arguments(tool_definitions)
    if name not in tools or name not in allowed:
        return {"error": f"unknown tool {name}"}
    try:
        args = json.loads(call.function.arguments or "{}")
    except (ValueError, RecursionError):
        return {"error": "arguments are not valid JSON"}
    if not isinstance(args, dict):
        return {"error": "arguments must be a JSON object"}
    extra = sorted(set(args) - allowed[name])
    if extra:
        print(f"  tool {name}: dropped arguments not in its schema: {[str(k)[:30] for k in extra]}")
    try:
        return tools[name](**{k: v for k, v in args.items() if k in allowed[name]})
    except Exception as err:
        return {"error": str(err)[:300]}


def run_agent(client, model, messages, tool_definitions, tools, schema, max_steps=6, sensor="agent"):
    """Loop: the model calls tools until it answers; the answer must match `schema`.
    Every LLM call goes through llm.chat (shared limits; it waits for a slot if needed)."""
    for step in range(1, max_steps + 1):
        beat()
        reply = chat(sensor, model=model, use_client=client, wait=LLM_WAIT,
                     messages=messages, tools=tool_definitions, temperature=0,
                     response_format={"type": "json_schema",
                                      "json_schema": {"name": "triage",
                                                      "schema": schema.model_json_schema(),
                                                      "strict": True}})
        message = reply.choices[0].message

        if message.tool_calls:  # the model wants data first
            messages.append(message.model_dump(exclude_none=True))
            for call in message.tool_calls:
                print(f"  step {step}: {call.function.name}({str(call.function.arguments)[:200]})")
                result = run_tool(call, tools, tool_definitions)
                # Tool results come from logs: mark them as untrusted data for the model
                content = json.dumps({"untrusted_data": result}, default=str)
                content = content.replace("<", "\\u003c").replace(">", "\\u003e")
                messages.append({"role": "tool", "tool_call_id": call.id,
                                 "content": content[:MAX_TOOL_RESULT]})
            continue

        text = message.content or ""  # no tool call: this should be the final answer
        try:
            return schema.model_validate(extract_json(text))
        except (ValueError, ValidationError) as err:
            print(f"  step {step}: invalid answer, asking the model to fix it")
            print(f"    error: {str(err)[:300]}")
            print(f"    reply: {text[:300]}")
            messages.append({"role": "assistant", "content": text[:4000]})
            messages.append({"role": "user",
                             "content": f"That was not valid: {str(err)[:500]}\n"
                                        "Reply with ONLY the corrected JSON object."})
    raise RuntimeError("the agent used all its steps without a valid answer")

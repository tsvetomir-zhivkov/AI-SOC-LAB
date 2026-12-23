"""A reusable agent loop: use tools while investigating, then give a validated JSON answer."""
import json

from pydantic import ValidationError

from heartbeat import beat
from llm import answer_text, chat, json_format

MAX_TOOL_RESULT = 4000        # characters per tool result sent back to the model
LLM_WAIT = 150                # seconds the commander may wait for a free LLM slot per step


def allowed_arguments(tool_definitions):
    """{tool name: set of argument names} from the tool schemas the model was shown."""
    return {d.get("name"): set((d.get("input_schema") or {}).get("properties", {}))
            for d in tool_definitions}


def run_tool(call, tools, tool_definitions):
    """Run one tool the model asked for (a tool_use block). Errors go back to the model.

    Only the arguments named in the tool's schema are passed on: anything else the model
    invents (for example a file path) is dropped and logged, never reaches the function.
    """
    name = call.name
    allowed = allowed_arguments(tool_definitions)
    if name not in tools or name not in allowed:
        return {"error": f"unknown tool {name}"}
    args = call.input
    if not isinstance(args, dict):
        return {"error": "arguments must be a JSON object"}
    extra = sorted(set(args) - allowed[name])
    if extra:
        print(f"  tool {name}: dropped arguments not in its schema: {[str(k)[:30] for k in extra]}")
    try:
        return tools[name](**{k: v for k, v in args.items() if k in allowed[name]})
    except Exception as err:
        return {"error": str(err)[:300]}


def tool_content(result, limit=MAX_TOOL_RESULT):
    """A tool result as JSON text for the model: marked untrusted, at most `limit` characters
    and always valid JSON. A list that is too long loses whole items from its end (the tools
    list the newest first, so the newest stay); "left_out" says how many."""
    items = result if isinstance(result, list) else None
    kept = len(items) if items is not None else 0
    while True:
        data = {"untrusted_data": result if items is None else items[:kept]}
        if items is not None and kept < len(items):
            data["left_out"] = len(items) - kept
        content = json.dumps(data, default=str).replace("<", "\\u003c").replace(">", "\\u003e")
        if len(content) <= limit:
            return content
        if items is None or kept == 0:
            return json.dumps({"error": f"the tool result is over {limit} characters"})
        kept -= 1


def run_agent(client, model, messages, tool_definitions, tools, schema, max_steps=6, sensor="agent"):
    """Loop: the model calls tools until it answers; the answer must match `schema`.
    Every LLM call goes through llm.chat (shared limits; it waits for a slot if needed).
    A first message with role "system" is sent as the system prompt (cached with the tools)."""
    system = None
    if messages and messages[0].get("role") == "system":
        system = messages.pop(0)["content"]
    output_config = {"format": json_format(schema)}
    for step in range(1, max_steps + 1):
        beat()
        reply = chat(sensor, model=model, use_client=client, wait=LLM_WAIT, system=system,
                     messages=messages, tools=tool_definitions, output_config=output_config)
        # The whole reply goes into the history, thinking blocks included
        messages.append({"role": "assistant", "content": reply.content})
        calls = [b for b in reply.content if getattr(b, "type", None) == "tool_use"]

        if calls:  # the model wants data first
            results = []
            for call in calls:
                print(f"  step {step}: {call.name}({json.dumps(call.input, default=str)[:200]})")
                result = run_tool(call, tools, tool_definitions)
                results.append({"type": "tool_result", "tool_use_id": call.id,
                                "content": tool_content(result)})
            messages.append({"role": "user", "content": results})   # all results in ONE message
            continue

        text = answer_text(reply)  # no tool call: this should be the final answer
        try:
            return schema.model_validate(json.loads(text))
        except (ValueError, ValidationError) as err:
            print(f"  step {step}: invalid answer, asking the model to fix it")
            print(f"    error: {str(err)[:300]}")
            print(f"    reply: {text[:300]}")
            messages.append({"role": "user",
                             "content": f"That was not valid: {str(err)[:500]}\n"
                                        "Reply with ONLY the corrected JSON object."})
    raise RuntimeError("the agent used all its steps without a valid answer")

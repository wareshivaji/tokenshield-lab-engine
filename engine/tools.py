"""Client-declared tools: presets, extraction, and per-turn summaries.

A port of `packages/client/src/tools.ts`. Two things here are corrections to
earlier mistakes and are commented as such, because both produced wrong answers
that looked like real results.
"""
import json


def _is_record(value):
    return isinstance(value, dict)


def _to_responses_shape(name, description, parameters):
    """Responses puts the tool fields at the TOP level; chat nests them under
    `function`. A client reusing a chat definition on /v1/responses declares a
    tool whose name the gateway cannot see, which is why the shape is chosen per
    surface rather than assumed."""
    return {"type": "function", "name": name, "description": description,
            "parameters": parameters}


_CITY_PARAMS = {
    "type": "object",
    "properties": {"city": {"type": "string", "description": "City name"}},
    "required": ["city"],
}


def _weather(args):
    city = args["city"] if _is_record(args) and isinstance(args.get("city"), str) else "unknown"
    return {"city": city, "temperature_c": 21, "conditions": "clear"}


def _time(args):
    city = args["city"] if _is_record(args) and isinstance(args.get("city"), str) else "unknown"
    return {"city": city, "local_time": "14:30"}


#: Two deliberately trivial tools. They exist to make the model call something,
#: not to do work - a real implementation would add failure modes that muddy
#: what is being measured. Both are pure and instant.
TOOL_PRESETS = [
    {
        "id": "get_weather",
        "label": "get_weather",
        "why": "The canonical single-tool case. Every SDK example uses something like it.",
        "definition": {
            "type": "function",
            "function": {
                "name": "get_weather",
                "description": "Get the current temperature for a city.",
                "parameters": _CITY_PARAMS,
            },
        },
        "responsesDefinition": _to_responses_shape(
            "get_weather", "Get the current temperature for a city.", _CITY_PARAMS
        ),
        "run": _weather,
    },
    {
        "id": "get_time",
        "label": "get_time",
        "why": "A second tool, so one turn can call two — which is where parallel tool "
               "calls and the missing `index` field show up.",
        "definition": {
            "type": "function",
            "function": {
                "name": "get_time",
                "description": "Get the current local time in a city.",
                "parameters": _CITY_PARAMS,
            },
        },
        "responsesDefinition": _to_responses_shape(
            "get_time", "Get the current local time in a city.", _CITY_PARAMS
        ),
        "run": _time,
    },
]


def tool_preset_by_id(preset_id):
    return next((t for t in TOOL_PRESETS if t["id"] == preset_id), None)


# ── extraction ─────────────────────────────────────────────────────────────


def _parse_args(args_text):
    if not args_text:
        return None
    try:
        return json.loads(args_text)
    except (ValueError, TypeError):
        # Left absent. Malformed arguments are a finding, not a crash - and
        # `checkToolCalls` reports them.
        return None


def extract_tool_calls(body):
    """Chat: `choices[0].message.tool_calls[]`."""
    if not _is_record(body):
        return []
    choices = body.get("choices")
    if not isinstance(choices, list) or not choices:
        return []
    first = choices[0]
    if not _is_record(first):
        return []
    message = first.get("message")
    if not _is_record(message):
        return []
    calls = message.get("tool_calls")
    if not isinstance(calls, list):
        return []

    out = []
    for raw in calls:
        if not _is_record(raw):
            continue
        fn = raw.get("function")
        name = fn["name"] if _is_record(fn) and isinstance(fn.get("name"), str) else ""
        args_text = fn["arguments"] if _is_record(fn) and isinstance(fn.get("arguments"), str) else ""
        call = {
            "id": raw["id"] if isinstance(raw.get("id"), str) else "",
            "name": name,
            "argumentsText": args_text,
        }
        if isinstance(raw.get("index"), (int, float)) and not isinstance(raw.get("index"), bool):
            call["index"] = raw["index"]
        parsed = _parse_args(args_text)
        if parsed is not None:
            call["argumentsParsed"] = parsed
        out.append(call)
    return out


def extract_responses_tool_calls(body):
    """Responses: `output[]` items of type `function_call`, with `call_id`.

    A completely different shape from chat's, which is why the two extractors
    exist. Reading a Responses payload with the chat extractor returns [] and
    reports "0 calls" for a turn that made one - a wrong answer that looks like
    a real result.
    """
    if not _is_record(body):
        return []
    output = body.get("output")
    if not isinstance(output, list):
        return []
    out = []
    for raw in output:
        if not _is_record(raw) or raw.get("type") != "function_call":
            continue
        args_text = raw["arguments"] if isinstance(raw.get("arguments"), str) else ""
        call = {
            "id": raw["call_id"] if isinstance(raw.get("call_id"), str) else "",
            "name": raw["name"] if isinstance(raw.get("name"), str) else "",
            "argumentsText": args_text,
        }
        parsed = _parse_args(args_text)
        if parsed is not None:
            call["argumentsParsed"] = parsed
        out.append(call)
    return out


# ── conformance ────────────────────────────────────────────────────────────


def check_tool_calls(calls):
    """Conformance checks on the calls a turn produced.

    NO `index` check here, on purpose. OpenAI's non-streaming `tool_calls[]`
    items carry `id`, `type` and `function` and nothing else - `index` exists
    only on streaming deltas, where it is what lets a client reassemble
    arguments split across frames. Flagging its absence in a buffered response
    reported a conformance failure against a field the spec never promised
    there. That check belongs with the stream reader.
    """
    issues = []
    for call in calls:
        label = call["name"] or "(unnamed)"
        if not call["id"]:
            issues.append({"call": label,
                           "issue": "no `id` — the result cannot be correlated back"})
        if not call["name"]:
            issues.append({"call": label, "issue": "no function name"})
        if call["argumentsText"] and "argumentsParsed" not in call:
            issues.append({"call": label,
                           "issue": "`arguments` is not valid JSON: %s"
                                    % call["argumentsText"][:60]})
    return issues


def looks_swallowed(text, offered):
    """Did the gateway eat the client's tool call?

    The gateway's MCP loop answers any tool absent from its index with
    `error: unknown tool <name>` and continues the turn itself. For an org with
    MCP servers enabled, a client's own `tools[]` are exactly the tools absent
    from that index - so the client never sees its own call come back.
    """
    if not text:
        return False
    lower = text.lower()
    if "unknown tool" in lower:
        return True
    return any(("unknown tool " + name.lower()) in lower for name in offered)


# ── per-turn summary ───────────────────────────────────────────────────────


def summarise_turn(index, kind, exchange, text=None, surface_id="chat.completions"):
    """One step of a tool conversation, for the timeline.

    `surface_id` is REQUIRED in effect: chat and Responses carry tool calls in
    completely different places, and defaulting to chat then silently finding
    nothing on a Responses payload reported "0 calls" for a turn that had made
    one.
    """
    response = exchange.get("response") or {}
    body = response.get("body")
    calls = (
        extract_responses_tool_calls(body) if surface_id == "responses"
        else extract_tool_calls(body)
    )

    finish_reason = None
    if _is_record(body):
        choices = body.get("choices")
        if isinstance(choices, list) and choices and _is_record(choices[0]):
            reason = choices[0].get("finish_reason")
            if isinstance(reason, str):
                finish_reason = reason
        # Responses reports completion as a top-level status instead.
        if finish_reason is None and isinstance(body.get("status"), str):
            finish_reason = body["status"]

    turn = {
        "index": index,
        "kind": kind,
        "exchangeId": exchange["id"],
        "status": response.get("status") if response else None,
        "verdictKind": exchange["verdict"]["kind"],
        "toolCalls": calls,
        "issues": check_tool_calls(calls),
        "totalMs": exchange["timings"]["totalMs"],
    }
    if finish_reason is not None:
        turn["finishReason"] = finish_reason
    if text:
        turn["text"] = text
    return turn

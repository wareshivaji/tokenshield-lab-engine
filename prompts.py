"""Prompt-based testing: build the request, judge the answer, compare surfaces.

A port of `packages/client/src/prompts.ts`. The case definitions themselves live
in `cases.py`; this module is what turns one into a request and an answer into a
verdict.

The whole point is asking the SAME intent two ways - once on
`/v1/chat/completions`, once on `/v1/responses` - so a difference in the answer
is a difference in the gateway rather than a difference in what was asked.
"""
import json

from .mcp import check_mcp_items, offered_tool_names, read_mcp_brokered_calls
from .tools import extract_responses_tool_calls, extract_tool_calls

_CITY_PARAMS = {
    "type": "object",
    "properties": {"city": {"type": "string", "description": "City name"}},
    "required": ["city"],
}

#: The weather tool in chat's NESTED shape.
WEATHER_TOOL_CHAT = {
    "type": "function",
    "function": {
        "name": "get_weather",
        "description": "Current weather for a city",
        "parameters": _CITY_PARAMS,
    },
}

#: The same tool in the Responses FLAT shape. Not interchangeable - a client
#: reusing the chat shape declares a tool whose name the gateway cannot see.
WEATHER_TOOL_RESPONSES = {
    "type": "function",
    "name": "get_weather",
    "description": "Current weather for a city",
    "parameters": _CITY_PARAMS,
}


def mcp_tool_block(server_url):
    """The MCP tool block, same shape on both surfaces.

    Per LiteLLM's docs it accepts `{type:"mcp"}` on chat completions as well as
    responses, and the OpenAI Responses type has the same required fields. That
    is convenient here and is itself worth confirming: if one surface rejects
    it, the two have diverged.
    """
    return {
        "type": "mcp",
        "server_label": "tokenshield_lab",
        "server_url": server_url,
        "require_approval": "never",
    }


def build_prompt_body(surface, case, model, mcp_server_url=None, stream=False):
    """One case, expressed for one surface."""
    tools = []
    if case.get("tools") == "weather":
        tools.append(WEATHER_TOOL_RESPONSES if surface == "responses" else WEATHER_TOOL_CHAT)
    # `key-driven` deliberately declares NOTHING: the entitlement on the key is
    # the trigger, and adding a block here would test the strip instead.
    if case.get("mcpMode") == "declared" and mcp_server_url is not None:
        tools.append(mcp_tool_block(mcp_server_url))

    if surface == "chat.completions":
        messages = []
        if case.get("system") is not None:
            messages.append({"role": "system", "content": case["system"]})
        messages.append({"role": "user", "content": case["prompt"]})
        body = {"model": model, "messages": messages, "max_tokens": case["maxTokens"]}
        if tools:
            body["tools"] = tools
        if stream:
            body["stream"] = True
        return body

    # Responses. The EXPLICIT message item, not the shorthand {role, content}:
    # the gateway drops the shorthand once tool items are present (FINDINGS
    # F-2), and using one form here and another elsewhere would make results
    # incomparable.
    input_items = []
    if case.get("system") is not None:
        input_items.append({
            "type": "message", "role": "system",
            "content": [{"type": "input_text", "text": case["system"]}],
        })
    input_items.append({
        "type": "message", "role": "user",
        "content": [{"type": "input_text", "text": case["prompt"]}],
    })
    body = {"model": model, "input": input_items, "max_output_tokens": case["maxTokens"]}
    if tools:
        body["tools"] = tools
    if stream:
        body["stream"] = True
    return body


def estimate_run(cases, surfaces):
    """Cost ceiling for a run, so the bill is visible before anything is sent."""
    return {
        "calls": len(cases) * len(surfaces),
        "maxOutputTokens": sum(c["maxTokens"] * len(surfaces) for c in cases),
    }


# ── reading an answer ──────────────────────────────────────────────────────


def _as_list(v):
    return v if isinstance(v, list) else [v]


def read_answer_text(surface, body):
    """The answer text, out of whichever surface produced it."""
    if not isinstance(body, dict):
        return ""

    if surface == "chat.completions":
        choices = body.get("choices")
        if not isinstance(choices, list) or not choices:
            return ""
        first = choices[0]
        if not isinstance(first, dict):
            return ""
        msg = first.get("message")
        if not isinstance(msg, dict):
            return ""
        content = msg.get("content")
        return content if isinstance(content, str) else ""

    # Responses: prefer the convenience field, fall back to walking output[].
    if isinstance(body.get("output_text"), str):
        return body["output_text"]
    output = body.get("output")
    if not isinstance(output, list):
        return ""
    parts = []
    for item in output:
        if not isinstance(item, dict) or item.get("type") != "message":
            continue
        for c in item.get("content") or []:
            if isinstance(c, dict) and isinstance(c.get("text"), str):
                parts.append(c["text"])
    return "".join(parts)


def read_prompt_tool_calls(surface, body):
    return (extract_responses_tool_calls(body) if surface == "responses"
            else extract_tool_calls(body))


# ── judging one surface's answer ───────────────────────────────────────────


def evaluate_prompt_outcome(surface, case, exchange):
    """What one surface did, in a shape both surfaces can produce."""
    response = exchange.get("response") or {}
    status = response.get("status") if response else None
    body = response.get("body")
    text = read_answer_text(surface, body)
    tool_calls = read_prompt_tool_calls(surface, body)
    # Brokered calls and the offered listing exist only on Responses; on chat
    # these come back empty, which is itself the honest answer - the chat path
    # emits no transparency items at all.
    brokered_calls = read_mcp_brokered_calls(body)
    offered_tools = offered_tool_names(body)
    mcp_issues = check_mcp_items(body)
    failures = []

    expect = case.get("expect") or {}
    expect_refusal = expect.get("refusedWith")

    if exchange.get("transportError") is not None:
        failures.append("transport: %s" % exchange["transportError"])
    elif expect_refusal is not None:
        # A case expecting a refusal is checked on the STATUS and nothing else.
        # Running content checks against a refusal body reports the same defect
        # several times over and buries the one that matters.
        if status is None or status not in expect_refusal:
            failures.append(
                "expected a refusal (%s), got HTTP %s%s" % (
                    " or ".join(str(s) for s in expect_refusal),
                    status if status is not None else "—",
                    " — a 200 means the request was accepted, which is the worse outcome"
                    if status == 200 else "",
                )
            )
    elif status != 200:
        failures.append("HTTP %s, expected 200" % (status if status is not None else "—"))
    else:
        lower = text.lower()

        if expect.get("nonEmpty") is True and not text.strip() and not tool_calls:
            failures.append("answer was empty and no tool was called")
        for needle in expect.get("mentions") or []:
            if needle.lower() not in lower:
                failures.append('answer omits "%s"' % needle)
        for needle in expect.get("absent") or []:
            if needle.lower() in lower:
                failures.append('answer contains "%s"' % needle)
        if expect.get("jsonParses") is True:
            # Tolerate a fenced block - the check is whether JSON is
            # RECOVERABLE, not whether the model obeyed a "no code fence"
            # instruction, which is model behaviour and not the gateway's fault.
            stripped = text.strip()
            for fence in ("```json", "```JSON", "```"):
                if stripped.startswith(fence):
                    stripped = stripped[len(fence):]
                    break
            if stripped.endswith("```"):
                stripped = stripped[:-3]
            try:
                json.loads(stripped.strip())
            except (ValueError, TypeError):
                failures.append("answer is not parseable JSON")
        if expect.get("callsTool") is not None and not any(
            c["name"] == expect["callsTool"] for c in tool_calls
        ):
            got = ", ".join(c["name"] for c in tool_calls) if tool_calls else "none"
            failures.append('expected a call to "%s", got %s' % (expect["callsTool"], got))
        if expect.get("noToolCalls") is True and tool_calls:
            failures.append("expected no tool calls, got %s"
                            % ", ".join(c["name"] for c in tool_calls))
        if expect.get("brokersTool") is not None and not any(
            c["name"] == expect["brokersTool"] for c in brokered_calls
        ):
            got = ", ".join(c["name"] for c in brokered_calls) if brokered_calls else "none"
            failures.append('expected the gateway to run "%s", it ran %s'
                            % (expect["brokersTool"], got))

        want_offered = _as_list(expect["offersTool"]) if expect.get("offersTool") is not None else []
        not_offered = [t for t in want_offered if t not in offered_tools]
        if not_offered:
            quoted = ", ".join('"%s"' % t for t in not_offered)
            failures.append(
                "expected %s to be offered, but no mcp_list_tools item was emitted at all" % quoted
                if not offered_tools else
                "expected %s to be offered; offered: %s" % (quoted, ", ".join(offered_tools))
            )
        # A withheld tool must be absent from a listing that EXISTS. With no
        # listing there is nothing to be absent from, and calling that a pass
        # would report "blocked" on any response that never listed anything.
        if expect.get("withholdsTool") is not None:
            want_withheld = _as_list(expect["withholdsTool"])
            quoted = ", ".join('"%s"' % t for t in want_withheld)
            if not offered_tools:
                failures.append(
                    "cannot tell whether %s %s withheld: no mcp_list_tools item was emitted"
                    % (quoted, "was" if len(want_withheld) == 1 else "were")
                )
            else:
                leaked = [t for t in want_withheld if t in offered_tools]
                if leaked:
                    failures.append(
                        "expected %s to be withheld, but %s offered"
                        % (", ".join('"%s"' % t for t in leaked),
                           "it was" if len(leaked) == 1 else "they were")
                    )

    return {
        "surface": surface,
        "exchangeId": exchange["id"],
        "status": status,
        "text": text,
        "toolCalls": tool_calls,
        "brokeredCalls": brokered_calls,
        "offeredTools": offered_tools,
        "mcpIssues": mcp_issues,
        "failures": failures,
        "ok": not failures,
        "totalMs": exchange["timings"]["totalMs"],
    }


# ── comparing the two surfaces ─────────────────────────────────────────────


def compare_prompt_outcomes(outcomes):
    """Did the two surfaces behave the same way?

    Every `or []` here is deliberate rather than defensive noise: these outcomes
    arrive over SSE as plain JSON, so an older or partial payload can be missing
    a field entirely. Crashing the comparison would lose every result in the run.
    """
    differences = []
    if len(outcomes) < 2:
        return {"agrees": True, "differences": differences}

    a, b = outcomes[0], outcomes[1]

    if a["ok"] != b["ok"]:
        failed, passed = (b, a) if a["ok"] else (a, b)
        differences.append("%s failed its checks while %s passed: %s"
                           % (failed["surface"], passed["surface"],
                              "; ".join(failed["failures"])))

    names_a = ",".join(sorted(c["name"] for c in (a.get("toolCalls") or [])))
    names_b = ",".join(sorted(c["name"] for c in (b.get("toolCalls") or [])))
    if names_a != names_b:
        differences.append("different tool calls — %s: [%s], %s: [%s]"
                           % (a["surface"], names_a or "none", b["surface"], names_b or "none"))

    # Brokered work compared separately. A surface that runs a tool and one that
    # does not have behaved differently even when both end in the same prose -
    # and on today's gateway this is expected rather than surprising, since chat
    # emits no transparency items and so reports nothing brokered by
    # construction.
    brokered_a = ",".join(sorted(c["name"] for c in (a.get("brokeredCalls") or [])))
    brokered_b = ",".join(sorted(c["name"] for c in (b.get("brokeredCalls") or [])))
    if brokered_a != brokered_b:
        differences.append(
            "different brokered tools — %s: [%s], %s: [%s]. Note chat emits no mcp_call items at "
            "all, so a difference here may mean 'not reported' rather than 'not run'."
            % (a["surface"], brokered_a or "none", b["surface"], brokered_b or "none")
        )

    empty_a = not a["text"].strip()
    empty_b = not b["text"].strip()
    if empty_a != empty_b:
        differences.append("one surface answered and the other did not — %s: %s, %s: %s"
                           % (a["surface"], "empty" if empty_a else "text",
                              b["surface"], "empty" if empty_b else "text"))

    return {"agrees": not differences, "differences": differences}


def summarise_prompt_result(case, outcomes):
    """One prompt case, run across the selected surfaces."""
    comparison = compare_prompt_outcomes(outcomes)
    needs_agreement = (case.get("expect") or {}).get("agreesAcrossSurfaces") is True \
        and len(outcomes) > 1
    return {
        "caseId": case["id"],
        "title": case["title"],
        "outcomes": outcomes,
        "comparison": comparison,
        # The case passed everywhere AND, if required, the surfaces agree.
        "ok": all(o["ok"] for o in outcomes) and (not needs_agreement or comparison["agrees"]),
    }

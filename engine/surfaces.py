"""The surfaces under test.

Narrowed to chat completions, responses and the MCP endpoints. The Anthropic
surface, text completions, embeddings and moderations were removed upstream
because the gateway is not being held to those, so testing them produced
findings nobody was going to act on.

One thing was genuinely lost with `moderations`: it was the only endpoint
returning the FLAT `{"error":"string"}` envelope that no OpenAI SDK can parse.
The classifier still recognises that envelope - it also appears on guardrail
blocks on chat completions, which IS in scope - so the detection is kept and
only the endpoint is gone. See FINDINGS.md F-1.

`label` and `docs` were deliberately absent until 2026-09-07. They arrived
exactly as the comment said they would - with the first endpoint that needed
one. `/api/stream` refuses a non-streamable surface by LABEL ("MCP servers does
not support streaming"), and the migration gate caught the engine naming it by
id instead. A deferred field, found by the gate at the moment it came due.
"""

SURFACES = [
    {"id": "chat.completions", "label": "Chat Completions",
     "path": "/v1/chat/completions", "method": "POST",
     "family": "openai", "needsModel": True,
     "docs": "The call almost every customer makes. OpenAI SDK default."},
    {"id": "responses", "label": "Responses",
     "path": "/v1/responses", "method": "POST",
     "family": "openai", "needsModel": True,
     "docs": "OpenAI's newer surface. Different request and response shape from chat."},
    {"id": "mcp.servers", "label": "MCP servers",
     "path": "/v1/mcp/servers", "method": "GET",
     "family": "utility", "needsModel": False,
     "docs": "The MCP servers this key is entitled to, with each tool's effective policy."},
    {"id": "mcp.aggregate", "label": "MCP aggregate",
     "path": "/v1/mcp", "method": "POST",
     "family": "utility", "needsModel": False,
     "docs": "Streamable HTTP, JSON-RPC. What Cursor, Claude Desktop and the MCP SDKs speak."},
    {"id": "tokens.count", "label": "Count Tokens",
     "path": "/v1/tokens/count", "method": "POST",
     "family": "utility", "needsModel": True,
     "docs": "Gateway-specific counter. Request shape is undocumented — probing it is the point."},
]

_BY_ID = {s["id"]: s for s in SURFACES}


def surface_by_id(surface_id):
    return _BY_ID.get(surface_id)


# ── reading a surface's output ──────────────────────────────────────────────


def _str(value):
    return value if isinstance(value, str) else None


def _join_content_parts(parts):
    if not isinstance(parts, list):
        return None
    texts = [_str(p.get("text")) for p in parts if isinstance(p, dict)]
    texts = [t for t in texts if t is not None]
    return "".join(texts) if texts else None


def read_output(surface_id, body):
    """The assistant text, or a note when a surface produces none.

    Per-surface because the payloads have nothing in common: chat nests text
    under `choices[0].message.content`, Responses offers either a convenience
    `output_text` or the structured `output[].content[].text`, and the token
    counter has no text at all.
    """
    if not isinstance(body, dict):
        return {}

    if surface_id == "chat.completions":
        choices = body.get("choices")
        if not isinstance(choices, list) or not choices:
            return {}
        first = choices[0]
        if not isinstance(first, dict):
            return {}
        message = first.get("message")
        text = None
        if isinstance(message, dict):
            text = _str(message.get("content"))
            if text is None:
                text = _join_content_parts(message.get("content"))
        out = {}
        if text is not None:
            out["text"] = text
        finish = _str(first.get("finish_reason"))
        if finish is not None:
            out["finishReason"] = finish
        if len(choices) > 1:
            # Said out loud rather than silently dropped: the gateway returning
            # more than one choice when `n` was not honoured is a finding.
            out["note"] = "%d choices returned; showing the first." % len(choices)
        return out

    if surface_id == "responses":
        direct = _str(body.get("output_text"))
        if direct is not None:
            return {"text": direct}
        output = body.get("output")
        if isinstance(output, list):
            chunks = []
            for item in output:
                if not isinstance(item, dict):
                    continue
                joined = _join_content_parts(item.get("content"))
                if joined is not None:
                    chunks.append(joined)
            if chunks:
                return {"text": "".join(chunks)}
        status = _str(body.get("status"))
        return {"note": "status: %s" % status} if status is not None else {}

    if surface_id == "tokens.count":
        for key in ("input_tokens", "token_count", "tokens", "count", "total_tokens"):
            value = body.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                return {"note": "%s: %s" % (key, value)}
        return {}

    return {}


def read_usage(body):
    """Token usage, normalised across naming schemes.

    OpenAI reports prompt/completion, Anthropic reports input/output. The
    console shows one row either way, and `raw` keeps whatever else the gateway
    sent so the inspector can show fields this function does not know about.
    """
    if not isinstance(body, dict):
        return None
    usage = body.get("usage")
    if not isinstance(usage, dict):
        return None

    def num(key):
        v = usage.get(key)
        return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None

    inp = num("prompt_tokens")
    if inp is None:
        inp = num("input_tokens")
    out = num("completion_tokens")
    if out is None:
        out = num("output_tokens")
    total = num("total_tokens")
    if total is None and inp is not None and out is not None:
        total = inp + out

    summary = {"raw": usage}
    if inp is not None:
        summary["input"] = inp
    if out is not None:
        summary["output"] = out
    if total is not None:
        summary["total"] = total
    return summary


#: Surfaces that honour `stream: true`. `messages` and `completions` are listed
#: because the TypeScript lists them, even though neither is in SURFACES here -
#: keeping the set identical means a surface added later behaves the same on
#: both sides without anyone remembering to update two places.
STREAMABLE = frozenset(["chat.completions", "responses", "messages", "completions"])


def is_streamable(spec):
    return spec["id"] in STREAMABLE


# ── which client can be pointed at a surface ───────────────────────────────
#
# Mirrors `sdkModesFor` in packages/client/src/surfaces.ts, which lives beside
# the other per-surface facts for the same reason this does. It moved there from
# adapters.ts on 2026-09-08: the web imports it, and importing it from the
# module that loads the vendor SDKs bound the browser build to them in the
# static graph.

#: Surfaces each vendor SDK can actually reach, by our surface id.
OPENAI_SDK_SURFACES = ("chat.completions", "responses")

#: Surfaces the Anthropic SDK can be pointed at.
#:
#: Empty since 2026-09-02: `/v1/messages` left the tested scope, so there is
#: nowhere for that adapter to run. The adapter itself is kept - it is the only
#: thing that can show what `@anthropic-ai/sdk` extracts from an error, and the
#: finding it produced (a 401 on /v1/messages answered in the OPENAI envelope,
#: so the SDK reads no type and no code) is in the ledger. Restoring the surface
#: is the only thing needed to run it again.
ANTHROPIC_SDK_SURFACES = ()


def sdk_modes_for(surface_id):
    modes = ["raw"]
    if surface_id in OPENAI_SDK_SURFACES:
        modes.append("openai-sdk")
    if surface_id in ANTHROPIC_SDK_SURFACES:
        modes.append("anthropic-sdk")
    return modes

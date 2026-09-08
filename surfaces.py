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

`label` and `docs` are deliberately absent: no migrated endpoint serves them,
and inventing values now would mean matching them against the TypeScript twice.
They arrive with whichever endpoint first needs them.
"""

SURFACES = [
    {"id": "chat.completions", "path": "/v1/chat/completions", "method": "POST",
     "family": "openai", "needsModel": True},
    {"id": "responses", "path": "/v1/responses", "method": "POST",
     "family": "openai", "needsModel": True},
    {"id": "mcp.servers", "path": "/v1/mcp/servers", "method": "GET",
     "family": "utility", "needsModel": False},
    {"id": "mcp.aggregate", "path": "/v1/mcp", "method": "POST",
     "family": "utility", "needsModel": False},
    {"id": "tokens.count", "path": "/v1/tokens/count", "method": "POST",
     "family": "utility", "needsModel": True},
]

_BY_ID = {s["id"]: s for s in SURFACES}


def surface_by_id(surface_id):
    return _BY_ID.get(surface_id)

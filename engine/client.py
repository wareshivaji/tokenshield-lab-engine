"""The gateway calls the lab makes by name, rather than by hand-built path.

A port of `packages/client/src/client.ts`. Each method is one endpoint, and the
surface names are the ones the TypeScript uses - `models`, `mcp.tools`,
`mcp.servers.test`, `mcp.tools.call`. Note those are NOT entries in
`surfaces.py`: that module lists the surfaces a caller can aim `/api/exchange`
at, while these are the lab's own fixed probes. The distinction is why
`Transport.send` exists alongside `Transport.call`.

`body` is passed through untouched throughout - no validation, no normalisation,
no helpful coercion. A client library that "fixes" a malformed request cannot be
used to find out how the gateway answers one, which is the entire job here.
"""


class Client:
    """One resolved target, with the lab's probes as methods."""

    def __init__(self, transport):
        self.transport = transport

    # ── unauthenticated probes ────────────────────────────────────────────
    #
    # All three pass auth="none": they need no credential, and attaching one
    # would make the exchange log claim a key was used where none was.

    def health(self, timeout_ms=None):
        """`GET /health` — liveness. No auth."""
        return self.transport.send("health", "GET", "/health", auth="none",
                                   timeout_ms=timeout_ms)

    def probe_root(self, timeout_ms=None):
        """`HEAD /` — the startup probe Claude clients send. No auth.

        Worth checking because a non-200 here shows up only in gateway logs:
        clients tolerate it, so it is invisible until someone reads the logs.
        """
        return self.transport.send("probe", "HEAD", "/", auth="none",
                                   timeout_ms=timeout_ms)

    def metrics(self, timeout_ms=None):
        """`GET /api/v1/metrics` — the gateway's in-process counters. No auth."""
        return self.transport.send("metrics", "GET", "/api/v1/metrics", auth="none",
                                   timeout_ms=timeout_ms)

    # ── catalogue ─────────────────────────────────────────────────────────

    def list_models(self, timeout_ms=None):
        return self.transport.send("models", "GET", "/v1/models", timeout_ms=timeout_ms)

    # ── management ────────────────────────────────────────────────────────

    def create_api_key(self, request, management_secret):
        """`POST /api/v1/management/api-keys` — mint a key with a management key.

        The ONLY call that presents a different credential from the transport's
        own, hence the per-call secret. The response body carries a live key,
        so the caller must run the exchange through `redact_minted_key` before
        it reaches the store.
        """
        return self.transport.send(
            "management.create-key", "POST", "/api/v1/management/api-keys",
            body=request, auth="x-management-key", secret=management_secret,
        )

    # ── MCP ───────────────────────────────────────────────────────────────

    def mcp_list_servers(self):
        """`GET /v1/mcp/servers` — the servers this key can reach."""
        return self.transport.send("mcp.servers", "GET", "/v1/mcp/servers")

    def mcp_list_tools(self):
        """`GET /v1/mcp/tools` — every tool this key can reach, flattened."""
        return self.transport.send("mcp.tools", "GET", "/v1/mcp/tools")

    def mcp_test_server(self, server):
        """`POST /v1/mcp/servers/test` — probe a server with its stored credential."""
        return self.transport.send(
            "mcp.servers.test", "POST", "/v1/mcp/servers/test", body={"server": server}
        )

    def mcp_call_tool(self, server, name, arguments=None):
        """`POST /v1/mcp/tools/call` — invoke one tool directly, no model in the loop."""
        return self.transport.send(
            "mcp.tools.call",
            "POST",
            "/v1/mcp/tools/call",
            body={"server": server, "name": name, "arguments": arguments or {}},
        )

    def mcp_aggregate(self, rpc):
        """`POST /v1/mcp` — the Streamable-HTTP aggregate off-the-shelf MCP clients speak.

        The Accept header offers both JSON and SSE because the spec allows a
        server to answer either, and which one it picks is itself worth
        recording.
        """
        return self.transport.send(
            "mcp.aggregate",
            "POST",
            "/v1/mcp",
            body=rpc,
            accept="application/json, text/event-stream",
        )

    # ── inference ─────────────────────────────────────────────────────────

    def call(self, surface, body=None):
        return self.transport.call(surface, body)


def extract_models(body):
    """`{data: [...]}` -> a sorted list of model entries.

    Sorted by id, so two runs of the same catalogue produce the same order and
    a genuine change in what a key may use is visible rather than buried in
    reordering. Entries without a string `id` are dropped: an unnamed model is
    not something a caller can select.
    """
    if not isinstance(body, dict):
        return []
    data = body.get("data")
    if not isinstance(data, list):
        return []
    out = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        model_id = entry.get("id")
        if not isinstance(model_id, str):
            continue
        model = {
            "id": model_id,
            "object": entry["object"] if isinstance(entry.get("object"), str) else "model",
            "owned_by": entry["owned_by"] if isinstance(entry.get("owned_by"), str) else "",
        }
        if isinstance(entry.get("display_name"), str):
            model["display_name"] = entry["display_name"]
        if isinstance(entry.get("anthropic_family_tier"), str):
            model["anthropic_family_tier"] = entry["anthropic_family_tier"]
        out.append(model)
    return sorted(out, key=lambda m: m["id"])

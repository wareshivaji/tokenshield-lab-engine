"""An MCP server the lab runs itself.

Ported from `packages/server/src/mockMcp.ts` in Convergence Phase 8.1. The port
was a PREREQUISITE rather than a nicety: Phase 8 retires the Node backend, and
`/mock-mcp` plus its three read/control routes were the only endpoints Node
still served alone. The plan's route inventory said 27 and the real number was
31, so "every endpoint is migrated except /api/compare" was four routes short.
Retiring Node without this would have silently removed every `declared`-mode
MCP case - not by failing them, but by pointing them at nothing.

## Why the mock exists at all

Everything MCP was previously blocked on someone else: an org with a configured
MCP server, and a gateway that was up. That made the lab un-runnable for the
exact feature it was built to test, and every expectation was ultimately
measured against the gateway - which can only confirm the gateway does what it
does.

Running our own server inverts that. It is the INSTRUMENT, not the subject: it
records precisely what arrives, so questions the LiteLLM docs leave open stop
needing a cooperative environment to answer.

 - Namespacing. LiteLLM documents `{server}_{tool}` with one underscore;
   TokenShield's own comment says two. Register a tool here and read back the
   name the gateway advertises.
 - Credential leakage. LiteLLM's troubleshooting guide warns that the proxy's
   own API key can leak to the MCP server in place of a proper token. This
   server records every header it receives, so "did the customer's `cg-ak-` key
   reach a third party" becomes a lookup rather than a worry.
 - Header forwarding. Whether `x-mcp-{alias}-{header}` arrives, and under what
   name.
 - Failure envelopes. Undocumented upstream, so they have to be observed: this
   server can fail on demand and the gateway's translation gets recorded.

## Where it is reachable from

Loopback only, which is a real constraint rather than a precaution. Measured
2026-09-07: against a REMOTE gateway this origin is rejected by the AWS load
balancer before the gateway sees it - an SSRF rule on loopback addresses in a
request body - so a `declared`-mode case run against Prod measures the load
balancer and not the gateway. It IS live coverage against the `local` profile
(http://localhost:4000, which is the default), where nothing sits in between.
See FINDINGS.md, "Not a gateway defect, but it will waste your afternoon".

## Deliberate limits

Not a general MCP implementation and not trying to be. It speaks the subset a
gateway exercises - `initialize`, `tools/list`, `tools/call` - over JSON-RPC,
and nothing else. Anything beyond that returns a proper JSON-RPC error rather
than a vague 500, because a wrong answer from the instrument is worse than no
answer.

Still no database: the request log is a bounded in-memory ring, consistent with
the rest of the lab.
"""
import json
import time
from datetime import datetime, timezone

from .mcp import group_mcp_auth_headers
from .redact import summarise_credential_exposure

#: What this server advertises. Kept trivial and deterministic on purpose.
MOCK_TOOLS = (
    {
        "name": "lab_echo",
        "description": "Returns its argument unchanged. Proves the round trip and nothing else.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string", "description": "Anything"}},
            "required": ["text"],
        },
        "result": {"echoed": True},
    },
    {
        "name": "lab_weather",
        "description": "A canned forecast. Deliberately absurd so a real provider answer cannot be mistaken for it.",
        "inputSchema": {
            "type": "object",
            "properties": {"city": {"type": "string"}},
            "required": ["city"],
        },
        # If this string ever appears in a model's answer, the tool genuinely ran.
        "result": {"forecast": "raining upward at 3 degrees", "source": "tokenshield-lab-mock"},
    },
)

#: JSON-RPC error codes, from the spec. Using the RIGHT code is the point - a
#: gateway's translation of invalid_params is a different observation from its
#: translation of internal_error.
RPC_PARSE_ERROR = -32700
RPC_INVALID_REQUEST = -32600
RPC_METHOD_NOT_FOUND = -32601
RPC_INVALID_PARAMS = -32602
RPC_INTERNAL_ERROR = -32603

HISTORY_CAP = 100


def _rpc_error(rpc_id, code, message):
    return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": message}}


def _rpc_result(rpc_id, result):
    return {"jsonrpc": "2.0", "id": rpc_id, "result": result}


class MockMcpServer:
    """The mock's state: a bounded request ring plus the failure switches."""

    def __init__(self):
        self._log = []
        self._seq = 0
        self._mode = {"failCalls": False, "failList": False, "hang": False}

    @property
    def requests(self):
        return tuple(self._log)

    @property
    def current_mode(self):
        return dict(self._mode)

    def set_mode(self, patch):
        for key in ("failCalls", "failList", "hang"):
            if isinstance(patch.get(key), bool):
                self._mode[key] = patch[key]
        return self.current_mode

    def reset(self):
        self._log.clear()
        self._seq = 0

    def record(self, method, path, headers, body, rpc_method):
        """Store one inbound request.

        Header VALUES are kept RAW here, and this is the one place in the lab
        that does. The question being asked *is* "did a credential arrive
        here", so the value has to be seen to be recognised. The READ endpoint
        never returns them: it reports which secrets were detected, by name and
        by shape, so the answer survives without the value being handed to
        anyone.
        """
        self._seq += 1
        entry = {
            "seq": self._seq,
            "at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "method": method,
            "path": path,
            "headers": dict(headers),
            "body": body,
            "rpcMethod": rpc_method,
        }
        self._log.append(entry)
        if len(self._log) > HISTORY_CAP:
            self._log.pop(0)
        return entry


def handle_rpc(mock, headers, body):
    """Answer one JSON-RPC call.

    Returns (status, payload, extra_headers). `payload` is None for the 202
    that `notifications/initialized` answers with, which carries no body.

    A `hang` is NOT handled here - the caller has to await it, because this
    function is synchronous by design so the tests can drive it without an
    event loop.
    """
    rpc_id = body.get("id") if isinstance(body, dict) else None
    method = body.get("method") if isinstance(body, dict) else None
    if not isinstance(method, str):
        method = None

    mock.record("POST", "/mock-mcp", headers, body if body is not None else None, method)

    if not isinstance(body, dict):
        return 200, _rpc_error(None, RPC_PARSE_ERROR, "Body is not a JSON-RPC object"), {}
    if body.get("jsonrpc") != "2.0":
        return 200, _rpc_error(rpc_id, RPC_INVALID_REQUEST, 'jsonrpc must be "2.0"'), {}
    if method is None:
        return 200, _rpc_error(rpc_id, RPC_INVALID_REQUEST, 'Missing "method"'), {}

    if method == "initialize":
        # A session id is assigned here, which is what the MCP Streamable HTTP
        # transport expects and what our gateway was measured NOT to do.
        session = "lab-%s" % _base36(int(time.time() * 1000))
        return 200, _rpc_result(rpc_id, {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "tokenshield-lab-mock", "version": "0.1.0"},
        }), {"Mcp-Session-Id": session}

    if method == "notifications/initialized":
        return 202, None, {}

    if method == "tools/list":
        if mock.current_mode["failList"]:
            return 200, _rpc_error(rpc_id, RPC_INTERNAL_ERROR,
                                   "tools/list failed on purpose (lab mode)"), {}
        return 200, _rpc_result(rpc_id, {
            "tools": [{"name": t["name"], "description": t["description"],
                       "inputSchema": t["inputSchema"]} for t in MOCK_TOOLS],
        }), {}

    if method == "tools/call":
        if mock.current_mode["failCalls"]:
            return 200, _rpc_error(rpc_id, RPC_INTERNAL_ERROR,
                                   "tools/call failed on purpose (lab mode)"), {}
        params = body.get("params") or {}
        if not isinstance(params, dict):
            params = {}
        name = params.get("name") if isinstance(params.get("name"), str) else ""
        tool = next((t for t in MOCK_TOOLS if t["name"] == name), None)
        if tool is None:
            return 200, _rpc_error(rpc_id, RPC_INVALID_PARAMS,
                                   'Unknown tool "%s"' % name), {}
        return 200, _rpc_result(rpc_id, {
            "content": [{"type": "text", "text": _compact_json(tool["result"])}],
            "isError": False,
        }), {}

    return 200, _rpc_error(rpc_id, RPC_METHOD_NOT_FOUND,
                           'Unknown method "%s"' % method), {}


def describe_requests(mock, base_url):
    """The recorded traffic, with header VALUES gone.

    A caller learns "a cg-ak- key arrived, in the authorization header" without
    the key being handed back to them. `base_url` is passed in rather than
    hardcoded, because which origin serves the mock is a deployment fact - the
    TypeScript hardcoded Node's port, which is exactly the kind of constant that
    becomes a lie the moment the thing it names moves.
    """
    out = []
    for r in mock.requests:
        creds = summarise_credential_exposure(r["headers"])
        # Per-server credential buckets, in LiteLLM's shape. Names only - the
        # question is WHICH server's token arrived here, never its value.
        per_server = {alias: sorted(hdrs.keys())
                      for alias, hdrs in group_mcp_auth_headers(r["headers"]).items()}
        entry = {
            "seq": r["seq"],
            "at": r["at"],
            "rpcMethod": r["rpcMethod"],
            "headerNames": sorted(r["headers"].keys()),
        }
        entry.update(creds)
        entry["mcpAuthByServer"] = per_server
        entry["body"] = r["body"]
        out.append(entry)

    return {
        "baseUrl": base_url,
        "mode": mock.current_mode,
        "tools": [t["name"] for t in MOCK_TOOLS],
        "total": len(mock.requests),
        "requests": out,
    }


def _base36(n):
    """JavaScript's Number.prototype.toString(36), for the session id.

    Only so the id has the same SHAPE as the one the TypeScript minted. Python
    has no builtin for base 36.
    """
    if n == 0:
        return "0"
    digits = "0123456789abcdefghijklmnopqrstuvwxyz"
    out = ""
    while n:
        n, rem = divmod(n, 36)
        out = digits[rem] + out
    return out


def _compact_json(value):
    """JSON with no spaces, matching JSON.stringify.

    The tool result is embedded as TEXT inside the content block, so its exact
    bytes are part of the payload the gateway sees.
    """
    return json.dumps(value, separators=(",", ":"))

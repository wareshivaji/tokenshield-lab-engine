"""The lab's own MCP server.

Ported from packages/server/src/mockMcp.ts in Convergence Phase 8.1, and gated
against the TypeScript by 18 `lab diff` cases in testdata/migration-cases.json.
This file covers the three things that gate structurally cannot:

  * `hang` mode, which by design never answers - a differ case for it would
    hang the whole run;
  * the bounded ring, which needs 140 requests to reach and would make the
    gate slow and unreadable for no extra confidence;
  * that no header VALUE can reach the read endpoint, which is a property of
    the payload rather than a comparison between two payloads. Both backends
    agreeing would not prove either is safe.

The fixture is an obviously-fake key. A real key must never be a committed test
fixture; this repo had 23 of them until 2026-09-07.
"""
import json

from engine.mock_mcp import (
    HISTORY_CAP,
    MOCK_TOOLS,
    RPC_INTERNAL_ERROR,
    RPC_INVALID_PARAMS,
    RPC_INVALID_REQUEST,
    RPC_METHOD_NOT_FOUND,
    RPC_PARSE_ERROR,
    MockMcpServer,
    describe_requests,
    handle_rpc,
)

KEY = "cg-ak-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEABCD"
THIRD_PARTY_TOKEN = "ghp_FAKEFAKEFAKEFAKEFAKE"
ORIGIN = "http://127.0.0.1:8801/mock-mcp"


def call(mock, body, headers=None):
    return handle_rpc(mock, headers if headers is not None else {}, body)


# ── the JSON-RPC subset ────────────────────────────────────────────────────


def test_initialize_assigns_a_session_id():
    """The gateway was measured NOT to do this, which is why the mock does:
    the difference is only visible if one side gets it right."""
    status, payload, extra = call(MockMcpServer(), {"jsonrpc": "2.0", "id": 1,
                                                    "method": "initialize"})
    assert status == 200
    assert payload["result"]["protocolVersion"] == "2025-06-18"
    assert payload["result"]["serverInfo"]["name"] == "tokenshield-lab-mock"
    assert extra["Mcp-Session-Id"].startswith("lab-")


def test_notifications_initialized_is_a_bare_202():
    status, payload, _ = call(MockMcpServer(), {"jsonrpc": "2.0", "id": None,
                                                "method": "notifications/initialized"})
    assert status == 202
    assert payload is None


def test_tools_list_advertises_the_schemas_but_not_the_results():
    """`result` is the mock's canned answer and belongs to tools/call. Leaking
    it into the listing would let a caller pass a test without calling."""
    _, payload, _ = call(MockMcpServer(), {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tools = payload["result"]["tools"]
    assert [t["name"] for t in tools] == [t["name"] for t in MOCK_TOOLS]
    assert all("inputSchema" in t for t in tools)
    assert all("result" not in t for t in tools)


def test_tools_call_embeds_the_result_as_compact_json_text():
    """The result is TEXT inside the content block, so its exact bytes are part
    of what the gateway sees. `JSON.stringify` emits no spaces; Python's default
    does, which would be a silent divergence."""
    _, payload, _ = call(MockMcpServer(), {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                           "params": {"name": "lab_weather"}})
    text = payload["result"]["content"][0]["text"]
    assert " " not in text.replace("raining upward at 3 degrees", "")
    assert json.loads(text)["forecast"] == "raining upward at 3 degrees"
    assert payload["result"]["isError"] is False


# ── the error codes, which are the point ───────────────────────────────────


def test_each_failure_uses_its_own_spec_code():
    """A gateway's translation of invalid_params is a different observation
    from its translation of internal_error. One generic code would collapse
    four distinct findings into one."""
    mock = MockMcpServer()
    cases = [
        ({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "nope"}},
         RPC_INVALID_PARAMS),
        ({"jsonrpc": "1.0", "id": 2, "method": "tools/list"}, RPC_INVALID_REQUEST),
        ({"jsonrpc": "2.0", "id": 3}, RPC_INVALID_REQUEST),
        ({"jsonrpc": "2.0", "id": 4, "method": "wat"}, RPC_METHOD_NOT_FOUND),
    ]
    for body, code in cases:
        _, payload, _ = call(mock, body)
        assert payload["error"]["code"] == code, body


def test_a_body_that_is_not_an_object_is_a_parse_error():
    for body in (None, "just a string", [1, 2, 3]):
        _, payload, _ = call(MockMcpServer(), body)
        assert payload["error"]["code"] == RPC_PARSE_ERROR
        assert payload["id"] is None


def test_a_non_json_rpc_body_is_still_recorded():
    """"The gateway sent us garbage" is an observation, not a reason to drop
    the evidence."""
    mock = MockMcpServer()
    call(mock, "not json-rpc at all")
    assert len(mock.requests) == 1
    assert mock.requests[0]["rpcMethod"] is None


# ── the failure switches ───────────────────────────────────────────────────


def test_the_switches_fail_only_what_they_name():
    mock = MockMcpServer()
    mock.set_mode({"failList": True})
    _, listed, _ = call(mock, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    _, called, _ = call(mock, {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                               "params": {"name": "lab_echo"}})
    assert listed["error"]["code"] == RPC_INTERNAL_ERROR
    assert "result" in called, "failList must not break tools/call"

    mock.set_mode({"failList": False, "failCalls": True})
    _, listed, _ = call(mock, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    _, called, _ = call(mock, {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                               "params": {"name": "lab_echo"}})
    assert "result" in listed, "failCalls must not break tools/list"
    assert called["error"]["code"] == RPC_INTERNAL_ERROR


def test_a_non_boolean_mode_value_is_ignored_rather_than_coerced():
    """`{"hang": 1}` must not switch hang on. A truthy value silently enabling
    the one mode that never answers would look like a hung lab."""
    mock = MockMcpServer()
    mode = mock.set_mode({"failCalls": "yes please", "hang": 1, "failList": None})
    assert mode == {"failCalls": False, "failList": False, "hang": False}


def test_hang_is_a_mode_the_gate_cannot_cover():
    """Asserted at the state level rather than by awaiting it.

    `hang` is the one mode with no response to compare, which is exactly why
    it is absent from the 18 differ cases: a case for it would never return.
    What IS checkable is that the switch takes, so the route's own branch has
    something true to read.
    """
    mock = MockMcpServer()
    assert mock.current_mode["hang"] is False
    assert mock.set_mode({"hang": True})["hang"] is True
    # And that the mode is a copy, so a caller cannot mutate it by accident.
    grabbed = mock.current_mode
    grabbed["hang"] = False
    assert mock.current_mode["hang"] is True


# ── the ring ───────────────────────────────────────────────────────────────


def test_the_log_is_bounded_but_the_sequence_is_not():
    """Dropping the oldest entry is fine; restarting the numbering is not -
    `seq` is how a caller knows something was dropped."""
    mock = MockMcpServer()
    for i in range(HISTORY_CAP + 40):
        call(mock, {"jsonrpc": "2.0", "id": i, "method": "tools/list"})
    assert len(mock.requests) == HISTORY_CAP
    assert mock.requests[-1]["seq"] == HISTORY_CAP + 40
    assert mock.requests[0]["seq"] == 41


def test_reset_clears_both_the_log_and_the_numbering():
    mock = MockMcpServer()
    call(mock, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    mock.reset()
    call(mock, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert [r["seq"] for r in mock.requests] == [1]


# ── the property the gate cannot check ─────────────────────────────────────


def test_no_header_value_can_reach_the_read_endpoint():
    """The one place in the lab that keeps raw header values must never hand
    one back.

    Two backends agreeing on this payload would not prove either is safe, so
    this is asserted rather than diffed. Both the gateway key and a
    third-party token are checked: the second is the value a correctly
    configured MCP call SHOULD carry, and it must be hidden too.
    """
    mock = MockMcpServer()
    call(mock, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, {
        "authorization": "Bearer " + KEY,
        "x-mcp-gh-authorization": "Bearer " + THIRD_PARTY_TOKEN,
        "cookie": "session=" + KEY,
    })
    blob = json.dumps(describe_requests(mock, ORIGIN))
    assert KEY not in blob
    assert THIRD_PARTY_TOKEN not in blob
    # The raw store still holds them - that is what makes the question
    # answerable at all.
    assert KEY in json.dumps(mock.requests[0]["headers"])


def test_the_read_endpoint_answers_the_leak_question_by_name():
    mock = MockMcpServer()
    call(mock, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, {
        "authorization": "Bearer " + KEY,
        "x-mcp-gh-authorization": "Bearer " + THIRD_PARTY_TOKEN,
    })
    entry = describe_requests(mock, ORIGIN)["requests"][0]
    assert entry["gatewayKeyLeaked"] is True
    assert entry["leakedVia"] == ["authorization"], \
        "the third-party token is not a gateway key and must not be flagged"
    assert entry["mcpAuthByServer"] == {"gh": ["Authorization"]}


def test_the_origin_is_reported_as_given_not_hardcoded():
    """The TypeScript hardcoded Node's port here, which was true only while
    Node served the mock. Which process hosts it is a deployment fact."""
    assert describe_requests(MockMcpServer(), ORIGIN)["baseUrl"] == ORIGIN
    assert describe_requests(MockMcpServer(), "http://elsewhere/x")["baseUrl"] == \
        "http://elsewhere/x"

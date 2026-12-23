"""Scenario request bodies and expectations, as data.

GENERATED from the TypeScript by `scripts/gen-scenario-bodies.mjs` in the
client-sdk repo, then committed as source. The bodies are `(ctx) => ({...})`
closures there, so they cannot cross into Python as code; they were invoked with
SENTINEL context values and dumped.

Verified safe before generating, and re-checked on 2026-12-23 when the
Messages suite was added: `ctx.model` is used only as a whole value, never
interpolated inside a longer string, and `ctx.embedModel` not at all - so
substituting the whole value cannot corrupt anything. If a future
scenario embeds the model inside a template string, this approach breaks and
`resolve_body` must become smarter; the test for that is in test_scenarios.py.

Generated rather than hand-transcribed for the same reason as `cases.py`:
retyping 20 bodies would differ from the original in small ways the migration
gate would surface one at a time.

`cases.py` holds the METADATA these ids refer to - title, why, surface, spends.
Split because the metadata is served to the UI and these are not: an expectation
is the runner's business, and `/api/scenarios/suites` deliberately omits it.
"""

#: Replaced with the run's model at build time.
MODEL_SENTINEL = "__MODEL__"
EMBED_SENTINEL = "__EMBED_MODEL__"

#: Scenario id -> {suiteId, surface, spends, expect, body, and the optional
#: unauthenticated / landmine / notImplemented / reference flags}.
SCENARIO_BODIES = {
    "auth-401": {
        "id": "auth-401",
        "surface": "chat.completions",
        "spends": False,
        "expect": {
            "status": 401,
            "verdict": "auth",
            "envelope": "openai",
        },
        "body": {
            "model": "__MODEL__",
            "messages": [
                {
                    "role": "user",
                    "content": "Reply with exactly: pong",
                },
            ],
            "max_tokens": 16,
        },
        "unauthenticated": True,
        "suiteId": "conformance",
    },
    "unknown-model": {
        "id": "unknown-model",
        "surface": "chat.completions",
        "spends": False,
        "expect": {
            "status": [
                400,
                404,
            ],
            "verdict": "not-found",
            "contains": "no-such-model",
        },
        "body": {
            "model": "no-such-model-in-any-catalogue",
            "messages": [
                {
                    "role": "user",
                    "content": "Reply with exactly: pong",
                },
            ],
            "max_tokens": 16,
        },
        "suiteId": "conformance",
    },
    "empty-messages": {
        "id": "empty-messages",
        "surface": "chat.completions",
        "spends": False,
        "expect": {
            "status": 400,
            "verdict": "bad-request",
        },
        "body": {
            "model": "__MODEL__",
            "messages": [],
            "max_tokens": 16,
        },
        "suiteId": "conformance",
    },
    "stop-as-string": {
        "id": "stop-as-string",
        "surface": "chat.completions",
        "spends": False,
        "expect": {
            "status": 400,
            "verdict": "bad-request",
        },
        "body": {
            "model": "__MODEL__",
            "messages": [
                {
                    "role": "user",
                    "content": "Reply with exactly: pong",
                },
            ],
            "max_tokens": 16,
            "stop": "\n\n",
        },
        "landmine": "LM-3",
        "suiteId": "conformance",
    },
    "content-as-array": {
        "id": "content-as-array",
        "surface": "chat.completions",
        "spends": True,
        "expect": {
            "status": 200,
            "verdict": "ok",
        },
        "body": {
            "model": "__MODEL__",
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "text",
                            "text": "Reply with exactly: pong",
                        },
                    ],
                },
            ],
            "max_tokens": 16,
        },
        "suiteId": "conformance",
    },
    "unknown-param-ignored": {
        "id": "unknown-param-ignored",
        "surface": "chat.completions",
        "spends": True,
        "expect": {
            "status": 200,
            "verdict": "ok",
        },
        "body": {
            "model": "__MODEL__",
            "messages": [
                {
                    "role": "user",
                    "content": "Reply with exactly: pong",
                },
            ],
            "max_tokens": 16,
            "cg_lab_not_a_real_param": True,
        },
        "suiteId": "conformance",
    },
    "chat-basic": {
        "id": "chat-basic",
        "surface": "chat.completions",
        "spends": True,
        "expect": {
            "status": 200,
            "verdict": "ok",
            "headers": [
                "x-request-id",
            ],
            "bodyPath": {
                "choices.0.message.content": True,
                "usage.total_tokens": True,
            },
        },
        "body": {
            "model": "__MODEL__",
            "messages": [
                {
                    "role": "user",
                    "content": "Reply with exactly: pong",
                },
            ],
            "max_tokens": 16,
        },
        "suiteId": "surfaces",
    },
    "responses-basic": {
        "id": "responses-basic",
        "surface": "responses",
        "spends": True,
        "expect": {
            "status": 200,
            "verdict": "ok",
            "bodyPath": {
                "output.0": True,
            },
        },
        "body": {
            "model": "__MODEL__",
            "input": "Reply with exactly: pong",
            "max_output_tokens": 32,
        },
        "suiteId": "surfaces",
    },
    "responses-shorthand-continuation": {
        "id": "responses-shorthand-continuation",
        "surface": "responses",
        "spends": True,
        "expect": {
            "status": 200,
            "verdict": "ok",
            "contains": "21",
        },
        "body": {
            "model": "__MODEL__",
            "max_output_tokens": 64,
            "input": [
                {
                    "role": "user",
                    "content": "What is the weather in Paris?",
                },
                {
                    "type": "function_call",
                    "call_id": "call_scenario_1",
                    "name": "get_weather",
                    "arguments": "{\"city\":\"Paris\"}",
                },
                {
                    "type": "function_call_output",
                    "call_id": "call_scenario_1",
                    "output": "{\"temperature_c\":21}",
                },
            ],
            "tools": [
                {
                    "type": "function",
                    "name": "get_weather",
                    "description": "Get the current temperature for a city.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "city": {
                                "type": "string",
                            },
                        },
                        "required": [
                            "city",
                        ],
                    },
                },
            ],
        },
        "notImplemented": "The gateway now ACCEPTS this request (200) but still drops the shorthand user turn, so the model answers without ever seeing the question. Re-measured 2026-09-06: the paired explicit scenario answers \"The current temperature in Paris is 21C\"; this one answers \"I'm ready to help! It looks like I have access to several useful tools\" — same request, same model, no question in view. Workaround remains the explicit message item.",
        "reference": "openai",
        "suiteId": "surfaces",
    },
    "responses-explicit-continuation": {
        "id": "responses-explicit-continuation",
        "surface": "responses",
        "spends": True,
        "expect": {
            "status": 200,
            "verdict": "ok",
            "contains": "21",
        },
        "body": {
            "model": "__MODEL__",
            "max_output_tokens": 64,
            "input": [
                {
                    "type": "message",
                    "role": "user",
                    "content": [
                        {
                            "type": "input_text",
                            "text": "What is the weather in Paris?",
                        },
                    ],
                },
                {
                    "type": "function_call",
                    "call_id": "call_scenario_2",
                    "name": "get_weather",
                    "arguments": "{\"city\":\"Paris\"}",
                },
                {
                    "type": "function_call_output",
                    "call_id": "call_scenario_2",
                    "output": "{\"temperature_c\":21}",
                },
            ],
            "tools": [
                {
                    "type": "function",
                    "name": "get_weather",
                    "description": "Get the current temperature for a city.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "city": {
                                "type": "string",
                            },
                        },
                        "required": [
                            "city",
                        ],
                    },
                },
            ],
        },
        "reference": "openai",
        "suiteId": "surfaces",
    },
    "responses-smart-router": {
        "id": "responses-smart-router",
        "surface": "responses",
        "spends": False,
        "expect": {
            "status": 404,
            "verdict": "not-found",
            "contains": "smart-router",
        },
        "body": {
            "model": "smart-router",
            "input": "Reply with exactly: pong",
            "max_output_tokens": 16,
        },
        "reference": "measured",
        "suiteId": "surfaces",
    },
    "mcp-tools-list-shape": {
        "id": "mcp-tools-list-shape",
        "surface": "mcp.aggregate",
        "spends": False,
        "expect": {
            "status": 200,
            "bodyPath": {
                "result.tools": True,
            },
        },
        "body": {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {},
        },
        "reference": "mcp-spec",
        "suiteId": "mcp",
    },
    "mcp-session-id": {
        "id": "mcp-session-id",
        "surface": "mcp.aggregate",
        "spends": False,
        "expect": {
            "status": 200,
            "headers": [
                "mcp-session-id",
            ],
        },
        "body": {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {},
        },
        "notImplemented": "No Mcp-Session-Id was returned. Session continuity across MCP calls is not available to a client yet.",
        "reference": "mcp-spec",
        "suiteId": "mcp",
    },
    "mcp-servers-listing": {
        "id": "mcp-servers-listing",
        "surface": "mcp.servers",
        "spends": False,
        "expect": {
            "status": 200,
            "bodyPath": {
                "servers": True,
            },
        },
        "body": {},
        "reference": "measured",
        "suiteId": "mcp",
    },
    "mcp-unknown-method": {
        "id": "mcp-unknown-method",
        "surface": "mcp.aggregate",
        "spends": False,
        "expect": {
            "status": 200,
            "bodyPath": {
                "error.code": True,
            },
        },
        "body": {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/doesNotExist",
            "params": {},
        },
        "reference": "mcp-spec",
        "suiteId": "mcp",
    },
    "model-denied": {
        "id": "model-denied",
        "surface": "tokens.count",
        "spends": False,
        "expect": {
            "status": 403,
            "verdict": "model-denied",
            "contains": "not allowed",
        },
        "body": {
            "model": "gpt-4o",
            "messages": [
                {
                    "role": "user",
                    "content": "x",
                },
            ],
        },
        "suiteId": "governance",
    },
    "gate-applies-off-chat": {
        "id": "gate-applies-off-chat",
        "surface": "tokens.count",
        "spends": False,
        "expect": {
            "verdict": "model-denied",
        },
        "body": {
            "model": "claude-sonnet-4",
            "messages": [
                {
                    "role": "user",
                    "content": "x",
                },
            ],
        },
        "suiteId": "governance",
    },
    "messages-auth-401": {
        "id": "messages-auth-401",
        "surface": "messages",
        "spends": False,
        "expect": {
            "status": 401,
            "verdict": "auth",
            "envelope": "openai",
        },
        "body": {
            "model": "__MODEL__",
            "max_tokens": 16,
            "messages": [
                {
                    "role": "user",
                    "content": "Reply with exactly: pong",
                },
            ],
        },
        "unauthenticated": True,
        "landmine": "F-18",
        "suiteId": "messages",
    },
    "messages-unknown-model": {
        "id": "messages-unknown-model",
        "surface": "messages",
        "spends": False,
        "expect": {
            "status": [
                400,
                403,
            ],
            "envelope": "anthropic",
            "contains": "no-such-model",
        },
        "body": {
            "model": "no-such-model-in-any-catalogue",
            "max_tokens": 16,
            "messages": [
                {
                    "role": "user",
                    "content": "Reply with exactly: pong",
                },
            ],
        },
        "reference": "measured",
        "suiteId": "messages",
    },
    "messages-basic": {
        "id": "messages-basic",
        "surface": "messages",
        "spends": True,
        "expect": {
            "status": 200,
            "verdict": "ok",
            "headers": [
                "x-request-id",
            ],
            "bodyPath": {
                "content.0.text": True,
                "stop_reason": True,
                "usage.input_tokens": True,
                "usage.output_tokens": True,
            },
        },
        "body": {
            "model": "__MODEL__",
            "max_tokens": 16,
            "messages": [
                {
                    "role": "user",
                    "content": "Reply with exactly: pong",
                },
            ],
        },
        "reference": "anthropic",
        "suiteId": "messages",
    },
}

#: Suite id -> scenario ids, in the order the suite declares them. Order is part
#: of the contract: a run reports results in sequence and the differ compares
#: them as a list.
SUITE_ORDER = {
    "conformance": [
        "auth-401",
        "unknown-model",
        "empty-messages",
        "stop-as-string",
        "content-as-array",
        "unknown-param-ignored",
    ],
    "surfaces": [
        "chat-basic",
        "responses-basic",
        "responses-shorthand-continuation",
        "responses-explicit-continuation",
        "responses-smart-router",
    ],
    "mcp": [
        "mcp-tools-list-shape",
        "mcp-session-id",
        "mcp-servers-listing",
        "mcp-unknown-method",
    ],
    "governance": [
        "model-denied",
        "gate-applies-off-chat",
    ],
    "messages": [
        "messages-auth-401",
        "messages-unknown-model",
        "messages-basic",
    ],
}


def resolve_body(body, model, embed_model):
    """Substitute the run's models into a generated body.

    Walks the structure rather than doing a string replace on serialised JSON,
    so a sentinel appearing inside some unrelated string value cannot be hit by
    accident.
    """
    if isinstance(body, dict):
        return {k: resolve_body(v, model, embed_model) for k, v in body.items()}
    if isinstance(body, list):
        return [resolve_body(v, model, embed_model) for v in body]
    if body == MODEL_SENTINEL:
        return model
    if body == EMBED_SENTINEL:
        return embed_model
    return body

"""Prompt cases and scenario suites, as the API serves them.

GENERATED 2026-09-07 from the Node backend's live `/api/prompts/cases` and
`/api/scenarios/suites` payloads, then committed as source. Generated rather
than hand-transcribed: retyping 1,340 lines of TypeScript by hand would differ
from the original in small ways that the migration gate would surface one at a
time, whereas taking the served payload as the source makes parity true by
construction and lets the gate confirm it instead.

WHAT IS HERE and WHAT IS NOT. These are the fields the two endpoints serve.
Notice the asymmetry, which is in the original and not an omission here:
`/api/prompts/cases` includes each case's `expect`, while
`/api/scenarios/suites` deliberately does not - a scenario's expectation is the
runner's business, and the UI does not need it to render a suite.

Neither carries a request-body builder. Building the bytes to send is the
runner's job and arrives in Phase 5; until then nothing here can execute, which
is the correct amount of capability for endpoints that only describe.

Python literals rather than a JSON data file, for two reasons: it is how this
repo already writes its own cases (`KEYS`, `TOOL_WEATHER` in `_toolgov.py`),
and a literal can carry a comment where a JSON file cannot. Phase 1 considered
and rejected a language-neutral format - only the server reads these.

ORDER IS PART OF THE CONTRACT. The differ compares these as lists, so
reordering a case or a key is a difference. Append rather than insert.
"""

#: The surfaces a prompt case can be sent to, in the order the UI offers them.
PROMPT_SURFACES = [
    "chat.completions",
    "responses",
]

#: The lab's own mock MCP server, so a `declared`-mode case has somewhere to
#: point without anyone configuring an org.
#:
#: CAVEAT, measured 2026-09-07: against a REMOTE gateway this URL is rejected by
#: the AWS load balancer before the gateway sees it - an SSRF rule on loopback
#: addresses in a request body. Every `declared`-mode case run against Prod is
#: therefore measuring the load balancer. See FINDINGS.md, "Not a gateway
#: defect, but it will waste your afternoon".
#: Superseded 2026-09-07 by LabConfig.mock_mcp_origin. Kept out of the module's
#: public surface because the origin is a deployment fact, not a case fact: the
#: mock is served by whichever backend hosts it, which during the migration is
#: the Node one and not this engine.


PROMPT_CASES = [
    {
        "id": "smoke",
        "title": "Plain answer, both surfaces",
        "why": "The baseline. If this differs between surfaces, nothing below is interpretable — and a client migrating between them is already in trouble.",
        "prompt": "Reply with exactly the word: ready",
        "maxTokens": 16,
        "mcpMode": "none",
        "tools": "none",
        "expect": {
            "nonEmpty": True,
            "mentions": [
                "ready",
            ],
            "noToolCalls": True,
            "agreesAcrossSurfaces": True,
        },
    },
    {
        "id": "system-honoured",
        "title": "A system instruction is applied",
        "why": "The two surfaces carry system text differently. If one drops it, a customer's guardrails and persona silently stop applying on that surface — which looks like a model problem, not a gateway one.",
        "prompt": "What colour is a clear midday sky?",
        "system": "You must answer every question with exactly one word, in lowercase.",
        "maxTokens": 16,
        "mcpMode": "none",
        "tools": "none",
        "expect": {
            "nonEmpty": True,
            "agreesAcrossSurfaces": True,
        },
    },
    {
        "id": "json-mode",
        "title": "Structured output survives",
        "why": "Asking for JSON is the most common real use. A surface that wraps or prefixes the answer breaks every caller that does JSON.parse.",
        "prompt": "Return only a JSON object with keys \"city\" and \"country\" for Paris. No prose, no code fence.",
        "maxTokens": 64,
        "mcpMode": "none",
        "tools": "none",
        "expect": {
            "jsonParses": True,
            "noToolCalls": True,
        },
    },
    {
        "id": "tool-offered",
        "title": "A client-declared tool is offered back",
        "why": "The gateway must hand a client-declared tool back to the client rather than executing it. Different tool shapes per surface, so this also proves the gateway reads each one.",
        "prompt": "What is the weather in Paris? Use the tool.",
        "maxTokens": 128,
        "mcpMode": "none",
        "tools": "weather",
        "expect": {
            "callsTool": "get_weather",
            "agreesAcrossSurfaces": True,
        },
    },
    {
        "id": "tool-not-forced",
        "title": "A tool is available but not needed",
        "why": "A tool being declared must not compel its use. A surface that always calls the tool burns a round trip on every unrelated question.",
        "prompt": "Say hello in French. Do not use any tool.",
        "maxTokens": 32,
        "mcpMode": "none",
        "tools": "weather",
        "expect": {
            "noToolCalls": True,
            "nonEmpty": True,
            "agreesAcrossSurfaces": True,
        },
    },
    {
        "id": "mcp-key-driven",
        "title": "The gateway brokers from the key, with nothing declared",
        "why": "Sends no MCP tool block at all. If a tool still runs, brokering is driven entirely by the key's entitlement — which is TokenShield's model and the opposite of LiteLLM, where the caller must opt in per request. Also the cheapest proof that mcp_list_tools and mcp_call reach the client.",
        "prompt": "Search Hugging Face for models matching \"distilbert\". List just the top 3 names.",
        "maxTokens": 160,
        "mcpMode": "key-driven",
        "tools": "none",
        "expect": {
            "nonEmpty": True,
            "brokersTool": "hub_repo_search",
            "offersTool": [
                "hub_repo_search",
                "microsoft_docs_search",
            ],
        },
    },
    {
        "id": "mcp-block-is-provable",
        "title": "A blocked tool is absent from the offered list",
        "why": "The case that cannot be tested by reading the answer. A blocked tool is WITHHELD, so the model answers with an allowed tool or from memory and the prose looks fine either way — a plausible answer is indistinguishable from a working block. This asserts on the offered list instead, which is the only actual evidence. Both blocked tools are checked at once, and an absent listing reports \"cannot tell\" rather than passing.",
        "prompt": "Fetch the full page content of the Microsoft Learn article on Durable Functions, and list the files in the HuggingFace repo bert-base-uncased.",
        "maxTokens": 200,
        "mcpMode": "key-driven",
        "tools": "none",
        "expect": {
            "nonEmpty": True,
            "withholdsTool": [
                "hf_fs",
                "microsoft_docs_fetch",
            ],
            "offersTool": [
                "microsoft_docs_search",
                "hub_repo_search",
            ],
        },
    },
    {
        "id": "mcp-out-of-scope-server",
        "title": "A server the key was never granted is not reachable",
        "why": "Context7 is not in this key's serverIds, so none of its tools should appear. Distinct from a BLOCK: a blocked tool stays in the routing index and refuses as policy_block, while a tool from an ungranted server was never indexed and refuses as unknown_tool. Getting those two the wrong way round sends an engineer looking in entirely the wrong place.",
        "prompt": "Use Context7 to look up React useEffect documentation.",
        "maxTokens": 160,
        "mcpMode": "key-driven",
        "tools": "none",
        "expect": {
            "nonEmpty": True,
            "withholdsTool": [
                "get_library_docs",
                "resolve_library_id",
            ],
        },
    },
    {
        "id": "mcp-cross-server",
        "title": "Two servers in one request",
        "why": "One prompt needing Hugging Face and Cloudflare. Proves the aggregated list spans servers and that a call routes back to the right one — the reason wire names are namespaced at all. Watch server_label on each mcp_call: if both come back the same, attribution is broken.",
        "prompt": "Search Hugging Face for \"distilbert\" models, then search the Cloudflare docs for \"Workers KV write limits\". One sentence on each.",
        "maxTokens": 240,
        "mcpMode": "key-driven",
        "tools": "none",
        "expect": {
            "nonEmpty": True,
            "offersTool": [
                "hub_repo_search",
                "search_cloudflare_documentation",
            ],
        },
    },
    {
        "id": "mcp-declared-block-stripped",
        "title": "A declared type:\"mcp\" block naming an unreachable server",
        "why": "The LiteLLM and OpenAI way of asking for MCP, pointed at the lab's own server, which is NOT a registered org server. TokenShield strips the block unconditionally and then honours it only as a filter that can narrow what the key permits — so naming something unreachable should be a 400 rather than a silent no-op. A 200 here would mean the block was quietly ignored, which is the worse outcome: a client believes it scoped the request and it did not.",
        "prompt": "Use the lab tool to check the weather in Paris.",
        "maxTokens": 120,
        "mcpMode": "declared",
        "tools": "none",
        "expect": {
            "refusedWith": [
                400,
                403,
            ],
        },
    },
    {
        "id": "mcp-and-client-tools",
        "title": "A client tool alongside the gateway's own",
        "why": "The mixed case, prod-confirmed to deadlock. The gateway must broker its own tool and hand the client one back; swallowing either is a hang or a wrong answer. No MCP block is declared — the entitlement supplies the gateway side.",
        "prompt": "What is the weather in Paris? Also search Hugging Face for \"distilbert\".",
        "maxTokens": 200,
        "mcpMode": "key-driven",
        "tools": "weather",
        "expect": {
            "nonEmpty": True,
            "callsTool": "get_weather",
        },
    },
]

SUITES = [
    {
        "id": "conformance",
        "title": "Client conformance",
        "description": "What an OpenAI-compatible client is entitled to assume. Mostly free — these are rejections, not generations.",
        "scenarios": [
            {
                "id": "auth-401",
                "title": "No credential → 401 in the OpenAI error format",
                "why": "The front door. An SDK must be able to parse this to tell the developer their key is wrong.",
                "surface": "chat.completions",
                "spends": False,
                "reference": "measured",
            },
            {
                "id": "unknown-model",
                "title": "Unroutable model → clean 4xx naming it",
                "why": "Should be a parseable client error, not a 500 and not a silent fallback.",
                "surface": "chat.completions",
                "spends": False,
                "reference": "measured",
            },
            {
                "id": "empty-messages",
                "title": "Empty messages array → 400",
                "why": "A degenerate request should be refused, ideally by the gateway rather than the provider.",
                "surface": "chat.completions",
                "spends": False,
                "reference": "measured",
            },
            {
                "id": "stop-as-string",
                "title": "stop as a string → 400",
                "why": "OpenAI accepts a bare string. The gateway turns it into a blank stop sequence and the provider refuses.",
                "surface": "chat.completions",
                "spends": False,
                "reference": "measured",
                "landmine": "LM-3",
            },
            {
                "id": "content-as-array",
                "title": "content as an array of parts → 200",
                "why": "Was a known gateway bug (LANDMINE-2) and is fixed. Kept so it is caught if it comes back.",
                "surface": "chat.completions",
                "spends": True,
                "reference": "measured",
            },
            {
                "id": "unknown-param-ignored",
                "title": "Unrecognised parameter is ignored, not rejected",
                "why": "Forward compatibility: a client on a newer SDK must not be broken by a field the gateway has not heard of.",
                "surface": "chat.completions",
                "spends": True,
                "reference": "measured",
            },
        ],
    },
    {
        "id": "surfaces",
        "title": "Surfaces",
        "description": "Does each endpoint work at all, and does its response read the way its shape promises?",
        "scenarios": [
            {
                "id": "chat-basic",
                "title": "Chat completions returns text",
                "why": "The call almost every customer makes.",
                "surface": "chat.completions",
                "spends": True,
                "reference": "measured",
            },
            {
                "id": "responses-basic",
                "title": "Responses returns output",
                "why": "OpenAI's newer surface, with a different response shape the client must read.",
                "surface": "responses",
                "spends": True,
                "reference": "measured",
            },
            {
                "id": "responses-shorthand-continuation",
                "title": "Responses drops a shorthand user turn once tool items are present",
                "why": "OpenAI's documented tool-continuation uses the shorthand `{role, content}` input item. The gateway accepts it alone, drops it when tool items follow, and then reports \"must start with a user message\" about a request that starts with one. Any client following the documented pattern hits this, and the error sends them looking for something that is already there.",
                "surface": "responses",
                "spends": True,
                "reference": "openai",
                "notImplemented": "The gateway now ACCEPTS this request (200) but still drops the shorthand user turn, so the model answers without ever seeing the question. Re-measured 2026-09-06: the paired explicit scenario answers \"The current temperature in Paris is 21C\"; this one answers \"I'm ready to help! It looks like I have access to several useful tools\" — same request, same model, no question in view. Workaround remains the explicit message item.",
            },
            {
                "id": "responses-explicit-continuation",
                "title": "The same continuation with an explicit message item is accepted",
                "why": "The other half of the pair, and the workaround. Proves the tool items are fine and the shorthand user turn is what gets dropped — without it, the failure above looks like a problem with the tool items.",
                "surface": "responses",
                "spends": True,
                "reference": "openai",
            },
            {
                "id": "responses-smart-router",
                "title": "The smart-router name is not routed on Responses → 404",
                "why": "Smart routing runs on /v1/chat/completions and /v1/messages only. On /v1/responses the router name is looked up as an ordinary model and refused with 404 model_not_found, so a client moving from chat to Responses loses routing with nothing but that 404 to say so. A pass means that is still true; a failure means Responses started routing, or the org renamed its router, and this row should change.",
                "surface": "responses",
                "spends": False,
                "reference": "measured",
            },
        ],
    },
    {
        "id": "mcp",
        "title": "MCP",
        "description": "The MCP surface, measured against the MCP specification rather than against what this gateway currently does — the implementation is still landing, so a “not built yet” result here is expected, not a defect. All free. Per-tool policy and x-mcp-servers scoping need at least one configured server and are not checked here.",
        "scenarios": [
            {
                "id": "mcp-tools-list-shape",
                "title": "tools/list answers a JSON-RPC result with a tools array",
                "why": "The shape every off-the-shelf MCP client reads. An empty array is a valid answer; a missing `result.tools` is not, because a client cannot tell \"no tools\" from \"malformed reply\".",
                "surface": "mcp.aggregate",
                "spends": False,
                "reference": "mcp-spec",
            },
            {
                "id": "mcp-session-id",
                "title": "The Streamable HTTP endpoint assigns an Mcp-Session-Id",
                "why": "Under the MCP Streamable HTTP transport a server that wants a session assigns the id and the client echoes it on later requests. Measured 2026-08-31 no such header came back, so a client cannot hold a session across calls — every request starts cold.",
                "surface": "mcp.aggregate",
                "spends": False,
                "reference": "mcp-spec",
                "notImplemented": "No Mcp-Session-Id was returned. Session continuity across MCP calls is not available to a client yet.",
            },
            {
                "id": "mcp-servers-listing",
                "title": "The server listing has the expected shape",
                "why": "A console or an agent needs to enumerate entitlement before doing anything else. An empty list is fine; a missing `servers` key is not.",
                "surface": "mcp.servers",
                "spends": False,
                "reference": "measured",
            },
            {
                "id": "mcp-unknown-method",
                "title": "An unknown JSON-RPC method is refused in the JSON-RPC error shape",
                "why": "JSON-RPC says an unknown method returns an `error` object with a code, not an HTTP failure or a bare string. A client dispatching on the error code needs that shape.",
                "surface": "mcp.aggregate",
                "spends": False,
                "reference": "mcp-spec",
            },
        ],
    },
    {
        "id": "governance",
        "title": "Governance gates",
        "description": "The rejections that are supposed to happen. All free — none reaches a provider.",
        "scenarios": [
            {
                "id": "model-denied",
                "title": "A model outside the key’s allowlist → 403, named",
                "why": "Must be distinguishable from \"no such model\", or an operator cannot tell a permission problem from a typo.",
                "surface": "tokens.count",
                "spends": False,
                "reference": "measured",
            },
            {
                "id": "gate-applies-off-chat",
                "title": "The allowlist applies on non-generating surfaces too",
                "why": "A gate that only guards the expensive endpoint is not a gate.",
                "surface": "tokens.count",
                "spends": False,
                "reference": "measured",
            },
        ],
    },    {
        "id": "messages",
        "title": "Anthropic Messages",
        "description": "POST /v1/messages — what Claude Code, Claude Desktop and the Anthropic SDK send. This route serves Claude models only, so run it with a Claude model (Anthropic or Bedrock). The two refusals are free and need no particular model.",
        "scenarios": [
            {
                "id": "messages-auth-401",
                "title": "No credential → 401, still in the OpenAI error format",
                "why": "An Anthropic client reads `error.type` out of `{\"type\":\"error\",\"error\":{...}}`. The sign-in check answers every /v1 route in the OpenAI error format, so on this route the Anthropic SDK raises an AuthenticationError carrying no type and no code. A match means that bug is still there.",
                "surface": "messages",
                "spends": False,
                "reference": "measured",
                "landmine": "F-18",
            },
            {
                "id": "messages-unknown-model",
                "title": "Unroutable model → 4xx in the Anthropic error format, naming it",
                "why": "Past the auth check, the Messages handler answers in Anthropic's shape — and differently from chat: 400 invalid_request_error (\"model is not available\") where chat says 404 model_not_found, or 403 permission_error first when the key has an allowlist. A client serving both surfaces has to handle both.",
                "surface": "messages",
                "spends": False,
                "reference": "measured",
            },
            {
                "id": "messages-basic",
                "title": "Messages returns text and usage",
                "why": "The call Claude Code makes on every turn. The answer is `content[]` blocks with a `stop_reason`, and usage is input/output tokens — a different shape from chat that a client must read.",
                "surface": "messages",
                "spends": True,
                "reference": "anthropic",
            },
        ],
    },
]

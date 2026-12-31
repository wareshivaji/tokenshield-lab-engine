"""The gateway kinds the lab can test, and what each one's docs say about it.

One catalog, here, served at `GET /api/gateway-kinds`: the web app never
hard-codes a gateway fact (docs/GATEWAYS.md in the client-sdk repo, Part 2).
Every fact below comes from that file's Part 1, which was read from each
gateway's own docs on 2026-12-31. Where Part 1 says "unconfirmed", the value is
the documented guess and the line says UNCONFIRMED: check it with one live call
before relying on it.

A profile with no kind is `tokenshield`, and for that kind every request,
header, verdict and page behaves exactly as it did before this file existed.

Three things live here and nowhere else, so no other module names a gateway:

  * KINDS, the catalog: what each gateway's docs say, as data.
  * VERDICT_RULES and BODY_FACTS: how each gateway answers a guardrail block
    and a spend cap, and what its answers carry worth showing. classify() and
    the transport read them; they hold no gateway logic of their own.
  * plan_request(), the one resolver: for a profile and a surface it gives the
    URL, the key header, the extra headers (the profile's, the session id's,
    the caller's) and the base an SDK client is built with. The transport,
    every endpoint and every client runner use it.

The catalog's fields are the contract with the web app; keep every name as
written in GATEWAYS.md:

    id, label, docsUrl, defaultBaseUrl (null = no single default),
    baseUrlHint, keyHeader (bearer | x-portkey-api-key | x-bf-vk | none),
    messagesKeyHeader, paths (surface id -> path after the base URL),
    surfaces, capabilities {wif, usageLookup, gatewayMetrics, mcp},
    sessionHeader (null = not sent), modelHint,
    extraHeaders [{name, hint}], responseHeaders, guardrailNote
"""
import copy
import json
from typing import NamedTuple

from .surfaces import SURFACES, surface_by_id

TOKENSHIELD = "tokenshield"

#: The OpenAI-format inference paths most gateways serve under the base URL.
_V1_PATHS = {
    "chat.completions": "/v1/chat/completions",
    "responses": "/v1/responses",
    "messages": "/v1/messages",
    "models": "/v1/models",
}

_INFERENCE = ["chat.completions", "responses", "messages"]

_NO_CAPABILITIES = {"wif": False, "usageLookup": False, "gatewayMetrics": False, "mcp": False}


def _tokenshield():
    # Every surface the lab already sends, with the path it already uses, so
    # the catalog cannot drift from surfaces.py.
    paths = {s["id"]: s["path"] for s in SURFACES}
    paths["models"] = "/v1/models"
    return {
        "id": TOKENSHIELD,
        "label": "TokenShield",
        "description": "CloudGov's AI gateway: guardrails, budgets, keyless sign-in and usage records.",
        "docsUrl": "https://cloudgov.ai",
        # US, Mumbai, London and local are all real: no single default.
        "defaultBaseUrl": None,
        "baseUrlHint": "Your TokenShield gateway, e.g. https://gateway.cloudgov.ai",
        "keyHeader": "bearer",
        # What Anthropic clients send. The lab's own raw call on Messages still
        # defaults to Bearer for this kind, exactly as before.
        "messagesKeyHeader": "x-api-key",
        "paths": paths,
        "surfaces": [s["id"] for s in SURFACES],
        "capabilities": {"wif": True, "usageLookup": True, "gatewayMetrics": True, "mcp": True},
        "sessionHeader": "X-Session-Id",
        "modelHint": "A model id from this key's catalogue, e.g. bedrock-nova-micro",
        "extraHeaders": [],
        # TokenShield's own headers are already read into `gateway`
        # (engine/signal.py), so none are repeated as gateway facts.
        "responseHeaders": [],
        "guardrailNote": "Guardrails are set on the organization or the key in TokenShield; "
                         "a block names the guardrail, its type and the stage.",
    }


KINDS = [
    _tokenshield(),
    {
        "id": "litellm",
        "label": "LiteLLM Proxy",
        "description": "Open-source proxy you run yourself, with one OpenAI-style API for many providers.",
        "docsUrl": "https://docs.litellm.ai/docs/simple_proxy",
        # The docs' examples use port 4000; they do not call it the default.
        "defaultBaseUrl": "http://localhost:4000",
        "baseUrlHint": "Where your LiteLLM proxy runs, without /v1",
        "keyHeader": "bearer",
        "messagesKeyHeader": "x-api-key",
        "paths": dict(_V1_PATHS),
        "surfaces": list(_INFERENCE),
        "capabilities": dict(_NO_CAPABILITIES),
        "sessionHeader": "x-litellm-session-id",
        "modelHint": "The model_name from your config.yaml",
        "extraHeaders": [
            {"name": "x-litellm-tags", "hint": "Comma-separated tags for spend tracking"},
            {"name": "x-litellm-trace-id", "hint": "A trace id to group requests in LiteLLM's logs"},
        ],
        "responseHeaders": [
            "x-litellm-call-id", "x-litellm-response-cost", "x-litellm-model-group",
            "x-litellm-model-id", "x-litellm-response-duration-ms",
            "x-litellm-overhead-duration-ms", "x-litellm-attempted-retries",
            "x-litellm-attempted-fallbacks", "x-litellm-applied-guardrails",
            "x-litellm-key-spend", "x-ratelimit-*",
        ],
        "guardrailNote": "Set default_on: true on the guardrail in config.yaml so every "
                         "request is checked. LiteLLM masks only non-streamed answers.",
    },
    {
        "id": "openrouter",
        "label": "OpenRouter",
        "description": "Hosted router to models from many providers, paid for with credits.",
        "docsUrl": "https://openrouter.ai/docs/api-reference/overview",
        # The docs' api_base is https://openrouter.ai/api/v1; the paths below
        # carry the /v1, so the base stops at /api.
        "defaultBaseUrl": "https://openrouter.ai/api",
        "baseUrlHint": "OpenRouter's API base, ending in /api",
        "keyHeader": "bearer",
        # Bearer is OpenRouter's documented credential; Anthropic clients "may"
        # use x-api-key, so Bearer is the safe choice for the lab's own call.
        "messagesKeyHeader": "bearer",
        "paths": dict(_V1_PATHS),
        "surfaces": list(_INFERENCE),
        "capabilities": dict(_NO_CAPABILITIES),
        # None documented (only the `user` body field).
        "sessionHeader": None,
        "modelHint": "org/model, e.g. openai/gpt-4o-mini (suffixes :nitro, :floor)",
        "extraHeaders": [
            {"name": "HTTP-Referer", "hint": "Your app's URL, for OpenRouter's app attribution"},
            {"name": "X-OpenRouter-Title", "hint": "Your app's name (X-Title is also accepted)"},
            {"name": "X-Title", "hint": "Your app's name (older name for X-OpenRouter-Title)"},
        ],
        # Cost is in the body (usage.cost), read separately.
        "responseHeaders": ["x-generation-id"],
        "guardrailNote": "OpenRouter has no guardrails you configure per request; only its own "
                         "moderation can block one (403). Responses is stateless: store: true or "
                         "previous_response_id is refused.",
    },
    {
        "id": "truefoundry",
        "label": "TrueFoundry AI Gateway",
        "description": "Enterprise AI gateway, hosted or in your own cloud, with guardrails and budgets.",
        "docsUrl": "https://www.truefoundry.com/docs/ai-gateway/quick-start",
        "defaultBaseUrl": "https://gateway.truefoundry.ai",
        "baseUrlHint": "The SaaS gateway, or your self-hosted URL from the Playground code tab",
        "keyHeader": "bearer",
        # UNCONFIRMED: the docs show Bearer for the OpenAI paths only.
        "messagesKeyHeader": "bearer",
        "paths": {
            # No /v1 on the OpenAI paths.
            "chat.completions": "/chat/completions",
            "responses": "/responses",
            "messages": "/v1/messages",
            # UNCONFIRMED: /models.
            "models": "/models",
        },
        "surfaces": list(_INFERENCE),
        "capabilities": dict(_NO_CAPABILITIES),
        # Sent as JSON, {"session_id": "<id>"}: see SESSION_JSON_KEY.
        "sessionHeader": "X-TFY-METADATA",
        "modelHint": "provider-account/model, e.g. openai-main/gpt-4o-mini",
        "extraHeaders": [
            {"name": "X-TFY-GUARDRAILS",
             "hint": 'JSON: {"llm_input_guardrails":[...],"llm_output_guardrails":[...]}'},
            {"name": "X-TFY-METADATA", "hint": "JSON metadata stored with each request"},
        ],
        "responseHeaders": ["x-tfy-applied-rules", "server-timing", "x-should-retry",
                            "x-ratelimit-*"],
        "guardrailNote": "Attach guardrails with a policy in the TrueFoundry UI, or per request "
                         "with the X-TFY-GUARDRAILS header. Output guardrails do not run when "
                         "stream is true.",
    },
    {
        "id": "bifrost",
        "label": "Bifrost by Maxim",
        "description": "Open-source gateway you run yourself; guardrails need its Enterprise edition.",
        "docsUrl": "https://docs.getbifrost.ai/quickstart/gateway/setting-up",
        "defaultBaseUrl": "http://localhost:8080",
        "baseUrlHint": "Where Bifrost runs (npx -y @maximhq/bifrost, or docker on port 8080)",
        # A key, when one is used, is a virtual key. Authorization: Bearer works
        # only with inference auth off.
        "keyHeader": "x-bf-vk",
        # UNCONFIRMED: that the Anthropic drop-in reads x-bf-vk too.
        "messagesKeyHeader": "x-bf-vk",
        "paths": {
            "chat.completions": "/v1/chat/completions",
            "responses": "/v1/responses",
            # UNCONFIRMED literally: the docs give the drop-in base /anthropic.
            "messages": "/anthropic/v1/messages",
            "models": "/v1/models",
        },
        "surfaces": list(_INFERENCE),
        "capabilities": dict(_NO_CAPABILITIES),
        # Not a documented session header: x-bf-lh-<name> headers are stored in
        # Bifrost's logs, so the conversation id lands there as `session-id`.
        "sessionHeader": "x-bf-lh-session-id",
        "modelHint": "provider/model, e.g. openai/gpt-4o-mini",
        "extraHeaders": [
            {"name": "x-bf-guardrail-ids",
             "hint": "Comma-separated guardrail ids to run (Enterprise)"},
        ],
        # The docs name no response headers worth showing.
        "responseHeaders": [],
        "guardrailNote": "Guardrails are Enterprise-only; choose them per request with the "
                         "x-bf-guardrail-ids header.",
    },
    {
        "id": "portkey",
        "label": "Portkey",
        "description": "AI gateway, hosted or self-hosted, with configs, guardrails and tracing.",
        "docsUrl": "https://portkey.ai/docs/api-reference/inference-api/headers",
        "defaultBaseUrl": "https://api.portkey.ai",
        "baseUrlHint": "https://api.portkey.ai (hosted), or http://localhost:8787 for "
                       "npx @portkey-ai/gateway",
        "keyHeader": "x-portkey-api-key",
        "messagesKeyHeader": "x-portkey-api-key",
        "paths": dict(_V1_PATHS),
        "surfaces": list(_INFERENCE),
        "capabilities": dict(_NO_CAPABILITIES),
        "sessionHeader": "x-portkey-trace-id",
        "modelHint": "@provider-slug/model, e.g. @openai-prod/gpt-4o-mini",
        "extraHeaders": [
            {"name": "x-portkey-config",
             "hint": "A saved config id (pc-...) that attaches guardrails and routing"},
            {"name": "x-portkey-provider",
             "hint": "@provider-slug, when the model has no @slug/ prefix"},
            {"name": "x-portkey-metadata", "hint": "JSON metadata stored with each request"},
        ],
        # UNCONFIRMED as a response header: the docs name it as a request header.
        "responseHeaders": ["x-portkey-trace-id"],
        "guardrailNote": "Attach guardrails through a config with deny: true. Status 446 means "
                         "denied; 246 means a check failed but the answer was returned.",
    },
    {
        "id": "openai-compatible",
        "label": "Any OpenAI-compatible gateway",
        "description": "Any gateway that accepts OpenAI-format requests, such as Kong or Cloudflare.",
        "docsUrl": "https://platform.openai.com/docs/api-reference/chat",
        "defaultBaseUrl": None,
        "baseUrlHint": "The part of the URL before /v1/chat/completions (Kong, Cloudflare AI "
                       "Gateway, Helicone and others)",
        "keyHeader": "bearer",
        "messagesKeyHeader": "x-api-key",
        "paths": {k: v for k, v in _V1_PATHS.items() if k != "messages"},
        "surfaces": ["chat.completions", "responses"],
        "capabilities": dict(_NO_CAPABILITIES),
        "sessionHeader": None,
        "modelHint": "The model name this gateway expects",
        "extraHeaders": [],
        "responseHeaders": [],
        "guardrailNote": "No assumptions about guardrails: a block shows as the gateway's own "
                         "error until it is mapped.",
    },
]

_BY_ID = {k["id"]: k for k in KINDS}

KIND_IDS = tuple(k["id"] for k in KINDS)


# ── what the catalog does not serve ────────────────────────────────────────
#
# Facts the engine needs and the web app does not, kept beside the catalog so
# every gateway fact is in this one file.

#: A kind whose session header takes JSON, and the key the session id goes
#: under: TrueFoundry's metadata header.
SESSION_JSON_KEY = {"truefoundry": "session_id"}

#: Body fields worth showing next to a kind's response headers, as dotted
#: paths: OpenRouter's cost, which it always returns in `usage`.
BODY_FACTS = {"openrouter": ["usage.cost"]}

#: How each gateway answers a guardrail block and a spend cap (Part 1's block
#: and budget table), as data classify() reads. The first rule that matches
#: wins; a body no rule matches falls through to the TokenShield rules, so a
#: 401 is `auth` on every gateway.
#:
#:   verdict  the verdict kind it gives: guardrail, budget, or ok
#:   status   the statuses it covers: a list, or "error" (the default) for
#:            any 4xx or 5xx
#:   any      when present, the body must show one of: {"mentions": text}
#:            in the error's code, type or message (an object message
#:            included), {"path": p, "in": [values]}, or {"has": p}, a field
#:            that is present and not empty. Paths are dotted.
#:   detail   {"paths": [...]} read in order (a list value is joined), with
#:            "prefix" in front and "default" when none has a value
#:   stage    [{"path", "is", "equals"?}]: the first path present (and
#:            equal) gives the guardrail stage
#:   note     a note on the verdict
#:   typeFrom where the error type is when error.type is absent
VERDICT_RULES = {
    "litellm": [
        # error.message is an OBJECT in the docs' example: {"error": "Violated
        # guardrail policy", ...}, with type "None". A streamed post-call
        # block arrives as an error frame, read the same way.
        {"verdict": "guardrail", "any": [{"mentions": "guardrail"}],
         "detail": {"paths": ["error.message.error", "error.message"],
                    "default": "Blocked by a LiteLLM guardrail"}},
        # 422 by default, configurable to 429.
        {"verdict": "budget", "status": [422, 429], "any": [{"mentions": "budget"}],
         "detail": {"paths": ["error.message"], "default": "LiteLLM budget exceeded"}},
    ],
    "openrouter": [
        {"verdict": "guardrail", "status": [403],
         "any": [{"has": "error.metadata.reasons"}, {"has": "error.metadata.flagged_input"},
                 {"mentions": "request blocked"}],
         "detail": {"prefix": "OpenRouter moderation",
                    "paths": ["error.metadata.reasons", "error.message"]},
         "stage": [{"path": "error.metadata.flagged_input", "is": "input"}]},
        {"verdict": "budget", "status": [402],
         "detail": {"paths": ["error.message"], "default": "OpenRouter: no credits left"}},
    ],
    "truefoundry": [
        # UNCONFIRMED: the full verbatim body.
        {"verdict": "guardrail",
         "any": [{"path": "type", "in": ["guardrail_checks_failed"]},
                 {"path": "error.type", "in": ["guardrail_checks_failed"]},
                 {"path": "error.code", "in": ["guardrail_checks_failed"]}],
         "detail": {"paths": ["error.message", "message"],
                    "default": "TrueFoundry guardrail checks failed"},
         "stage": [{"path": "error_origin_level", "equals": "guardrails_input", "is": "input"},
                   {"path": "error_origin_level", "equals": "guardrails_output", "is": "output"}]},
        {"verdict": "budget", "status": [429],
         "any": [{"path": "error.type", "in": ["BudgetLimitError"]},
                 {"path": "error.code", "in": ["BudgetLimitError"]},
                 {"mentions": "budgetlimiterror"}],
         "detail": {"paths": ["error.message", "message"],
                    "default": "TrueFoundry budget limit reached"}},
    ],
    "bifrost": [
        # error.message names the rule.
        {"verdict": "guardrail",
         "any": [{"path": "type", "in": ["guardrail_intervention"]},
                 {"path": "error.type", "in": ["guardrail_intervention"]}],
         "detail": {"paths": ["error.message"], "default": "Blocked by a Bifrost guardrail"},
         "typeFrom": "type"},
        {"verdict": "budget", "status": [402],
         "detail": {"paths": ["error.message"], "default": "Bifrost budget exceeded"},
         "typeFrom": "type"},
        {"verdict": "budget", "any": [{"path": "type", "in": ["budget_exceeded"]}],
         "detail": {"paths": ["error.message"], "default": "Bifrost budget exceeded"},
         "typeFrom": "type"},
    ],
    "portkey": [
        # UNCONFIRMED: the 446/246 body, and the stage from hook_results.
        {"verdict": "guardrail", "status": [446],
         "detail": {"paths": ["error.message", "message"],
                    "default": "Denied by a Portkey guardrail (446)"},
         "stage": [{"path": "hook_results.after_request_hooks", "is": "output"},
                   {"path": "hook_results.before_request_hooks", "is": "input"}]},
        # deny: false - a check failed, but the answer came back.
        {"verdict": "ok", "status": [246],
         "note": "guardrail flagged: a Portkey guardrail check failed, but the answer "
                 "was returned (246)",
         "stage": [{"path": "hook_results.after_request_hooks", "is": "output"},
                   {"path": "hook_results.before_request_hooks", "is": "input"}]},
        {"verdict": "budget", "status": [412],
         "detail": {"paths": ["error.message", "message"],
                    "default": "Portkey budget exhausted (412)"}},
    ],
}


# ── looking a kind up ──────────────────────────────────────────────────────


def gateway_kinds():
    """The catalog, as served. A copy, so no caller can change it."""
    return copy.deepcopy(KINDS)


def kind_by_id(kind_id):
    """The kind, or None for an unknown id."""
    return _BY_ID.get(kind_id)


def kind_of(profile):
    """The profile's kind. A profile with no kind - every line that predates
    kinds - is TokenShield."""
    kind_id = (profile or {}).get("kind") or TOKENSHIELD
    return _BY_ID.get(kind_id) or _BY_ID[TOKENSHIELD]


def is_tokenshield(kind):
    return kind is None or kind["id"] == TOKENSHIELD


def has_surface(kind, surface_id):
    """Whether a kind serves a surface. TokenShield serves everything it did."""
    return is_tokenshield(kind) or surface_id in kind["surfaces"]


def supports(kind, feature):
    """Whether a kind has one of the lab's TokenShield-shaped features.

    A capability in the catalog (wif, usageLookup, gatewayMetrics, mcp) is read
    from it. `modelProbe` needs the token counter surface. `mint` is
    TokenShield's own management API, which no other kind has.
    """
    if feature in kind["capabilities"]:
        return bool(kind["capabilities"][feature])
    if feature == "modelProbe":
        return has_surface(kind, "tokens.count")
    return is_tokenshield(kind)


# ── saying what is not available ───────────────────────────────────────────
#
# Part 2, principle 4: a feature a gateway lacks is "not available", never a
# failure. Each sentence names the gateway and says what to do instead.

NOT_AVAILABLE = "not_available_for_gateway"

_FEATURE_SENTENCES = {
    "wif": "Workload identity sign-in works only with TokenShield; {label} needs an API key. "
           "Pick a key credential for it.",
    "mcp": "MCP testing works only with TokenShield, not {label}. Pick a TokenShield gateway "
           "to test MCP.",
    "usageLookup": "The usage check reads TokenShield's own usage records, which {label} does "
                   "not write. Its cost and request headers are in this exchange's gateway "
                   "facts.",
    "mint": "Minting keys uses TokenShield's management API, which {label} does not have. "
            "Create the key in {label} and add it as a credential.",
    "modelProbe": "Model probing uses TokenShield's token counter, which {label} does not "
                  "have. Run Preflight to list its models.",
}


def surface_sentence(kind, surface_id):
    """`Any OpenAI-compatible gateway does not offer Anthropic Messages here;
    send Chat Completions or Responses instead.`"""
    labels = [surface_by_id(s)["label"] for s in kind["surfaces"]]
    others = ", ".join(labels[:-1]) + " or " + labels[-1] if len(labels) > 1 else labels[0]
    return "%s does not offer %s here; send %s instead." % (
        kind["label"], surface_by_id(surface_id)["label"], others)


def refusal(sentence):
    """The 400 body for anything a kind lacks: the sentence, and the code the
    web app shows as a plain "not available" note."""
    return {"error": sentence, "code": NOT_AVAILABLE}


def surface_refusal(kind, surface_id):
    return refusal(surface_sentence(kind, surface_id))


def feature_refusal(kind, feature):
    return refusal(_FEATURE_SENTENCES[feature].format(label=kind["label"]))


# ── the request plan ───────────────────────────────────────────────────────


class RequestPlan(NamedTuple):
    """Everything about one request that depends on the gateway.

    `scheme` is how the credential goes (bearer, x-api-key, x-portkey-api-key,
    x-bf-vk, none). `headers` are the non-credential extra headers: the
    profile's, then the session id's, then the caller's, later ones winning.
    `sdk_base_url` is what an SDK client for this surface is built with, and
    `sdk_headers` its default headers: `headers`, plus the key header when the
    SDK would not send it itself (it sends Bearer or x-api-key).
    """
    kind: dict
    path: str
    url: str
    scheme: str
    headers: dict
    sdk_base_url: str
    sdk_headers: dict


#: Key headers no SDK sends by itself, so SDK runners get them as headers.
_HEADER_ONLY_SCHEMES = ("x-portkey-api-key", "x-bf-vk")


def plan_request(profile, surface_id, path, scheme=None, secret=None, profile_headers=None,
                 session_id=None, headers=None):
    """The request plan for one surface on one profile. The only place that
    turns a gateway kind into paths, key headers and extra headers.

    `path` is the lab's own path for the surface, which a TokenShield profile
    keeps (as do surfaces the kind does not list). `scheme` None means the
    request named none: Bearer on TokenShield, as always; another kind's own
    key header for the surface. `session_id` must already be checked; it goes
    in the kind's session header.
    """
    kind = kind_of(profile)
    if not is_tokenshield(kind):
        path = kind["paths"].get(surface_id, path)
    base = profile["baseUrl"].rstrip("/")
    url = base + (path if path.startswith("/") else "/" + path)
    if scheme is None:
        scheme = _default_scheme(kind, surface_id)
    extra = _merge_headers(profile_headers, _session_headers(kind, session_id), headers)
    sdk = dict(extra)
    if secret and scheme in _HEADER_ONLY_SCHEMES:
        sdk = _merge_headers({scheme: secret}, extra)
    return RequestPlan(kind=kind, path=path, url=url, scheme=scheme, headers=extra,
                       sdk_base_url=_sdk_base(kind, base, surface_id), sdk_headers=sdk)


def _default_scheme(kind, surface_id):
    if is_tokenshield(kind):
        return "bearer"
    return kind["messagesKeyHeader"] if surface_id == "messages" else kind["keyHeader"]


def _strip_suffix(path, suffix):
    return path[:-len(suffix)] if path and path.endswith(suffix) else None


def _sdk_base(kind, base, surface_id):
    """One source, the paths: the OpenAI SDK's base is the chat path minus
    /chat/completions, the Anthropic SDK's the messages path minus
    /v1/messages. On TokenShield, base + /v1 and the base itself, which is
    what every runner built for itself before."""
    if surface_id == "messages":
        return base + (_strip_suffix(kind["paths"].get("messages"), "/v1/messages") or "")
    prefix = _strip_suffix(kind["paths"].get("chat.completions"), "/chat/completions")
    return base + (prefix if prefix is not None else "/v1")


def _session_headers(kind, session_id):
    header = kind["sessionHeader"]
    if not header or not session_id:
        return {}
    json_key = SESSION_JSON_KEY.get(kind["id"])
    if json_key is not None:
        return {header: json.dumps({json_key: session_id}, separators=(",", ":"))}
    return {header: session_id}


#: Headers that hold a JSON object: a later one is merged in, not swapped in,
#: so a profile's metadata and a session id both survive.
_JSON_HEADERS = frozenset(_BY_ID[k]["sessionHeader"].lower() for k in SESSION_JSON_KEY)


def _merge_headers(*layers):
    """Header dicts merged left to right, names compared without case."""
    out = {}
    for layer in layers:
        for name, value in (layer or {}).items():
            existing = next((k for k in out if k.lower() == name.lower()), None)
            if existing is not None:
                previous = out.pop(existing)
                if name.lower() in _JSON_HEADERS:
                    value = _merge_json(previous, value)
            out[name] = value
    return out


def _merge_json(earlier, later):
    try:
        a, b = json.loads(earlier), json.loads(later)
    except (TypeError, ValueError):
        return later
    if isinstance(a, dict) and isinstance(b, dict):
        return json.dumps(dict(a, **b), separators=(",", ":"))
    return later


# ── a profile's own headers ────────────────────────────────────────────────

#: Never accepted as a profile header: a credential goes in a credential.
_CREDENTIAL_HEADERS = frozenset(["authorization", "x-api-key", "proxy-authorization",
                                 "cookie", "x-portkey-api-key", "x-bf-vk",
                                 "x-portkey-virtual-key", "x-management-key", "x-admin-key"])

MAX_HEADERS = 20
MAX_HEADER_VALUE = 2048


def _token_char(c):
    return c.isascii() and (c.isalnum() or c in "!#$%&'*+-.^_`|~")


def header_error(kind, name, value):
    """Why a profile header is refused, or None.

    Names must be in the kind's extraHeaders or start with x-; never a
    credential header or the kind's key header. Values must be one line.
    """
    if not isinstance(name, str) or not name or not all(_token_char(c) for c in name):
        return 'Header name "%s" is not a valid HTTP header name.' % name
    lower = name.lower()
    key_headers = {h for h in (kind["keyHeader"], kind["messagesKeyHeader"])
                   if h not in ("bearer", "none")}
    if lower in _CREDENTIAL_HEADERS or lower in key_headers:
        return ('"%s" carries a credential. Add the key as a credential instead, so it is '
                "masked and never shown again." % name)
    allowed = {h["name"].lower() for h in kind["extraHeaders"]}
    if lower not in allowed and not lower.startswith("x-"):
        return ('Header "%s" is not one %s documents; use one of its headers or a name '
                "starting with x-." % (name, kind["label"]))
    if not isinstance(value, str):
        return 'Header "%s" needs a text value.' % name
    if "\r" in value or "\n" in value:
        return 'Header "%s" has a line break in its value.' % name
    if len(value) > MAX_HEADER_VALUE:
        return 'Header "%s" is longer than %d characters.' % (name, MAX_HEADER_VALUE)
    return None


def headers_error(kind, headers):
    """Why a profile's headers are refused, or None: too many, or the first
    one header_error refuses."""
    if len(headers) > MAX_HEADERS:
        return "At most %d headers per gateway." % MAX_HEADERS
    return next((e for e in (header_error(kind, n, v) for n, v in headers.items()) if e), None)


def parse_header_line(text):
    """`Name: value; Name2: value` -> ({name: value}, [problems]).

    The TSLAB_HEADERS_<ID> format. Values are never echoed in a problem: a
    header may still hold something private even though keys go elsewhere.
    """
    out, problems = {}, []
    for part in (text or "").split(";"):
        part = part.strip()
        if not part:
            continue
        name, sep, value = part.partition(":")
        if not sep or not name.strip():
            problems.append('an entry without "Name: value"')
            continue
        out[name.strip()] = value.strip()
    return out, problems


# ── gateway facts ──────────────────────────────────────────────────────────


def value_at(body, path):
    """A dotted path through objects, or None."""
    current = body
    for segment in path.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(segment)
    return current


def gateway_facts(kind, headers, body):
    """[{name, value}] for the exchange log: the kind's `responseHeaders`
    (a trailing * is a prefix), then its BODY_FACTS. `headers` must already be
    lowercased."""
    facts = []
    seen = set()
    for wanted in kind["responseHeaders"]:
        wanted = wanted.lower()
        if wanted.endswith("*"):
            names = sorted(n for n in headers if n.startswith(wanted[:-1]))
        else:
            names = [wanted] if wanted in headers else []
        for name in names:
            if name not in seen:
                seen.add(name)
                facts.append({"name": name, "value": str(headers[name])})
    for path in BODY_FACTS.get(kind["id"], ()):
        value = value_at(body, path)
        if isinstance(value, (int, float, str)) and not isinstance(value, bool):
            facts.append({"name": path, "value": str(value)})
    return facts


def stream_fact_body(kind, chunks):
    """The last frame that holds one of the kind's BODY_FACTS, for a stream's
    facts: OpenRouter puts usage in the last chunk before [DONE]."""
    paths = BODY_FACTS.get(kind["id"], ())
    for chunk in reversed(chunks or []):
        parsed = chunk.get("parsed") if isinstance(chunk, dict) else None
        if any(value_at(parsed, p) is not None for p in paths):
            return parsed
    return None

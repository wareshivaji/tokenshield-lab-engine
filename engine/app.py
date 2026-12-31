"""FastAPI app serving the endpoints migrated so far.

The payloads are byte-identical to the Node backend's on purpose. `lab diff`
compares them, and a difference introduced for cosmetic reasons - a nicer
`service` name, a version bump - makes the gate meaningless. Where the
implementation genuinely needs to be visible, it goes in a header:
`X-Lab-Impl: python` is set on every response, which the differ records but
does not compare.
"""
import asyncio
import json
import os
import pathlib
import queue
import re
import threading
import time
from datetime import datetime, timezone

from fastapi import FastAPI
from fastapi import Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

from .cases import PROMPT_CASES, PROMPT_SURFACES, SUITES
from .prompts import build_prompt_body, estimate_run, evaluate_prompt_outcome, \
                     summarise_prompt_result
from .scenario_bodies import SCENARIO_BODIES, SUITE_ORDER, resolve_body
from .scenarios import DEFAULT_MARKER_KIND, MARKERS, OUTCOMES, evaluate_scenario
from .config import LabConfig
from .gateways import (feature_refusal, gateway_kinds, has_surface, kind_of, plan_request,
                       supports, surface_refusal, surface_sentence)
from .governance import CROSS_PROVIDER_PROBES
from .mask import mask_secret
from .management import (alias_for, read_created_key, redact_minted_key,
                         summarise_minted_key)
from .registry import TargetRegistry
from .report import gateway_summary, poc_to_csv, poc_to_markdown, report_to_markdown
from .store import ExchangeStore
from .client import Client, extract_models
from .mock_mcp import MockMcpServer, describe_requests, handle_rpc
from .mcp import read_mcp_servers, read_mcp_tools
from .preflight import run_preflight
from .classify import reclassify_stream_exchange
from .surfaces import is_streamable, read_output, sdk_modes_for, surface_by_id
from .probe import DEFAULT_PROBE, ProbeUnavailable, outcome_from_probe, run_probe
from .pysdk import run_sdk, sdk_versions
from .frameworks import FRAMEWORK_MODES, framework_versions, run_framework
from .cliclients import CLI_MODES, cli_versions, run_cli
from .tools import (extract_responses_tool_calls, extract_tool_calls,
                    looks_swallowed, summarise_turn, tool_preset_by_id)
from .transport import VALID_SCHEMES, Transport
from .usage import lookup_usage
from .wif import API_KEY_CREDENTIAL, WifTokenUnavailable, WifTokens, credential_for

#: The version `/api/health` reports.
#:
#: Used to say "matches the Node backend's reported version, bump both together
#: or the gate fails for no reason". There is no Node backend to match any more.
VERSION = "0.1.0"

#: What `/api/health` calls this process.
#:
#: Was "tokenshield-lab-server" until Phase 8.3, which was correct while it
#: had to be byte-identical to the Node backend's payload - a nicer name
#: would have made the migration gate meaningless - and simply wrong once
#: that backend was deleted. Safe to change because nothing renders it: the
#: web never reads `service`, and the only thing that compared it was
#: `lab diff`, which needs two backends and can no longer run.
SERVICE = "tokenshield-lab-engine"


def _now_iso_utc():
    """ISO-8601 with a trailing Z, matching JavaScript toISOString()."""
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + ("%03dZ" % (now.microsecond // 1000))

_started = time.monotonic()
_config = LabConfig()
_store = ExchangeStore(capacity=_config.history_limit)
#: File-declared targets plus whatever was typed this session. Everything
#: that resolves a target goes through this, not through _config directly.
_registry = TargetRegistry(_config)

#: The lab's own MCP server. Module-level like the store and the registry,
#: and in-memory like both: it is an instrument, and its recorded traffic is
#: only interesting for the life of the run that produced it.
_mock_mcp = MockMcpServer()

#: Workload identity tokens, built on demand and cached until a minute before
#: they expire. In memory only, like everything else here.
_wif_tokens = WifTokens()

app = FastAPI(title="tokenshield lab engine", docs_url=None, redoc_url=None)


@app.middleware("http")
async def stamp_impl(request, call_next):
    """Say which backend answered, without changing the compared body."""
    response = await call_next(request)
    response.headers["X-Lab-Impl"] = "python"
    return response


class LabJSON(JSONResponse):
    """JSON with the charset Node sends.

    Starlette omits `; charset=utf-8`; Fastify includes it. JSON is always UTF-8
    so the two are functionally identical, but the UI and any strict client see
    a different header, and `lab diff` did NOT catch this - it compares body and
    status, not headers. Found by hand on 2026-09-07 and matched here rather
    than left to be discovered by a client.
    """

    media_type = "application/json; charset=utf-8"


@app.exception_handler(WifTokenUnavailable)
async def wif_token_unavailable(request, error):
    """A workload identity token could not be built (contract C1).

    Raised while the target is resolved, so nothing was sent and no exchange is
    recorded. The message says what to do - "run aws sso login --profile X" -
    and never carries a token.
    """
    return LabJSON({"error": "wif_token_unavailable", "message": str(error)}, status_code=400)


@app.get("/api/health")
def health():
    return LabJSON(
        {
            "service": SERVICE,
            "status": "healthy",
            "version": VERSION,
            # int() not round(): the Node side uses process.uptime() truncated,
            # and this field is on the differ's volatile list anyway.
            "uptimeSeconds": int(time.monotonic() - _started),
            "history": {
                "size": _store.size,
                "capacity": _store.capacity,
                "persistence": "none (in-memory only)",
            },
            "sessionTargets": _registry.session_counts,
        }
    )


@app.get("/api/config")
def config():
    # From the REGISTRY, not the config: a session-added target must appear here
    # or the UI cannot see what it just added.
    return LabJSON({
        "profiles": _registry.profiles(),
        "keys": _registry.key_refs(),
        "defaults": {"profileId": _config.default_profile_id,
                     "keyAlias": _config.default_key_alias},
        "warnings": list(_config.warnings),
        "envFile": _config.env_file,
        "envFileFound": _config.env_file_found,
        "historyLimit": _config.history_limit,
        "sdkVersions": installed_sdk_versions(),
    })


@app.get("/api/gateway-kinds")
def gateway_kinds_route():
    """The gateway kinds the lab can test (engine/gateways.py). The web app
    reads every gateway fact from here and hard-codes none."""
    return LabJSON(gateway_kinds())


def _error_response(error):
    """A target error as a 400: a sentence, or a body that already has a code."""
    return LabJSON(error if isinstance(error, dict) else {"error": error}, status_code=400)


def _feature_gate(target, feature):
    """400 not_available_for_gateway when the target's kind lacks one of the
    lab's TokenShield-shaped features (gateways.supports), before anything is
    sent. None when it may go ahead."""
    if supports(target["kind"], feature):
        return None
    return LabJSON(feature_refusal(target["kind"], feature), status_code=400)


def _surface_gate(target, surface):
    """400 before anything is sent when the target's kind lacks the surface."""
    if has_surface(target["kind"], surface["id"]):
        return None
    return LabJSON(surface_refusal(target["kind"], surface["id"]), status_code=400)


#: Same values as the Node backend. A request for more than MAX is clamped, not
#: refused - the UI's "show everything" control sends a large number on purpose.
DEFAULT_RUN_PAGE = 50
MAX_RUN_PAGE = 200


@app.get("/api/scenarios/suites")
def scenario_suites():
    return LabJSON(SUITES)


@app.get("/api/prompts/cases")
def prompt_cases():
    return LabJSON(
        {
            "mcpServerUrl": _config.mock_mcp_origin + "/mock-mcp",
            "surfaces": PROMPT_SURFACES,
            "cases": PROMPT_CASES,
        }
    )


@app.get("/api/runs")
def runs(limit: str = None):
    """History, newest first.

    `limit` is parsed leniently on purpose, matching the TypeScript: anything
    unparseable or non-positive falls back to the default rather than 400ing.
    A malformed paging parameter should not cost someone their run history.
    """
    parsed = None
    if limit is not None:
        try:
            parsed = int(limit, 10)
        except (TypeError, ValueError):
            parsed = None
    effective = min(parsed, MAX_RUN_PAGE) if parsed is not None and parsed > 0 else DEFAULT_RUN_PAGE
    return LabJSON(
        {
            "total": _store.size,
            "capacity": _store.capacity,
            "limit": effective,
            "exchanges": _store.list(effective),
        }
    )


@app.get("/api/runs/{exchange_id}")
def run_by_id(exchange_id: str):
    exchange = _store.get(exchange_id)
    if exchange is None:
        # The apostrophe is U+2019, matching the TypeScript byte for byte. The
        # differ compares error bodies, so a straight quote here would read as
        # a migration failure.
        return LabJSON(
            {"error": "No such exchange in this session’s history"}, status_code=404
        )
    return LabJSON(exchange)


@app.delete("/api/runs", status_code=204)
def clear_runs():
    _store.clear()
    return Response(status_code=204)


#: Field names a caller might send instead of the right ones. Rejected rather
#: than ignored: a caller sending {profile, key} once had both silently dropped,
#: so the run went out with NO credential, came back 401, and the whole suite
#: reported "inconclusive" - which reads as "the gateway is down". A lab that
#: quietly discards your credential and then blames the target is worse than one
#: that crashes.
MISNAMED_TARGET_FIELDS = ("profile", "key", "keyName", "alias", "apiKey")


def _resolve_target(body):
    """(target, error). Never guesses at a credential."""
    misnamed = [f for f in MISNAMED_TARGET_FIELDS if body.get(f) is not None]
    if misnamed:
        return None, (
            "Unrecognised target field(s): %s. "
            'Use "profileId" and "keyAlias" — a dropped credential would run '
            "unauthenticated and look like an outage." % ", ".join(misnamed)
        )

    profile_id = body["profileId"] if isinstance(body.get("profileId"), str) else _config.default_profile_id
    profile = _registry.profile(profile_id)
    if profile is None:
        return None, 'Unknown profile "%s"' % profile_id
    # TokenShield when the profile names no kind, and then nothing here
    # changes: same scheme default, no extra headers unless configured.
    kind = kind_of(profile)

    raw_alias = body.get("keyAlias")
    key_alias = raw_alias if isinstance(raw_alias, str) and raw_alias else None
    secret = None
    credential = None
    if key_alias is not None:
        secret = _registry.secret_for(key_alias)
        if secret is None:
            # Not a key, so a workload identity alias or nothing. Keys are
            # looked up FIRST: an API key never reaches any WIF code.
            wif = _registry.wif_for(key_alias)
            if wif is None:
                return None, 'Unknown key alias "%s"' % key_alias
            if not supports(kind, "wif"):
                # Before any token is made: no other gateway reads one.
                return None, feature_refusal(kind, "wif")
            # Raises WifTokenUnavailable -> 400 wif_token_unavailable, before
            # anything is sent or recorded.
            secret = _wif_tokens.token_for(wif)
            credential = credential_for(wif, secret)

    requested = body.get("scheme")
    # None when the request names no scheme: the request plan then uses the
    # kind's key header for each surface - Bearer on TokenShield, as always.
    scheme = requested if isinstance(requested, str) and requested in VALID_SCHEMES else None
    return (
        {
            "profile": profile,
            "keyAlias": key_alias,
            "secret": secret,
            "scheme": scheme if secret is not None else "none",
            # None for an API key; the transport records that as api_key.
            "credential": credential,
            "kind": kind,
            # Non-secret, from TSLAB_HEADERS_<ID> or the console. {} when none.
            "headers": _registry.headers_for(profile["id"]),
        },
        None,
    )


def _transport_for(target, **overrides):
    """The transport for a resolved target. `overrides` replace fields for one
    call (the unauthenticated scenario drops the key)."""
    fields = dict(profile=target["profile"], key_alias=target["keyAlias"],
                  secret=target["secret"], scheme=target["scheme"],
                  timeout_ms=_config.timeout_ms, credential=target["credential"],
                  profile_headers=target.get("headers"))
    fields.update(overrides)
    return Transport(**fields)


@app.post("/api/exchange")
async def exchange(request: Request):
    raw = await request.json() if await request.body() else {}
    if not isinstance(raw, dict):
        raw = {}

    surface_id = raw.get("surfaceId") if isinstance(raw.get("surfaceId"), str) else ""
    surface = surface_by_id(surface_id)
    if surface is None:
        return LabJSON({"error": 'Unknown surface "%s"' % surface_id}, status_code=400)

    client = raw.get("client", "raw")
    if client is None:
        client = "raw"
    if not isinstance(client, str) or client not in EXCHANGE_CLIENTS:
        return LabJSON({"error": 'Unknown client "%s". Use one of: %s.'
                                 % (client, ", ".join(EXCHANGE_CLIENTS))}, status_code=400)
    sends = EXCHANGE_CLIENTS[client][1]
    if client != "raw" and surface["id"] not in sends:
        return LabJSON({"error": "%s cannot send %s; it sends %s." % (
            client, surface["label"], " and ".join(surface_by_id(s)["label"] for s in sends))},
            status_code=400)

    target, error = _resolve_target(raw)
    if error is not None:
        return _error_response(error)
    gate = _surface_gate(target, surface)
    if gate is not None:
        return gate

    # The Playground conversation's id, sent in the header the gateway kind
    # reads it from (X-Session-Id on TokenShield). Anything malformed is dropped.
    session_id = raw.get("sessionId")
    if not (isinstance(session_id, str) and SESSION_ID.match(session_id)):
        session_id = None

    if client != "raw":
        return _exchange_with_client(client, surface, target, raw, session_id)

    transport = _transport_for(target)
    result = transport.call(surface, raw.get("body"), session_id=session_id)
    _store.add(result)
    return LabJSON(result)


#: A Playground conversation's id, sent as X-Session-Id. Anything else is
#: dropped rather than sent, so a bad value never reaches the gateway.
SESSION_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")

#: Playground "Send with": client -> (the SDK compare mode that runs it, the
#: surfaces it sends). `raw` is the lab's own call, unchanged.
EXCHANGE_CLIENTS = {
    "raw": ("raw", ()),
    "openai-python": ("openai-python", ("chat.completions", "responses")),
    "openai-node": ("openai-sdk", ("chat.completions", "responses")),
    "anthropic-python": ("anthropic-python", ("messages",)),
    "anthropic-node": ("anthropic-sdk", ("messages",)),
}

def _plan_for(target, surface, session_id=None):
    """The request plan (engine/gateways.py) for a resolved target and surface."""
    return plan_request(target["profile"], surface["id"], surface["path"],
                        scheme=target["scheme"], secret=target["secret"],
                        profile_headers=target["headers"], session_id=session_id)


def _run_client(mode, surface, target, body, max_retries, session_id=None):
    """One call through a client runner: the Python SDKs, the Node probe, the
    frameworks or curl/Go. Returns the runner's raw outcome. Raises ValueError
    (a 400) or ProbeUnavailable (a 503), as /api/compare answers them.

    Every runner gets the plan's SDK base and default headers, so each client
    reaches the gateway exactly where the lab's own call does. On TokenShield
    that base is what each runner built for itself before, and there are no
    default headers unless the profile has some.
    """
    base_url = target["profile"]["baseUrl"]
    plan = _plan_for(target, surface, session_id)
    # Every client sends its credential the way it does by default (or as its
    # docs sample does); the target's scheme picker steers raw HTTP only.
    if mode in PYTHON_SDK_SCHEME:
        # In-process, no subprocess: the official Python packages.
        return run_sdk(
            mode, surface["id"], base_url, target["secret"], PYTHON_SDK_SCHEME[mode], body,
            timeout_ms=_config.timeout_ms, max_retries=max_retries,
            headers=plan.sdk_headers, sdk_base_url=plan.sdk_base_url)
    if mode in NODE_SDK_PACKAGES:
        return run_probe(
            mode, surface["id"], body, base_url, target["secret"],
            max_retries=max_retries, timeout_ms=_config.timeout_ms,
            headers=plan.sdk_headers, sdk_base_url=plan.sdk_base_url)
    if mode in FRAMEWORK_MODES:
        return run_framework(
            mode, surface["id"], base_url, target["secret"], body,
            timeout_ms=_config.timeout_ms, max_retries=max_retries,
            headers=plan.sdk_headers, sdk_base_url=plan.sdk_base_url)
    if mode in CLI_MODES:
        return run_cli(
            mode, surface["id"], base_url, target["secret"], body,
            timeout_ms=_config.timeout_ms, headers=plan.sdk_headers,
            sdk_base_url=plan.sdk_base_url)
    raise ProbeUnavailable("the lab has no runner for %s yet" % mode)


def _outcome_for(reported, target):
    """The runner's outcome as Exchanges, each stamped and stored."""
    outcome = outcome_from_probe(reported, target["profile"], target["keyAlias"],
                                 target["secret"], kind=target["kind"]["id"])
    for attempt in outcome["attempts"]:
        # Contract C2, stamped here because the probe knows only the secret.
        # Absent when no credential was presented, as on the engine's own calls.
        if attempt.get("keyAlias") is not None:
            attempt["credential"] = dict(target["credential"] or API_KEY_CREDENTIAL)
        _store.add(attempt)
    return outcome


def _max_retries(raw):
    value = raw.get("maxRetries")
    if not isinstance(value, (int, float)) or isinstance(value, bool) or value < 0 or value > 5:
        return 0
    return int(value)


def _exchange_with_client(client, surface, target, raw, session_id):
    """Playground "Send with": the body through a real client, answered in the
    exchange shape plus `client` and `clientVersion`. The exchange is the
    client's last HTTP attempt (retries are 0 unless `maxRetries` says so)."""
    mode = EXCHANGE_CLIENTS[client][0]
    version = installed_sdk_versions().get(mode)
    try:
        reported = _run_client(mode, surface, target, raw.get("body"), _max_retries(raw),
                               session_id=session_id)
    except ValueError as refused:
        return LabJSON({"error": str(refused)}, status_code=400)
    except ProbeUnavailable as unavailable:
        return LabJSON({"error": "SDK probe unavailable: %s" % unavailable}, status_code=503)
    outcome = _outcome_for(reported, target)
    if not outcome["attempts"]:
        # The client refused before sending anything (a missing required
        # field, mostly): nothing reached the gateway, so there is no exchange.
        failure = outcome.get("failure") or {}
        return LabJSON({"error": "%s sent nothing: %s" % (client, failure.get("message") or
                                                          "the client refused the request"),
                        "client": client, "clientVersion": version,
                        "failure": failure}, status_code=400)
    result = dict(outcome["attempts"][-1])
    result["client"] = client
    result["clientVersion"] = version
    return LabJSON(result)


def _client_for(target):
    return Client(_transport_for(target))


async def _target_and_client(request):
    """(client, raw, target, error_response). Every gateway-calling endpoint
    starts here."""
    raw = await request.json() if await request.body() else {}
    if not isinstance(raw, dict):
        raw = {}
    target, error = _resolve_target(raw)
    if error is not None:
        return None, raw, None, _error_response(error)
    return _client_for(target), raw, target, None


async def _target_from(request):
    """(client, raw, error_response), for endpoints that need no more."""
    client, raw, _target, error = await _target_and_client(request)
    return client, raw, error


@app.post("/api/models")
async def models(request: Request):
    client, raw, err = await _target_from(request)
    if err is not None:
        return err
    if client.transport.secret is None:
        return LabJSON(
            {"error": "A key is required to list the models it may use."}, status_code=400
        )

    exchange = client.list_models()
    _store.add(exchange)

    # A refused catalogue is a 200 carrying the verdict, not an error status.
    # The caller asked "what can this key use?" and "nothing, because X" is a
    # complete answer to that - turning it into a 4xx would make the UI show a
    # transport failure for a working gateway.
    if exchange["verdict"]["kind"] != "ok":
        return LabJSON({"models": [], "exchangeId": exchange["id"],
                        "verdict": exchange["verdict"]})
    return LabJSON({
        "models": extract_models((exchange.get("response") or {}).get("body")),
        "exchangeId": exchange["id"],
        "verdict": exchange["verdict"],
    })


@app.post("/api/preflight")
async def preflight(request: Request):
    client, raw, err = await _target_from(request)
    if err is not None:
        return err

    result = run_preflight(client, has_key=client.transport.secret is not None)
    for ex in result["exchanges"]:
        _store.add(ex)

    # Exchanges go to the store; the response carries only their ids. Six full
    # exchanges inline would be most of a megabyte.
    exchanges = result.pop("exchanges")
    result["exchangeIds"] = [e["id"] for e in exchanges]
    return LabJSON(result)


@app.post("/api/mcp/browse")
async def mcp_browse(request: Request):
    client, raw, target, err = await _target_and_client(request)
    if err is not None:
        return err
    gate = _feature_gate(target, "mcp")
    if gate is not None:
        return gate

    servers = client.mcp_list_servers()
    tools = client.mcp_list_tools()
    _store.add(servers)
    _store.add(tools)

    def side(exchange, parser):
        response = exchange.get("response") or {}
        return {
            "status": response.get("status") if response else None,
            "verdict": exchange["verdict"],
            "parsed": parser(response.get("body")),
            # The raw body rides along beside the parse. A parser that returns
            # [] on an unrecognised shape is the right behaviour for the UI, but
            # it would leave nobody able to see WHY - so both are sent.
            "body": response.get("body") if response.get("body") is not None else None,
            "exchangeId": exchange["id"],
        }

    return LabJSON({
        "servers": side(servers, read_mcp_servers),
        "tools": side(tools, read_mcp_tools),
    })


@app.post("/api/mcp/test")
async def mcp_test(request: Request):
    client, raw, target, err = await _target_and_client(request)
    if err is not None:
        return err
    gate = _feature_gate(target, "mcp")
    if gate is not None:
        return gate
    server = raw.get("server") if isinstance(raw.get("server"), str) else ""
    if not server:
        return LabJSON({"error": "A server id or name is required."}, status_code=400)
    exchange = client.mcp_test_server(server)
    _store.add(exchange)
    return LabJSON(exchange)


@app.post("/api/mcp/call")
async def mcp_call(request: Request):
    client, raw, target, err = await _target_and_client(request)
    if err is not None:
        return err
    gate = _feature_gate(target, "mcp")
    if gate is not None:
        return gate
    server = raw.get("server") if isinstance(raw.get("server"), str) else ""
    name = raw.get("name") if isinstance(raw.get("name"), str) else ""
    if not server or not name:
        return LabJSON({"error": "server and name are both required."}, status_code=400)
    exchange = client.mcp_call_tool(server, name, raw.get("arguments") or {})
    _store.add(exchange)
    return LabJSON(exchange)


@app.post("/api/mcp/aggregate")
async def mcp_aggregate(request: Request):
    client, raw, target, err = await _target_and_client(request)
    if err is not None:
        return err
    gate = _feature_gate(target, "mcp")
    if gate is not None:
        return gate
    exchange = client.mcp_aggregate(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    )
    _store.add(exchange)
    return LabJSON(exchange)


@app.post("/api/tools/loop")
async def tools_loop(request: Request):
    """A full client-declared tool round-trip: offer, call, return the results.

    SPENDS. Two model calls when the model takes the tool, one when it does not.
    """
    client, raw, err = await _target_from(request)
    if err is not None:
        return err

    model = raw.get("model") if isinstance(raw.get("model"), str) else ""
    if not model:
        return LabJSON({"error": "A model is required."}, status_code=400)

    preset_ids = [t for t in (raw.get("tools") or ["get_weather"]) if isinstance(t, str)]
    presets = [p for p in (tool_preset_by_id(i) for i in preset_ids) if p is not None]
    if not presets:
        return LabJSON({"error": "Pick at least one tool."}, status_code=400)

    surface_id = "responses" if raw.get("surfaceId") == "responses" else "chat.completions"
    on_responses = surface_id == "responses"
    surface = surface_by_id(surface_id)
    if surface is None:
        return LabJSON({"error": surface_id + " surface missing"}, status_code=500)

    # Sending the WRONG shape on purpose is a supported test: reusing a chat
    # tool definition on /v1/responses is a realistic client mistake and the
    # gateway behaviour for it is worth knowing. XOR, so the flag flips
    # whichever shape the surface would otherwise get.
    use_wrong_shape = raw.get("wrongToolShape") is True
    tool_defs = [
        p["definition"] if on_responses == use_wrong_shape else p["responsesDefinition"]
        for p in presets
    ]

    prompt = (
        raw["prompt"] if isinstance(raw.get("prompt"), str) and raw["prompt"]
        else "What is the weather in Paris?"
    )

    messages = [{"role": "user", "content": prompt}]
    body = (
        {"model": model, "input": prompt, "max_output_tokens": 256, "tools": tool_defs}
        if on_responses
        else {"model": model, "messages": messages, "max_tokens": 256, "tools": tool_defs}
    )
    tool_choice = raw.get("toolChoice")
    if isinstance(tool_choice, str) and tool_choice != "auto":
        # A named choice is {type, function:{name}}; none/required are bare
        # strings. Passed through exactly as a client would send them.
        body["tool_choice"] = (
            tool_choice if tool_choice in ("none", "required")
            else {"type": "function", "function": {"name": tool_choice}}
        )

    turns = []
    offered = [p["id"] for p in presets]

    first = client.call(surface, body)
    _store.add(first)
    first_body = (first.get("response") or {}).get("body")
    turns.append(summarise_turn(1, "request", first,
                                read_output(surface_id, first_body).get("text"), surface_id))

    calls = (extract_responses_tool_calls(first_body) if on_responses
             else extract_tool_calls(first_body))
    executed = []

    if calls:
        # Echo the assistant turn back verbatim, then one tool message per call -
        # exactly the shape the OpenAI SDK builds.
        assistant_message = None
        if isinstance(first_body, dict):
            choices = first_body.get("choices")
            if isinstance(choices, list) and choices and isinstance(choices[0], dict):
                assistant_message = choices[0].get("message")
        if not on_responses and assistant_message is not None:
            messages.append(assistant_message)

        for call in calls:
            preset = tool_preset_by_id(call["name"])
            result = (preset["run"](call.get("argumentsParsed")) if preset is not None
                      else {"error": "no local implementation for %s" % call["name"]})
            executed.append({"name": call["name"], "result": result})
            if not on_responses:
                messages.append({
                    "role": "tool",
                    "tool_call_id": call["id"],
                    "content": json.dumps(result, ensure_ascii=False, separators=(",", ":")),
                })

        # Responses carries the conversation as input[] items keyed by call_id,
        # not as chat messages. Echo the gateway OWN output items back verbatim
        # rather than rebuilding them: reconstructing by hand dropped the id and
        # status the gateway had assigned and the continuation was refused.
        # Rebuilding a payload the server just sent you tests your own guess
        # rather than the gateway.
        prior_output = []
        if isinstance(first_body, dict) and isinstance(first_body.get("output"), list):
            prior_output = first_body["output"]

        if on_responses:
            follow_up = {
                "model": model,
                "input": [
                    # The EXPLICIT message form, not the shorthand {role, content}.
                    # Measured: the shorthand is accepted alone and silently
                    # dropped once tool items are present, after which the
                    # gateway answers "A conversation must start with a user
                    # message" about a request that contained one. FINDINGS F-2 -
                    # this is the workaround, and the scenario keeps the bug
                    # itself under test.
                    {"type": "message", "role": "user",
                     "content": [{"type": "input_text", "text": prompt}]},
                ] + list(prior_output) + [
                    {"type": "function_call_output", "call_id": c["id"],
                     "output": json.dumps(
                         executed[i]["result"] if i < len(executed) else {},
                         ensure_ascii=False, separators=(",", ":"))}
                    for i, c in enumerate(calls)
                ],
                "max_output_tokens": 256,
                "tools": tool_defs,
            }
        else:
            follow_up = {"model": model, "messages": messages,
                         "max_tokens": 256, "tools": tool_defs}

        second = client.call(surface, follow_up)
        _store.add(second)
        second_body = (second.get("response") or {}).get("body")
        turns.append(summarise_turn(2, "tool-results", second,
                                    read_output(surface_id, second_body).get("text"),
                                    surface_id))

    final_text = turns[-1].get("text") if turns else None
    return LabJSON({
        "surfaceId": surface_id,
        "wrongToolShape": use_wrong_shape,
        "turns": turns,
        "offered": offered,
        "executed": executed,
        "calledNothing": len(calls) == 0,
        # The swallow: offered tools, answered with prose, and the prose looks
        # like the gateway own "unknown tool" reply fed back to the model rather
        # than returned to us.
        "swallowed": len(calls) == 0 and looks_swallowed(final_text, offered),
        "finalText": final_text if final_text is not None else None,
    })


#: Frames are forwarded as they arrive, so the queue is unbounded on purpose:
#: dropping a frame to bound memory would corrupt the very recording the relay
#: exists to make. A runaway stream is bounded by the request timeout instead.
_RELAY_SENTINEL = object()


@app.post("/api/stream")
async def stream(request: Request):
    """One streaming call, relayed to the browser as SSE.

    TWO streams, not one: the gateway frames arrive here, get recorded with
    their arrival times, and are re-emitted in an envelope the console parses
    with the same reader. The recording is the reason for the hop - a browser
    reading the gateway directly could neither see the response headers (the
    gateway sets no ExposeHeaders) nor keep the key out of the page.
    """
    raw = await request.json() if await request.body() else {}
    if not isinstance(raw, dict):
        raw = {}

    surface_id = raw.get("surfaceId") if isinstance(raw.get("surfaceId"), str) else ""
    surface = surface_by_id(surface_id)
    if surface is None:
        return LabJSON({"error": 'Unknown surface "%s"' % surface_id}, status_code=400)
    if not is_streamable(surface):
        # By LABEL, not id: this string is read by a person, and the gate
        # caught the id here on the first run.
        return LabJSON({"error": "%s does not support streaming" % surface["label"]},
                       status_code=400)

    target, error = _resolve_target(raw)
    if error is not None:
        return _error_response(error)
    gate = _surface_gate(target, surface)
    if gate is not None:
        return gate

    transport = _transport_for(target)

    frames = queue.Queue()
    stop = threading.Event()

    def run():
        try:
            exchange = transport.stream(
                surface["id"], surface["method"], surface["path"],
                body=raw.get("body"),
                on_chunk=lambda c: frames.put(("chunk", c)),
                should_stop=stop.is_set,
            )
            # The status of a stream is spent once it opens, so a failure after
            # that is a frame. Read the frames, or a stream that broke mid-way
            # is stored as `ok`.
            exchange = reclassify_stream_exchange(exchange)
            _store.add(exchange)
            frames.put(("done", exchange))
        except Exception as error:  # noqa: BLE001 - relayed, not swallowed
            frames.put(("error", {"error": str(error)}))
        finally:
            frames.put((_RELAY_SENTINEL, None))

    worker = threading.Thread(target=run, daemon=True)
    worker.start()

    def emit():
        try:
            while True:
                event, data = frames.get()
                if event is _RELAY_SENTINEL:
                    return
                yield "event: %s\ndata: %s\n\n" % (
                    event, json.dumps(data, ensure_ascii=False, separators=(",", ":")))
        finally:
            # The console Stop button closes this request, which ends this
            # generator. Propagate that upstream or the gateway keeps generating
            # tokens nobody is reading - and keeps billing for them.
            stop.set()

    return StreamingResponse(
        emit(),
        media_type="text/event-stream; charset=utf-8",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            # Vite dev proxy buffers an event stream without this.
            "X-Accel-Buffering": "no",
            "X-Lab-Impl": "python",
        },
    )


#: Defaults and bounds for the burst. Clamped rather than refused: the UI sends
#: a number from a slider, and a 400 for an out-of-range slider is unhelpful.
BURST_DEFAULT = 80
BURST_MIN = 1
BURST_MAX = 150

#: Three consecutive non-200s ends the burst. A gateway whose auth store is
#: unreachable answers 500 after roughly five seconds, so a blind hundred-request
#: burst spends eight minutes learning nothing about the limiter.
BURST_GIVE_UP_AFTER = 3


@app.post("/api/governance/burst")
async def governance_burst(request: Request):
    """Burst GET /v1/models until the per-key limiter refuses. Free - no provider."""
    client, raw, err = await _target_from(request)
    if err is not None:
        return err
    if client.transport.secret is None:
        return LabJSON({"error": "A key is required — the limiter is per key."},
                       status_code=400)

    requested = int(raw["count"]) if isinstance(raw.get("count"), (int, float)) \
        and not isinstance(raw.get("count"), bool) else BURST_DEFAULT
    count = min(max(requested, BURST_MIN), BURST_MAX)

    statuses = []
    first_rejected_at = None
    rejected = None
    first = None
    abandoned = None
    consecutive_broken = 0
    started = time.time()

    for i in range(count):
        exchange = client.list_models(15_000)
        if i == 0:
            first = exchange
        status = (exchange.get("response") or {}).get("status") or 0
        statuses.append(status)

        if exchange["verdict"]["kind"] == "ratelimit" or status == 429:
            first_rejected_at = i + 1
            rejected = exchange
            break

        if status == 200:
            consecutive_broken = 0
        else:
            consecutive_broken += 1
            if consecutive_broken >= BURST_GIVE_UP_AFTER:
                abandoned = (
                    "Stopped after %d requests: %d consecutive %s responses. "
                    "The limiter cannot be measured while the gateway is answering %s."
                    % (i + 1, consecutive_broken, status, exchange["verdict"]["kind"])
                )
                rejected = exchange
                break

    if first is not None:
        _store.add(first)
    if rejected is not None:
        _store.add(rejected)

    return LabJSON({
        "attempted": len(statuses),
        "requested": count,
        "abandoned": abandoned,
        "firstRejectedAt": first_rejected_at,
        "elapsedMs": int((time.time() - started) * 1000),
        "statuses": statuses,
        "verdict": rejected["verdict"] if rejected is not None else None,
        "retryAfterSeconds": (rejected["gateway"].get("retryAfterSeconds")
                              if rejected is not None else None),
        "rejectedExchangeId": rejected["id"] if rejected is not None else None,
        "firstExchangeId": first["id"] if first is not None else None,
    })


# ── the two runners ────────────────────────────────────────────────────────
#
# Both stream results as they land, and both run SEQUENTIALLY. Concurrency
# would finish sooner and tell you less: where a key has an RPM cap, a burst
# turns half the run into 429s that have nothing to do with what was being
# asked.

DEFAULT_RUN_MODEL = "bedrock-nova-micro"
DEFAULT_EMBED_MODEL = "bedrock-titan-embed-v2"

#: Upper bound on the pace between calls, so a slider cannot stall a run for
#: minutes.
MAX_PACE_MS = 5000

#: Most models one suite run may cover. Each model repeats every scenario on
#: every target, so this bounds the calls a single click can make.
MAX_RUN_MODELS = 8


def _sse(event, data):
    return "event: %s\ndata: %s\n\n" % (
        event, json.dumps(data, ensure_ascii=False, separators=(",", ":")))


def _relay(work):
    """Run `work(emit)` on a thread and stream what it emits.

    `work` receives a callable taking (event, data). The generator ends when
    work does; if the client disconnects the generator is closed, which sets the
    stop flag work should be polling.
    """
    frames = queue.Queue()
    stop = threading.Event()

    def run():
        try:
            work(lambda event, data: frames.put((event, data)), stop)
        except Exception as error:  # noqa: BLE001 - relayed, not swallowed
            frames.put(("error", {"error": str(error)}))
        finally:
            frames.put((_RELAY_SENTINEL, None))

    threading.Thread(target=run, daemon=True).start()

    def emit():
        try:
            while True:
                event, data = frames.get()
                if event is _RELAY_SENTINEL:
                    return
                yield _sse(event, data)
        finally:
            stop.set()

    return StreamingResponse(
        emit(),
        media_type="text/event-stream; charset=utf-8",
        headers={"Cache-Control": "no-cache, no-transform", "Connection": "keep-alive",
                 "X-Accel-Buffering": "no", "X-Lab-Impl": "python"},
    )


@app.post("/api/prompts/run")
async def prompts_run(request: Request):
    """Run prompt cases across both surfaces.

    `dryRun` builds every request body and returns it WITHOUT sending, so the
    exact bytes and the cost ceiling can be reviewed before a single token is
    spent. Every case here reaches a provider, so being able to see what would
    be sent is not a nicety.
    """
    client, raw, target, err = await _target_and_client(request)
    if err is not None:
        return err
    if client.transport.secret is None:
        return LabJSON({"error": "Prompt testing needs a credential — every case reaches a "
                                 'provider. Pass "keyAlias".'}, status_code=400)

    wanted = [c for c in (raw.get("caseIds") or []) if isinstance(c, str)]
    cases = [c for c in PROMPT_CASES if c["id"] in wanted] if wanted else list(PROMPT_CASES)
    if not cases:
        return LabJSON({"error": "No matching prompt cases."}, status_code=400)

    raw_surfaces = raw.get("surfaces") if isinstance(raw.get("surfaces"), list) \
        else list(PROMPT_SURFACES)
    surfaces = [s for s in PROMPT_SURFACES if s in raw_surfaces]
    if not surfaces:
        return LabJSON({"error": "No valid surfaces selected."}, status_code=400)

    model = raw["model"] if isinstance(raw.get("model"), str) and raw["model"] \
        else DEFAULT_RUN_MODEL
    mcp_server_url = _config.mock_mcp_origin + "/mock-mcp"
    estimate = estimate_run(cases, surfaces)

    if raw.get("dryRun") is True:
        return LabJSON({
            "dryRun": True,
            "model": model,
            "estimate": estimate,
            "requests": [
                {
                    "caseId": c["id"],
                    "surface": sfc,
                    "path": _plan_for(target, surface_by_id(sfc)).path,
                    "body": build_prompt_body(sfc, c, model, mcp_server_url),
                }
                for c in cases for sfc in surfaces
            ],
        })

    def work(emit, stop):
        emit("start", {"total": len(cases) * len(surfaces), "model": model,
                       "estimate": estimate})
        for c in cases:
            if stop.is_set():
                break
            outcomes = []
            for sfc in surfaces:
                if stop.is_set():
                    break
                surface = surface_by_id(sfc)
                if surface is None:
                    continue
                exchange = client.call(surface, build_prompt_body(sfc, c, model, mcp_server_url))
                _store.add(exchange)
                outcomes.append(evaluate_prompt_outcome(sfc, c, exchange))
            if outcomes:
                emit("result", summarise_prompt_result(c, outcomes))
        if not stop.is_set():
            emit("done", {"ok": True})

    return _relay(work)


#: The last completed suite report, for /api/scenarios/export. In memory only.
_last_report = {"value": None}


@app.post("/api/scenarios/run")
async def scenarios_run(request: Request):
    """Run a suite against one or more targets, streaming each result as it lands.

    Two targets in one run is how the same suite becomes a comparison - the same
    questions asked of local and prod, with the target named on every row.

    `models` (at most MAX_RUN_MODELS; falls back to `model`) does the same across
    models: the run loops models x targets x scenarios and every row names its
    model. `markerKind` picks the made-up value probe scenarios hide (default
    email). A scenario whose body asks for `stream: true` is read as a stream,
    so a guardrail that blocks mid-answer is seen as an output block.

    Comparing gateways (docs/GATEWAYS.md, POC compare): gateways name models
    differently, so a target may carry its own `model`. When every target has
    one, the run loops target x scenario with each target's model and `models`
    is ignored. Every row names its target's `gatewayKind`; a scenario on a
    surface that gateway lacks is a `notAvailable` row and nothing is sent.
    """
    raw = await request.json() if await request.body() else {}
    if not isinstance(raw, dict):
        raw = {}

    suite_id = raw.get("suiteId") if isinstance(raw.get("suiteId"), str) else ""
    suite = next((s for s in SUITES if s["id"] == suite_id), None)
    if suite is None:
        return LabJSON({"error": "Unknown suite"}, status_code=400)

    raw_targets = raw.get("targets") if isinstance(raw.get("targets"), list) else []
    if not raw_targets:
        return LabJSON({"error": "Pick at least one target."}, status_code=400)

    scenario_ids = SUITE_ORDER.get(suite["id"], [])
    include_spending = raw.get("includeSpending") is not False
    chosen = [
        dict(SCENARIO_BODIES[sid], title=meta["title"])
        for sid in scenario_ids
        for meta in [next(m for m in suite["scenarios"] if m["id"] == sid)]
        if include_spending or not SCENARIO_BODIES[sid]["spends"]
    ]
    # A suite run with no credential is never what anyone meant. Every scenario
    # that is not deliberately `unauthenticated` would come back 401 and be
    # reported inconclusive, which looks exactly like the gateway being
    # unreachable. Refuse loudly instead.
    needs_credential = any(sc.get("unauthenticated") is not True
                           for sc in (SCENARIO_BODIES[sid] for sid in scenario_ids))

    resolved = []
    for entry in raw_targets:
        body = entry if isinstance(entry, dict) else {}
        target, error = _resolve_target(body)
        if error is not None:
            return _error_response(error)
        label = body["label"] if isinstance(body.get("label"), str) and body["label"] \
            else target["profile"]["label"]
        target_model = body.get("model")
        if target_model is not None and not isinstance(target_model, str):
            return LabJSON({"error": 'Target "%s": "model" must be a model name.' % label},
                           status_code=400)
        if target["secret"] is None and needs_credential:
            return LabJSON({"error":
                'Target "%s" has no credential, but suite "%s" needs one. Every authenticated '
                "scenario would return 401 and be reported inconclusive, which is "
                'indistinguishable from the gateway being down. Pass "keyAlias".'
                % (label, suite["id"])}, status_code=400)
        resolved.append({"label": label, "target": target,
                         "model": target_model.strip() if target_model else None})

    # Each target's own model, when every target names one.
    with_model = [e for e in resolved if e["model"]]
    per_target = len(with_model) == len(resolved)
    if with_model and not per_target:
        return LabJSON({"error": 'Give every target its own "model", or none of them. '
                                 "Gateways name models differently, so a target without one "
                                 "would run a model it may not have."}, status_code=400)

    model = raw["model"] if isinstance(raw.get("model"), str) and raw["model"] \
        else DEFAULT_RUN_MODEL
    embed_model = raw["embedModel"] if isinstance(raw.get("embedModel"), str) \
        and raw["embedModel"] else DEFAULT_EMBED_MODEL
    pace_ms = min(max(int(raw["paceMs"]), 0), MAX_PACE_MS) \
        if isinstance(raw.get("paceMs"), (int, float)) and not isinstance(raw.get("paceMs"), bool) \
        else 0

    raw_models = None if per_target else raw.get("models")
    if raw_models is not None and not (
            isinstance(raw_models, list)
            and all(isinstance(m, str) and m.strip() for m in raw_models)):
        return LabJSON({"error": '"models" must be a list of model names.'}, status_code=400)
    # Duplicates dropped, order kept: the first model is the report's `model`.
    models = list(dict.fromkeys(m.strip() for m in raw_models or [])) or [model]
    if per_target:
        models = list(dict.fromkeys(e["model"] for e in resolved))
    if len(models) > MAX_RUN_MODELS and not per_target:
        return LabJSON({"error": "At most %d models per run; this one asked for %d."
                                 % (MAX_RUN_MODELS, len(models))}, status_code=400)
    model = models[0]

    marker_kind = raw.get("markerKind")
    if marker_kind is None:
        marker_kind = DEFAULT_MARKER_KIND
    if marker_kind not in MARKERS:
        return LabJSON({"error": 'Unknown markerKind "%s". Use one of: %s.'
                                 % (marker_kind, ", ".join(MARKERS))}, status_code=400)
    marker = MARKERS[marker_kind]

    started_at = _now_iso_utc()
    t0 = time.time()

    def run_one(entry, scenario, run_model, stop):
        surface = surface_by_id(scenario["surface"])
        if surface is None:
            return None
        t = entry["target"]
        if not has_surface(t["kind"], surface["id"]):
            # Said on the row rather than skipped, so the comparison grid shows
            # the gap; nothing is sent.
            return _not_available_row(scenario, suite["id"], entry["label"], run_model,
                                      t["kind"], surface)
        # `unauthenticated` overrides the target's key for this one call - the
        # front-door check has to be able to arrive without a credential.
        unauth = scenario.get("unauthenticated") is True
        transport = _transport_for(t) if not unauth else _transport_for(
            t, key_alias=None, secret=None, scheme="none", credential=None)
        body = resolve_body(scenario["body"], run_model, embed_model,
                            marker["marker"], marker["recipe"], marker["variants"])
        if isinstance(body, dict) and body.get("stream") is True and is_streamable(surface):
            # Read the frames, or a stream the guardrail broke mid-answer is
            # stored as `ok` - the status was spent when the stream opened.
            exchange = reclassify_stream_exchange(transport.stream(
                surface["id"], surface["method"], surface["path"], body=body,
                should_stop=stop.is_set))
        else:
            exchange = transport.call(surface, body)
        _store.add(exchange)
        result = evaluate_scenario(scenario, suite["id"], exchange, entry["label"],
                                   model=run_model, marker_kind=marker_kind)
        result["gatewayKind"] = t["kind"]["id"]
        return result

    # (target, model) in run order: models x targets as before, or each target
    # with its own model.
    if per_target:
        plan = [(entry, entry["model"]) for entry in resolved]
    else:
        plan = [(entry, run_model) for run_model in models for entry in resolved]

    def work(emit, stop):
        results = []
        emit("start", {
            "suiteId": suite["id"],
            "total": len(chosen) * len(plan),
            "skippedSpending": len(scenario_ids) - len(chosen),
            "models": models,
            "markerKind": marker_kind,
            "perTargetModels": per_target,
            "targets": [_report_target(e, per_target) for e in resolved],
        })
        for entry, run_model in plan:
            for scenario in chosen:
                if stop.is_set():
                    break
                result = run_one(entry, scenario, run_model, stop)
                if result is None:
                    continue
                results.append(result)
                emit("result", result)
                if pace_ms > 0 and not result.get("notAvailable"):
                    time.sleep(pace_ms / 1000.0)

        tally = {o: 0 for o in OUTCOMES}
        for r in results:
            tally[r["outcome"]] += 1
        report = {
            "suiteId": suite["id"],
            "suiteTitle": suite["title"],
            "startedAt": started_at,
            "durationMs": int((time.time() - t0) * 1000),
            "model": model,
            "models": models,
            "markerKind": marker_kind,
            "embedModel": embed_model,
            "perTargetModels": per_target,
            "targets": [_report_target(e, per_target) for e in resolved],
            "results": results,
            "tally": tally,
        }
        _last_report["value"] = report
        emit("done", report)

    return _relay(work)


def _report_target(entry, per_target):
    """A target as the report names it: label, base URL, key, and its kind
    (and its own model, in a gateway comparison)."""
    out = {"label": entry["label"], "baseUrl": entry["target"]["profile"]["baseUrl"],
           "keyAlias": entry["target"]["keyAlias"],
           "gatewayKind": entry["target"]["kind"]["id"]}
    if per_target:
        out["model"] = entry["model"]
    return out


def _not_available_row(scenario, suite_id, label, model, kind, surface):
    """A scenario row for a surface this gateway does not have: nothing was
    sent, so nothing was tested."""
    row = {
        "scenarioId": scenario["id"],
        "title": scenario["title"],
        "suiteId": suite_id,
        "outcome": "inconclusive",
        "failures": [surface_sentence(kind, surface["id"]) + " Nothing was sent."],
        "exchangeId": None,
        "status": None,
        "verdict": "unknown",
        "envelope": "none",
        "totalMs": 0,
        "targetLabel": label,
        "reference": scenario.get("reference") or "measured",
        "notAvailable": True,
        "gatewayKind": kind["id"],
    }
    if model is not None:
        row["model"] = model
    probe = (scenario.get("expect") or {}).get("probe")
    if probe is not None:
        row["probe"] = probe
    return row


# ── session targets ────────────────────────────────────────────────────────
#
# Typed into the console, held in memory, never written to disk. The key route's
# request body carries a live credential; nothing here logs bodies, which is a
# property worth not breaking.


@app.post("/api/targets/profiles")
async def add_profile(request: Request):
    raw = await request.json() if await request.body() else {}
    if not isinstance(raw, dict):
        raw = {}
    result = _registry.add_profile(label=raw.get("label"), base_url=raw.get("baseUrl"),
                                   kind=raw.get("kind"), headers=raw.get("headers"))
    if not result["ok"]:
        return LabJSON({"error": result["error"]}, status_code=400)
    # FLAT, not wrapped. The gate caught this wrapped in {"profile": ...} on the
    # first run - the UI reads the fields off the response directly.
    return LabJSON(result["value"], status_code=201)


@app.delete("/api/targets/profiles/{profile_id}")
def remove_profile(profile_id: str):
    result = _registry.remove_profile(profile_id)
    if not result["ok"]:
        return LabJSON({"error": result["error"]}, status_code=400)
    return Response(status_code=204)


@app.post("/api/targets/keys")
async def add_key(request: Request):
    raw = await request.json() if await request.body() else {}
    if not isinstance(raw, dict):
        raw = {}
    result = _registry.add_key(alias=raw.get("alias"), secret=raw.get("secret"),
                               kind=raw.get("kind"))
    if not result["ok"]:
        return LabJSON({"error": result["error"]}, status_code=400)
    # Flat, with `warning` spread alongside rather than nested - same as the
    # profile route, and same reason.
    payload = dict(result["value"])
    if result.get("warning") is not None:
        payload["warning"] = result["warning"]
    return LabJSON(payload, status_code=201)


@app.post("/api/targets/wif")
async def add_wif_identity(request: Request):
    """Make a workload identity token here, from the cloud login on this
    machine, and keep the identity as a session key that gets a new token
    whenever the last one is about to expire.

    The token comes back once, for copying into TokenShield's "Test a token";
    it is not recorded anywhere. A sign-in problem answers 400
    wif_token_unavailable with the command to run, and nothing is added.
    """
    raw = await request.json() if await request.body() else {}
    if not isinstance(raw, dict):
        raw = {}
    result = _registry.add_wif_identity(
        alias=raw.get("alias"), provider=raw.get("provider"), audience=raw.get("audience"),
        subject=raw.get("subject"), region=raw.get("region"), build=_wif_tokens.token_for)
    if not result["ok"]:
        return LabJSON({"error": result["error"]}, status_code=400)
    payload = dict(result["value"])
    payload["token"] = result["token"]
    payload["tokenMasked"] = mask_secret(result["token"])
    return LabJSON(payload, status_code=201)


@app.delete("/api/targets/keys/{alias}")
def remove_key(alias: str):
    result = _registry.remove_key(alias)
    if not result["ok"]:
        return LabJSON({"error": result["error"]}, status_code=400)
    return Response(status_code=204)


# ── minting ────────────────────────────────────────────────────────────────


@app.post("/api/keys/mint")
async def mint_key(request: Request):
    """Mint a disposable api key with a management key.

    The only response in the tool that contains a live credential, so the
    exchange is redacted BEFORE it reaches the store - including on the failure
    path, where a partial body might still carry something.
    """
    raw = await request.json() if await request.body() else {}
    if not isinstance(raw, dict):
        raw = {}

    management_alias = raw.get("managementAlias") if isinstance(raw.get("managementAlias"), str) \
        else ""
    management_ref = _registry.key_ref(management_alias)
    if management_ref is None or management_ref["kind"] != "management":
        return LabJSON({"error": "Pick a management key (cg-mk-). Add one as "
                                 "TSLAB_MGMT_<ALIAS> or in the console."}, status_code=400)
    management_secret = _registry.secret_for(management_alias)
    if management_secret is None:
        return LabJSON({"error": 'Unknown management key "%s"' % management_alias},
                       status_code=400)

    target, error = _resolve_target(raw)
    if error is not None:
        return _error_response(error)
    gate = _feature_gate(target, "mint")
    if gate is not None:
        return gate

    spec = raw.get("request")
    if not isinstance(spec, dict):
        return LabJSON({"error": "A key specification is required."}, status_code=400)
    name = spec.get("name")
    if not isinstance(name, str) or not name.strip():
        return LabJSON({"error": "The key needs a name."}, status_code=400)

    exchange = _client_for(target).create_api_key(spec, management_secret)
    created = read_created_key((exchange.get("response") or {}).get("body"))

    # Redact BEFORE storing, always.
    safe = redact_minted_key(exchange, created["api_key"]) if created is not None else exchange
    _store.add(safe)

    if created is None:
        # 200 carrying the verdict rather than an error status: "it refused, and
        # here is why" is a complete answer to "mint me a key".
        return LabJSON({
            "ok": False,
            "verdict": safe["verdict"],
            "status": (safe.get("response") or {}).get("status"),
            "exchangeId": safe["id"],
        })

    alias = alias_for(name, {k["alias"] for k in _registry.key_refs()})
    added = _registry.add_key(alias=alias, secret=created["api_key"], kind="api")
    if not added["ok"]:
        return LabJSON({"error": added["error"]}, status_code=500)

    return LabJSON({
        "ok": True,
        "key": summarise_minted_key(alias, created, name),
        "exchangeId": safe["id"],
    }, status_code=201)


# ── export ─────────────────────────────────────────────────────────────────


@app.post("/api/scenarios/export")
async def export_report(request: Request):
    """Write the last suite report to `out/`.

    The only disk write this tool performs that is not `.env.local`, and it
    happens because someone pressed a button. JSON for machines, Markdown for a
    ticket.

    The directory is the CLIENT-SDK repo's `out/`, not this one's: reports land
    in one place regardless of which backend produced them, and the migration
    gate compares absolute paths.
    """
    report = _last_report["value"]
    if report is None:
        return LabJSON({"error": "Nothing to export yet."}, status_code=400)
    raw = await request.json() if await request.body() else None
    if isinstance(raw, dict) and raw.get("format") == "poc":
        return _export_poc(report)

    out_dir = pathlib.Path(_config.env_file).parent / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = report["startedAt"].replace(":", "-").replace(".", "-")
    base = "%s-%s" % (report["suiteId"], stamp)
    json_path = out_dir / (base + ".json")
    md_path = out_dir / (base + ".md")

    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    md_path.write_text(report_to_markdown(report), encoding="utf-8")

    return LabJSON({"jsonPath": str(json_path), "mdPath": str(md_path)})


def _export_poc(report):
    """`{"format": "poc"}`: the last run as a POC report (docs/GATEWAYS.md,
    "POC compare"): JSON, Markdown and CSV in `out/`, beside the plain export,
    and the per-gateway summary in the answer."""
    summary = gateway_summary(report)
    out_dir = pathlib.Path(_config.env_file).parent / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = report["startedAt"].replace(":", "-").replace(".", "-")
    # The suite id is one of SUITES, so it is safe in a file name.
    base = out_dir / ("%s-poc-%s" % (report["suiteId"], stamp))
    paths = {"jsonPath": base.with_suffix(".json"), "mdPath": base.with_suffix(".md"),
             "csvPath": base.with_suffix(".csv")}
    paths["jsonPath"].write_text(json.dumps(dict(report, summary=summary), indent=2,
                                            ensure_ascii=False), encoding="utf-8")
    paths["mdPath"].write_text(poc_to_markdown(report, summary), encoding="utf-8")
    paths["csvPath"].write_text(poc_to_csv(report), encoding="utf-8")
    payload = {name: str(path) for name, path in paths.items()}
    payload["summary"] = summary
    return LabJSON(payload)


# ── model probing ──────────────────────────────────────────────────────────


@app.post("/api/governance/probe-models")
async def probe_models(request: Request):
    """Which models is this key refused, and how?

    Probes with `POST /v1/tokens/count`, not a completion: it takes a model and
    generates nothing, so the probe is FREE whichever way it lands. The
    distinction being hunted is 404 (the gateway has never heard of the model)
    versus 403 model_not_allowed_for_key (it routes the model but this key may
    not use it) - only the second exercises the gate. A 200 on a model absent
    from the key's catalogue would itself be a finding: a gate not applied on
    that surface.
    """
    client, raw, target, err = await _target_and_client(request)
    if err is not None:
        return err
    gate = _feature_gate(target, "modelProbe")
    if gate is not None:
        return gate

    candidates = ([m for m in raw["models"] if isinstance(m, str)][:12]
                  if isinstance(raw.get("models"), list) else list(CROSS_PROVIDER_PROBES))

    surface = surface_by_id("tokens.count")
    if surface is None:
        return LabJSON({"error": "tokens.count surface missing"}, status_code=500)

    results = []
    for model in candidates:
        exchange = client.call(surface, {"model": model,
                                         "messages": [{"role": "user", "content": "x"}]})
        _store.add(exchange)
        entry = {
            "model": model,
            "status": (exchange.get("response") or {}).get("status"),
            "verdict": exchange["verdict"]["kind"],
            "detail": exchange["verdict"]["detail"],
            "exchangeId": exchange["id"],
        }
        if exchange["verdict"].get("code") is not None:
            entry["code"] = exchange["verdict"]["code"]
        # `code` before `detail` in the TypeScript's spread order.
        ordered = {"model": entry["model"], "status": entry["status"],
                   "verdict": entry["verdict"]}
        if "code" in entry:
            ordered["code"] = entry["code"]
        ordered["detail"] = entry["detail"]
        ordered["exchangeId"] = entry["exchangeId"]
        results.append(ordered)

    return LabJSON({"results": results})



# ── the lab's own MCP server ────────────────────────────────────────────────
#
# Ported from packages/server/src/mockMcp.ts in Phase 8.1. These four routes
# were the LAST thing the Node backend served alone - the plan's inventory said
# 27 endpoints and Node actually registered 31, so retiring it before this port
# would have pointed every `declared`-mode case at nothing.


@app.post("/mock-mcp")
async def mock_mcp(request: Request):
    """The MCP endpoint itself.

    Bound to the same loopback interface as the rest of the lab, so it is
    reachable by a local gateway (`MCP_TEST_ALLOW_LOOPBACK=true`) and by
    nothing else.
    """
    raw = await request.body()
    try:
        body = json.loads(raw) if raw else None
    except ValueError:
        # A body that is not JSON at all still has to be RECORDED - "the
        # gateway sent us garbage" is an observation, not a reason to drop the
        # evidence. handle_rpc answers it with a proper parse error.
        body = None

    if _mock_mcp.current_mode["hang"]:
        # Record first, then never answer. The caller's own timeout is the
        # thing under test, so the request must be visible in the log even
        # though this coroutine never returns.
        _mock_mcp.record("POST", "/mock-mcp", dict(request.headers), body,
                         body.get("method") if isinstance(body, dict) else None)
        await asyncio.Event().wait()

    status, payload, extra = handle_rpc(_mock_mcp, dict(request.headers), body)
    if payload is None:
        return Response(status_code=status, headers=extra)
    return LabJSON(payload, status_code=status, headers=extra)


@app.get("/api/mock-mcp/requests")
def mock_mcp_requests():
    """What arrived, with header VALUES gone.

    The origin is computed rather than hardcoded. The TypeScript hardcoded
    `http://127.0.0.1:8787/mock-mcp`, which was true only while Node served it.
    """
    return LabJSON(describe_requests(
        _mock_mcp, "http://127.0.0.1:%d/mock-mcp" % _config.port))


@app.post("/api/mock-mcp/mode")
async def mock_mcp_mode(request: Request):
    raw = await request.json() if await request.body() else {}
    if not isinstance(raw, dict):
        raw = {}
    return LabJSON({"mode": _mock_mcp.set_mode(raw)})


@app.post("/api/mock-mcp/reset")
def mock_mcp_reset():
    _mock_mcp.reset()
    return LabJSON({"ok": True, "total": 0})



# ── the stock vendor SDKs, pointed at the gateway ──────────────────────────
#
# The last endpoint to arrive, and the only one that is not pure Python. D-6:
# `openai` and `@anthropic-ai/sdk` are npm packages, and the question this
# surface answers is what a CUSTOMER'S SDK does - what their `catch` block
# receives, which headers their SDK adds, how it retries. A Python
# reimplementation would answer what our reimplementation does. Customers use
# both SDKs, so this is coverage rather than duplication.
#
# `raw` runs here, on the engine's own client. The two Node SDK modes run in the
# Node probe (engine/probe.py -> packages/server/src/probe.ts); the official
# Python SDKs in engine/pysdk.py; curl and Go in engine/cliclients.py; the
# Python frameworks and requests in engine/frameworks.py. Each runner does HTTP
# and nothing else; the verdict, the gateway signal and the deep redaction
# happen on this side, exactly once. D-7.


#: The credential style each official Python SDK uses out of the box: openai
#: sends `Authorization: Bearer`, Anthropic's clients send `x-api-key` (as the
#: Anthropic JS SDK does). The keys are also the set of Python modes.
PYTHON_SDK_SCHEME = {"openai-python": "bearer", "anthropic-python": "x-api-key"}

#: The npm packages the Node probe drives, by mode.
NODE_SDK_PACKAGES = {"openai-sdk": "openai", "anthropic-sdk": "@anthropic-ai/sdk"}


def _node_sdk_version(package):
    """The version installed in the client-sdk checkout the probe runs from."""
    root = os.path.normpath(os.path.join(os.path.dirname(DEFAULT_PROBE), "..", "..", ".."))
    path = os.path.join(root, "node_modules", *package.split("/"), "package.json")
    try:
        with open(path, encoding="utf-8") as handle:
            version = json.load(handle).get("version")
    except (OSError, ValueError):
        return None
    return version if isinstance(version, str) else None


def installed_sdk_versions():
    """Every client SDK compare can drive, by mode, with its installed version.

    None (or no entry) means not installed - for Node, not found beside this
    repo - and the UI will not let it be picked. Read on each call: a
    `pip install` or `npm install` shows up without a restart.
    """
    out = {mode: _node_sdk_version(pkg) for mode, pkg in NODE_SDK_PACKAGES.items()}
    out.update(sdk_versions())
    out.update(framework_versions())
    out.update(cli_versions())
    return out


@app.post("/api/compare")
async def compare(request: Request):
    raw = await request.json() if await request.body() else {}
    if not isinstance(raw, dict):
        raw = {}

    surface_id = raw.get("surfaceId") if isinstance(raw.get("surfaceId"), str) else ""
    surface = surface_by_id(surface_id)
    if surface is None:
        return LabJSON({"error": 'Unknown surface "%s"' % surface_id}, status_code=400)

    target, error = _resolve_target(raw)
    if error is not None:
        return _error_response(error)
    gate = _surface_gate(target, surface)
    if gate is not None:
        return gate

    allowed = sdk_modes_for(surface["id"])
    requested = raw.get("modes") if isinstance(raw.get("modes"), list) else []
    modes = [m for m in allowed if m in requested]
    if not modes:
        return LabJSON({
            "error": "Pick at least one of: %s for %s" % (", ".join(allowed), surface["label"]),
        }, status_code=400)

    max_retries = _max_retries(raw)

    outcomes = []
    for mode in modes:
        if mode == "raw":
            exchange = _client_for(target).call(surface, raw.get("body"))
            _store.add(exchange)
            outcome = {"mode": "raw", "ok": exchange["verdict"]["kind"] == "ok"}
            if (exchange.get("response") or {}).get("body") is not None:
                outcome["result"] = exchange["response"]["body"]
            outcome["attempts"] = [exchange]
            outcome["sdkHeaders"] = []
            outcomes.append(outcome)
            continue

        try:
            reported = _run_client(mode, surface, target, raw.get("body"), max_retries)
        except ValueError as refused:
            # The runners' caller errors: a body that is not a JSON object, mostly.
            return LabJSON({"error": str(refused)}, status_code=400)
        except ProbeUnavailable as unavailable:
            # Also catches SdkUnavailable (a subclass): a client that is not
            # installed names what to install.
            # 503, not 500 and not a fabricated outcome. "The probe would not
            # run" is a broken lab, and reporting it as an SDK failure would
            # put our own misconfiguration into the findings ledger as a
            # gateway defect - which has happened once already, when an AWS
            # load balancer's 403 was recorded as a gateway refusal for four
            # days.
            return LabJSON({"error": "SDK probe unavailable: %s" % unavailable},
                           status_code=503)

        outcomes.append(_outcome_for(reported, target))

    return LabJSON({"surfaceId": surface["id"], "outcomes": outcomes})


# ── OTEL usage check ───────────────────────────────────────────────────────


@app.post("/api/usage/lookup")
async def usage_lookup(request: Request):
    """Did the gateway write this exchange's OTEL usage record? (contract C4)

    Read-only: SELECTs with readonly=1 against the ClickHouse named by
    TSLAB_CLICKHOUSE_<PROFILE_ID>. Polls for up to 12 seconds, so it runs off the
    event loop and the rest of the lab keeps answering meanwhile.
    """
    raw = await request.json() if await request.body() else {}
    if not isinstance(raw, dict):
        raw = {}
    exchange_id = raw.get("exchangeId") if isinstance(raw.get("exchangeId"), str) else ""
    if not exchange_id:
        return LabJSON({"error": "exchangeId is required."}, status_code=400)
    found = _store.get(exchange_id)
    if found is None:
        return LabJSON({"error": "No such exchange in this session’s history"}, status_code=404)
    # Only TokenShield writes usage records the lab can read. Another kind's
    # exchange names its kind on the verdict; a TokenShield one names none.
    kind = kind_of({"kind": (found.get("verdict") or {}).get("gatewayKind")})
    if not supports(kind, "usageLookup"):
        return LabJSON(feature_refusal(kind, "usageLookup"), status_code=400)
    profile_id = found.get("profileId")
    result = await asyncio.to_thread(
        lookup_usage, found, _config.clickhouse_for(profile_id), profile_id)
    return LabJSON(result)

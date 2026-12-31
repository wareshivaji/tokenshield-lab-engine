"""Other gateways: the kind catalog, profile kinds, sending and verdicts.

Everything here is pure logic or a faked `requests.request`: no gateway is
called. The bodies are the shapes docs/GATEWAYS.md (client-sdk repo, Part 1)
copies from each gateway's own docs; where Part 1 calls a shape unconfirmed,
the test pins the documented guess, not a measurement.
"""
import json

import pytest

from engine import gateways
from engine.classify import classify, classify_stream, reclassify_stream_exchange
from engine.config import LabConfig
from engine.gateways import (KIND_IDS, KINDS, VERDICT_RULES, feature_refusal, gateway_facts,
                             header_error, kind_by_id, kind_of, parse_header_line, plan_request,
                             supports, surface_refusal)
from engine.registry import TargetRegistry
from engine.surfaces import SURFACES
from engine.transport import Transport

from . import _fakes

KEY = _fakes.KEY
CONTRACT_FIELDS = ["id", "label", "description", "docsUrl", "defaultBaseUrl", "baseUrlHint", "keyHeader",
                   "messagesKeyHeader", "paths", "surfaces", "capabilities", "sessionHeader",
                   "modelHint", "extraHeaders", "responseHeaders", "guardrailNote"]
OTHER_KINDS = ["litellm", "openrouter", "truefoundry", "bifrost", "portkey", "openai-compatible"]


# ── 1. the catalog ─────────────────────────────────────────────────────────


def test_the_catalog_has_the_seven_kinds_in_order_with_exactly_the_contract_fields():
    assert [k["id"] for k in KINDS] == ["tokenshield"] + OTHER_KINDS
    for kind in KINDS:
        assert list(kind) == CONTRACT_FIELDS, kind["id"]
        assert kind["keyHeader"] in ("bearer", "x-portkey-api-key", "x-bf-vk", "none")
        assert isinstance(kind["label"], str) and kind["label"]
        assert kind["docsUrl"].startswith("https://")
        assert kind["defaultBaseUrl"] is None or kind["defaultBaseUrl"].startswith("http")
        assert set(kind["capabilities"]) == {"wif", "usageLookup", "gatewayMetrics", "mcp"}
        assert all(set(h) == {"name", "hint"} for h in kind["extraHeaders"])
        # Every surface a kind offers has a path, and every path a slash.
        assert all(s in kind["paths"] for s in kind["surfaces"])
        assert all(p.startswith("/") for p in kind["paths"].values())
        assert "models" in kind["paths"]


def test_only_tokenshield_has_wif_usage_metrics_and_mcp():
    assert all(kind_by_id("tokenshield")["capabilities"].values())
    for kind_id in OTHER_KINDS:
        assert not any(kind_by_id(kind_id)["capabilities"].values()), kind_id


def test_tokenshield_describes_exactly_the_surfaces_the_lab_already_sends():
    ts = kind_by_id("tokenshield")
    assert ts["surfaces"] == [s["id"] for s in SURFACES]
    assert all(ts["paths"][s["id"]] == s["path"] for s in SURFACES)
    assert ts["sessionHeader"] == "X-Session-Id"


@pytest.mark.parametrize("kind_id, chat, responses, messages, models", [
    ("litellm", "/v1/chat/completions", "/v1/responses", "/v1/messages", "/v1/models"),
    ("openrouter", "/v1/chat/completions", "/v1/responses", "/v1/messages", "/v1/models"),
    ("truefoundry", "/chat/completions", "/responses", "/v1/messages", "/models"),
    ("bifrost", "/v1/chat/completions", "/v1/responses", "/anthropic/v1/messages", "/v1/models"),
    ("portkey", "/v1/chat/completions", "/v1/responses", "/v1/messages", "/v1/models"),
    ("openai-compatible", "/v1/chat/completions", "/v1/responses", None, "/v1/models"),
])
def test_each_kinds_paths_are_the_ones_its_docs_give(kind_id, chat, responses, messages, models):
    paths = kind_by_id(kind_id)["paths"]
    assert paths["chat.completions"] == chat and paths["responses"] == responses
    assert paths.get("messages") == messages and paths["models"] == models
    assert ("messages" in kind_by_id(kind_id)["surfaces"]) == (messages is not None)


@pytest.mark.parametrize("kind_id, key_header, messages_key_header, session", [
    ("tokenshield", "bearer", "x-api-key", "X-Session-Id"),
    ("litellm", "bearer", "x-api-key", "x-litellm-session-id"),
    ("openrouter", "bearer", "bearer", None),
    ("truefoundry", "bearer", "bearer", "X-TFY-METADATA"),
    ("bifrost", "x-bf-vk", "x-bf-vk", "x-bf-lh-session-id"),
    ("portkey", "x-portkey-api-key", "x-portkey-api-key", "x-portkey-trace-id"),
    ("openai-compatible", "bearer", "x-api-key", None),
])
def test_each_kinds_key_and_session_headers(kind_id, key_header, messages_key_header, session):
    kind = kind_by_id(kind_id)
    assert (kind["keyHeader"], kind["messagesKeyHeader"], kind["sessionHeader"]) == (
        key_header, messages_key_header, session)


def plan(kind_id, surface="chat.completions", base="https://gw.test", **kw):
    profile = {"id": "g", "label": "G", "baseUrl": base}
    if kind_id is not None:
        profile["kind"] = kind_id
    path = {"chat.completions": "/v1/chat/completions", "responses": "/v1/responses",
            "messages": "/v1/messages", "models": "/v1/models"}[surface]
    return plan_request(profile, surface, path, **kw)


@pytest.mark.parametrize("kind_id, base, openai, anthropic", [
    # TokenShield: exactly what every runner used to build itself.
    ("tokenshield", "https://gw.test", "https://gw.test/v1", "https://gw.test"),
    ("litellm", "http://localhost:4000/", "http://localhost:4000/v1", "http://localhost:4000"),
    ("openrouter", "https://openrouter.ai/api", "https://openrouter.ai/api/v1",
     "https://openrouter.ai/api"),
    ("truefoundry", "https://gateway.truefoundry.ai", "https://gateway.truefoundry.ai",
     "https://gateway.truefoundry.ai"),
    ("bifrost", "http://localhost:8080", "http://localhost:8080/v1",
     "http://localhost:8080/anthropic"),
    ("portkey", "https://api.portkey.ai", "https://api.portkey.ai/v1", "https://api.portkey.ai"),
    ("openai-compatible", "https://kong.test", "https://kong.test/v1", "https://kong.test"),
])
def test_each_kinds_sdk_base_comes_from_its_paths(kind_id, base, openai, anthropic):
    assert plan(kind_id, "chat.completions", base).sdk_base_url == openai
    assert plan(kind_id, "responses", base).sdk_base_url == openai
    assert plan(kind_id, "messages", base).sdk_base_url == anthropic


@pytest.mark.parametrize("kind_id, surface, path, scheme", [
    ("tokenshield", "messages", "/v1/messages", "bearer"),      # as always
    ("litellm", "chat.completions", "/v1/chat/completions", "bearer"),
    ("litellm", "messages", "/v1/messages", "x-api-key"),
    ("openrouter", "messages", "/v1/messages", "bearer"),
    ("truefoundry", "responses", "/responses", "bearer"),
    ("truefoundry", "models", "/models", "bearer"),
    ("bifrost", "messages", "/anthropic/v1/messages", "x-bf-vk"),
    ("portkey", "chat.completions", "/v1/chat/completions", "x-portkey-api-key"),
    ("openai-compatible", "responses", "/v1/responses", "bearer"),
])
def test_each_kinds_plan_has_its_path_and_key_header(kind_id, surface, path, scheme):
    planned = plan(kind_id, surface, base="https://gw.test/")
    assert (planned.path, planned.url, planned.scheme) == (path, "https://gw.test" + path, scheme)
    assert planned.kind["id"] == kind_id


def test_a_scheme_the_request_names_wins_in_the_plan():
    assert plan("portkey", scheme="bearer").scheme == "bearer"
    assert plan("tokenshield", scheme="x-api-key").scheme == "x-api-key"
    assert plan("litellm", "messages", scheme="none").scheme == "none"


def test_a_kindless_profile_plans_exactly_as_tokenshield():
    for surface in ("chat.completions", "responses", "messages", "models"):
        assert plan(None, surface) == plan("tokenshield", surface)
    assert plan(None, session_id="s1", headers={"x-a": "1"}).headers == {
        "X-Session-Id": "s1", "x-a": "1"}
    assert plan(None, secret=KEY).sdk_headers == {}


def test_the_served_catalog_is_a_copy():
    served = gateways.gateway_kinds()
    served[0]["label"] = "changed"
    served[1]["paths"]["models"] = "/x"
    assert KINDS[0]["label"] == "TokenShield" and KINDS[1]["paths"]["models"] == "/v1/models"


def test_a_profile_with_no_kind_is_tokenshield():
    assert kind_of({"id": "x"})["id"] == "tokenshield"
    assert kind_of({"id": "x", "kind": "portkey"})["id"] == "portkey"
    assert kind_of(None)["id"] == "tokenshield"


# ── headers ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("kind_id, name, ok", [
    ("litellm", "x-litellm-tags", True),
    ("litellm", "X-Custom", True),
    ("openrouter", "HTTP-Referer", True),          # documented, not x-
    ("litellm", "HTTP-Referer", False),            # not litellm's, not x-
    ("litellm", "Authorization", False),
    ("litellm", "x-api-key", False),
    ("portkey", "x-portkey-api-key", False),       # the kind's key header
    ("bifrost", "x-bf-vk", False),
    ("openai-compatible", "x-portkey-api-key", False),  # a key header anywhere
    ("litellm", "bad name", False),
])
def test_profile_header_names(kind_id, name, ok):
    assert (header_error(kind_by_id(kind_id), name, "v") is None) == ok


def test_profile_header_values_are_one_line_text():
    kind = kind_by_id("litellm")
    assert header_error(kind, "x-a", "one\ntwo") is not None
    assert header_error(kind, "x-a", 5) is not None
    assert header_error(kind, "x-a", "x" * 3000) is not None


def test_the_headers_line_format():
    assert parse_header_line("x-a: 1; X-B: two words ;") == ({"x-a": "1", "X-B": "two words"}, [])
    assert parse_header_line("no colon")[1] == ['an entry without "Name: value"']


@pytest.mark.parametrize("kind_id, headers", [
    ("tokenshield", {"X-Session-Id": "s1"}),
    ("litellm", {"x-litellm-session-id": "s1"}),
    ("openrouter", {}),
    ("truefoundry", {"X-TFY-METADATA": '{"session_id":"s1"}'}),
    ("bifrost", {"x-bf-lh-session-id": "s1"}),
    ("portkey", {"x-portkey-trace-id": "s1"}),
    ("openai-compatible", {}),
])
def test_each_kinds_session_header(kind_id, headers):
    assert plan(kind_id, session_id="s1").headers == headers
    assert plan(kind_id, session_id=None).headers == {}


def test_profile_then_session_then_caller_headers_and_truefoundry_metadata_merges():
    planned = plan("litellm", profile_headers={"X-A": "profile", "x-b": "1"},
                   headers={"x-a": "caller"}, session_id="s")
    assert planned.headers == {"x-b": "1", "x-litellm-session-id": "s", "x-a": "caller"}
    merged = plan("truefoundry", profile_headers={"X-TFY-METADATA": '{"team":"a"}'},
                  session_id="s").headers["X-TFY-METADATA"]
    assert json.loads(merged) == {"team": "a", "session_id": "s"}


@pytest.mark.parametrize("kind_id, surface, expected", [
    ("tokenshield", "chat.completions", {}),
    ("litellm", "messages", {}),                 # the SDK sends x-api-key itself
    ("portkey", "messages", {"x-portkey-api-key": KEY}),
    ("bifrost", "chat.completions", {"x-bf-vk": KEY}),
])
def test_sdk_headers_carry_a_key_header_the_sdks_do_not_send(kind_id, surface, expected):
    assert plan(kind_id, surface, secret=KEY).sdk_headers == expected
    assert plan(kind_id, surface, secret=None).sdk_headers == {}
    with_profile = plan(kind_id, surface, secret=KEY, profile_headers={"x-t": "1"}).sdk_headers
    assert with_profile == dict(expected, **{"x-t": "1"})


# ── what a kind supports, and saying so ────────────────────────────────────


@pytest.mark.parametrize("feature", ["wif", "usageLookup", "gatewayMetrics", "mcp", "mint",
                                     "modelProbe"])
def test_only_tokenshield_supports_the_tokenshield_features(feature):
    assert supports(kind_by_id("tokenshield"), feature)
    assert not any(supports(kind_by_id(k), feature) for k in OTHER_KINDS)


def test_refusals_are_plain_sentences_that_say_what_to_do():
    assert surface_refusal(kind_by_id("openai-compatible"), "messages") == {
        "error": "Any OpenAI-compatible gateway does not offer Anthropic Messages here; "
                 "send Chat Completions or Responses instead.",
        "code": "not_available_for_gateway"}
    assert surface_refusal(kind_by_id("bifrost"), "tokens.count")["error"] == (
        "Bifrost by Maxim does not offer Count Tokens here; send Chat Completions, Responses "
        "or Anthropic Messages instead.")
    wif = feature_refusal(kind_by_id("litellm"), "wif")
    assert wif["error"].startswith("Workload identity sign-in works only with TokenShield; "
                                   "LiteLLM Proxy needs an API key.")
    assert wif["code"] == "not_available_for_gateway" and set(wif) == {"error", "code"}


# ── 2. profile kind: .env.local and the registry ───────────────────────────


def config(tmp_path, text):
    env = tmp_path / ".env.local"
    env.write_text(text, encoding="utf-8")
    return LabConfig(env_file=str(env))


def test_the_third_part_is_the_kind_and_an_old_line_is_unchanged(tmp_path):
    cfg = config(tmp_path, "TSLAB_PROFILE_PROD_US=Prod US|https://gw.example.com\n"
                           "TSLAB_PROFILE_LITE=LiteLLM|http://localhost:4000|litellm\n"
                           "TSLAB_KEY_A=%s\n" % KEY)
    # An old line gets no `kind` key at all: its profile is exactly as before.
    assert cfg.profiles == [
        {"id": "prod-us", "label": "Prod US", "baseUrl": "https://gw.example.com"},
        {"id": "lite", "label": "LiteLLM", "baseUrl": "http://localhost:4000", "kind": "litellm"},
    ]
    view = {p["id"]: p for p in TargetRegistry(cfg).profiles()}
    assert view["prod-us"]["kind"] == "tokenshield" and view["lite"]["kind"] == "litellm"
    assert view["prod-us"]["headerNames"] == []


def test_an_unknown_kind_is_a_warning_and_the_line_is_ignored(tmp_path):
    cfg = config(tmp_path, "TSLAB_PROFILE_X=X|http://x|kong\nTSLAB_KEY_A=%s\n" % KEY)
    assert any('unknown gateway kind "kong"' in w for w in cfg.warnings)
    assert [p["id"] for p in cfg.profiles] == ["local", "prod-us", "prod-mumbai"]


def test_headers_lines_give_names_in_config_and_values_only_on_request(tmp_path):
    cfg = config(tmp_path,
                 "TSLAB_PROFILE_LITE=LiteLLM|http://localhost:4000|litellm\n"
                 "TSLAB_HEADERS_LITE=x-litellm-tags: poc-secret-tag; X-Team: blue\n"
                 "TSLAB_KEY_A=%s\n" % KEY)
    registry = TargetRegistry(cfg)
    assert registry.headers_for("lite") == {"x-litellm-tags": "poc-secret-tag", "X-Team": "blue"}
    profiles = registry.profiles()
    assert profiles[0]["headerNames"] == ["x-litellm-tags", "X-Team"]
    assert "poc-secret-tag" not in json.dumps(profiles)
    assert "poc-secret-tag" not in json.dumps(cfg.public_view())


def test_a_bad_headers_line_is_ignored_without_echoing_its_value(tmp_path):
    cfg = config(tmp_path,
                 "TSLAB_PROFILE_PK=Portkey|https://api.portkey.ai|portkey\n"
                 "TSLAB_HEADERS_PK=x-portkey-api-key: pk-live-value\n"
                 "TSLAB_HEADERS_NOPE=x-a: 1\n"
                 "TSLAB_KEY_A=%s\n" % KEY)
    assert cfg.headers_for("pk") == {}
    warnings = " ".join(cfg.warnings)
    assert "TSLAB_HEADERS_PK is malformed" in warnings and "pk-live-value" not in warnings
    assert 'TSLAB_HEADERS_NOPE names no gateway in .env.local ("nope")' in warnings


def test_the_registry_adds_a_session_gateway_with_a_kind_and_headers(tmp_path):
    registry = TargetRegistry(config(tmp_path, "TSLAB_KEY_A=%s\n" % KEY))
    out = registry.add_profile(label="Router", base_url="https://openrouter.ai/api",
                               kind="openrouter", headers={"HTTP-Referer": "https://poc.test"})
    assert out["ok"] and out["value"]["kind"] == "openrouter"
    assert out["value"]["headerNames"] == ["HTTP-Referer"]
    assert "https://poc.test" not in json.dumps(out["value"])
    assert registry.headers_for("router") == {"HTTP-Referer": "https://poc.test"}
    assert registry.profile("router")["kind"] == "openrouter"
    assert registry.remove_profile("router")["ok"] and registry.headers_for("router") == {}


@pytest.mark.parametrize("kind, headers, says", [
    ("kong", None, 'Unknown gateway kind "kong"'),
    (7, None, "Unknown gateway kind"),
    ("litellm", ["x-a"], "headers must be an object"),
    ("litellm", {"Authorization": "Bearer k"}, "carries a credential"),
    ("portkey", {"x-portkey-api-key": "k"}, "carries a credential"),
    ("litellm", {"Referer": "x"}, "is not one LiteLLM Proxy documents"),
    ("litellm", {"x-a": "1\r\n2"}, "line break"),
])
def test_the_registry_refuses_a_bad_kind_or_header(tmp_path, kind, headers, says):
    registry = TargetRegistry(config(tmp_path, "TSLAB_KEY_A=%s\n" % KEY))
    out = registry.add_profile(label="G", base_url="https://g.test", kind=kind, headers=headers)
    assert not out["ok"] and says in out["error"]
    assert registry.profile("g") is None


def test_a_session_gateway_without_a_kind_is_tokenshield(tmp_path):
    registry = TargetRegistry(config(tmp_path, "TSLAB_KEY_A=%s\n" % KEY))
    out = registry.add_profile(label="Plain", base_url="https://plain.test")
    assert out["value"]["kind"] == "tokenshield"
    assert "kind" not in registry.profile("plain")


# ── 3. sending: the transport ──────────────────────────────────────────────


def transport_for(kind_id, base="http://gw.test", **kw):
    profile = {"id": "g", "label": "G", "baseUrl": base, "kind": kind_id}
    kw.setdefault("secret", KEY)
    kw.setdefault("key_alias", "A")
    kw.setdefault("scheme", None)
    return Transport(profile=profile, **kw)


@pytest.mark.parametrize("kind_id, base, surface, url, key_header", [
    ("litellm", "http://gw.test", "chat.completions", "http://gw.test/v1/chat/completions",
     "authorization"),
    ("litellm", "http://gw.test", "messages", "http://gw.test/v1/messages", "x-api-key"),
    ("openrouter", "https://openrouter.ai/api", "chat.completions",
     "https://openrouter.ai/api/v1/chat/completions", "authorization"),
    ("openrouter", "https://openrouter.ai/api", "messages",
     "https://openrouter.ai/api/v1/messages", "authorization"),
    ("truefoundry", "https://tfy.test", "chat.completions", "https://tfy.test/chat/completions",
     "authorization"),
    ("truefoundry", "https://tfy.test", "responses", "https://tfy.test/responses",
     "authorization"),
    ("bifrost", "http://gw.test", "chat.completions", "http://gw.test/v1/chat/completions",
     "x-bf-vk"),
    ("bifrost", "http://gw.test", "messages", "http://gw.test/anthropic/v1/messages", "x-bf-vk"),
    ("portkey", "https://api.portkey.ai", "responses", "https://api.portkey.ai/v1/responses",
     "x-portkey-api-key"),
    ("openai-compatible", "https://kong.test", "chat.completions",
     "https://kong.test/v1/chat/completions", "authorization"),
])
def test_each_kind_sends_to_its_path_with_its_key_header(monkeypatch, kind_id, base, surface,
                                                         url, key_header):
    gateway = _fakes.install(monkeypatch, _fakes.FakeResponse(200, _fakes.CHAT_OK,
                                                              _fakes.OK_HEADERS))
    spec = next(s for s in SURFACES if s["id"] == surface)
    ex = transport_for(kind_id, base).call(spec, {"model": "m"})
    [call] = gateway.calls
    assert call["url"] == url
    sent = {k.lower(): v for k, v in call["headers"].items()}
    credential_headers = {"authorization", "x-api-key", "x-bf-vk", "x-portkey-api-key"}
    assert credential_headers & set(sent) == {key_header}   # exactly one credential
    assert KEY in sent[key_header]
    assert KEY not in json.dumps(ex)                         # masked in the record
    assert ex["authScheme"] == ("bearer" if key_header == "authorization" else key_header)
    assert ex["verdict"]["gatewayKind"] == kind_id


def test_a_scheme_named_by_the_request_wins_over_the_kinds(monkeypatch):
    gateway = _fakes.install(monkeypatch, _fakes.FakeResponse(200, _fakes.CHAT_OK))
    spec = next(s for s in SURFACES if s["id"] == "chat.completions")
    transport_for("portkey", scheme="bearer").call(spec, {"model": "m"})
    names = {k.lower() for k in gateway.calls[0]["headers"]}
    assert "authorization" in names and "x-portkey-api-key" not in names


def test_profile_headers_are_sent_and_the_callers_win(monkeypatch):
    gateway = _fakes.install(monkeypatch, _fakes.FakeResponse(200, _fakes.CHAT_OK))
    spec = next(s for s in SURFACES if s["id"] == "chat.completions")
    t = transport_for("litellm", profile_headers={"x-litellm-tags": "poc", "X-Who": "profile"})
    ex = t.call(spec, {"model": "m"}, headers={"x-who": "caller"})
    sent = gateway.calls[0]["headers"]
    assert sent["x-litellm-tags"] == "poc" and sent["x-who"] == "caller"
    assert "X-Who" not in sent
    assert ex["request"]["headers"]["x-litellm-tags"] == "poc"


def test_a_models_listing_uses_the_kinds_models_path(monkeypatch):
    gateway = _fakes.install(monkeypatch, _fakes.FakeResponse(200, {"data": [{"id": "m"}]}))
    transport_for("truefoundry", base="https://tfy.test").send("models", "GET", "/v1/models")
    assert gateway.calls[0]["url"] == "https://tfy.test/models"


def test_tokenshield_sends_exactly_as_before(monkeypatch):
    """No kind and kind tokenshield are the same transport: Bearer by default
    on every surface, Messages included, the surface's own path, and no
    gatewayKind or gatewayFacts on the record."""
    gateway = _fakes.install(monkeypatch, _fakes.FakeResponse(200, _fakes.MESSAGES_OK,
                                                              _fakes.OK_HEADERS))
    spec = next(s for s in SURFACES if s["id"] == "messages")
    plain = Transport(profile=dict(_fakes.PROFILE), secret=KEY, key_alias="A").call(spec, {})
    named = Transport(profile=dict(_fakes.PROFILE, kind="tokenshield"), secret=KEY,
                      key_alias="A").call(spec, {})
    for ex in (plain, named):
        assert "gatewayFacts" not in ex and "gatewayKind" not in ex["verdict"]
        assert ex["verdict"] == {"kind": "ok", "envelope": "none", "detail": "200"}
    assert gateway.calls[0]["headers"] == gateway.calls[1]["headers"]
    assert gateway.calls[0]["headers"]["Authorization"] == "Bearer " + KEY
    assert gateway.calls[0]["url"] == "http://gateway.test/v1/messages"


# ── 4. verdicts ────────────────────────────────────────────────────────────


def test_the_verdict_rules_are_data_for_known_kinds():
    assert set(VERDICT_RULES) <= set(KIND_IDS) - {"tokenshield"}
    for rules in VERDICT_RULES.values():
        for rule in rules:
            assert rule["verdict"] in ("guardrail", "budget", "ok")
            assert set(rule) <= {"verdict", "status", "any", "detail", "stage", "note",
                                 "typeFrom"}

#: LiteLLM's documented guardrail block: error.message is an OBJECT.
LITELLM_GUARDRAIL = {"error": {"message": {"error": "Violated guardrail policy",
                                           "guardrail": "pii-mask"},
                               "type": "None", "param": "None", "code": "400"}}
LITELLM_BUDGET = {"error": {"message": "Budget has been exceeded! Current cost: 1.2",
                            "type": "budget_exceeded", "param": None, "code": "400"}}
OPENROUTER_MODERATION = {"error": {"code": 403, "message": "Input was flagged",
                                   "metadata": {"reasons": ["violence"],
                                                "flagged_input": "...",
                                                "provider_name": "openai",
                                                "model_slug": "openai/gpt-4o-mini"}}}
OPENROUTER_BLOCKED = {"error": {"code": 403, "message":
                                "Request blocked: prompt injection patterns detected"}}
OPENROUTER_CREDITS = {"error": {"code": 402, "message": "Insufficient credits"}}
TFY_BLOCK = {"status": "failure",
             "message": "Output Guardrail checks failed for integrations: [pii]",
             "error": {"message": "Output Guardrail checks failed for integrations: [pii]",
                       "type": "guardrail_checks_failed", "code": "400"},
             "error_origin_level": "guardrails_output"}
TFY_BUDGET = {"status": "failure", "message": "Budget exceeded",
              "error": {"message": "Budget exceeded", "type": "BudgetLimitError", "code": "429"}}
TFY_RATE = {"status": "failure", "message": "Too many requests",
            "error": {"message": "Too many requests", "type": "RateLimitError", "code": "429"}}
BIFROST_BLOCK = {"type": "guardrail_intervention", "status_code": 400,
                 "error": {"message": 'Blocked by guardrail "pii-email"',
                           "type": "guardrail_intervention"}}
BIFROST_BUDGET = {"type": "budget_exceeded", "status_code": 402,
                  "error": {"message": "virtual key budget exceeded"}}
BIFROST_NO_KEY = {"type": "virtual_key_required", "status_code": 401,
                  "error": {"message": "virtual key is required"}}


@pytest.mark.parametrize("kind, status, body, verdict, detail, stage", [
    ("litellm", 400, LITELLM_GUARDRAIL, "guardrail", "Violated guardrail policy", None),
    ("litellm", 400, {"error": {"message": "Guardrail pii blocked it", "type": "None",
                                "code": "400"}}, "guardrail", "Guardrail pii blocked it", None),
    ("litellm", 422, LITELLM_BUDGET, "budget", "Budget has been exceeded! Current cost: 1.2",
     None),
    ("litellm", 429, LITELLM_BUDGET, "budget", None, None),
    ("openrouter", 403, OPENROUTER_MODERATION, "guardrail", "OpenRouter moderation: violence",
     "input"),
    ("openrouter", 403, OPENROUTER_BLOCKED, "guardrail",
     "OpenRouter moderation: Request blocked: prompt injection patterns detected", None),
    ("openrouter", 402, OPENROUTER_CREDITS, "budget", "Insufficient credits", None),
    ("openrouter", 403, {"error": {"code": 403, "message": "Forbidden"}}, "unknown", None, None),
    ("truefoundry", 400, TFY_BLOCK, "guardrail",
     "Output Guardrail checks failed for integrations: [pii]", "output"),
    ("truefoundry", 400, dict(TFY_BLOCK, error_origin_level="guardrails_input"), "guardrail",
     None, "input"),
    ("truefoundry", 429, TFY_BUDGET, "budget", "Budget exceeded", None),
    ("truefoundry", 429, TFY_RATE, "ratelimit", None, None),
    ("bifrost", 400, BIFROST_BLOCK, "guardrail", 'Blocked by guardrail "pii-email"', None),
    ("bifrost", 402, BIFROST_BUDGET, "budget", "virtual key budget exceeded", None),
    ("bifrost", 401, BIFROST_NO_KEY, "auth", None, None),
    ("portkey", 446, {"error": {"message": "Request denied by guardrail"}}, "guardrail",
     "Request denied by guardrail", None),
    ("portkey", 446, None, "guardrail", "Denied by a Portkey guardrail (446)", None),
    ("portkey", 412, {"error": {"message": "Portkey Error: budget exhausted"}}, "budget",
     "Portkey Error: budget exhausted", None),
    ("openai-compatible", 400, {"error": {"message": "bad", "type": "invalid_request_error"}},
     "bad-request", "bad", None),
])
def test_each_kinds_block_and_budget_shapes(kind, status, body, verdict, detail, stage):
    v = classify(status, {}, body, kind=kind)
    assert v["kind"] == verdict and v["gatewayKind"] == kind
    if detail is not None:
        assert v["detail"] == detail
    assert v.get("guardrailStage") == stage


def test_portkey_246_is_ok_with_a_guardrail_flagged_note():
    v = classify(246, {}, {"id": "x", "hook_results": {"before_request_hooks": [{"id": "h"}]}},
                 kind="portkey")
    assert v["kind"] == "ok" and v["note"].startswith("guardrail flagged")
    assert v["guardrailStage"] == "input" and v["gatewayKind"] == "portkey"


@pytest.mark.parametrize("status, body", [
    (200, _fakes.CHAT_OK), (401, _fakes.MISSING_KEY_401), (429, LITELLM_BUDGET),
    (400, {"error": "guardrail_violation", "message": "Request blocked", "guardrailName": "pii"}),
    (403, {"error": {"code": "model_not_allowed_for_key", "message": "no"}}),
    (402, OPENROUTER_CREDITS), (446, None), (500, None),
])
def test_kind_tokenshield_is_exactly_no_kind(status, body):
    assert classify(status, {}, body, kind="tokenshield") == classify(status, {}, body)
    assert "gatewayKind" not in classify(status, {}, body, kind="tokenshield")


def test_a_litellm_stream_that_ends_on_a_guardrail_frame_is_an_output_block():
    chunks = [{"parsed": {"choices": [{"delta": {"content": "Sure"}}]}},
              {"parsed": LITELLM_GUARDRAIL}]
    v = classify_stream(200, {}, chunks, kind="litellm")
    assert v["kind"] == "guardrail" and v["guardrailStage"] == "output"
    assert v["detail"].startswith("Stream broke after it started") and v["gatewayKind"] == "litellm"


def test_reclassifying_a_stream_keeps_its_kind():
    exchange = {"verdict": {"kind": "ok", "gatewayKind": "litellm"},
                "response": {"status": 200, "headers": {},
                             "chunks": [{"parsed": LITELLM_GUARDRAIL}]}}
    assert reclassify_stream_exchange(exchange)["verdict"]["gatewayKind"] == "litellm"
    assert exchange["verdict"]["kind"] == "guardrail"


# ── gateway facts ──────────────────────────────────────────────────────────


def test_facts_are_the_kinds_response_headers_with_prefixes():
    headers = {"x-litellm-call-id": "c1", "x-litellm-response-cost": "0.0001",
               "x-ratelimit-remaining-requests": "99", "x-ratelimit-limit-requests": "100",
               "x-request-id": "r"}
    assert gateway_facts(kind_by_id("litellm"), headers, None) == [
        {"name": "x-litellm-call-id", "value": "c1"},
        {"name": "x-litellm-response-cost", "value": "0.0001"},
        {"name": "x-ratelimit-limit-requests", "value": "100"},
        {"name": "x-ratelimit-remaining-requests", "value": "99"},
    ]


def test_openrouter_facts_add_usage_cost_from_the_body():
    body = {"usage": {"prompt_tokens": 3, "cost": 0.00042, "cost_details": {}}}
    assert gateway_facts(kind_by_id("openrouter"), {"x-generation-id": "gen-1"}, body) == [
        {"name": "x-generation-id", "value": "gen-1"},
        {"name": "usage.cost", "value": "0.00042"},
    ]


def test_an_exchange_carries_facts_and_a_stream_reads_cost_from_its_last_usage(monkeypatch):
    text = _fakes.sse(": OPENROUTER PROCESSING",
                      {"choices": [{"delta": {"content": "hi"}}]},
                      {"choices": [], "usage": {"total_tokens": 4, "cost": 0.5}}, "[DONE]")
    _fakes.install(monkeypatch, _fakes.FakeResponse(
        200, headers={"content-type": "text/event-stream", "x-generation-id": "gen-9"},
        text=text, reads=_fakes.split_reads(text)))
    t = transport_for("openrouter", base="https://openrouter.ai/api")
    ex = reclassify_stream_exchange(t.stream("chat.completions", "POST", "/v1/chat/completions",
                                             body={"model": "m", "stream": True}))
    assert ex["verdict"]["kind"] == "ok" and ex["verdict"]["gatewayKind"] == "openrouter"
    assert ex["gatewayFacts"] == [{"name": "x-generation-id", "value": "gen-9"},
                                  {"name": "usage.cost", "value": "0.5"}]
    assert ex["request"]["url"] == "https://openrouter.ai/api/v1/chat/completions"


def test_a_transport_error_on_another_kind_still_names_it(monkeypatch):
    import requests

    def refuse(*_a, **_k):
        raise requests.exceptions.ConnectionError("Connection refused")
    monkeypatch.setattr("engine.transport.requests.request", refuse)
    spec = next(s for s in SURFACES if s["id"] == "chat.completions")
    ex = transport_for("bifrost").call(spec, {"model": "m"})
    assert ex["verdict"]["kind"] == "transport-error"
    assert ex["verdict"]["gatewayKind"] == "bifrost" and ex["gatewayFacts"] == []

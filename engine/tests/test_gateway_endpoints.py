"""Other gateways through the engine's endpoints.

engine.app with a fake .env.local naming one gateway of every kind, a fake
`requests.request` and fake runners: no gateway is called, no SDK or CLI
runs, nothing is written anywhere but pytest's temp folder (the export).

Covers docs/GATEWAYS.md Part 2 end to end: the catalog route, profile kinds
in /api/config and the profile route, sending per kind, the surface and
capability gates, preflight, Playground "Send with", SDK compare's base URL
and headers, and the POC run and export.
"""
import json
import pathlib
import re

import pytest

from engine.config import LabConfig
from engine.registry import TargetRegistry
from engine.report import gateway_summary, report_to_markdown
from engine.mask import mask_secret
from engine.store import ExchangeStore
from engine.wif import WifTokens

from . import _fakes

KEY = _fakes.KEY
MGMT = "cg-mk-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEMGMT"
AUD = "tokenshield:org:ts_abcdefghijklmnopqrstuv2345"
TAG = "poc-tag-value"
CHAT_BODY = {"model": "m", "messages": [{"role": "user", "content": "hi"}]}
MESSAGES_BODY = {"model": "m", "max_tokens": 16, "messages": [{"role": "user", "content": "hi"}]}

ENV = "\n".join([
    "TSLAB_PROFILE_LOCAL=Local|http://gateway.test",
    "TSLAB_PROFILE_LITE=LiteLLM|http://lite.test|litellm",
    "TSLAB_PROFILE_OR=OpenRouter|https://or.test/api|openrouter",
    "TSLAB_PROFILE_TFY=TFY|https://tfy.test|truefoundry",
    "TSLAB_PROFILE_BF=Bifrost|http://bf.test|bifrost",
    "TSLAB_PROFILE_PK=Portkey|https://pk.test|portkey",
    "TSLAB_PROFILE_KONG=Kong|https://kong.test|openai-compatible",
    "TSLAB_HEADERS_LITE=x-litellm-tags: %s" % TAG,
    'TSLAB_HEADERS_TFY=X-TFY-METADATA: {"team":"blue"}',
    "TSLAB_KEY_PRIMARY=%s" % KEY,
    "TSLAB_MGMT_ADMIN=%s" % MGMT,
    "TSLAB_WIF_BOT=aws|%s|dev-sso|us-east-1" % AUD,
]) + "\n"

SUITE = {
    "id": "gw-test", "title": "Gateway test", "description": "d",
    "scenarios": [
        {"id": "g-chat", "title": "Chat", "why": "w", "surface": "chat.completions",
         "spends": True, "reference": "measured"},
        {"id": "g-msg", "title": "Messages", "why": "w", "surface": "messages",
         "spends": True, "reference": "measured"},
    ],
}
BODIES = {
    "g-chat": {"id": "g-chat", "surface": "chat.completions", "spends": True,
               "suiteId": "gw-test", "expect": {"status": 200},
               "body": {"model": "__MODEL__", "messages": [{"role": "user", "content": "x"}]}},
    "g-msg": {"id": "g-msg", "surface": "messages", "spends": True, "suiteId": "gw-test",
              "expect": {"status": 200},
              "body": {"model": "__MODEL__", "max_tokens": 8,
                       "messages": [{"role": "user", "content": "x"}]}},
}


def attempt(mode, surface, url, status=200, headers=None):
    return {"surface": surface, "mode": mode, "method": "POST", "url": url,
            "requestHeaders": {"authorization": "Bearer ****"}, "bodyText": '{"model":"m"}',
            "status": status, "statusText": "OK",
            "responseHeaders": dict({"content-type": "application/json"}, **(headers or {})),
            "responseBodyText": '{"id":"x"}',
            "startedAt": "2026-12-31T00:00:00.000Z", "ttfbMs": 5, "totalMs": 9}


class Lab:
    pass


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setenv("TSLAB_ENV_FILE", str(tmp_path / "absent.env.local"))
    import engine.app as app
    from fastapi.testclient import TestClient

    env = tmp_path / ".env.local"
    env.write_text(ENV, encoding="utf-8")
    cfg = LabConfig(env_file=str(env))
    out = Lab()
    out.sent, out.runs, out.cli = [], [], []

    def fake_request(method, url, headers=None, data=None, **_kw):
        out.sent.append({"method": method, "url": url, "headers": dict(headers or {}),
                         "body": json.loads(data.decode("utf-8")) if data else None})
        if method == "GET" and url.endswith("models"):
            return _fakes.FakeResponse(200, {"object": "list", "data": [{"id": "b"}, {"id": "a"}]},
                                       {"Content-Type": "application/json"})
        return _fakes.FakeResponse(200, _fakes.CHAT_OK, dict(
            _fakes.OK_HEADERS, **{"x-litellm-call-id": "call-1"}))

    def wif_cli(*_a, **_k):
        out.cli.append(_a)
        raise AssertionError("a WIF CLI ran")

    def fake_run_sdk(sdk, surface_id, base_url, secret, scheme, body, **kw):
        out.runs.append(dict(runner="python", mode=sdk, surface=surface_id, base=base_url,
                             secret=secret, scheme=scheme, body=body, **kw))
        return {"mode": sdk, "ok": True, "result": {"id": "x"},
                "attempts": [attempt(sdk, surface_id, kw.get("sdk_base_url", "") + "/x")],
                "sdkHeaders": []}

    def fake_run_probe(mode, surface_id, body, base_url, secret, **kw):
        out.runs.append(dict(runner="node", mode=mode, surface=surface_id, base=base_url,
                             secret=secret, body=body, **kw))
        return {"mode": mode, "ok": True,
                "attempts": [attempt(mode, surface_id, kw.get("sdk_base_url", "") + "/x")],
                "sdkHeaders": []}

    def fake_run_framework(mode, surface_id, base_url, secret, body, **kw):
        out.runs.append(dict(runner="framework", mode=mode, base=base_url, **kw))
        return {"mode": mode, "ok": True, "attempts": [], "sdkHeaders": []}

    def fake_run_cli(mode, surface_id, base_url, secret, body, **kw):
        out.runs.append(dict(runner="cli", mode=mode, base=base_url, **kw))
        return {"mode": mode, "ok": True, "attempts": [], "sdkHeaders": []}

    monkeypatch.setattr(app, "_config", cfg)
    monkeypatch.setattr(app, "_registry", TargetRegistry(cfg))
    monkeypatch.setattr(app, "_store", ExchangeStore(100))
    monkeypatch.setattr(app, "_last_report", {"value": None})
    monkeypatch.setattr(app, "_wif_tokens", WifTokens(run=wif_cli, which=lambda _n: "x"))
    monkeypatch.setattr(app, "run_sdk", fake_run_sdk)
    monkeypatch.setattr(app, "run_probe", fake_run_probe)
    monkeypatch.setattr(app, "run_framework", fake_run_framework)
    monkeypatch.setattr(app, "run_cli", fake_run_cli)
    monkeypatch.setattr(app, "installed_sdk_versions", lambda: {
        "openai-python": "2.30.0", "anthropic-python": "2.25.0",
        "openai-sdk": "5.1.0", "anthropic-sdk": "0.60.0"})
    monkeypatch.setattr(app, "SUITES", app.SUITES + [SUITE])
    monkeypatch.setattr(app, "SCENARIO_BODIES", dict(app.SCENARIO_BODIES, **BODIES))
    monkeypatch.setattr(app, "SUITE_ORDER", dict(app.SUITE_ORDER, **{"gw-test": ["g-chat",
                                                                                 "g-msg"]}))
    monkeypatch.setattr("engine.transport.requests.request", fake_request)
    out.app, out.client, out.tmp = app, TestClient(app.app), tmp_path
    return out


def exchange(lab, profile, surface="chat.completions", body=None, **extra):
    payload = dict({"profileId": profile, "keyAlias": "PRIMARY", "surfaceId": surface,
                    "body": body if body is not None else (
                        MESSAGES_BODY if surface == "messages" else CHAT_BODY)}, **extra)
    return lab.client.post("/api/exchange", json=payload)


def lower(headers):
    return {k.lower(): v for k, v in headers.items()}


# ── the catalog and the config ─────────────────────────────────────────────


def test_the_catalog_route_serves_every_kind(lab):
    kinds = lab.client.get("/api/gateway-kinds").json()
    assert [k["id"] for k in kinds] == ["tokenshield", "litellm", "openrouter", "truefoundry",
                                        "bifrost", "portkey", "openai-compatible"]
    assert kinds[1]["paths"]["chat.completions"] == "/v1/chat/completions"


def test_config_profiles_carry_kind_and_header_names_never_values(lab):
    res = lab.client.get("/api/config")
    profiles = {p["id"]: p for p in res.json()["profiles"]}
    assert profiles["local"]["kind"] == "tokenshield" and profiles["local"]["headerNames"] == []
    assert profiles["lite"]["kind"] == "litellm"
    assert profiles["lite"]["headerNames"] == ["x-litellm-tags"]
    assert profiles["tfy"]["headerNames"] == ["X-TFY-METADATA"]
    assert TAG not in res.text and "blue" not in res.text


def test_the_profile_route_takes_a_kind_and_headers(lab):
    res = lab.client.post("/api/targets/profiles", json={
        "label": "My Portkey", "baseUrl": "https://api.portkey.ai", "kind": "portkey",
        "headers": {"x-portkey-config": "pc-secret-config"}})
    assert res.status_code == 201
    body = res.json()
    assert body["kind"] == "portkey" and body["headerNames"] == ["x-portkey-config"]
    assert "pc-secret-config" not in res.text
    listed = {p["id"]: p for p in lab.client.get("/api/config").json()["profiles"]}
    assert listed["my-portkey"]["kind"] == "portkey"

    lab.client.post("/api/exchange", json={"profileId": "my-portkey", "keyAlias": "PRIMARY",
                                           "surfaceId": "chat.completions", "body": CHAT_BODY})
    assert lab.sent[-1]["headers"]["x-portkey-config"] == "pc-secret-config"


@pytest.mark.parametrize("payload, says", [
    ({"kind": "nginx"}, "Unknown gateway kind"),
    ({"kind": "portkey", "headers": {"x-portkey-api-key": "k"}}, "carries a credential"),
    ({"kind": "litellm", "headers": {"Authorization": "Bearer k"}}, "carries a credential"),
    ({"kind": "litellm", "headers": "x-a: 1"}, "headers must be an object"),
])
def test_the_profile_route_refuses_a_bad_kind_or_header(lab, payload, says):
    res = lab.client.post("/api/targets/profiles",
                          json=dict({"label": "G", "baseUrl": "https://g.test"}, **payload))
    assert res.status_code == 400 and says in res.json()["error"]


# ── 3. sending ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize("profile, surface, url, key_header", [
    ("lite", "chat.completions", "http://lite.test/v1/chat/completions", "authorization"),
    ("lite", "messages", "http://lite.test/v1/messages", "x-api-key"),
    ("or", "responses", "https://or.test/api/v1/responses", "authorization"),
    ("tfy", "chat.completions", "https://tfy.test/chat/completions", "authorization"),
    ("bf", "messages", "http://bf.test/anthropic/v1/messages", "x-bf-vk"),
    ("pk", "chat.completions", "https://pk.test/v1/chat/completions", "x-portkey-api-key"),
    ("kong", "responses", "https://kong.test/v1/responses", "authorization"),
    # TokenShield: as before, Bearer on Messages too.
    ("local", "messages", "http://gateway.test/v1/messages", "authorization"),
])
def test_the_exchange_goes_to_the_kinds_path_with_its_key_header(lab, profile, surface, url,
                                                                 key_header):
    res = exchange(lab, profile, surface)
    assert res.status_code == 200
    [sent] = lab.sent
    assert sent["url"] == url
    credentials = {"authorization", "x-api-key", "x-bf-vk", "x-portkey-api-key"}
    assert credentials & set(lower(sent["headers"])) == {key_header}
    assert KEY not in res.text


def test_another_kinds_exchange_names_its_kind_and_carries_gateway_facts(lab):
    record = exchange(lab, "lite").json()
    assert record["verdict"]["gatewayKind"] == "litellm"
    assert record["gatewayFacts"] == [{"name": "x-litellm-call-id", "value": "call-1"}]
    assert lab.sent[0]["headers"]["x-litellm-tags"] == TAG


def test_a_tokenshield_exchange_is_unchanged(lab):
    record = exchange(lab, "local").json()
    assert "gatewayFacts" not in record and "gatewayKind" not in record["verdict"]
    assert lower(lab.sent[0]["headers"])["authorization"] == "Bearer " + KEY


def test_a_kindless_profile_sends_exactly_what_it_sends_today(lab):
    """Pinned byte for byte: the URL, every header in order, and the body, for
    a profile line with no kind - with and without a Playground session id."""
    exchange(lab, "local", sessionId="conv-1")
    exchange(lab, "local", "messages")
    chat, messages = lab.sent
    assert chat["url"] == "http://gateway.test/v1/chat/completions"
    assert list(chat["headers"].items()) == [
        ("Accept", "application/json"), ("User-Agent", "tokenshield-lab/0.1.0"),
        ("Content-Type", "application/json"), ("X-Session-Id", "conv-1"),
        ("Authorization", "Bearer " + KEY)]
    assert messages["url"] == "http://gateway.test/v1/messages"
    assert list(messages["headers"].items()) == [
        ("Accept", "application/json"), ("User-Agent", "tokenshield-lab/0.1.0"),
        ("Content-Type", "application/json"), ("anthropic-version", "2023-06-01"),
        ("Authorization", "Bearer " + KEY)]
    assert chat["body"] == CHAT_BODY and messages["body"] == MESSAGES_BODY


INLINE_CONFIG = '{"provider":"openai","api_key":"sk-provider-secret-value"}'


@pytest.mark.parametrize("profile, scheme, header", [
    ("pk", None, "x-portkey-api-key"),
    ("bf", None, "x-bf-vk"),
    ("pk", "x-portkey-api-key", "x-portkey-api-key"),
    ("bf", "x-bf-vk", "x-bf-vk"),
])
def test_other_gateways_key_headers_are_masked_in_the_record(lab, profile, scheme, header):
    record = exchange(lab, profile, **({"scheme": scheme} if scheme else {})).json()
    assert lower(record["request"]["headers"])[header] == mask_secret(KEY)
    assert lower(lab.sent[0]["headers"])[header] == KEY            # sent as given
    assert KEY not in json.dumps(record) and KEY not in json.dumps(lab.app._store.list(10))


def test_a_portkey_config_is_masked_in_the_record_and_sent_as_given(lab):
    """An inline config can carry provider keys."""
    lab.client.post("/api/targets/profiles", json={
        "label": "Inline", "baseUrl": "https://pk2.test", "kind": "portkey",
        "headers": {"x-portkey-config": INLINE_CONFIG}})
    record = exchange(lab, "inline").json()
    assert "sk-provider-secret-value" not in json.dumps(record)
    assert lower(lab.sent[0]["headers"])["x-portkey-config"] == INLINE_CONFIG


def test_a_virtual_key_cannot_be_a_profile_header(lab):
    res = lab.client.post("/api/targets/profiles", json={
        "label": "Vk", "baseUrl": "https://pk3.test", "kind": "portkey",
        "headers": {"x-portkey-virtual-key": "vk-value"}})
    assert res.status_code == 400 and "carries a credential" in res.json()["error"]


@pytest.mark.parametrize("profile, header, value", [
    ("local", "x-session-id", "conv-1"),
    ("lite", "x-litellm-session-id", "conv-1"),
    ("pk", "x-portkey-trace-id", "conv-1"),
    ("bf", "x-bf-lh-session-id", "conv-1"),
])
def test_the_session_id_goes_in_the_kinds_session_header(lab, profile, header, value):
    exchange(lab, profile, sessionId="conv-1")
    assert lower(lab.sent[0]["headers"])[header] == value


def test_truefoundry_gets_the_session_id_in_its_metadata_json(lab):
    exchange(lab, "tfy", sessionId="conv-1")
    metadata = json.loads(lower(lab.sent[0]["headers"])["x-tfy-metadata"])
    assert metadata == {"team": "blue", "session_id": "conv-1"}


def test_openrouter_has_no_session_header(lab):
    exchange(lab, "or", sessionId="conv-1")
    assert "conv-1" not in json.dumps(lab.sent[0]["headers"])


@pytest.mark.parametrize("route, profile, surface, label", [
    ("/api/exchange", "kong", "messages", "Anthropic Messages"),
    ("/api/exchange", "lite", "tokens.count", "Count Tokens"),
    ("/api/exchange", "bf", "mcp.servers", "MCP servers"),
    ("/api/stream", "kong", "messages", "Anthropic Messages"),
    ("/api/compare", "kong", "messages", "Anthropic Messages"),
])
def test_a_surface_the_kind_lacks_is_a_400_before_anything_is_sent(lab, route, profile, surface,
                                                                   label):
    res = lab.client.post(route, json={"profileId": profile, "keyAlias": "PRIMARY",
                                       "surfaceId": surface, "body": MESSAGES_BODY,
                                       "modes": ["anthropic-python"]})
    assert res.status_code == 400
    assert set(res.json()) == {"error", "code"}
    assert res.json()["code"] == "not_available_for_gateway"
    assert " does not offer %s here; send " % label in res.json()["error"]
    assert lab.sent == [] and lab.runs == [] and lab.app._store.size == 0


def test_the_model_list_reads_the_kinds_models_path(lab):
    res = lab.client.post("/api/models", json={"profileId": "tfy", "keyAlias": "PRIMARY"})
    assert [m["id"] for m in res.json()["models"]] == ["a", "b"]
    assert lab.sent[0]["url"] == "https://tfy.test/models"


# ── 5. capability gating ───────────────────────────────────────────────────


def test_a_wif_credential_on_another_kind_is_refused_before_any_token(lab):
    res = exchange(lab, "lite", keyAlias="BOT")
    assert res.status_code == 400 and res.json()["code"] == "not_available_for_gateway"
    assert res.json()["error"] == ("Workload identity sign-in works only with TokenShield; "
                                   "LiteLLM Proxy needs an API key. Pick a key credential for it.")
    assert lab.cli == [] and lab.sent == []


@pytest.mark.parametrize("route, extra, says", [
    ("/api/mcp/browse", {}, "MCP testing works only with TokenShield, not LiteLLM Proxy."),
    ("/api/mcp/test", {"server": "s"}, "MCP testing works only with TokenShield"),
    ("/api/mcp/call", {"server": "s", "name": "t"}, "MCP testing works only with TokenShield"),
    ("/api/mcp/aggregate", {}, "MCP testing works only with TokenShield"),
    ("/api/governance/probe-models", {},
     "Model probing uses TokenShield's token counter, which LiteLLM Proxy does not have. "
     "Run Preflight to list its models."),
    ("/api/keys/mint", {"managementAlias": "ADMIN", "request": {"name": "k"}},
     "Create the key in LiteLLM Proxy and add it as a credential."),
])
def test_tokenshield_only_features_answer_not_available(lab, route, extra, says):
    res = lab.client.post(route, json=dict({"profileId": "lite", "keyAlias": "PRIMARY"},
                                           **extra))
    assert res.status_code == 400, route
    assert res.json()["code"] == "not_available_for_gateway"
    assert says in res.json()["error"]
    assert lab.sent == []


def test_the_usage_check_is_tokenshield_only(lab):
    exchange_id = exchange(lab, "lite").json()["id"]
    res = lab.client.post("/api/usage/lookup", json={"exchangeId": exchange_id})
    assert res.status_code == 400 and res.json()["code"] == "not_available_for_gateway"
    assert res.json()["error"].startswith("The usage check reads TokenShield's own usage "
                                          "records, which LiteLLM Proxy does not write.")


def test_preflight_on_another_kind_lists_models_and_skips_tokenshield_checks(lab):
    res = lab.client.post("/api/preflight", json={"profileId": "lite", "keyAlias": "PRIMARY"})
    result = res.json()
    checks = {c["id"]: c for c in result["checks"]}
    assert [s["url"] for s in lab.sent] == ["http://lite.test/v1/models"]
    assert checks["reachable"]["status"] == "pass"
    assert checks["auth"]["status"] == "pass" and "via bearer" in checks["auth"]["detail"]
    assert checks["catalog"]["detail"] == "2 models listed on /v1/models"
    for check_id in ("probe", "metrics", "mcp"):
        assert checks[check_id]["status"] == "skip"
        assert checks[check_id]["detail"].startswith("Not checked for LiteLLM Proxy")
    assert result["ok"] is True and result["gatewayKind"] == "litellm"
    assert [m["id"] for m in result["models"]] == ["a", "b"]
    assert len(result["exchangeIds"]) == 1


def test_preflight_with_no_key_still_says_whether_the_gateway_answers(lab):
    res = lab.client.post("/api/preflight", json={"profileId": "pk"})
    checks = {c["id"]: c for c in res.json()["checks"]}
    assert checks["reachable"]["status"] == "pass" and checks["auth"]["status"] == "skip"
    assert lab.sent[0]["url"] == "https://pk.test/v1/models"
    assert "x-portkey-api-key" not in lower(lab.sent[0]["headers"])


def test_preflight_on_an_unreachable_gateway_fails_once(lab, monkeypatch):
    import requests

    def refuse(*_a, **_k):
        raise requests.exceptions.ConnectionError("Connection refused")
    monkeypatch.setattr("engine.transport.requests.request", refuse)
    checks = {c["id"]: c for c in lab.client.post(
        "/api/preflight", json={"profileId": "bf", "keyAlias": "PRIMARY"}).json()["checks"]}
    assert checks["reachable"]["status"] == "fail" and checks["auth"]["status"] == "skip"


# ── 6. Playground "Send with" ──────────────────────────────────────────────


@pytest.mark.parametrize("client, profile, surface, runner, mode, sdk_base", [
    ("openai-python", "lite", "chat.completions", "python", "openai-python",
     "http://lite.test/v1"),
    ("openai-python", "tfy", "responses", "python", "openai-python", "https://tfy.test"),
    ("openai-node", "tfy", "responses", "node", "openai-sdk", "https://tfy.test"),
    ("openai-node", "or", "chat.completions", "node", "openai-sdk", "https://or.test/api/v1"),
    ("anthropic-python", "bf", "messages", "python", "anthropic-python",
     "http://bf.test/anthropic"),
    ("anthropic-node", "bf", "messages", "node", "anthropic-sdk", "http://bf.test/anthropic"),
    ("anthropic-node", "local", "messages", "node", "anthropic-sdk", "http://gateway.test"),
    ("openai-python", "local", "chat.completions", "python", "openai-python",
     "http://gateway.test/v1"),
])
def test_send_with_runs_the_compare_runner_with_the_kinds_base(lab, client, profile, surface,
                                                               runner, mode, sdk_base):
    res = exchange(lab, profile, surface, client=client)
    assert res.status_code == 200
    [run] = lab.runs
    assert (run["runner"], run["mode"], run["sdk_base_url"]) == (runner, mode, sdk_base)
    # The profile's own base is passed unchanged beside it.
    assert run["base"] == lab.app._registry.profile(profile)["baseUrl"]
    assert run["max_retries"] == 0
    record = res.json()
    assert record["client"] == client
    assert record["clientVersion"] == {"openai-python": "2.30.0", "anthropic-python": "2.25.0",
                                       "openai-sdk": "5.1.0", "anthropic-sdk": "0.60.0"}[mode]
    assert record["mode"] == mode and record["surface"] == surface
    assert record["request"]["url"] == sdk_base + "/x"
    assert lab.app._store.get(record["id"]) is not None
    assert lab.sent == []      # the lab's own raw call did not run


def test_send_with_passes_the_key_header_profile_headers_and_session(lab):
    exchange(lab, "bf", "messages", client="anthropic-python", sessionId="conv-1")
    assert lab.runs[0]["headers"] == {"x-bf-vk": KEY, "x-bf-lh-session-id": "conv-1"}
    lab.runs.clear()
    exchange(lab, "lite", client="openai-node", sessionId="conv-2")
    assert lab.runs[0]["headers"] == {"x-litellm-tags": TAG, "x-litellm-session-id": "conv-2"}
    lab.runs.clear()
    exchange(lab, "local", client="openai-python")
    assert lab.runs[0]["headers"] == {}


def test_another_kinds_sdk_attempt_is_judged_with_its_shapes(lab, monkeypatch):
    def blocked(sdk, surface_id, base_url, secret, scheme, body, **kw):
        a = attempt(sdk, surface_id, "https://pk.test/v1/chat/completions", status=446)
        a["responseBodyText"] = '{"error":{"message":"denied"}}'
        return {"mode": sdk, "ok": False, "attempts": [a], "sdkHeaders": []}
    monkeypatch.setattr(lab.app, "run_sdk", blocked)
    record = exchange(lab, "pk", client="openai-python").json()
    assert record["verdict"]["kind"] == "guardrail"
    assert record["verdict"]["gatewayKind"] == "portkey" and record["gatewayFacts"] == []


@pytest.mark.parametrize("client, surface, says", [
    ("go-openai", "chat.completions", 'Unknown client "go-openai"'),
    ("openai-python", "messages", "openai-python cannot send Anthropic Messages"),
    ("anthropic-node", "chat.completions", "anthropic-node cannot send Chat Completions"),
])
def test_send_with_refuses_a_client_that_cannot_send_the_surface(lab, client, surface, says):
    res = exchange(lab, "local", surface, client=client)
    assert res.status_code == 400 and says in res.json()["error"]
    assert lab.runs == []


def test_raw_is_the_default_and_runs_the_labs_own_call(lab):
    assert exchange(lab, "local", client="raw").status_code == 200
    assert exchange(lab, "local").status_code == 200
    assert lab.runs == [] and len(lab.sent) == 2


def test_send_with_an_uninstalled_sdk_is_a_503(lab, monkeypatch):
    from engine.pysdk import SdkUnavailable

    def missing(*_a, **_k):
        raise SdkUnavailable("openai")
    monkeypatch.setattr(lab.app, "run_sdk", missing)
    res = exchange(lab, "lite", client="openai-python")
    assert res.status_code == 503 and "pip install openai" in res.json()["error"]


def test_send_with_a_client_that_sent_nothing_is_a_400(lab, monkeypatch):
    def refused(sdk, *_a, **_k):
        return {"mode": sdk, "ok": False, "attempts": [], "sdkHeaders": [],
                "failure": {"name": "TypeError", "message": "missing max_tokens",
                            "typed": False}}
    monkeypatch.setattr(lab.app, "run_sdk", refused)
    res = exchange(lab, "local", "messages", client="anthropic-python")
    assert res.status_code == 400 and "missing max_tokens" in res.json()["error"]
    assert res.json()["client"] == "anthropic-python"


def test_compare_gives_every_runner_the_kind_aware_base_and_headers(lab):
    res = lab.client.post("/api/compare", json={
        "profileId": "pk", "keyAlias": "PRIMARY", "surfaceId": "chat.completions",
        "body": CHAT_BODY, "modes": ["openai-python", "openai-sdk", "requests", "curl"]})
    assert res.status_code == 200
    # In the docs' order, as compare always runs them.
    assert [(r["runner"], r["sdk_base_url"], r["base"]) for r in lab.runs] == [
        ("python", "https://pk.test/v1", "https://pk.test"),
        ("node", "https://pk.test/v1", "https://pk.test"),
        ("cli", "https://pk.test/v1", "https://pk.test"),
        ("framework", "https://pk.test/v1", "https://pk.test")]
    assert all(r["headers"] == {"x-portkey-api-key": KEY} for r in lab.runs)
    assert KEY not in res.text


def test_compare_on_tokenshield_gives_the_runners_what_they_built_before(lab):
    lab.client.post("/api/compare", json={
        "profileId": "local", "keyAlias": "PRIMARY", "surfaceId": "chat.completions",
        "body": CHAT_BODY, "modes": ["openai-python", "openai-sdk"]})
    assert [(r["base"], r["sdk_base_url"], r["headers"]) for r in lab.runs] == [
        ("http://gateway.test", "http://gateway.test/v1", {})] * 2


# ── 7. POC runs ────────────────────────────────────────────────────────────


def read_sse(text):
    out = []
    for block in text.split("\n\n"):
        event = re.search(r"^event: (.*)$", block, re.M)
        data = re.search(r"^data: (.*)$", block, re.M)
        if event and data:
            out.append((event.group(1), json.loads(data.group(1))))
    return out


def run(lab, targets, **extra):
    return lab.client.post("/api/scenarios/run", json=dict(
        {"suiteId": "gw-test", "targets": targets}, **extra))


def test_each_target_runs_its_own_model_and_rows_name_the_kind(lab):
    res = run(lab, [
        {"profileId": "local", "keyAlias": "PRIMARY", "model": "bedrock-nova-micro"},
        {"profileId": "kong", "keyAlias": "PRIMARY", "model": "gpt-4o-mini"},
    ], models=["ignored-1", "ignored-2"])
    events = read_sse(res.text)
    start = events[0][1]
    assert start["total"] == 4 and start["models"] == ["bedrock-nova-micro", "gpt-4o-mini"]
    assert start["perTargetModels"] is True
    rows = [d for e, d in events if e == "result"]
    assert [(r["targetLabel"], r["scenarioId"], r["model"], r["gatewayKind"]) for r in rows] == [
        ("Local", "g-chat", "bedrock-nova-micro", "tokenshield"),
        ("Local", "g-msg", "bedrock-nova-micro", "tokenshield"),
        ("Kong", "g-chat", "gpt-4o-mini", "openai-compatible"),
        ("Kong", "g-msg", "gpt-4o-mini", "openai-compatible"),
    ]
    # Kong has no Messages: a row says so, and nothing was sent for it.
    assert rows[3]["notAvailable"] is True and rows[3]["outcome"] == "inconclusive"
    assert rows[3]["exchangeId"] is None
    assert rows[3]["failures"] == [
        "Any OpenAI-compatible gateway does not offer Anthropic Messages here; send Chat "
        "Completions or Responses instead. Nothing was sent."]
    assert [(s["url"], s["body"]["model"]) for s in lab.sent] == [
        ("http://gateway.test/v1/chat/completions", "bedrock-nova-micro"),
        ("http://gateway.test/v1/messages", "bedrock-nova-micro"),
        ("https://kong.test/v1/chat/completions", "gpt-4o-mini"),
    ]
    report = events[-1][1]
    assert report["models"] == ["bedrock-nova-micro", "gpt-4o-mini"]
    assert [(t["label"], t["gatewayKind"], t["model"]) for t in report["targets"]] == [
        ("Local", "tokenshield", "bedrock-nova-micro"), ("Kong", "openai-compatible",
                                                         "gpt-4o-mini")]


def test_without_target_models_the_run_loops_models_as_before(lab):
    events = read_sse(run(lab, [{"profileId": "local", "keyAlias": "PRIMARY"}],
                          models=["m1", "m2"]).text)
    rows = [d for e, d in events if e == "result"]
    assert [(r["model"], r["scenarioId"]) for r in rows] == [
        ("m1", "g-chat"), ("m1", "g-msg"), ("m2", "g-chat"), ("m2", "g-msg")]
    assert all(r["gatewayKind"] == "tokenshield" for r in rows)
    assert events[0][1]["perTargetModels"] is False
    assert "model" not in events[-1][1]["targets"][0]


def test_some_targets_with_a_model_and_some_without_is_refused(lab):
    res = run(lab, [{"profileId": "local", "keyAlias": "PRIMARY", "model": "m"},
                    {"profileId": "kong", "keyAlias": "PRIMARY"}])
    assert res.status_code == 400 and "every target its own" in res.json()["error"]
    assert run(lab, [{"profileId": "kong", "keyAlias": "PRIMARY", "model": 5}]).status_code == 400


def test_a_wif_target_on_another_kind_is_refused_in_a_run(lab):
    res = run(lab, [{"profileId": "lite", "keyAlias": "BOT", "model": "m"}])
    assert res.status_code == 400 and res.json()["code"] == "not_available_for_gateway"


def test_the_poc_export_writes_the_last_run_with_a_per_gateway_summary(lab):
    run(lab, [{"profileId": "local", "keyAlias": "PRIMARY", "model": "ts"},
              {"profileId": "kong", "keyAlias": "PRIMARY", "model": "oc"}], markerKind="ssn")
    res = lab.client.post("/api/scenarios/export", json={"format": "poc"})
    assert res.status_code == 200
    out = res.json()
    assert set(out) == {"jsonPath", "mdPath", "csvPath", "summary"}
    kong = {"label": "Kong", "kind": "openai-compatible",
            "kindLabel": "Any OpenAI-compatible gateway", "model": "oc", "caught": 1,
            "leaked": 0, "blockedBadly": 0, "notTested": 1, "providerRefused": 0}
    local, other = out["summary"]
    assert {k: v for k, v in other.items() if k != "medianMs"} == kong
    assert local["label"] == "Local" and local["kind"] == "tokenshield" and local["caught"] == 2
    assert set(local) == set(kong) | {"medianMs"}

    md = pathlib.Path(out["mdPath"])
    assert md.parent == lab.tmp / "out" and md.name.startswith("gw-test-poc-")
    markdown = md.read_text(encoding="utf-8")
    assert markdown.startswith("# POC report: Gateway test\n")
    assert "- Test value: none" in markdown            # this suite hides no value
    assert "- **Kong**: Any OpenAI-compatible gateway, model `oc`, `https://kong.test`" \
        in markdown
    assert "| Kong | Any OpenAI-compatible gateway | oc | 1 | 0 | 0 | 1 | 0 |" in markdown
    assert "| Scenario | Local | Kong |" in markdown
    assert "| Messages | pass | not available |" in markdown

    csv_lines = pathlib.Path(out["csvPath"]).read_text(encoding="utf-8").splitlines()
    assert csv_lines[0] == ("Suite,Test value,Date,Scenario,Gateway,Type,Model,Outcome,HTTP,"
                            "Verdict,Total ms,Notes")
    assert len(csv_lines) == 1 + 4                      # one row per scenario x gateway
    assert csv_lines[4].startswith("Gateway test,none,")
    assert ",Messages,Kong,Any OpenAI-compatible gateway,oc,not available,,unknown,," \
        in csv_lines[4]
    saved = json.loads(pathlib.Path(out["jsonPath"]).read_text(encoding="utf-8"))
    assert saved["summary"] == out["summary"] and len(saved["results"]) == 4


def test_a_poc_export_with_nothing_run_says_so(lab):
    res = lab.client.post("/api/scenarios/export", json={"format": "poc"})
    assert res.status_code == 400 and res.json()["error"] == "Nothing to export yet."


@pytest.mark.parametrize("body", [None, {}, {"format": "json"}])
def test_the_plain_export_writes_the_last_report_as_before(lab, body):
    run(lab, [{"profileId": "local", "keyAlias": "PRIMARY"},
              {"profileId": "kong", "keyAlias": "PRIMARY"}])
    res = lab.client.post("/api/scenarios/export", **({} if body is None else {"json": body}))
    out = res.json()
    assert set(out) == {"jsonPath", "mdPath"}
    report = lab.app._last_report["value"]
    assert pathlib.Path(out["mdPath"]).read_text(encoding="utf-8") == report_to_markdown(report)
    assert json.loads(pathlib.Path(out["jsonPath"]).read_text(encoding="utf-8")) == report


def _row(label, outcome, verdict="ok", probe=None, ms=10, **extra):
    row = {"targetLabel": label, "outcome": outcome, "verdict": verdict, "totalMs": ms,
           "exchangeId": "e", "model": "m"}
    if probe:
        row["probe"] = {"stage": "input", "location": "x"}
    row.update(extra)
    return row


def test_the_engines_count_matches_the_web_apps():
    """packages/client/src/gateways.ts summariseGatewayColumn, rule for rule,
    with the median over the rows that were sent."""
    report = {"model": "m", "models": ["m"],
              "targets": [{"label": "A", "baseUrl": "u", "gatewayKind": "litellm"}],
              "results": [
                  _row("A", "pass", "guardrail", probe=True, ms=10),
                  _row("A", "fail", "ok", probe=True, ms=20),          # leaked
                  _row("A", "fail", "guardrail", probe=True, ms=30),   # blocked badly
                  _row("A", "fail", "guardrail", ms=40),               # not a probe: leaked
                  _row("A", "inconclusive", "auth", ms=50),
                  _row("A", "error", "transport-error", ms=60),
                  _row("A", "unsupported", "bad-request", ms=70),
                  _row("A", "landmine-present", ms=81),                # in none of the five
                  _row("A", "inconclusive", "unknown", ms=0, notAvailable=True),
              ]}
    assert gateway_summary(report) == [{
        "label": "A", "kind": "litellm", "kindLabel": "LiteLLM Proxy", "model": "m",
        "caught": 1, "leaked": 2, "blockedBadly": 1, "notTested": 3, "providerRefused": 1,
        "medianMs": 45}]


def test_one_target_on_several_models_is_one_column_per_model():
    report = {"model": "m1", "models": ["m1", "m2"],
              "targets": [{"label": "A", "baseUrl": "u"}],
              "results": [_row("A", "pass", model="m1"), _row("A", "fail", model="m2")]}
    assert [(e["label"], e["model"], e["kind"], e["caught"], e["leaked"])
            for e in gateway_summary(report)] == [("A", "m1", "tokenshield", 1, 0),
                                                  ("A", "m2", "tokenshield", 0, 1)]

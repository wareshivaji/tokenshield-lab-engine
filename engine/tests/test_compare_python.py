"""SDK compare: how /api/compare routes each client to its runner.

The runners (engine/pysdk.py, engine/frameworks.py, engine/cliclients.py and
the Node probe) have their own tests. These cover the wiring only, with every
runner replaced by a fake, so no client runs and no gateway is called:

  * `openai-python` / `anthropic-python` go to pysdk, each with the credential
    style that SDK uses by default, and come back as ordinary outcomes;
  * the docs' frameworks and `requests` go to frameworks.py, `curl` and
    `go-openai` to cliclients.py, in the docs' order;
  * the Node modes still go to the probe, and raw HTTP is untouched;
  * a missing package or runner is a 503 that names it, a refused body a 400;
  * /api/config reports the installed version of every client.
"""

import pytest

from engine.config import LabConfig
from engine.pysdk import SdkUnavailable
from engine.registry import TargetRegistry
from engine.store import ExchangeStore

from . import _fakes

KEY = _fakes.KEY
# The runner modules' mode lists, as agreed; patched in so these tests do not
# depend on those modules existing.
FRAMEWORK_MODES = ("langchain", "langgraph", "llamaindex", "litellm", "crewai",
                   "openai-agents", "requests")
CLI_MODES = ("curl", "go-openai")
CHAT_BODY = {"model": "m", "messages": [{"role": "user", "content": "hi"}]}
MESSAGES_BODY = {"model": "claude-haiku-4-5", "max_tokens": 16,
                 "messages": [{"role": "user", "content": "hi"}]}


def attempt(mode, surface, path, status=200, body_text='{"id":"x"}'):
    """One attempt record in the shape both the Node probe and pysdk return."""
    return {
        "surface": surface, "mode": mode, "method": "POST",
        "url": "http://gateway.test" + path,
        "requestHeaders": {"authorization": "Bearer ****", "x-stainless-package-version": "2.30.0"},
        "bodyText": '{"model":"m"}', "status": status, "statusText": "OK",
        "responseHeaders": {"x-request-id": "req-1", "content-type": "application/json"},
        "responseBodyText": body_text,
        "startedAt": "2026-12-23T00:00:00.000Z", "ttfbMs": 5, "totalMs": 9,
    }


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setenv("TSLAB_ENV_FILE", str(tmp_path / "absent.env.local"))
    import engine.app as app
    from fastapi.testclient import TestClient

    env = tmp_path / ".env.local"
    env.write_text("TSLAB_PROFILE_LOCAL=Local|http://gateway.test\n"
                   "TSLAB_KEY_PRIMARY=%s\n" % KEY, encoding="utf-8")
    cfg = LabConfig(env_file=str(env))
    monkeypatch.setattr(app, "_config", cfg)
    monkeypatch.setattr(app, "_registry", TargetRegistry(cfg))
    monkeypatch.setattr(app, "_store", ExchangeStore(50))

    calls = {"sdk": [], "probe": [], "raw": [], "framework": [], "cli": []}

    def fake_run_sdk(sdk, surface_id, base_url, secret, scheme, body, **kw):
        calls["sdk"].append({"sdk": sdk, "surface": surface_id, "base": base_url,
                             "secret": secret, "scheme": scheme, "body": body, **kw})
        path = "/v1/messages" if surface_id == "messages" else "/v1/chat/completions"
        return {"mode": sdk, "ok": True, "result": {"id": "x"},
                "attempts": [attempt(sdk, surface_id, path)],
                "sdkHeaders": ["x-stainless-package-version"]}

    def fake_run_probe(mode, surface_id, body, base_url, secret, **kw):
        calls["probe"].append({"mode": mode, "surface": surface_id})
        return {"mode": mode, "ok": True, "attempts": [attempt(mode, surface_id, "/v1/chat/completions")],
                "sdkHeaders": []}

    def fake_run_framework(mode, surface_id, base_url, secret, body, **kw):
        calls["framework"].append({"mode": mode, "surface": surface_id, "base": base_url,
                                   "secret": secret, "body": body, **kw})
        return {"mode": mode, "ok": True, "attempts": [attempt(mode, surface_id, "/v1/x")],
                "sdkHeaders": []}

    def fake_run_cli(mode, surface_id, base_url, secret, body, **kw):
        calls["cli"].append({"mode": mode, "surface": surface_id, "base": base_url,
                             "secret": secret, "body": body, **kw})
        return {"mode": mode, "ok": True, "attempts": [attempt(mode, surface_id, "/v1/x")],
                "sdkHeaders": []}

    def fake_request(method, url, headers=None, data=None, **_kw):
        calls["raw"].append({"url": url, "headers": dict(headers)})
        return _fakes.FakeResponse(200, _fakes.CHAT_OK, _fakes.OK_HEADERS)

    monkeypatch.setattr(app, "run_sdk", fake_run_sdk)
    monkeypatch.setattr(app, "run_probe", fake_run_probe)
    monkeypatch.setattr(app, "FRAMEWORK_MODES", FRAMEWORK_MODES)
    monkeypatch.setattr(app, "run_framework", fake_run_framework)
    monkeypatch.setattr(app, "CLI_MODES", CLI_MODES)
    monkeypatch.setattr(app, "run_cli", fake_run_cli)
    monkeypatch.setattr("engine.transport.requests.request", fake_request)
    return app, TestClient(app.app), calls


def compare(client, surface_id, body, modes, **extra):
    return client.post("/api/compare", json=dict(
        {"profileId": "local", "keyAlias": "PRIMARY", "surfaceId": surface_id,
         "body": body, "modes": modes}, **extra))


def test_openai_python_goes_to_pysdk_with_a_bearer_credential(lab):
    _app, client, calls = lab
    res = compare(client, "chat.completions", CHAT_BODY, ["openai-python"], maxRetries=2)
    assert res.status_code == 200
    [call] = calls["sdk"]
    assert call["sdk"] == "openai-python" and call["surface"] == "chat.completions"
    assert call["scheme"] == "bearer"
    assert call["secret"] == KEY and call["base"] == "http://gateway.test"
    assert call["body"] == CHAT_BODY and call["max_retries"] == 2
    assert calls["probe"] == []
    [outcome] = res.json()["outcomes"]
    assert outcome["mode"] == "openai-python" and outcome["ok"] is True
    assert outcome["attempts"][0]["response"]["status"] == 200
    assert outcome["attempts"][0]["credential"]["kind"] == "api_key"
    assert KEY not in res.text


def test_anthropic_python_sends_x_api_key_like_anthropic_clients_do(lab):
    _app, client, calls = lab
    res = compare(client, "messages", MESSAGES_BODY, ["anthropic-python"])
    assert res.status_code == 200
    assert calls["sdk"][0]["scheme"] == "x-api-key"
    assert res.json()["outcomes"][0]["mode"] == "anthropic-python"


def test_the_scheme_picker_steers_raw_http_only(lab):
    """As with the Node SDKs: the target's scheme does not change how an SDK
    sends its credential, so the comparison is against what a customer's SDK
    really does."""
    _app, client, calls = lab
    compare(client, "chat.completions", CHAT_BODY, ["raw", "openai-python"], scheme="x-api-key")
    assert "x-api-key" in calls["raw"][0]["headers"]
    assert calls["sdk"][0]["scheme"] == "bearer"


def test_raw_node_and_python_run_in_the_order_offered(lab):
    _app, client, calls = lab
    res = compare(client, "chat.completions", CHAT_BODY,
                  ["openai-python", "openai-sdk", "raw"])
    assert [o["mode"] for o in res.json()["outcomes"]] == ["raw", "openai-python", "openai-sdk"]
    assert [c["mode"] for c in calls["probe"]] == ["openai-sdk"]
    assert [c["sdk"] for c in calls["sdk"]] == ["openai-python"]
    assert len(calls["raw"]) == 1


def test_a_python_sdk_is_not_offered_on_another_vendors_api(lab):
    _app, client, calls = lab
    res = compare(client, "chat.completions", CHAT_BODY, ["anthropic-python"])
    assert res.status_code == 400
    assert "openai-python" in res.json()["error"]
    assert calls["sdk"] == []


def test_a_missing_package_is_a_503_that_names_it(lab, monkeypatch):
    app, client, _calls = lab

    def missing(*_a, **_kw):
        raise SdkUnavailable("anthropic")
    monkeypatch.setattr(app, "run_sdk", missing)
    res = compare(client, "messages", MESSAGES_BODY, ["anthropic-python"])
    assert res.status_code == 503
    assert "anthropic" in res.json()["error"] and "pip install" in res.json()["error"]


def test_a_body_pysdk_refuses_is_a_400(lab, monkeypatch):
    app, client, _calls = lab

    def refused(*_a, **_kw):
        raise ValueError("body must be a JSON object for the Python SDKs")
    monkeypatch.setattr(app, "run_sdk", refused)
    res = compare(client, "chat.completions", ["not", "an", "object"], ["openai-python"])
    assert res.status_code == 400
    assert "JSON object" in res.json()["error"]


def test_config_reports_every_sdk_version(lab, monkeypatch):
    app, client, _calls = lab
    monkeypatch.setattr(app, "sdk_versions",
                        lambda: {"openai-python": "2.30.0", "anthropic-python": None})
    monkeypatch.setattr(app, "_node_sdk_version",
                        lambda pkg: {"openai": "4.104.0", "@anthropic-ai/sdk": "0.32.1"}[pkg])
    monkeypatch.setattr(app, "framework_versions",
                        lambda: {"langchain": "0.3.1", "crewai": None})
    monkeypatch.setattr(app, "cli_versions", lambda: {"curl": "8.9.1", "go-openai": None})
    versions = client.get("/api/config").json()["sdkVersions"]
    assert versions == {"openai-sdk": "4.104.0", "anthropic-sdk": "0.32.1",
                        "openai-python": "2.30.0", "anthropic-python": None,
                        "langchain": "0.3.1", "crewai": None,
                        "curl": "8.9.1", "go-openai": None}


def test_a_framework_goes_to_frameworks_with_the_key_and_retries(lab):
    _app, client, calls = lab
    res = compare(client, "chat.completions", CHAT_BODY, ["langchain"], maxRetries=1)
    assert res.status_code == 200
    [call] = calls["framework"]
    assert call["mode"] == "langchain" and call["surface"] == "chat.completions"
    assert call["secret"] == KEY and call["base"] == "http://gateway.test"
    assert call["body"] == CHAT_BODY and call["max_retries"] == 1
    assert calls["sdk"] == calls["probe"] == calls["cli"] == []
    [outcome] = res.json()["outcomes"]
    assert outcome["mode"] == "langchain" and outcome["ok"] is True
    assert outcome["attempts"][0]["credential"]["kind"] == "api_key"
    assert KEY not in res.text


def test_curl_and_go_go_to_the_cli_runner_without_a_retry_setting(lab):
    _app, client, calls = lab
    res = compare(client, "chat.completions", CHAT_BODY, ["go-openai", "curl"])
    assert res.status_code == 200
    assert [c["mode"] for c in calls["cli"]] == ["curl", "go-openai"]
    assert all(c["secret"] == KEY and "max_retries" not in c for c in calls["cli"])
    assert calls["framework"] == []


def test_every_chat_client_runs_once_in_the_docs_order(lab):
    _app, client, calls = lab
    docs_order = ["raw", "openai-python", "langchain", "openai-sdk", "curl", "requests",
                  "langgraph", "llamaindex", "go-openai", "litellm", "crewai",
                  "openai-agents"]
    res = compare(client, "chat.completions", CHAT_BODY, list(reversed(docs_order)))
    assert [o["mode"] for o in res.json()["outcomes"]] == docs_order
    assert [c["mode"] for c in calls["framework"]] == [
        "langchain", "requests", "langgraph", "llamaindex", "litellm", "crewai",
        "openai-agents"]
    assert [c["mode"] for c in calls["cli"]] == ["curl", "go-openai"]
    assert [c["mode"] for c in calls["probe"]] == ["openai-sdk"]
    assert [c["sdk"] for c in calls["sdk"]] == ["openai-python"]


def test_responses_offers_only_the_docs_four(lab):
    _app, client, calls = lab
    res = compare(client, "responses", {"model": "m", "input": "hi"},
                  ["requests", "curl", "langchain", "openai-sdk", "openai-python"])
    assert [o["mode"] for o in res.json()["outcomes"]] == [
        "openai-python", "openai-sdk", "curl", "requests"]
    assert [c["mode"] for c in calls["framework"]] == ["requests"]
    refused = compare(client, "responses", {"model": "m", "input": "hi"}, ["langchain"])
    assert refused.status_code == 400


def test_a_client_whose_runner_is_not_there_is_a_503(lab, monkeypatch):
    app, client, calls = lab
    monkeypatch.setattr(app, "FRAMEWORK_MODES", ())
    res = compare(client, "chat.completions", CHAT_BODY, ["litellm"])
    assert res.status_code == 503
    assert "litellm" in res.json()["error"]
    assert calls["framework"] == []


def test_a_missing_framework_package_is_a_503_and_a_refused_body_a_400(lab, monkeypatch):
    app, client, _calls = lab

    def missing(*_a, **_kw):
        raise SdkUnavailable("crewai")
    monkeypatch.setattr(app, "run_framework", missing)
    res = compare(client, "chat.completions", CHAT_BODY, ["crewai"])
    assert res.status_code == 503 and "crewai" in res.json()["error"]

    def refused(*_a, **_kw):
        raise ValueError("body must be a JSON object")
    monkeypatch.setattr(app, "run_cli", refused)
    res = compare(client, "chat.completions", CHAT_BODY, ["curl"])
    assert res.status_code == 400 and "JSON object" in res.json()["error"]


def test_a_node_package_that_is_not_beside_the_repo_reads_as_none(tmp_path, monkeypatch):
    import engine.app as app
    monkeypatch.setattr(app, "DEFAULT_PROBE",
                        str(tmp_path / "packages" / "probe" / "dist" / "probe.js"))
    assert app._node_sdk_version("openai") is None
    pkg = tmp_path / "node_modules" / "@anthropic-ai" / "sdk"
    pkg.mkdir(parents=True)
    (pkg / "package.json").write_text('{"version": "0.32.1"}', encoding="utf-8")
    assert app._node_sdk_version("@anthropic-ai/sdk") == "0.32.1"

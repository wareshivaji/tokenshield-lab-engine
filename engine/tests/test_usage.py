"""The OTEL usage check, against a fake ClickHouse.

No test reaches a ClickHouse. `ClickHouse` takes a `post` seam, and the fake
answers with the shapes ClickHouse's HTTP interface sends for `FORMAT JSON`
(rows under `data`, UInt64 quoted) and for its errors (`Code: N. DB::Exception:
... (NAME)`). The row's attribute keys are the ones the gateway writes
(cloudgov-ai-gateway internal/billing/collector.go, otelSpanFromEvent).

The read-only rules are asserted on every query the fake receives, not in one
test: a SELECT, `readonly=1`, and the request id as a parameter - never inside
the SQL text.
"""
import json

import pytest

from engine.config import LabConfig
from engine.store import ExchangeStore
from engine.registry import TargetRegistry
from engine.usage import ClickHouse, TABLE, lookup_usage

RID = "rid-7f3a9c"
PASSWORD = "not-a-real-password-9q8w"
SETTINGS = {"url": "https://ch.test:8443", "database": "cloudgov", "user": "lab_reader",
            "password": PASSWORD, "variable": "TSLAB_CLICKHOUSE_LOCAL"}


def exchange(status=200, path="/v1/chat/completions", body=None, request_id=RID,
             response_body=None, credential=None, chunks=None, method="POST"):
    headers = {"content-type": "application/json"}
    if request_id:
        headers["x-request-id"] = request_id
    response = {"status": status, "statusText": "", "headers": headers}
    if response_body is not None:
        response["body"] = response_body
    if chunks is not None:
        response["chunks"] = chunks
    out = {
        "id": "ex-1", "profileId": "local", "keyAlias": "PRIMARY", "authScheme": "bearer",
        "surface": "chat.completions", "mode": "raw",
        "request": {"method": method, "url": "http://gateway.test" + path, "path": path,
                    "headers": {}, "body": body if body is not None else {"model": "m"}},
        "response": response,
        "timings": {"startedAt": "2026-12-23T10:00:00.250Z", "ttfbMs": 1, "totalMs": 2},
    }
    if credential is not None:
        out["credential"] = credential
    return out


OK_BODY = {"usage": {"prompt_tokens": 12, "completion_tokens": 5, "total_tokens": 17}}


def row(**attrs):
    base = {
        "gen_ai.operation.name": "chat", "gen_ai.provider.name": "aws.bedrock",
        "gen_ai.request.model": "m", "gen_ai.response.model": "amazon.nova-micro-v1:0",
        "gen_ai.usage.input_tokens": "12", "gen_ai.usage.output_tokens": "5",
        "gen_ai.usage.cache_read.input_tokens": "0", "http.route": "/v1/chat/completions",
        "http.response.status_code": "200", "tokenshield.request_id": RID,
        "tokenshield.cost_usd": "0.0000137", "tokenshield.auth.method": "api_key",
        "tokenshield.request.type": "standard", "tokenshield.span.type": "chat_completion",
    }
    base.update(attrs)
    return {"ts": "2026-12-23 10:00:00.251", "TraceId": "t1", "SpanId": "s1",
            "SpanName": "chat m", "SpanKind": "Server", "ServiceName": "tokenshield-gateway",
            "ResourceAttributes": {"service.name": "tokenshield-gateway"},
            "SpanAttributes": base, "Duration": "820000000", "StatusCode": "Unset",
            "StatusMessage": "", "RequestBodyLength": "0", "ResponseBodyLength": "0",
            "ToolCallsLength": "0"}


class Reply:
    def __init__(self, status=200, payload=None, text=None):
        self.status_code = status
        self._payload = payload
        self.text = text if text is not None else json.dumps(payload)

    def json(self):
        if self._payload is None:
            raise ValueError("not json")
        return self._payload


def rows(*items):
    return Reply(200, {"meta": [], "data": list(items), "rows": len(items)})


def old_rows(n):
    return Reply(200, {"meta": [], "data": [{"n": str(n)}], "rows": 1})


class FakeClickHouse:
    """Answers the span query and the old-usage query from separate scripts,
    and checks the read-only rules on every call."""

    def __init__(self, spans, old=None):
        self.spans = list(spans)
        self.old = list(old or [old_rows(1)])
        self.calls = []

    def post(self, url, params=None, data=None, headers=None, timeout=None):
        sql = data.decode("utf-8")
        self.calls.append({"url": url, "params": dict(params), "sql": sql,
                           "headers": dict(headers)})
        assert sql.lstrip().upper().startswith("SELECT")
        assert params["readonly"] == "1"
        assert params["database"] == "cloudgov"
        assert params["param_rid"] == RID and RID not in sql
        assert "{rid:String}" in sql
        assert PASSWORD not in url and PASSWORD not in json.dumps(params)
        assert headers["X-ClickHouse-Key"] == PASSWORD
        script = self.old if "FROM ai_gateway_usage" in sql else self.spans
        return script.pop(0) if len(script) > 1 else script[0]


class Clock:
    def __init__(self):
        self.t = 0.0
        self.sleeps = 0

    def now(self):
        return self.t

    def sleep(self, seconds):
        self.sleeps += 1
        self.t += seconds


def run(ex, fake, settings=SETTINGS):
    clock = Clock()
    result = lookup_usage(ex, settings, "local", ClickHouse(settings, post=fake.post),
                          sleep=clock.sleep, clock=clock.now)
    return result, clock


# ── found ──────────────────────────────────────────────────────────────────


def test_found_reads_the_row_and_every_check_passes():
    fake = FakeClickHouse([rows(row())])
    result, clock = run(exchange(response_body=OK_BODY), fake)

    assert result["status"] == "found"
    assert result["requestId"] == RID and result["table"] == TABLE
    assert clock.sleeps == 0 and result["waitedMs"] == 0
    span = result["span"]
    assert span["timestamp"] == "2026-12-23T10:00:00.251Z"
    assert span["durationMs"] == 820.0
    assert (span["httpStatus"], span["inputTokens"], span["outputTokens"]) == (200, 12, 5)
    assert span["costUsd"] == 0.0000137 and span["authMethod"] == "api_key"
    assert span["bodies"] == {"requestBody": 0, "responseBody": 0, "toolCalls": 0}
    assert [c["ok"] for c in result["checks"]] == [True] * 9, result["checks"]
    assert all(isinstance(c["expected"], (str, type(None))) for c in result["checks"])
    cost = next(c for c in result["checks"] if c["name"].startswith("Cost"))
    assert cost["actual"] == "0.0000137"    # as the gateway wrote it, no exponent


def test_the_query_window_is_fifteen_minutes_either_side():
    fake = FakeClickHouse([rows(row())])
    run(exchange(response_body=OK_BODY), fake)
    params = fake.calls[0]["params"]
    assert (params["param_from"], params["param_to"]) == ("2026-12-23 09:45:00.250",
                                                          "2026-12-23 10:15:00.250")


def test_pending_then_found_polls_once_a_second():
    fake = FakeClickHouse([rows(), rows(), rows(row())])
    result, clock = run(exchange(response_body=OK_BODY), fake)
    assert result["status"] == "found"
    assert clock.sleeps == 2 and result["waitedMs"] == 2000


def test_still_missing_after_twelve_seconds_is_pending_and_says_if_the_old_row_is_there():
    fake = FakeClickHouse([rows()], old=[old_rows(1)])
    result, clock = run(exchange(response_body=OK_BODY), fake)
    assert result["status"] == "pending"
    assert clock.t <= 12 and result["waitedMs"] >= 11000
    assert "old usage row IS there" in result["message"]
    assert result["span"] is None and result["checks"][0]["ok"] is True

    fake = FakeClickHouse([rows()], old=[old_rows(0)])
    result, _ = run(exchange(response_body=OK_BODY), fake)
    assert "not there either" in result["message"]


def test_a_classifier_row_is_never_the_one_compared():
    """Smart routing writes a classifier row under the same request id."""
    classifier = row(**{"tokenshield.request.type": "classifier",
                        "gen_ai.usage.input_tokens": "999"})
    fake = FakeClickHouse([rows(classifier, row())])
    result, _ = run(exchange(response_body=OK_BODY), fake)
    assert result["status"] == "found" and result["span"]["inputTokens"] == 12

    fake = FakeClickHouse([rows(classifier)])
    result, _ = run(exchange(response_body=OK_BODY), fake)
    assert result["status"] == "pending"
    # And the SQL excludes it too, so the row limit is never spent on one.
    assert "tokenshield.request.type'] != 'classifier'" in fake.calls[0]["sql"]


# ── checks that do not match ──────────────────────────────────────────────


def test_mismatches_are_named_in_the_message():
    fake = FakeClickHouse([rows(row(**{"gen_ai.usage.output_tokens": "6",
                                       "tokenshield.cost_usd": "0"}))])
    result, _ = run(exchange(response_body=OK_BODY), fake)
    failed = [c["name"] for c in result["checks"] if c["ok"] is False]
    assert failed == ["Output tokens match", "Cost recorded on success"]
    assert "2 checks did not match" in result["message"]


def test_a_wif_call_expects_workload_identity():
    wif = {"kind": "wif", "provider": "aws", "authMethod": "workload_identity"}
    fake = FakeClickHouse([rows(row())])
    result, _ = run(exchange(response_body=OK_BODY, credential=wif), fake)
    auth = next(c for c in result["checks"] if c["name"] == "Sign-in method matches")
    assert (auth["expected"], auth["actual"], auth["ok"]) == ("workload_identity", "api_key",
                                                              False)


def test_a_4xx_stays_unset_and_has_no_cost_check():
    """collector.go otelStatusCode: only a 5xx is Error."""
    blocked = row(**{"http.response.status_code": "400", "tokenshield.cost_usd": "0"})
    fake = FakeClickHouse([rows(blocked)])
    result, _ = run(exchange(status=400, response_body={"error": {"code": "bad"}}), fake)
    by_name = {c["name"]: c for c in result["checks"]}
    status_check = by_name["Span status follows OTEL (Error only on 5xx)"]
    assert (status_check["expected"], status_check["ok"]) == ("Unset", True)
    assert by_name["Cost recorded on success"]["ok"] is None
    # No usage in an error body: nothing to compare, which is not a failure.
    assert by_name["Input tokens match"]["ok"] is None


def test_a_5xx_must_be_error():
    fake = FakeClickHouse([rows(row(**{"http.response.status_code": "502"}))])
    result, _ = run(exchange(status=502, response_body={"error": {"code": "x"}}), fake)
    check = next(c for c in result["checks"] if c["name"].startswith("Span status"))
    assert (check["expected"], check["actual"], check["ok"]) == ("Error", "Unset", False)


def test_a_streamed_answer_reads_usage_from_its_last_usage_frame():
    chunks = [{"seq": 0, "t": 1, "raw": "{}", "parsed": {"choices": []}},
              {"seq": 1, "t": 2, "raw": "{}", "parsed": {"usage": {"prompt_tokens": 12,
                                                                   "completion_tokens": 5}}},
              {"seq": 2, "t": 3, "raw": "[DONE]", "done": True}]
    fake = FakeClickHouse([rows(row())])
    result, _ = run(exchange(chunks=chunks), fake)
    by_name = {c["name"]: c for c in result["checks"]}
    assert by_name["Input tokens match"]["ok"] is True
    assert by_name["Output tokens match"]["ok"] is True


def test_responses_usage_is_read_from_response_completed():
    chunks = [{"seq": 0, "t": 1, "raw": "{}", "parsed": {
        "type": "response.completed",
        "response": {"usage": {"input_tokens": 12, "output_tokens": 5}}}}]
    fake = FakeClickHouse([rows(row(**{"http.route": "/v1/responses"}))])
    result, _ = run(exchange(path="/v1/responses", chunks=chunks), fake)
    assert all(c["ok"] is not False for c in result["checks"]), result["checks"]


# ── ClickHouse errors ──────────────────────────────────────────────────────


def test_a_missing_table_is_a_plain_sentence():
    fake = FakeClickHouse([Reply(404, text="Code: 60. DB::Exception: Unknown table expression "
                                           "identifier 'ai_gateway_otel_spans' in scope "
                                           "SELECT ... (UNKNOWN_TABLE) (version 25.8.1.1)")])
    result, _ = run(exchange(response_body=OK_BODY), fake)
    assert result["status"] == "error"
    assert result["message"].startswith("The table ai_gateway_otel_spans does not exist in "
                                        "database cloudgov")


def test_an_auth_error_names_the_setting_and_never_the_password():
    fake = FakeClickHouse([Reply(516, text="Code: 516. DB::Exception: lab_reader: "
                                           "Authentication failed: password is incorrect, or "
                                           "there is no user with such name. "
                                           "(AUTHENTICATION_FAILED)")])
    result, _ = run(exchange(response_body=OK_BODY), fake)
    assert result["status"] == "error"
    assert result["message"] == ("ClickHouse refused the user or password in "
                                 "TSLAB_CLICKHOUSE_LOCAL.")
    assert PASSWORD not in json.dumps(result)


def test_an_unreachable_server_is_an_error_not_a_crash():
    import requests

    def post(*_a, **_k):
        raise requests.exceptions.ConnectionError("refused")
    result = lookup_usage(exchange(response_body=OK_BODY), SETTINGS, "local",
                          ClickHouse(SETTINGS, post=post), sleep=lambda s: None)
    assert result["status"] == "error"
    assert "Cannot reach the ClickHouse server in TSLAB_CLICKHOUSE_LOCAL" in result["message"]


# ── answered without a query ──────────────────────────────────────────────


@pytest.mark.parametrize("ex,fragment", [
    (exchange(path="/v1/messages"), "only for POST /v1/chat/completions and /v1/responses"),
    (exchange(path="/v1/models", method="GET"), "only for POST"),
    (exchange(status=401, response_body={"error": {"code": "invalid_identity_token"}}),
     "refused this request at sign-in"),
    (exchange(status=403, response_body={"error": {"code": "jwt_key_mapping_required"}}),
     "jwt_key_mapping_required"),
    (exchange(status=400, response_body={"error": {"code": "ambiguous_credentials"}}),
     "ambiguous_credentials"),
    (exchange(status=429, response_body={"error": "rate limit exceeded", "retry_after": 1}),
     "rate limiter"),
    (exchange(status=429, response_body={"error": {"code": "rate_limit_exceeded"}}),
     "rate limiter"),
    (exchange(request_id=None, status=502), "no X-Request-ID"),
    (exchange(status=0, request_id=None), "got no answer"),
])
def test_not_recorded_paths_never_query(ex, fragment):
    fake = FakeClickHouse([rows(row())])
    result, _ = run(ex, fake)
    assert result["status"] == "not_recorded", result
    assert fragment in result["message"]
    assert fake.calls == []


def test_a_budget_429_is_recorded_so_it_is_looked_up():
    """RecordBudgetRejection writes a usage row; only the rate limiter does not."""
    fake = FakeClickHouse([rows(row(**{"http.response.status_code": "429"}))])
    result, _ = run(exchange(status=429, response_body={"error": {"code": "budget_exceeded"}}),
                    fake)
    assert result["status"] == "found" and fake.calls


def test_no_clickhouse_settings_is_not_configured_and_names_the_variable():
    result = lookup_usage(exchange(response_body=OK_BODY), None, "prod-us")
    assert result["status"] == "not_configured"
    assert "TSLAB_CLICKHOUSE_PROD_US=" in result["message"]


# ── the route ──────────────────────────────────────────────────────────────


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setenv("TSLAB_ENV_FILE", str(tmp_path / "absent.env.local"))
    import engine.app as app
    from fastapi.testclient import TestClient

    env = tmp_path / ".env.local"
    env.write_text("TSLAB_PROFILE_LOCAL=Local|http://gateway.test\n"
                   "TSLAB_CLICKHOUSE_LOCAL=https://ch.test:8443|cloudgov|lab_reader|%s\n"
                   % PASSWORD, encoding="utf-8")
    cfg = LabConfig(env_file=str(env))
    store = ExchangeStore(10)
    monkeypatch.setattr(app, "_config", cfg)
    monkeypatch.setattr(app, "_registry", TargetRegistry(cfg))
    monkeypatch.setattr(app, "_store", store)
    return app, TestClient(app.app), store


def test_the_route_answers_for_a_stored_exchange(lab, monkeypatch):
    app, client, store = lab
    store.add(exchange(path="/v1/messages"))
    res = client.post("/api/usage/lookup", json={"exchangeId": "ex-1"})
    assert res.status_code == 200
    assert res.json()["status"] == "not_recorded"
    config = client.get("/api/config").json()
    assert config["profiles"][0]["usageLookup"] is True
    assert PASSWORD not in json.dumps(config) and "ch.test" not in json.dumps(config)


def test_the_route_refuses_a_missing_or_unknown_exchange(lab):
    _, client, _ = lab
    assert client.post("/api/usage/lookup", json={}).status_code == 400
    assert client.post("/api/usage/lookup", json={"exchangeId": "nope"}).status_code == 404

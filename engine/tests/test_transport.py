"""Transport, and the property that matters most: no credential in an Exchange.

The `Exchange` is what the UI renders, what the history endpoint serves, and
what a report is built from. A credential that reaches it reaches all three, so
that property is asserted on a whole serialised record rather than field by
field - a future field would escape a field-by-field check.
"""
import json

import pytest

from engine.transport import Transport, round2

KEY = "cg-ak-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEABCD"
PROFILE = {"id": "t", "label": "Test", "baseUrl": "http://127.0.0.1:9"}
SURFACE = {"id": "chat.completions", "path": "/v1/chat/completions", "method": "POST",
           "family": "openai", "needsModel": True}


# ── the JavaScript rounding trap ───────────────────────────────────────────


@pytest.mark.parametrize(
    "value,expected",
    [
        (1.005, 1.0),   # float64 makes this 100.49999999999999 before rounding
        (2.675, 2.68),  # Python's round() gives 2.67 here - banker's rounding
        (0.005, 0.01),
        (1.234, 1.23),
        (0.0, 0.0),
    ],
)
def test_round2_matches_javascript_math_round(value, expected):
    """Math.round is half-up toward positive infinity: floor(v + 0.5). Python's
    round() is banker's rounding and diverges. The same mismatch produced a real
    divergence when this was ported to Go, caught only by a golden comparison."""
    assert round2(value) == expected


# ── what gets recorded, and what must not ─────────────────────────────────


def test_no_credential_appears_anywhere_in_an_exchange():
    """The whole point. The target is a closed port, so this exercises the
    transport-error path - which is the path most likely to echo the request
    back in a message."""
    t = Transport(PROFILE, key_alias="PRIMARY", secret=KEY, scheme="bearer", timeout_ms=1500)
    ex = t.call(SURFACE, {"model": "m", "messages": [{"role": "user", "content": "hi"}]})

    blob = json.dumps(ex, ensure_ascii=False)
    assert KEY not in blob
    assert KEY[10:-4] not in blob          # not even the middle
    assert "cg-ak-FAKE…ABCD" in blob      # but it IS masked, not merely absent


def test_a_body_credential_is_masked_in_the_record_but_sent_intact():
    """Redaction produces a copy. If it mutated the body, the lab would be
    recording a request it did not send."""
    body = {"model": "m", "tools": [{"type": "mcp", "headers": {"Authorization": "Bearer " + KEY}}]}
    t = Transport(PROFILE, key_alias="P", secret=None, scheme="none", timeout_ms=1500)
    ex = t.call(SURFACE, body)

    assert KEY not in json.dumps(ex, ensure_ascii=False)
    # The caller's object is untouched.
    assert body["tools"][0]["headers"]["Authorization"] == "Bearer " + KEY


def test_an_unauthenticated_call_does_not_claim_a_key_was_used():
    """The unauthenticated probes run on the same transport as authenticated
    ones. Recording them as "used key X" would be a lie the exchange log then
    repeats."""
    t = Transport(PROFILE, key_alias="PRIMARY", secret=None, scheme="none", timeout_ms=1500)
    ex = t.call(SURFACE, {"model": "m"})
    assert ex["keyAlias"] is None
    assert ex["authScheme"] == "none"


def test_an_authenticated_call_records_which_key_and_how():
    t = Transport(PROFILE, key_alias="PRIMARY", secret=KEY, scheme="x-api-key", timeout_ms=1500)
    ex = t.call(SURFACE, {"model": "m"})
    assert ex["keyAlias"] == "PRIMARY"
    assert ex["authScheme"] == "x-api-key"
    assert "x-api-key" in ex["request"]["headers"]


def test_the_target_is_stamped_on_every_record():
    """The most expensive class of past bug was "which target did that run go
    to?", so it is on every single record rather than inferred from context."""
    t = Transport(PROFILE, secret=None, scheme="none", timeout_ms=1500)
    ex = t.call(SURFACE, {"model": "m"})
    assert ex["profileId"] == "t"
    assert ex["profileLabel"] == "Test"
    assert ex["baseUrl"] == "http://127.0.0.1:9"


# ── the transport-error path ───────────────────────────────────────────────


def test_a_refused_connection_names_the_cause_not_the_symptom():
    """"answered nothing" was the old wording, and it hid a refused connection,
    a DNS failure and a timeout behind one sentence. That mistake was made
    three times in this project before the wording was fixed."""
    t = Transport(PROFILE, secret=None, scheme="none", timeout_ms=1500)
    ex = t.call(SURFACE, {"model": "m"})

    assert "transportError" in ex
    assert ex["verdict"]["kind"] == "transport-error"
    assert "response" not in ex
    assert ex["timings"]["ttfbMs"] == 0
    assert ex["timings"]["totalMs"] >= 0
    assert ex["gateway"] == {}


def test_a_transport_error_still_produces_a_complete_record():
    """A failed call is evidence too, so the record must be readable rather than
    half-populated."""
    t = Transport(PROFILE, secret=None, scheme="none", timeout_ms=1500)
    ex = t.call(SURFACE, {"model": "m"})
    for field in ("id", "profileId", "surface", "mode", "request", "timings", "gateway", "verdict"):
        assert field in ex, field


# ── the API-key path on the wire, pinned ───────────────────────────────────
#
# Workload identity was added beside the API-key path. These pin what a
# `cg-ak-` key sends, header by header and in order, so that addition cannot
# have changed one byte of it.

WIF_TOKEN = "ts-aws-v1.dG9rZW5zaGllbGQ6b3JnOnRzX2FiYw.aHR0cHM6Ly9zdHMuYW1hem9uYXdzLmNvbS9XYZ1"
WIF_CREDENTIAL = {"kind": "wif", "provider": "aws", "authMethod": "workload_identity"}


class _Reply:
    status_code = 200
    reason = "OK"
    headers = {"Content-Type": "application/json", "X-Request-ID": "req-1"}
    text = '{"ok":true}'
    ok = True


def _capture(monkeypatch):
    sent = []

    def fake(method, url, headers=None, data=None, **_kw):
        sent.append({"method": method, "url": url, "headers": list(headers.items()),
                     "data": data})
        return _Reply()
    monkeypatch.setattr("engine.transport.requests.request", fake)
    return sent


def test_an_api_key_on_bearer_sends_exactly_these_headers(monkeypatch):
    sent = _capture(monkeypatch)
    ex = Transport(PROFILE, "PRIMARY", KEY, "bearer").call(SURFACE, {"model": "m"})
    assert sent[0]["headers"] == [
        ("Accept", "application/json"),
        ("User-Agent", "tokenshield-lab/0.1.0"),
        ("Content-Type", "application/json"),
        ("Authorization", "Bearer " + KEY),
    ]
    assert sent[0]["data"] == b'{"model":"m"}'
    assert ex["credential"] == {"kind": "api_key", "authMethod": "api_key"}


def test_an_api_key_on_x_api_key_sends_exactly_these_headers(monkeypatch):
    sent = _capture(monkeypatch)
    Transport(PROFILE, "PRIMARY", KEY, "x-api-key").call(SURFACE, {"model": "m"})
    assert sent[0]["headers"] == [
        ("Accept", "application/json"),
        ("User-Agent", "tokenshield-lab/0.1.0"),
        ("Content-Type", "application/json"),
        ("x-api-key", KEY),
    ]


def test_the_streaming_path_sends_the_same_credential_header(monkeypatch):
    sent = _capture(monkeypatch)
    Transport(PROFILE, "PRIMARY", KEY, "bearer").stream(
        "chat.completions", "POST", "/v1/chat/completions", body={"model": "m"})
    assert sent[0]["headers"] == [
        ("Accept", "text/event-stream"),
        ("User-Agent", "tokenshield-lab/0.1.0"),
        ("Content-Type", "application/json"),
        ("Authorization", "Bearer " + KEY),
    ]


def test_a_wif_token_goes_out_whole_and_is_recorded_masked(monkeypatch):
    sent = _capture(monkeypatch)
    ex = Transport(PROFILE, "BOT", WIF_TOKEN, "bearer", credential=WIF_CREDENTIAL).call(
        SURFACE, {"model": "m"})
    assert dict(sent[0]["headers"])["Authorization"] == "Bearer " + WIF_TOKEN
    assert ex["credential"] == WIF_CREDENTIAL
    assert ex["request"]["headers"]["Authorization"] == "Bearer ts-aws-v1.…XYZ1"
    assert WIF_TOKEN not in json.dumps(ex, ensure_ascii=False)


def test_no_credential_presented_means_no_credential_recorded(monkeypatch):
    _capture(monkeypatch)
    ex = Transport(PROFILE, "BOT", WIF_TOKEN, "bearer", credential=WIF_CREDENTIAL).send(
        "health", "GET", "/health", auth="none")
    assert "credential" not in ex


def test_a_per_call_key_is_recorded_as_a_key_even_on_a_wif_transport(monkeypatch):
    """Minting presents the management key while the target carries its own."""
    _capture(monkeypatch)
    ex = Transport(PROFILE, "BOT", WIF_TOKEN, "bearer", credential=WIF_CREDENTIAL).send(
        "keys.create", "POST", "/api/v1/management/api-keys", body={"name": "x"},
        secret="cg-mk-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEWXYZ")
    assert ex["credential"] == {"kind": "api_key", "authMethod": "api_key"}


# ── anthropic-version on /v1/messages, and only there ─────────────────────

MESSAGES = {"id": "messages", "path": "/v1/messages", "method": "POST",
            "family": "anthropic", "needsModel": True}
RESPONSES = {"id": "responses", "path": "/v1/responses", "method": "POST",
             "family": "openai", "needsModel": True}


def test_messages_gets_the_anthropic_version_every_claude_client_sends(monkeypatch):
    sent = _capture(monkeypatch)
    ex = Transport(PROFILE, "PRIMARY", KEY, "x-api-key").call(MESSAGES, {"model": "m"})
    assert sent[0]["headers"] == [
        ("Accept", "application/json"),
        ("User-Agent", "tokenshield-lab/0.1.0"),
        ("Content-Type", "application/json"),
        ("anthropic-version", "2023-06-01"),
        ("x-api-key", KEY),
    ]
    assert ex["request"]["headers"]["anthropic-version"] == "2023-06-01"


def test_a_streamed_messages_call_gets_it_too(monkeypatch):
    sent = _capture(monkeypatch)
    Transport(PROFILE, "PRIMARY", KEY, "x-api-key").stream(
        "messages", "POST", "/v1/messages", body={"model": "m", "stream": True})
    assert dict(sent[0]["headers"])["anthropic-version"] == "2023-06-01"


def test_a_callers_own_anthropic_version_is_kept_and_not_doubled(monkeypatch):
    sent = _capture(monkeypatch)
    Transport(PROFILE, "PRIMARY", KEY, "x-api-key").call(
        MESSAGES, {"model": "m"}, headers={"Anthropic-Version": "2099-01-01"})
    versions = [(k, v) for k, v in sent[0]["headers"] if k.lower() == "anthropic-version"]
    assert versions == [("Anthropic-Version", "2099-01-01")]


def test_chat_and_responses_never_get_it(monkeypatch):
    sent = _capture(monkeypatch)
    t = Transport(PROFILE, "PRIMARY", KEY, "bearer")
    t.call(SURFACE, {"model": "m"})
    t.call(RESPONSES, {"model": "m", "input": "hi"})
    t.stream("chat.completions", "POST", "/v1/chat/completions", body={"model": "m"})
    t.stream("responses", "POST", "/v1/responses", body={"model": "m"})
    for request in sent:
        assert not any(k.lower() == "anthropic-version" for k, _ in request["headers"])
    # And the responses request is exactly the chat one's header set.
    assert sent[1]["headers"] == [
        ("Accept", "application/json"),
        ("User-Agent", "tokenshield-lab/0.1.0"),
        ("Content-Type", "application/json"),
        ("Authorization", "Bearer " + KEY),
    ]

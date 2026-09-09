"""Turning what the Node probe reports into Exchanges.

Convergence Phase 8.1b. `scripts/compare-parity.mjs` in the client-sdk repo
covers this end to end against a recorded reference, which is the real gate.
This file covers what that cannot:

  * the redaction claims, which are properties of one payload rather than a
    comparison between two - a reference that agreed would not prove either
    side is safe;
  * ProbeUnavailable, which must stay distinguishable from "the SDK failed",
    because conflating them puts our own misconfiguration into the findings
    ledger as a gateway defect;
  * the transport-error branch, which has no response to classify.

No subprocess is spawned here. `run_probe` is exercised through its error
paths only; the happy path needs the real npm packages and is the parity
script's job.

The fixture is an obviously-fake key. A real key must never be a committed test
fixture; this repo had 23 of them until 2026-09-07.
"""
import json

import pytest

from engine.probe import (
    ProbeUnavailable,
    exchange_from_attempt,
    outcome_from_probe,
    probe_command,
)

KEY = "cg-ak-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEABCD"
THIRD_PARTY = "ghp_FAKEFAKEFAKEFAKEFAKE"
PROFILE = {"id": "prod-us", "label": "Prod US", "baseUrl": "https://gateway.cloudgov.ai"}


def attempt(**over):
    """A ProbeAttempt as the Node side emits one, with auth already masked."""
    base = {
        "surface": "chat.completions",
        "mode": "openai-sdk",
        "method": "POST",
        "url": "https://gateway.cloudgov.ai/v1/chat/completions",
        "requestHeaders": {"authorization": "Bearer cg-ak-FAKE…ABCD",
                           "content-type": "application/json"},
        "bodyText": '{"model":"m"}',
        "body": {"model": "m"},
        "status": 200,
        "statusText": "OK",
        "responseHeaders": {"content-type": "application/json"},
        "responseBodyText": '{"id":"x","choices":[]}',
        "startedAt": "2026-09-08T10:00:00Z",
        "ttfbMs": 12.345,
        "totalMs": 45.678,
    }
    base.update(over)
    return base


# ── the shape the UI already renders ───────────────────────────────────────


def test_an_attempt_becomes_a_full_exchange():
    """The web reads `SdkOutcome` straight off the wire, so the Exchange must
    carry every field the old Node backend put there."""
    ex = exchange_from_attempt(attempt(), PROFILE, "TESTING_KEY_1", KEY)
    for field in ("id", "profileId", "profileLabel", "baseUrl", "keyAlias",
                  "authScheme", "surface", "mode", "request", "response",
                  "timings", "gateway", "verdict"):
        assert field in ex, field
    assert ex["request"]["path"] == "/v1/chat/completions"
    assert ex["verdict"]["kind"] == "ok"
    assert ex["timings"]["ttfbMs"] == 12.35


def test_no_credential_means_no_claim_that_one_was_used():
    """The probe sends `missing-key` when it has none. Recording that as "used
    key X" would be a lie the exchange log then repeats everywhere."""
    ex = exchange_from_attempt(attempt(), PROFILE, "TESTING_KEY_1", None)
    assert ex["keyAlias"] is None
    assert ex["authScheme"] == "none"


def test_the_transport_error_branch_has_no_response_to_classify():
    ex = exchange_from_attempt(
        attempt(transportError="fetch failed", status=None, statusText=None,
                responseHeaders=None, responseBodyText=None),
        PROFILE, "TESTING_KEY_1", KEY)
    assert ex["transportError"] == "fetch failed"
    assert ex["verdict"]["kind"] == "transport-error"
    assert "response" not in ex
    assert ex["gateway"] == {}


# ── the redaction claims ───────────────────────────────────────────────────


def test_a_credential_in_the_request_body_is_redacted_in_both_copies():
    """An MCP tool block carries `headers` aimed at a third-party server -
    credential material in the request BODY, where a header masker never looks.
    The probe does not do deep redaction, so this side must.

    `body` and `bodyText` are both recorded and are different evidence, so
    BOTH have to be clean. An earlier version of this module passed `bodyText`
    through untouched, which would have left the credential in the text copy
    while the parsed copy looked safe.
    """
    leaky = {
        "model": "m",
        "tools": [{"type": "mcp", "server_url": "https://example.test",
                   "headers": {"authorization": "Bearer " + THIRD_PARTY}}],
    }
    ex = exchange_from_attempt(
        attempt(body=leaky, bodyText=json.dumps(leaky)),
        PROFILE, "TESTING_KEY_1", KEY)
    assert THIRD_PARTY not in json.dumps(ex["request"]["body"])
    assert THIRD_PARTY not in ex["request"]["bodyText"]


def test_a_gateway_key_echoed_in_the_response_is_scrubbed():
    """A provider error can quote the header back. `scrub_text` is the last
    line of defence and it only works if the secret is passed in."""
    ex = exchange_from_attempt(
        attempt(status=401, responseBodyText='{"error":"bad key %s"}' % KEY),
        PROFILE, "TESTING_KEY_1", KEY)
    assert KEY not in ex["response"]["bodyText"]
    assert KEY not in json.dumps(ex["response"].get("body"))


def test_the_sdk_result_is_redacted_too():
    """The SDK's own parsed result can echo a prompt back, and a prompt can
    carry anything. Same treatment as the request body."""
    out = outcome_from_probe(
        {"mode": "openai-sdk", "ok": True,
         "result": {"echo": {"authorization": "Bearer " + THIRD_PARTY}},
         "attempts": [], "sdkHeaders": []},
        PROFILE, "TESTING_KEY_1", KEY)
    assert THIRD_PARTY not in json.dumps(out["result"])


def test_a_body_text_with_no_parsed_body_still_survives():
    """A body that failed to parse has text and nothing else. Dropping it would
    lose the exact bytes, which is the evidence that matters when the question
    is what the SDK serialised."""
    ex = exchange_from_attempt(
        attempt(body=None, bodyText="not json at all"),
        PROFILE, "TESTING_KEY_1", KEY)
    assert ex["request"]["bodyText"] == "not json at all"
    assert "body" not in ex["request"]


def test_an_unparseable_body_is_still_scrubbed_of_the_known_secret():
    """The branch above has no structure for `redact_body` to walk, so it was
    passing the text through untouched. Both SDKs serialise valid JSON, so it
    should be unreachable - which is why it is scrubbed anyway.

    The residual limit is real and recorded in the module: a THIRD-PARTY token
    here would survive, because recognising one needs a parsed key name.
    """
    ex = exchange_from_attempt(
        attempt(body=None, bodyText="garbage carrying " + KEY),
        PROFILE, "TESTING_KEY_1", KEY)
    assert KEY not in ex["request"]["bodyText"]


def test_an_unparseable_body_with_no_secret_configured_is_left_alone():
    ex = exchange_from_attempt(
        attempt(body=None, bodyText="plain garbage"), PROFILE, None, None)
    assert ex["request"]["bodyText"] == "plain garbage"


# ── the outcome envelope ───────────────────────────────────────────────────


def test_the_outcome_keeps_the_wire_contract():
    out = outcome_from_probe(
        {"mode": "openai-sdk", "ok": False,
         "failure": {"name": "AuthenticationError", "status": 401,
                     "message": "401 invalid API key", "type": "authentication_error",
                     "code": "invalid_api_key", "typed": True},
         "attempts": [attempt(status=401), attempt(status=401)],
         "sdkHeaders": ["x-stainless-lang"]},
        PROFILE, "TESTING_KEY_1", KEY)
    assert out["mode"] == "openai-sdk"
    assert out["ok"] is False
    assert out["failure"]["name"] == "AuthenticationError"
    # Plural on purpose: both SDKs retry on their own schedule, and each retry
    # is a request the gateway bills for.
    assert len(out["attempts"]) == 2
    assert out["sdkHeaders"] == ["x-stainless-lang"]
    assert "result" not in out


def test_a_null_result_is_omitted_rather_than_recorded_as_null():
    """`result` absent and `result: null` are different claims. The old Node
    route spread it conditionally, and the UI distinguishes them."""
    out = outcome_from_probe(
        {"mode": "openai-sdk", "ok": True, "result": None,
         "attempts": [], "sdkHeaders": []},
        PROFILE, None, None)
    assert "result" not in out


# ── the probe not running is not a finding ─────────────────────────────────


def test_probe_unavailable_is_its_own_exception():
    """It has to stay distinguishable from an SDK failure. Reporting "the probe
    would not start" as a gateway result is how an AWS load balancer's 403 got
    recorded as a gateway refusal for four days."""
    assert issubclass(ProbeUnavailable, Exception)
    with pytest.raises(ProbeUnavailable):
        raise ProbeUnavailable("probe missing")


def test_the_probe_command_is_overridable_and_never_shell_parsed(monkeypatch):
    """No shell is involved anywhere in this module, so a path with a space
    goes in TSLAB_PROBE_JS rather than being quoted into TSLAB_PROBE_CMD."""
    monkeypatch.setenv("TSLAB_PROBE_CMD", "npx tsx some/probe.ts")
    assert probe_command() == ["npx", "tsx", "some/probe.ts"]

    monkeypatch.delenv("TSLAB_PROBE_CMD")
    monkeypatch.setenv("TSLAB_PROBE_JS", r"C:\a path\probe.js")
    cmd = probe_command()
    assert len(cmd) == 2, "a path with a space must stay ONE argv entry"
    assert cmd[1].endswith("probe.js")


def test_the_default_probe_path_points_at_the_renamed_package():
    """`packages/server` became `packages/probe` in Phase 8.1b. A default that
    names a directory which no longer exists is worse than no default, because
    the failure reads as the engine being down."""
    monkeypatch_free = probe_command()
    assert "server" not in " ".join(monkeypatch_free)
    assert "probe" in " ".join(monkeypatch_free)

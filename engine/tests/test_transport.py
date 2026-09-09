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

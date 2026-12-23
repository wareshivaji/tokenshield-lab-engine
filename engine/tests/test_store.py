"""The exchange store's two behaviours that are easy to get subtly wrong.

Both are load-bearing and neither is exercised by the migrated endpoints yet -
the store is empty until Phase 4 - so they are tested directly rather than
waiting for a symptom.
"""
from engine.store import ExchangeStore


def ex(n):
    """A minimal record. `list()` returns SUMMARIES, so these assert on `id`
    rather than a custom field - a summary deliberately drops anything not in
    SUMMARY_FIELDS, which is the behaviour being relied on."""
    return {
        "id": "e%d" % n,
        "request": {"method": "GET", "path": "/x"},
        "response": {"status": 200},
        "verdict": {"kind": "ok", "envelope": "none"},
        "timings": {"startedAt": "t", "totalMs": float(n)},
    }


def test_list_returns_newest_first():
    s = ExchangeStore()
    for i in range(5):
        s.add(ex(i))
    assert [e["id"] for e in s.list()] == ["e4", "e3", "e2", "e1", "e0"]


def test_limit_counts_from_the_newest_end():
    """The subtle one. Taking the FIRST `limit` and reversing them would page
    through the oldest history while claiming to show recent activity - and it
    would look right for any run shorter than the limit."""
    s = ExchangeStore()
    for i in range(10):
        s.add(ex(i))
    assert [e["id"] for e in s.list(3)] == ["e9", "e8", "e7"]


def test_capacity_evicts_the_oldest():
    s = ExchangeStore(capacity=3)
    for i in range(5):
        s.add(ex(i))
    assert s.size == 3
    assert [e["id"] for e in s.list()] == ["e4", "e3", "e2"]


def test_a_nonsense_capacity_does_not_silently_discard_everything():
    """A zero capacity would make every append a no-op, and the endpoint would
    report an empty history that reads as "nothing has run yet" rather than as
    a misconfiguration."""
    s = ExchangeStore(capacity=0)
    s.add(ex(1))
    assert s.size == 1
    assert s.capacity == 200


def test_get_finds_by_id_and_returns_none_otherwise():
    s = ExchangeStore()
    s.add(ex(7))
    assert s.get("e7")["id"] == "e7"
    assert s.get("nope") is None


def test_clear_empties_it():
    s = ExchangeStore()
    for i in range(3):
        s.add(ex(i))
    s.clear()
    assert s.size == 0
    assert s.list() == []


def test_limit_larger_than_the_buffer_is_harmless():
    s = ExchangeStore()
    s.add(ex(1))
    assert len(s.list(500)) == 1


# ── the row view ───────────────────────────────────────────────────────────


def test_summarize_flattens_rather_than_passing_the_record_through():
    """This was a passthrough stub with a comment saying Phase 4 would fill it
    in. The gate caught it the moment the store first held anything. Returning
    the whole Exchange would make the history endpoint send megabytes and would
    break the UI's log table, which reads these exact flat fields."""
    from engine.store import SUMMARY_FIELDS, summarize

    ex = {
        "id": "e1", "profileId": "p", "profileLabel": "P", "baseUrl": "http://x",
        "keyAlias": "K", "surface": "chat.completions", "mode": "raw",
        "request": {"method": "POST", "path": "/v1/chat/completions", "headers": {}},
        "response": {"status": 200, "headers": {}, "body": {"big": "payload"}},
        "verdict": {"kind": "ok", "envelope": "none", "detail": "200"},
        "timings": {"startedAt": "2026-09-08T00:00:00.000Z", "ttfbMs": 1.0, "totalMs": 2.0},
        "gateway": {"requestId": "r"},
    }
    row = summarize(ex)
    assert tuple(row.keys()) == SUMMARY_FIELDS
    assert row["method"] == "POST"
    assert row["path"] == "/v1/chat/completions"
    assert row["status"] == 200
    assert row["verdictKind"] == "ok"
    assert row["totalMs"] == 2.0
    # The heavy parts are gone.
    assert "response" not in row
    assert "request" not in row
    assert "gateway" not in row


def test_a_transport_error_row_has_a_null_status_not_a_missing_one():
    """The row still exists and still needs a column. A missing key would make
    the UI render "undefined" where it should say nothing happened."""
    from engine.store import summarize

    row = summarize(
        {
            "id": "e2", "profileId": "p", "profileLabel": "P", "baseUrl": "b",
            "keyAlias": None, "surface": "s", "mode": "raw",
            "request": {"method": "GET", "path": "/x"},
            "verdict": {"kind": "transport-error", "envelope": "none"},
            "timings": {"startedAt": "t", "totalMs": 5.0},
            "transportError": "refused",
        }
    )
    assert row["status"] is None
    assert row["verdictKind"] == "transport-error"


def test_the_row_says_how_the_call_signed_in():
    """`credentialKind` lets the log table tell a WIF call from a key call."""
    from engine.store import summarize

    base = {"id": "e1", "request": {}, "verdict": {}, "timings": {}}
    assert summarize(dict(base, credential={"kind": "wif", "provider": "aws"}))[
        "credentialKind"] == "wif"
    assert summarize(dict(base, credential={"kind": "api_key"}))["credentialKind"] == "api_key"
    # No credential presented: no claim of one.
    assert summarize(base)["credentialKind"] is None

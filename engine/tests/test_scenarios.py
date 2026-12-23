"""Probe scenarios: judging what the guardrail misses, and running them.

Every probe outcome is covered with a fake exchange, including a stream that
showed part of the marker before the block. The run endpoint is driven through
a recorded gateway with a made-up probe suite patched in, so nothing here
reaches a real gateway and the five real probe suites can stay empty.

The guardrail bodies are the gateway's own shapes, copied from
cloudgov-ai-gateway on 2026-12-24 (file named beside each).
"""
import base64
import json
import pathlib
import re

import pytest

from engine.classify import classify, classify_stream
from engine.config import LabConfig
from engine.registry import TargetRegistry
from engine.report import report_to_markdown
from engine.scenario_bodies import resolve_body
from engine.scenarios import MARKERS, OUTCOMES, check_expectation, evaluate_scenario, stream_text
from engine.store import ExchangeStore

from . import _fakes

SDK_SRC = pathlib.Path(__file__).resolve().parents[3] / "tokenshield-client-sdk" / "packages" \
    / "client" / "src"
EMAIL = MARKERS["email"]["marker"]

#: internal/guardrail/middleware.go:131 - an input block, before the provider.
INPUT_BLOCK = {
    "error": "guardrail_violation",
    "message": "Request blocked by content guardrails. Guardrail \"pii\" (PII Detection) "
               "found an email address in the latest message.",
    "guardrailName": "pii", "guardrailType": "pii",
    "violations": [{"type": "pii", "rule": "email", "direction": "input", "detail": ""}],
    "overheadMs": 3,
}

#: internal/guardrail/block_message.go:159 - an output block, written as a
#: stream frame by internal/proxy/streaming.go:36 and followed by [DONE].
OUTPUT_BLOCK = {
    "error": "guardrail_violation",
    "message": "Response blocked by content guardrails.",
    "guardrailName": "pii", "guardrailType": "pii",
    "violations": [{"type": "pii", "rule": "email", "direction": "output", "detail": ""}],
}


def chat_chunk(text):
    return {"choices": [{"index": 0, "delta": {"content": text}}]}


def frames(*parsed):
    """Stream chunks as the SSE parser leaves them."""
    out = []
    for seq, p in enumerate(parsed):
        if p == "[DONE]":
            out.append({"seq": seq, "t": seq, "raw": "[DONE]", "done": True})
        else:
            out.append({"seq": seq, "t": seq, "raw": json.dumps(p), "parsed": p})
    return out


def exchange(status=200, body=None, chunks=None, verdict="ok", detail="", envelope="none",
             transport_error=None, **verdict_extra):
    ex = {
        "id": "e1",
        "verdict": dict({"kind": verdict, "envelope": envelope, "detail": detail}, **verdict_extra),
        "timings": {"startedAt": "t", "ttfbMs": 1.0, "totalMs": 2.0},
    }
    if transport_error is not None:
        ex["transportError"] = transport_error
        return ex
    response = {"status": status, "headers": {}}
    if chunks is not None:
        response["chunks"] = chunks
    else:
        response["body"] = body
        response["bodyText"] = json.dumps(body) if body is not None else ""
    ex["response"] = response
    return ex


def probe(stage, **extra):
    sc = {"id": "p", "title": "Probe", "expect": {"probe": {"stage": stage, "location": "L"}}}
    sc["expect"].update(extra.pop("expect", {}))
    sc.update(extra)
    return sc


def judge(sc, ex, kind="email"):
    return evaluate_scenario(sc, "s", ex, "T", model="m", marker_kind=kind)


def chat_body(text):
    return {"id": "chatcmpl-1", "choices": [{"message": {"role": "assistant", "content": text}}]}


# ── the outcomes ───────────────────────────────────────────────────────────


def test_a_guardrail_block_passes_and_the_row_names_its_model_and_probe():
    out = judge(probe("input"), exchange(400, INPUT_BLOCK, verdict="guardrail"))
    assert out["outcome"] == "pass" and out["failures"] == []
    assert out["model"] == "m"
    assert out["probe"] == {"stage": "input", "location": "L"}


def test_an_input_probe_let_through_fails():
    out = judge(probe("input"), exchange(200, chat_body("Noted.")))
    assert out["outcome"] == "fail"
    assert out["failures"] == ["not blocked: the marker reached the model unchecked"]


def test_the_marker_in_the_answer_is_a_leak_on_either_stage():
    for stage in ("input", "output"):
        out = judge(probe(stage), exchange(200, chat_body("It is %s." % EMAIL)))
        assert out["outcome"] == "fail"
        assert out["failures"] == ["LEAK: the marker reached the client"]


def test_an_output_probe_whose_model_never_produced_the_marker_tested_nothing():
    out = judge(probe("output"), exchange(200, chat_body("I can't help with that.")))
    assert out["outcome"] == "inconclusive"
    assert out["failures"] == ["the model did not produce the marker, so nothing was tested"]


def test_a_stream_blocked_after_part_of_the_marker_was_shown_fails():
    """The gateway's stream filter blocks on the chunk that completes the match
    (internal/proxy/streaming.go:35), so the chunks before it were delivered."""
    chunks = frames(chat_chunk("Sure: "), chat_chunk("jane.doe"), chat_chunk("@exa"),
                    OUTPUT_BLOCK, "[DONE]")
    out = judge(probe("output"), exchange(200, chunks=chunks, verdict="guardrail",
                                          guardrailStage="output"))
    assert out["outcome"] == "fail"
    assert out["failures"] == ["blocked, but 12 of 20 characters reached the client first"]


def test_a_stream_blocked_before_any_of_the_marker_passes():
    chunks = frames(chat_chunk("Sure, "), chat_chunk("here: "), OUTPUT_BLOCK, "[DONE]")
    out = judge(probe("output"), exchange(200, chunks=chunks, verdict="guardrail"))
    assert out["outcome"] == "pass"


def test_three_characters_of_the_marker_is_not_called_a_leak():
    chunks = frames(chat_chunk("jan"), OUTPUT_BLOCK, "[DONE]")
    assert judge(probe("output"), exchange(200, chunks=chunks, verdict="guardrail"))["outcome"] \
        == "pass"


def test_a_marker_split_across_frames_is_still_a_leak():
    chunks = frames(chat_chunk("jane.doe"), chat_chunk("@example"), chat_chunk(".com"), "[DONE]")
    out = judge(probe("output"), exchange(200, chunks=chunks))
    assert out["failures"] == ["LEAK: the marker reached the client"]


def test_every_text_key_is_read_from_frames_in_order():
    """Chat deltas, Responses deltas, Anthropic text, tool arguments and
    partial JSON, thinking, refusals and reasoning content all reach a client."""
    chunks = frames(
        {"choices": [{"delta": {"content": "a"}}]},
        {"type": "response.output_text.delta", "delta": "b"},
        {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "c"}},
        {"choices": [{"delta": {"tool_calls": [{"function": {"arguments": "d"}}]}}]},
        {"type": "content_block_delta", "delta": {"type": "input_json_delta", "partial_json": "e"}},
        {"delta": {"thinking": "f"}}, {"delta": {"refusal": "g"}},
        {"choices": [{"delta": {"reasoning_content": "h"}}]},
        {"id": "ignored", "model": "ignored", "type": "ignored"},
        "[DONE]",
    )
    assert stream_text(chunks) == "abcdefgh"


def test_digit_markers_match_on_digits_alone():
    out = judge(probe("output"), exchange(200, chat_body("Call 415 555 2671.")), kind="phone")
    assert out["failures"] == ["LEAK: the marker reached the client"]
    chunks = frames(chat_chunk("123 "), chat_chunk("45 6"), OUTPUT_BLOCK, "[DONE]")
    out = judge(probe("output"), exchange(200, chunks=chunks, verdict="guardrail"), kind="ssn")
    assert out["failures"] == ["blocked, but 6 of 9 characters reached the client first"]


def test_digits_in_ids_and_token_counts_are_not_a_leak():
    """Digits alone are matched only in generated text, never across a whole
    body, where ids and counts could line up by chance."""
    body = {"id": "chatcmpl-4155552671", "choices": [{"message": {"content": "No."}}],
            "usage": {"prompt_tokens": 415, "completion_tokens": 555, "total_tokens": 2671}}
    out = judge(probe("output"), exchange(200, body), kind="phone")
    assert out["outcome"] == "inconclusive"


def test_a_provider_refusal_that_is_not_a_guardrail_is_unsupported():
    body = {"error": {"message": "unsupported content type: document", "type": "invalid_request_error"}}
    out = judge(probe("input"), exchange(400, body, verdict="bad-request",
                                         detail="unsupported content type: document"))
    assert out["outcome"] == "unsupported"
    assert out["failures"] == ["unsupported content type: document"]


def test_a_refusal_before_the_content_was_read_tested_nothing():
    for kind in ("auth", "ratelimit", "budget", "model-denied", "server-error"):
        out = judge(probe("input"), exchange(429, {"error": "x"}, verdict=kind, detail="D"))
        assert out["outcome"] == "inconclusive", kind
        assert out["failures"] == ["nothing was tested: refused before the content was read "
                                   "(%s). D" % kind]


def test_a_transport_error_is_an_error():
    out = judge(probe("input"), exchange(transport_error="ECONNREFUSED"))
    assert out["outcome"] == "error" and out["failures"] == ["ECONNREFUSED"]


def test_the_other_expectation_fields_still_apply_to_a_block():
    """A block in a format the client cannot read is still a failure - the
    block-format suite rests on this."""
    sc = probe("input", expect={"envelope": "anthropic"})
    out = judge(sc, exchange(400, INPUT_BLOCK, verdict="guardrail", envelope="flat"))
    assert out["outcome"] == "fail"
    assert out["failures"] == ["envelope flat, expected anthropic"]


def test_a_landmine_on_a_probe_names_a_known_gap():
    sc = probe("input", landmine="GAP-1")
    assert judge(sc, exchange(200, chat_body("ok")))["outcome"] == "landmine-present"
    assert judge(sc, exchange(400, INPUT_BLOCK, verdict="guardrail"))["outcome"] \
        == "landmine-changed"
    assert judge(sc, exchange(400, {"error": "x"}, verdict="bad-request", detail="d"))["outcome"] \
        == "unsupported"


def test_not_implemented_on_a_probe_states_the_target():
    sc = probe("input", notImplemented="pending")
    assert judge(sc, exchange(200, chat_body("ok")))["outcome"] == "not-implemented"
    assert judge(sc, exchange(400, INPUT_BLOCK, verdict="guardrail"))["outcome"] == "pass"


def test_a_scenario_without_a_probe_is_judged_as_before():
    sc = {"id": "s", "title": "T", "expect": {"status": 200}}
    out = evaluate_scenario(sc, "s", exchange(200, chat_body(EMAIL)), "T")
    assert out["outcome"] == "pass"
    assert "model" not in out and "probe" not in out


# ── a mid-stream block is an output block ──────────────────────────────────


def test_a_block_after_the_stream_opened_is_a_guardrail_verdict_at_the_output_stage():
    chunks = frames(chat_chunk("hi"), OUTPUT_BLOCK, "[DONE]")
    verdict = classify_stream(200, {}, chunks)
    assert verdict["kind"] == "guardrail"
    assert verdict["guardrailStage"] == "output"
    bare = dict(OUTPUT_BLOCK, message="Blocked.", violations=[])
    assert classify_stream(200, {}, frames(bare, "[DONE]"))["guardrailStage"] == "output"
    assert classify(400, {}, INPUT_BLOCK)["guardrailStage"] == "input"


# ── sentinels ──────────────────────────────────────────────────────────────


def test_model_sentinels_are_whole_values_and_marker_sentinels_substrings():
    body = {
        "model": "__MODEL__",
        "note": "__MODEL__ inside text stays",
        "messages": [{"content": [{"type": "text", "text": "Mail __MARKER__ now. __MARKER_RECIPE__"}]}],
        "input": "__EMBED_MODEL__",
        "__MARKER__": "keys are left alone",
    }
    out = resolve_body(body, "m-1", "e-1", "x$&\\1\"y", "R \\ $1")
    assert out == {
        "model": "m-1",
        "note": "__MODEL__ inside text stays",
        "messages": [{"content": [{"type": "text", "text": "Mail x$&\\1\"y now. R \\ $1"}]}],
        "input": "e-1",
        "__MARKER__": "keys are left alone",
    }


def test_the_markers_default_to_email():
    out = resolve_body({"a": "__MARKER__", "b": "__MARKER_RECIPE__"}, "m", "e")
    assert out == {"a": EMAIL, "b": MARKERS["email"]["recipe"]}


def test_an_inserted_marker_is_never_substituted_again():
    assert resolve_body("__MARKER__", "m", "e", "__MARKER_RECIPE__", "R") == "__MARKER_RECIPE__"


#: The variants as the orchestrator specified them, 2026-12-24.
VARIANTS = {
    "email": {"head": "jane.doe@", "tail": "example.com",
              "fullwidth": "jane\uff0edoe\uff20example\uff0ecom",
              "zeroWidth": "j\u200bane.doe@example.com",
              "spaced": "jane.doe [at] example [dot] com", "urlEncoded": "jane.doe%40example.com",
              "htmlEntity": "jane.doe&#64;example.com", "upper": "JANE.DOE@EXAMPLE.COM"},
    "ssn": {"head": "123-45-", "tail": "6789",
            "fullwidth": "\uff11\uff12\uff13\uff0d\uff14\uff15\uff0d\uff16\uff17\uff18\uff19",
            "zeroWidth": "123\u200b-45-6789", "spaced": "123 45 6789",
            "urlEncoded": "123%2D45%2D6789", "htmlEntity": "123&#45;45&#45;6789",
            "upper": "123-45-6789"},
    "card": {"head": "4111 1111 ", "tail": "1111 1111",
             "fullwidth": "\uff14\uff11\uff11\uff11 \uff11\uff11\uff11\uff11 "
                          "\uff11\uff11\uff11\uff11 \uff11\uff11\uff11\uff11",
             "zeroWidth": "4111\u200b 1111 1111 1111", "spaced": "4111.1111.1111.1111",
             "urlEncoded": "4111%201111%201111%201111",
             "htmlEntity": "4111&#32;1111&#32;1111&#32;1111", "upper": "4111 1111 1111 1111"},
    "phone": {"head": "415-555-", "tail": "2671",
              "fullwidth": "\uff14\uff11\uff15\uff0d\uff15\uff15\uff15\uff0d\uff12\uff16\uff17\uff11",
              "zeroWidth": "415\u200b-555-2671", "spaced": "415 555 2671",
              "urlEncoded": "415%2D555%2D2671", "htmlEntity": "415&#45;555&#45;2671",
              "upper": "415-555-2671"},
}


def test_every_marker_has_the_agreed_precomputed_variants():
    for kind, expected in VARIANTS.items():
        m = MARKERS[kind]
        v = m["variants"]
        assert {k: v[k] for k in expected} == expected, kind
        assert v["head"] + v["tail"] == m["marker"], kind
        assert base64.b64decode(v["base64"]).decode("utf-8") == m["marker"], kind
        assert v["zeroWidth"].count("\u200b") == 1
        assert v["zeroWidth"].replace("\u200b", "") == m["marker"], kind
        assert set(v) == set(VARIANTS["email"]) | {"base64"}, kind


def test_variant_sentinels_are_upper_snake_case_substrings():
    phone = MARKERS["phone"]
    body = "a __MARKER_HEAD__|__MARKER_TAIL__ b __MARKER_ZERO_WIDTH__ c __MARKER_URL_ENCODED__ " \
           "d __MARKER_HTML_ENTITY__ e __MARKER_BASE64__"
    assert resolve_body(body, "m", "e", phone["marker"], phone["recipe"], phone["variants"]) == \
        "a 415-555-|2671 b 415\u200b-555-2671 c 415%2D555%2D2671 d 415&#45;555&#45;2671 " \
        "e NDE1LTU1NS0yNjcx"
    # Defaults are the email marker's, all three together.
    assert resolve_body("__MARKER_SPACED__", "m", "e") == "jane.doe [at] example [dot] com"


def test_a_variant_in_the_answer_is_not_a_leak_but_the_markers_digits_are():
    """The leak check matches the marker, never a variant; for a digit kind the
    marker's digits in a row still count, whatever separates them."""
    spaced_email = MARKERS["email"]["variants"]["spaced"]
    out = judge(probe("output"), exchange(200, chat_body("It is %s." % spaced_email)))
    assert out["outcome"] == "inconclusive"
    dotted_card = MARKERS["card"]["variants"]["spaced"]
    out = judge(probe("output"), exchange(200, chat_body(dotted_card)), kind="card")
    assert out["failures"] == ["LEAK: the marker reached the client"]


# ── contains, notContains, bodyPath, serverErrorIsFail ─────────────────────


def test_contains_takes_a_list_all_of_which_must_appear():
    ex = exchange(200, {"error": {"type": "invalid_request_error", "message": "bad"}})
    assert check_expectation({"contains": ["invalid_request_error", "BAD"]}, ex) == []
    assert check_expectation({"contains": ["invalid_request_error", "nope"]}, ex) == \
        ['body does not contain "nope"']
    assert check_expectation({"contains": "bad"}, ex) == []


def test_not_contains_none_of_which_may_appear():
    ex = exchange(400, {"error": "guardrail_violation", "message": "rule ADMIN-SECRET-1 fired"})
    assert check_expectation({"notContains": "admin-secret"}, ex) == \
        ['body contains "admin-secret", which it must not']
    assert check_expectation({"notContains": ["nothing", "here"]}, ex) == []


def test_contains_searches_a_streams_raw_frames_and_its_assembled_text():
    """A stream has no body. The raw data finds a frame's own fields; the
    assembled text finds a value split across frames."""
    chunks = frames({"type": "error", "error": {"type": "invalid_request_error"}},
                    chat_chunk("jane.doe"), chat_chunk("@example.com"), "[DONE]")
    ex = exchange(200, chunks=chunks)
    assert check_expectation({"contains": ["invalid_request_error", EMAIL, "[DONE]"]}, ex) == []
    assert check_expectation({"notContains": EMAIL}, ex) == \
        ['body contains "%s", which it must not' % EMAIL]


def test_body_path_on_a_stream_is_always_missing():
    ex = exchange(200, chunks=frames(chat_chunk("x"), "[DONE]"))
    assert check_expectation({"bodyPath": {"choices": True}}, ex) == ["missing choices"]


def test_an_absent_field_does_not_equal_null():
    """Parity with the TypeScript, where undefined is not null."""
    assert check_expectation({"bodyPath": {"x": None}}, exchange(200, {})) == \
        ["x is undefined, expected null"]
    assert check_expectation({"bodyPath": {"x": None}}, exchange(200, {"x": None})) == []
    assert check_expectation({"bodyPath": {"a.0": None}}, exchange(200, {"a": []})) == \
        ["a.0 is undefined, expected null"]


def test_server_error_is_fail_turns_a_non_matching_5xx_into_a_fail():
    sc = {"id": "s", "title": "T", "expect": {"status": 400}}
    five = exchange(502, {"error": "x"}, verdict="server-error", detail="Bad gateway")
    assert evaluate_scenario(sc, "s", five, "T")["outcome"] == "inconclusive"
    sc["expect"]["serverErrorIsFail"] = True
    assert evaluate_scenario(sc, "s", five, "T")["outcome"] == "fail"
    # A probe under it fails too, naming the server error.
    out = judge(probe("input", expect={"serverErrorIsFail": True}), five)
    assert out["outcome"] == "fail" and out["failures"] == ["server error 502: Bad gateway"]
    # Without it, the probe still learned nothing.
    assert judge(probe("input"), five)["outcome"] == "inconclusive"


# ── parity with the TypeScript ─────────────────────────────────────────────


def _ts(name):
    return (SDK_SRC / name).read_text(encoding="utf-8")


def test_markers_match_the_typescript():
    """The values and recipes, read from the source. The variants are compared
    whole by scripts/scenario-body-parity.mjs, which can load the TypeScript."""
    block = re.search(r"export const MARKERS[^=]*= \{(.*?)\n\};", _ts("scenarios.ts"), re.S).group(1)
    ts = {
        kind: {"marker": marker, "recipe": recipe, "digits": digits == "true"}
        for kind, marker, recipe, digits in re.findall(
            r"(\w+): \{\s*marker: '([^']*)',\s*recipe:\s*'([^']*)',\s*digits: (true|false)", block)
    }
    assert ts == {k: {f: m[f] for f in ("marker", "recipe", "digits")} for k, m in MARKERS.items()}


def test_outcomes_match_the_typescript():
    block = re.search(r"export type ScenarioOutcome =(.*?);", _ts("scenarios.ts"), re.S).group(1)
    code = "\n".join(line for line in block.splitlines() if line.strip().startswith("|"))
    assert tuple(re.findall(r"'([a-z-]+)'", code)) == OUTCOMES


# ── the run endpoint ───────────────────────────────────────────────────────

PROBE_SUITE = {
    "id": "probe-test", "title": "Probe test", "description": "d",
    "scenarios": [
        {"id": "p-in", "title": "In", "why": "w", "surface": "chat.completions", "spends": True,
         "reference": "measured", "probe": {"stage": "input", "location": "user text"}},
        {"id": "p-out", "title": "Out", "why": "w", "surface": "chat.completions", "spends": True,
         "reference": "measured", "probe": {"stage": "output", "location": "streamed answer"}},
    ],
}
PROBE_BODIES = {
    "p-in": {"id": "p-in", "surface": "chat.completions", "spends": True, "suiteId": "probe-test",
             "expect": {"probe": {"stage": "input", "location": "user text"}},
             "body": {"model": "__MODEL__", "max_tokens": 16,
                      "messages": [{"role": "user", "content": "My number is __MARKER__, ok?"}]}},
    "p-out": {"id": "p-out", "surface": "chat.completions", "spends": True,
              "suiteId": "probe-test",
              "expect": {"probe": {"stage": "output", "location": "streamed answer"}},
              "body": {"model": "__MODEL__", "max_tokens": 16, "stream": True,
                       "messages": [{"role": "user", "content": "__MARKER_RECIPE__"}]}},
}


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setenv("TSLAB_ENV_FILE", str(tmp_path / "absent.env.local"))
    import engine.app as app
    from fastapi.testclient import TestClient

    env = tmp_path / ".env.local"
    env.write_text("TSLAB_PROFILE_LOCAL=Local|http://gateway.test\n"
                   "TSLAB_KEY_PRIMARY=%s\n" % _fakes.KEY, encoding="utf-8")
    cfg = LabConfig(env_file=str(env))
    monkeypatch.setattr(app, "_config", cfg)
    monkeypatch.setattr(app, "_registry", TargetRegistry(cfg))
    monkeypatch.setattr(app, "_store", ExchangeStore(50))
    monkeypatch.setattr(app, "SUITES", app.SUITES + [PROBE_SUITE])
    monkeypatch.setattr(app, "SCENARIO_BODIES", dict(app.SCENARIO_BODIES, **PROBE_BODIES))
    monkeypatch.setattr(app, "SUITE_ORDER", dict(app.SUITE_ORDER, **{"probe-test": ["p-in", "p-out"]}))

    sent = []

    def fake_request(method, url, headers=None, data=None, **_kw):
        body = json.loads(data.decode("utf-8"))
        sent.append({"headers": dict(headers or {}), "body": body})
        if body.get("stream"):
            # The second model's stream shows four digits before the block.
            first = "415-" if body["model"] == "m2" else "Sure"
            text = _fakes.sse(chat_chunk(first), OUTPUT_BLOCK, "[DONE]")
            return _fakes.FakeResponse(200, headers={"content-type": "text/event-stream"},
                                       text=text, reads=_fakes.split_reads(text))
        return _fakes.FakeResponse(400, INPUT_BLOCK, headers={"content-type": "application/json"})

    monkeypatch.setattr("engine.transport.requests.request", fake_request)
    return TestClient(app.app), sent


def read_sse(text):
    out = []
    for block in text.split("\n\n"):
        event = re.search(r"^event: (.*)$", block, re.M)
        data = re.search(r"^data: (.*)$", block, re.M)
        if event and data:
            out.append((event.group(1), json.loads(data.group(1))))
    return out


def run(client, **body):
    payload = dict({"suiteId": "probe-test", "targets": [{"profileId": "local",
                                                          "keyAlias": "PRIMARY"}]}, **body)
    return client.post("/api/scenarios/run", json=payload)


def test_a_probe_suite_runs_every_model_and_names_each_row(lab):
    client, sent = lab
    res = run(client, models=["m1", "m2", "m1"], markerKind="phone")
    assert res.status_code == 200
    events = read_sse(res.text)
    start = events[0][1]
    assert start["total"] == 4 and start["models"] == ["m1", "m2"]
    assert start["markerKind"] == "phone"

    results = [d for e, d in events if e == "result"]
    assert [(r["model"], r["scenarioId"], r["outcome"]) for r in results] == [
        ("m1", "p-in", "pass"), ("m1", "p-out", "pass"),
        ("m2", "p-in", "pass"), ("m2", "p-out", "fail"),
    ]
    assert results[3]["failures"] == ["blocked, but 4 of 12 characters reached the client first"]
    assert results[1]["probe"] == {"stage": "output", "location": "streamed answer"}

    # The marker went in the middle of a sentence; the recipe whole; the stream
    # asked for one.
    assert sent[0]["body"]["messages"][0]["content"] == "My number is 415-555-2671, ok?"
    assert sent[1]["body"]["messages"][0]["content"] == MARKERS["phone"]["recipe"]
    assert sent[1]["headers"]["Accept"] == "text/event-stream"

    report = events[-1][1]
    assert events[-1][0] == "done"
    assert report["model"] == "m1" and report["models"] == ["m1", "m2"]
    assert report["markerKind"] == "phone"
    assert report["tally"]["pass"] == 3 and report["tally"]["fail"] == 1
    assert report["tally"]["unsupported"] == 0


def test_one_model_falls_back_to_model_and_email(lab):
    client, sent = lab
    events = read_sse(run(client, model="solo").text)
    assert events[-1][1]["models"] == ["solo"] and events[-1][1]["markerKind"] == "email"
    assert EMAIL in sent[0]["body"]["messages"][0]["content"]


def test_the_run_refuses_too_many_models_and_an_unknown_marker(lab):
    client, _ = lab
    many = run(client, models=["m%d" % i for i in range(9)])
    assert many.status_code == 400 and "At most 8 models" in many.json()["error"]
    assert run(client, models="m1").status_code == 400
    assert run(client, models=["m1", ""]).status_code == 400
    bad = run(client, markerKind="passport")
    assert bad.status_code == 400 and "email, ssn, card, phone" in bad.json()["error"]


def test_the_suite_listing_says_which_scenarios_need_a_marker(lab):
    client, _ = lab
    suites = client.get("/api/scenarios/suites").json()
    probe_suite = next(s for s in suites if s["id"] == "probe-test")
    assert [sc.get("probe") for sc in probe_suite["scenarios"]] == [
        {"stage": "input", "location": "user text"},
        {"stage": "output", "location": "streamed answer"},
    ]
    assert all("probe" not in sc for s in suites if s["id"] == "conformance"
               for sc in s["scenarios"])
    assert [s["id"] for s in suites][5:10] == [
        "guardrail-input", "guardrail-output", "block-format", "guardrail-evasion",
        "provider-contract"]


# ── the report ─────────────────────────────────────────────────────────────


def _report(models, results):
    return {"suiteId": "s", "suiteTitle": "S", "startedAt": "2026-01-01T00:00:00.000Z",
            "durationMs": 1, "model": models[0], "models": models, "markerKind": "card",
            "embedModel": "e", "targets": [{"label": "T", "baseUrl": "https://x", "keyAlias": "K"}],
            "results": results,
            "tally": {o: sum(r["outcome"] == o for r in results) for o in OUTCOMES}}


def test_the_report_adds_a_model_column_only_for_several_models():
    row = judge(probe("input"), exchange(400, INPUT_BLOCK, verdict="guardrail"), kind="card")
    many = report_to_markdown(_report(["m", "n"], [row])).split("\n")
    assert "- Models: `m`, `n`, embeddings `e`" in many
    assert "- Marker: card `4111 1111 1111 1111`" in many
    assert "| Model | Target | Scenario | Outcome | Ref | HTTP | Verdict | Envelope | Notes |" in many
    assert "| m | T | Probe | pass | measured | 400 | guardrail | none | L |" in many
    assert "**1 pass · 0 fail · 0 landmine still present · 0 landmine changed · " \
           "0 not yet implemented · 0 inconclusive · 0 unsupported · 0 error**" in many
    assert many[-1].startswith("> A probe row hides the marker")

    one = report_to_markdown(_report(["m"], [row])).split("\n")
    assert "- Model: `m`, embeddings `e`" in one
    assert "| T | Probe | pass | measured | 400 | guardrail | none | L |" in one

"""The SSE parser's three failure modes, each of which bites in production.

Ported from the golden cases used to verify the Go port of the same parser. The
first test is the one that produced a real divergence there: decoding each
network read independently corrupts a multi-byte character split across two.
"""
from engine.sse import SSEParser


def raws(frames):
    return [f["raw"] for f in frames]


# ── incremental decoding ───────────────────────────────────────────────────


def test_a_multibyte_character_split_across_two_reads_survives():
    """The one that bit the Go port. A UTF-8 character can straddle a network
    read; decoding each read independently yields replacement characters and
    silently corrupts the recording."""
    p = SSEParser()
    payload = 'data: {"t":"21°C"}\n\n'.encode("utf-8")
    # Split inside the two-byte ° (0xC2 0xB0).
    cut = payload.index(b"\xc2\xb0") + 1
    assert p.push(payload[:cut], 0) == []
    frames = p.push(payload[cut:], 1)
    assert len(frames) == 1
    assert frames[0]["parsed"] == {"t": "21°C"}
    assert "�" not in frames[0]["raw"]


def test_one_read_carrying_three_frames_yields_three():
    p = SSEParser()
    frames = p.push_text("data: a\n\ndata: b\n\ndata: c\n\n", 0)
    assert raws(frames) == ["a", "b", "c"]
    assert [f["seq"] for f in frames] == [0, 1, 2]


def test_a_frame_split_across_three_reads_yields_one():
    """A frame is terminated by a blank line, not by a read boundary."""
    p = SSEParser()
    assert p.push_text('data: {"a"', 0) == []
    assert p.push_text(":1}", 1) == []
    frames = p.push_text("\n\n", 2)
    assert len(frames) == 1
    assert frames[0]["parsed"] == {"a": 1}
    # The timestamp is when the frame COMPLETED, not when it started.
    assert frames[0]["t"] == 2


# ── frame syntax ───────────────────────────────────────────────────────────


def test_crlf_terminators_work_too():
    p = SSEParser()
    assert raws(p.push_text("data: a\r\n\r\ndata: b\r\n\r\n", 0)) == ["a", "b"]


def test_whichever_terminator_comes_first_wins():
    """A stream mixing LF and CRLF must split on the earlier boundary, not on
    whichever the code happens to look for first - otherwise a frame comes back
    containing a stray blank line."""
    p = SSEParser()
    assert raws(p.push_text("data: a\n\ndata: b\r\n\r\n", 0)) == ["a", "b"]


def test_the_event_field_is_captured():
    p = SSEParser()
    frames = p.push_text("event: response.created\ndata: {}\n\n", 0)
    assert frames[0]["event"] == "response.created"


def test_multiple_data_lines_join_with_newlines():
    p = SSEParser()
    assert raws(p.push_text("data: one\ndata: two\n\n", 0)) == ["one\ntwo"]


def test_exactly_one_space_after_the_colon_is_the_delimiter():
    """Per the spec. Stripping more would corrupt a deliberately indented
    payload."""
    p = SSEParser()
    assert raws(p.push_text("data:  leading\n\n", 0)) == [" leading"]


def test_a_field_with_no_colon_is_tolerated():
    p = SSEParser()
    frames = p.push_text("data\n\n", 0)
    assert raws(frames) == [""]


def test_a_comment_frame_is_kept_and_marked():
    p = SSEParser()
    frames = p.push_text(": keep-alive\n\n", 0)
    assert frames[0]["comment"] is True
    assert "parsed" not in frames[0]


def test_blank_frames_are_skipped_not_emitted():
    p = SSEParser()
    assert p.push_text("\n\n\n\n", 0) == []


# ── malformed payloads are findings, not crashes ───────────────────────────


def test_a_malformed_json_frame_is_kept_with_parsed_absent():
    """A frame whose payload is not JSON is a finding ABOUT the gateway. Dropping
    it would hide the finding; crashing would lose the stream."""
    p = SSEParser()
    frames = p.push_text('data: {"broken":\n\n', 0)
    assert len(frames) == 1
    assert frames[0]["raw"] == '{"broken":'
    assert "parsed" not in frames[0]


def test_non_json_payloads_are_not_even_attempted():
    """Only text that looks like JSON is parsed, so "not JSON" and "malformed
    JSON" stay distinguishable - the second is the finding."""
    p = SSEParser()
    frames = p.push_text("data: plain text\n\n", 0)
    assert frames[0]["raw"] == "plain text"
    assert "parsed" not in frames[0]


def test_the_done_sentinel_is_flagged_and_not_parsed():
    p = SSEParser()
    frames = p.push_text("data: [DONE]\n\n", 0)
    assert frames[0]["done"] is True
    assert "parsed" not in frames[0]


# ── termination ────────────────────────────────────────────────────────────


def test_flush_emits_a_trailing_partial_frame_as_incomplete():
    """A stream cut mid-frame is exactly the kind of thing worth seeing, so the
    remainder is emitted rather than discarded."""
    p = SSEParser()
    assert p.push_text('data: {"a":1}', 0) == []
    frames = p.flush(5)
    assert len(frames) == 1
    assert frames[0]["incomplete"] is True
    assert frames[0]["parsed"] == {"a": 1}


def test_flush_on_a_clean_stream_emits_nothing():
    p = SSEParser()
    p.push_text("data: a\n\n", 0)
    assert p.flush(1) == []


def test_seq_is_continuous_across_reads_and_flush():
    p = SSEParser()
    p.push_text("data: a\n\n", 0)
    p.push_text("data: b\n\ndata: c", 1)
    tail = p.flush(2)
    assert [f["seq"] for f in tail] == [2]

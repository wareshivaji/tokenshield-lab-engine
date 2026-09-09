"""Server-Sent Events parsing, as a pure incremental machine.

No I/O, no timers: you push bytes in with the time they arrived and get frames
out. That matters because two places need it - this engine parsing the gateway's
stream, and the browser parsing the engine's relay of it - and a second
implementation would be a second set of bugs.

A port of `packages/client/src/sse.ts`. Three details are easy to get wrong and
all three bite:

  * **Decode incrementally.** A multi-byte UTF-8 character can straddle two
    network reads. An incremental decoder holds the partial sequence; decoding
    each read independently corrupts it. This is the one that produced a real
    divergence when the same parser was ported to Go.
  * **A frame is terminated by a blank line**, not by a read boundary. One read
    can carry three frames or a third of one.
  * **Keep malformed frames.** A frame whose payload is not JSON is a finding
    about the gateway, so it is recorded with `parsed` absent rather than
    dropped.
"""
import codecs
import json

DONE_SENTINEL = "[DONE]"


def _frame_boundary(buffer):
    """End of the first complete frame as (index, length), or None.

    Handles LF and CRLF, and picks whichever comes FIRST - not whichever is
    found first. A stream mixing the two would otherwise be split on the wrong
    boundary and produce frames containing a stray blank line.
    """
    lf = buffer.find("\n\n")
    crlf = buffer.find("\r\n\r\n")
    if lf == -1 and crlf == -1:
        return None
    if crlf != -1 and (lf == -1 or crlf < lf):
        return (crlf, 4)
    return (lf, 2)


class SSEParser:
    """Incremental SSE reader. One instance per stream."""

    def __init__(self):
        self._buffer = ""
        # An incremental decoder, so a multi-byte character split across two
        # reads is held rather than mangled into replacement characters.
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._seq = 0

    def push(self, chunk_bytes, t):
        """Feed one network read. `t` is ms since the request started."""
        self._buffer += self._decoder.decode(chunk_bytes)
        return self._drain(t)

    def push_text(self, text, t):
        """Feed text directly — for tests and already-decoded sources."""
        self._buffer += text
        return self._drain(t)

    def flush(self, t):
        """Call once the stream has ended.

        Emits any trailing bytes as an `incomplete` frame, because a stream cut
        mid-frame is exactly the kind of thing worth seeing rather than
        discarding.
        """
        self._buffer += self._decoder.decode(b"", True)
        frames = self._drain(t)
        rest = self._buffer.strip()
        self._buffer = ""
        if rest:
            chunk = self._parse_frame(rest, t)
            chunk["incomplete"] = True
            frames.append(chunk)
        return frames

    def _drain(self, t):
        frames = []
        while True:
            boundary = _frame_boundary(self._buffer)
            if boundary is None:
                break
            index, length = boundary
            text = self._buffer[:index]
            self._buffer = self._buffer[index + length:]
            if not text.strip():
                continue
            frames.append(self._parse_frame(text, t))
        return frames

    def _parse_frame(self, text, t):
        data_lines = []
        event = None
        comment = False

        for raw_line in text.replace("\r\n", "\n").split("\n"):
            if not raw_line:
                continue
            if raw_line.startswith(":"):
                comment = True
                data_lines.append(raw_line[1:].strip())
                continue
            colon = raw_line.find(":")
            field = raw_line if colon == -1 else raw_line[:colon]
            # Per the spec a single space after the colon is part of the
            # delimiter - only one, so a deliberately indented payload survives.
            value = "" if colon == -1 else raw_line[colon + 1:]
            if value.startswith(" "):
                value = value[1:]
            if field == "data":
                data_lines.append(value)
            elif field == "event":
                event = value
            # `id` and `retry` are unused by any surface here; ignored on purpose.

        raw = "\n".join(data_lines)
        chunk = {"seq": self._seq, "t": t, "raw": raw}
        self._seq += 1
        if event is not None:
            chunk["event"] = event
        if comment:
            chunk["comment"] = True

        if raw == DONE_SENTINEL:
            chunk["done"] = True
            return chunk
        if not comment and raw:
            trimmed = raw.lstrip()
            # Only attempt JSON when it looks like JSON. Trying on every frame
            # and swallowing the error would hide the difference between "not
            # JSON" and "malformed JSON", and the second is the finding.
            if trimmed.startswith("{") or trimmed.startswith("["):
                try:
                    chunk["parsed"] = json.loads(raw)
                except (ValueError, TypeError):
                    pass  # Left unparsed on purpose - a malformed frame IS the finding.
        return chunk

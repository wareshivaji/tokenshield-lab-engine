"""In-memory exchange history. Nothing is written to disk or to a database.

That is a standing constraint on this lab, not an implementation shortcut: a
probing tool that persists what it observed becomes a thing that has to be
trusted about what it observed. `/api/health` reports the persistence mode as
`"none (in-memory only)"` so a reader does not have to take it on faith.

A faithful port of `packages/server/src/store.ts`. Two behaviours are easy to
get subtly wrong and both are load-bearing for the migration gate:

  * `list()` returns NEWEST FIRST. It takes the last `limit` entries and then
    reverses them - not the first `limit` reversed, which would page through
    the oldest history while claiming to show recent activity.
  * the buffer is capped, and the OLDEST entry is dropped on overflow.
"""


class ExchangeStore:
    """A bounded ring of exchanges, newest-first on read."""

    def __init__(self, capacity=200):
        #: Guard rather than trust: a zero or negative capacity would make every
        #: append silently discard, and the endpoint would report an empty
        #: history that looks like "nothing has run yet".
        self.capacity = capacity if capacity > 0 else 200
        self._buffer = []

    def add(self, exchange):
        self._buffer.append(exchange)
        while len(self._buffer) > self.capacity:
            self._buffer.pop(0)

    def list(self, limit=None):
        """Summaries, newest first. `limit` counts from the newest end."""
        slice_ = self._buffer[-limit:] if limit is not None else list(self._buffer)
        return [summarize(e) for e in reversed(slice_)]

    def get(self, exchange_id):
        return next((e for e in self._buffer if e.get("id") == exchange_id), None)

    def clear(self):
        self._buffer.clear()

    @property
    def size(self):
        return len(self._buffer)


#: The row view's fields, in the order the TypeScript declares them. Order
#: matters: the differ compares the serialised object, so a reordered key is a
#: difference.
SUMMARY_FIELDS = (
    "id", "profileId", "profileLabel", "baseUrl", "keyAlias", "surface", "mode",
    "method", "path", "status", "verdictKind", "envelope", "totalMs", "startedAt",
    "credentialKind",
)


def summarize(exchange):
    """The list view of an exchange - small enough to send hundreds of.

    FLATTENED, not the whole record. This started life as a passthrough stub
    with a comment saying Phase 4 would fill it in; the migration gate caught it
    the moment the store first held anything, which is the outcome a deferred
    stub should have. Returning the full Exchange would have made the history
    endpoint send megabytes and would have broken the UI's log table, which
    reads these exact flat fields.

    `status` is None rather than absent on a transport error: the row still
    exists and still needs a column, and a missing key would make the UI render
    "undefined" where it should say nothing happened.
    """
    response = exchange.get("response") or {}
    request = exchange.get("request") or {}
    verdict = exchange.get("verdict") or {}
    timings = exchange.get("timings") or {}
    return {
        "id": exchange.get("id"),
        "profileId": exchange.get("profileId"),
        "profileLabel": exchange.get("profileLabel"),
        "baseUrl": exchange.get("baseUrl"),
        "keyAlias": exchange.get("keyAlias"),
        "surface": exchange.get("surface"),
        "mode": exchange.get("mode"),
        "method": request.get("method"),
        "path": request.get("path"),
        "status": response.get("status") if response else None,
        "verdictKind": verdict.get("kind"),
        "envelope": verdict.get("envelope"),
        "totalMs": timings.get("totalMs"),
        "startedAt": timings.get("startedAt"),
        # `api_key`, `wif`, or None when no credential was presented, so the log
        # table can tell a workload identity call from a key call (contract C2).
        "credentialKind": (exchange.get("credential") or {}).get("kind"),
    }

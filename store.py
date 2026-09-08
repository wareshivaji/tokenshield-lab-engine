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


def summarize(exchange):
    """The list view of an exchange.

    Phase 4 fills this in with the real `Exchange` shape. Until then nothing can
    be added to the store, so the only correct behaviour is to pass through
    whatever it is handed rather than invent a summary shape that the TypeScript
    would then have to be matched against twice.
    """
    return exchange

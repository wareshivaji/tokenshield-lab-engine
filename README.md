# tokenshield-lab-engine

The backend for the TokenShield client lab: FastAPI on `:8801`, serving all 31
endpoints the web UI calls.

    pip install -r requirements.txt
    python -m uvicorn engine.app:app --host 127.0.0.1 --port 8801

Loopback only, deliberately: it reads live gateway credentials and has no
authentication of its own.

## Where it sits

Three repos, one job each:

| repo | what |
|---|---|
| **this one** | the engine — the HTTP backend and the probing logic |
| `tokenshield-client-sdk` | the web UI, the TypeScript client package, and a 182-line Node probe this engine spawns for `/api/compare` |
| `tokenshield-compat-tests` | the pytest compatibility suite that measures the gateway directly |

It expects `tokenshield-client-sdk` to be checked out **beside** it — that is
where `.env.local` lives, and `engine/config.py` resolves it relative to this
repo. Override with `TSLAB_ENV_FILE` if your layout differs.

Nothing here is a source of credentials. `.env.local` is the only store, it
belongs to the client-sdk checkout, and it is gitignored there.

## Tests

    python -m pytest engine/tests -q

384 tests, no gateway and no credential required — they cover the pure logic:
classification, redaction, masking, the SSE parser, rounding, the surface
tables. The gateway-touching behaviour is gated from the client-sdk repo by
four parity scripts.

## History

`git log` here goes back through the engine's own commits only — it was split
with `git subtree split`, so the 10 commits that touched `engine/` came along
and the unrelated test-suite history did not.

# The engine

The probing backend that will serve the lab UI, replacing the Node/Fastify one
endpoint at a time. Phase 2 of `docs/CONVERGENCE.md` in the sibling
`tokenshield-client-sdk` repo.

## Run it

```bash
python -m uvicorn engine.app:app --host 127.0.0.1 --port 8801
```

Loopback only, deliberately: it reads live gateway credentials and has no
authentication of its own.

## Migrated so far

| Endpoint | Gate |
|---|---|
| `GET /api/health` | `lab diff` clean vs Node, 2026-09-07 |
| `GET /api/config` | `lab diff` clean vs Node, 2026-09-07 |
| `GET /api/scenarios/suites` | `lab diff` clean vs Node, 2026-09-07 |
| `GET /api/prompts/cases` | `lab diff` clean vs Node, 2026-09-07 |
| `GET /api/runs` | `lab diff` clean, incl. `limit` clamping and junk fallback |
| `GET /api/runs/{id}` | `lab diff` clean on the 404 path |
| `DELETE /api/runs` | ported alongside; leaving it 404 would break the UI on switchover |
| `POST /api/exchange` | `lab diff` clean on four validation paths plus a real free gateway call |

The UI has been run end to end against this engine alone, with the Node backend
stopped: Connect renders its targets, Scenarios renders all four suites at
6/4/4/2 with the spend count computed, Prompt lab renders. One line in
`.env.local` switches it (`TSLAB_PORT`).

Check any time, with both backends running:

```bash
cd ../tokenshield-client-sdk && bin/lab diff \
  -a http://127.0.0.1:8787 -a-name node \
  -b http://127.0.0.1:8801 -b-name python \
  -cases testdata/migration-cases.json
```

An endpoint is migrated only when that exits 0. The payloads are byte-identical
to Node's on purpose — a nicer `service` name or a bumped version would make the
gate meaningless. Where the implementation needs to be visible it goes in a
header: `X-Lab-Impl: python` on every response.

**Known gate limitation.** `lab diff` compares status and body, not headers. A
content-type divergence (`application/json` vs `; charset=utf-8`) got through it
on 2026-09-07 and was found by hand. If a later phase needs header comparison,
extend the differ then rather than now — one field did not justify a second
volatility mechanism alongside the body one.

## Not here yet, on purpose

The **streaming** path — `/api/stream`, and the runners for prompts and
scenarios. `transport.py` ports the buffered path only; `response.chunks` and
the SSE relay are Phase 5, which is where partial UTF-8 across chunk boundaries
and gap/timing analysis have to be got right.

Also absent: the remaining gateway-calling endpoints — `/api/preflight`,
`/api/models`, `/api/mcp/browse`, `/api/mcp/test`, `/api/mcp/call`,
`/api/mcp/aggregate`, `/api/compare`, `/api/tools/loop`. Phase 4 was split: 4a
built the foundation and proved it with `/api/exchange`, the one endpoint that
exercises all of it. 4b is those eight, which are variations on it.

## Which credentials

`engine/config.py` reads the **client-sdk repo's** `.env.local` by default,
because that is where the lab's credentials already live and one store is the
point. Override with `TSLAB_ENV_FILE`.

Credentials resolve by named alias — explicit argument, then `.env.local`, then
a `TSLAB_KEY_<ALIAS>` environment slot, then failure. There is no bare default
(convergence D-2); `_creds.py` states the same rule for the pytest suite.

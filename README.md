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
| `POST /api/models` | `lab diff` clean — the 53-model catalogue and the no-key 400 |
| `POST /api/preflight` | `lab diff` clean — all six checks, live against Prod US |
| `POST /api/mcp/browse` | `lab diff` clean — both listings, parsed and raw |
| `POST /api/mcp/test` | `lab diff` clean on the validation path |
| `POST /api/mcp/call` | `lab diff` clean on the validation path |
| `POST /api/mcp/aggregate` | `lab diff` clean — JSON-RPC `tools/list` live |
| `POST /api/tools/loop` | `lab diff` clean on three validation paths; the spending round-trip compared structurally (see below) |
| `POST /api/stream` | `lab diff` clean on three validation paths; the SSE parser byte-compared against the TypeScript on a fixture (see below) |
| `POST /api/governance/burst` | `lab diff` clean, including a live 3-request burst |
| `POST /api/prompts/run` | `lab diff` clean on the **dry run** — all 22 bodies byte-identical — plus three validation paths |
| `POST /api/scenarios/run` | three validation paths via `lab diff`; 16 bodies byte-compared by `npm run parity`; a live free suite run matched exactly |
| `POST`/`DELETE /api/targets/profiles` | `lab diff` clean — six validation paths plus a real add / read-back / remove round trip |
| `POST`/`DELETE /api/targets/keys` | `lab diff` clean — including that an alias is never shadowed, from either side |
| `POST /api/keys/mint` | four validation paths via `lab diff`; no management key spent |
| `POST /api/scenarios/export` | the nothing-to-export path via `lab diff`; a real export compared file-by-file (see below) |
| `POST /api/governance/probe-models` | `lab diff` clean on a live two-model probe — free, since `tokens.count` generates nothing |

**27 of 27 endpoints**, except `/api/compare` which D-6 keeps in Node. `bin/lab
diff` runs 62 cases, all clean.

### Gating the export

`/api/scenarios/export` writes absolute paths, so both backends target the
**client-sdk repo's `out/`** — reports land in one place regardless of which
backend produced them. Its filename embeds the run instant, so two runs can
never produce the same name and `lab diff` can only gate the
nothing-to-export-yet path.

Verified instead by running the free `mcp` suite on both, exporting from both,
and comparing: same directory, both wrote JSON and Markdown, and the Markdown is
**identical** once the one line carrying the run instant and duration is
normalised.

**18 of 27 endpoints.** `bin/lab diff` runs 30 cases, all clean.

### Gating a stream

A streaming call to a real gateway is non-deterministic, so gating on live
output would be theatre. The parser is gated on a RECORDED fixture instead,
pushed through both implementations with identical read boundaries:

```bash
cd ../tokenshield-client-sdk && npm run parity
```

Two checks. The SSE one pushes a recorded byte fixture through both parsers with
identical read boundaries. The scenario one builds all 16 scenario bodies on both
sides with the same context and compares — `/api/scenarios/run` has no dry-run
mode, so this is the free deterministic equivalent of the one
`/api/prompts/run` gets for nothing.

It also guards an assumption. The scenario bodies were generated with sentinel
context values and are resolved by whole-value substitution, which is safe only
while no body interpolates the model inside a longer string. One that did would
show up here as a difference rather than as a confusing runtime failure months
later.

The fixture exercises every branch that has gone wrong somewhere: a frame split
mid-JSON, a multi-byte character split across two reads (the one that bit the Go
port), CRLF terminators, an `event:` field, multi-line `data:`, a comment,
malformed JSON, `[DONE]`, and a trailing partial. 9 frames from 10 reads,
byte-identical.

The live relay is then checked structurally. On 2026-09-07 both backends
produced the same event kinds, contiguous frame sequences, a final `[DONE]`, the
same status and verdict, and a recording matching what each relayed. Frame
COUNT differed - 5 against 4 - because the provider split the same answer
differently on two calls; both assembled to the identical text.

**16 of 27 endpoints.** `bin/lab diff` runs 25 cases, all clean.

### The one endpoint the differ cannot gate

`/api/tools/loop` calls a model, so its output is non-deterministic and a strict
diff would be theatre. It is gated on its validation paths and then compared
**structurally** on a real round-trip: same surface, same offered tools, same
turn count and kinds, same statuses and verdicts, same tool called, same local
result. Run on 2026-09-07 both sides produced an identical structure and, as it
happens, identical prose - the latter being luck rather than a guarantee.

### Not migrating: `/api/compare`

Excluded by convergence D-6, not deferred. It drives the real `openai` and
`@anthropic-ai/sdk` npm packages, and the whole point of that page is to see
what a vendor SDK constructs. Node keeps it, and in Phase 8 it becomes the thin
probe of D-7.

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

Also absent: `/api/stream`, `/api/prompts/run`, `/api/scenarios/run` and
`/api/governance/burst` — the four that stream. And the stateful ones,
`/api/targets/*`, `/api/keys/mint`, `/api/scenarios/export` and
`/api/governance/probe-models`, which are Phase 6.

## Which credentials

`engine/config.py` reads the **client-sdk repo's** `.env.local` by default,
because that is where the lab's credentials already live and one store is the
point. Override with `TSLAB_ENV_FILE`.

Credentials resolve by named alias — explicit argument, then `.env.local`, then
a `TSLAB_KEY_<ALIAS>` environment slot, then failure. There is no bare default
(convergence D-2); `_creds.py` states the same rule for the pytest suite.

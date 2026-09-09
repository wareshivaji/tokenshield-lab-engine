# The engine

The lab's backend. It holds the credentials, makes the calls, decides what the
answers mean, and serves the UI in the sibling `tokenshield-client-sdk` repo.

It used to be a Node/Fastify server, replaced here one endpoint at a time under
`docs/CONVERGENCE.md` in that repo. **That migration is complete**: as of
2026-09-08 the Node backend is deleted and what remains of it is a single
182-line CLI probe. All 31 endpoints are served here.

**Start with the client-sdk repo's README** — it covers both halves, and the UI
is where the output is meant to be read.

## Run it

```bash
python -m uvicorn engine.app:app --host 127.0.0.1 --port 8801
```

Loopback only, deliberately: it reads live gateway credentials and has no
authentication of its own.

The one thing to do first, in the client-sdk repo:

```bash
npm run build:probe
```

Without it `/api/compare` returns **503** naming the missing file, rather than
inventing a verdict — see below.

## What is here

31 endpoints, in five groups.

| Group | Endpoints |
|---|---|
| **state** | `/api/health`, `/api/config`, `/api/runs` (+ `/{id}`, DELETE) |
| **sending** | `/api/exchange`, `/api/models`, `/api/preflight`, `/api/stream` |
| **MCP** | `/api/mcp/{browse,test,call,aggregate}`, and the lab's own mock server at `/mock-mcp` with `/api/mock-mcp/{requests,mode,reset}` |
| **suites** | `/api/prompts/{cases,run}`, `/api/scenarios/{suites,run,export}`, `/api/tools/loop` |
| **governance** | `/api/keys/mint`, `/api/governance/{burst,probe-models}`, `/api/targets/{profiles,keys}` (+ DELETE) |
| **SDK compare** | `/api/compare` — the only one that is not pure Python |

### `/api/compare` spawns Node, and always will

Convergence D-6, a decision rather than a deferral. `openai` and
`@anthropic-ai/sdk` are npm packages, and the question that page answers is what
a **customer's** SDK does — what their `catch` block receives, which headers
their SDK adds, how it retries. A Python reimplementation would answer what our
reimplementation does. Customers use both SDKs, so this is coverage.

The split is D-7, and it is narrow: `engine/probe.py` sends a job to
`packages/probe/src/probe.ts` on **stdin** (never argv — a credential there is
visible to every process on the machine), and the probe performs HTTP and
nothing else. It reports one `ProbeAttempt` per attempt with credential headers
already masked; `exchange_from_attempt` here does the deriving —
`classify()`, `parse_gateway_signal()`, `redact_body()`/`scrub_text()`. Those
exist exactly once.

`ProbeUnavailable` is deliberately **not** an outcome. "The probe would not run"
is a broken lab, and answering it as an SDK failure would put our own
misconfiguration into the findings ledger as a gateway defect — which happened
once, when an AWS load balancer's 403 was recorded as a gateway refusal for four
days. It returns 503 and names the cause.

### The mock MCP server

`/mock-mcp` is the lab's own MCP server, ported here in Phase 8.1a. It is the
**instrument, not the subject**: it records precisely what arrives, so
"did the customer's `cg-ak-` key reach a third party" is a lookup rather than a
worry. `initialize`, `tools/list`, `tools/call`, and switches to fail or hang on
demand.

**Where it is reachable from matters.** Against a *remote* gateway its loopback
origin is rejected by AWS's load balancer before the gateway sees it, so a
`declared`-mode case run against Prod measures Amazon. Against the `local`
profile, with nothing in between, it is real coverage.

## The gates

```bash
python -m pytest engine/ litellm_reference_test.py -q     # 170 tests
```

and in the client-sdk repo, with this engine running:

```bash
npm run parity     # four checks, the last of which is /api/compare
```

**`lab diff` is retired, and that should be said plainly.** It compared this
engine against the Node backend endpoint by endpoint and was the safety net for
the entire migration; the last run was 80 cases, 0 differ, immediately before
Node was deleted. `testdata/migration-cases.json` in the other repo is now a
historical artefact — there is no second backend to diff against, and there
never will be again.

Two things it taught, kept because they still apply:

- **It compared status and body, not headers.** A content-type divergence
  (`application/json` vs `; charset=utf-8`) got through it on 2026-09-07 and was
  found by hand. `LabJSON` exists to match what Node sent.
- **It could only check the endpoints it was given.** The plan said 27 and Node
  actually registered 31; the four `mock-mcp` routes were invisible to the gate
  because nobody had listed them. An inventory that is asserted rather than
  measured is not an inventory.

## Which credentials

`engine/config.py` reads the **client-sdk repo's** `.env.local` by default,
because that is where the lab's credentials already live and one store is the
point. Override with `TSLAB_ENV_FILE`. See `.env.local.example` there for every
variable, with notes.

Credentials resolve by named alias — explicit argument, then `.env.local`, then
a `TSLAB_KEY_<ALIAS>` environment slot, then **failure**. There is no bare
default (convergence D-2); `_creds.py` states the same rule for the pytest
suite. A lab that silently drops your credential runs unauthenticated, gets a
401, and reports the target as down — worse than crashing.

## Environment

| Variable | Default | What it does |
|---|---|---|
| `TSLAB_ENGINE_PORT` | 8801 | the only ambient value read, and deliberately not a credential: a port cannot authenticate as anything |
| `TSLAB_ENV_FILE` | the sibling repo's `.env.local` | where credentials come from |
| `TSLAB_MOCK_MCP_ORIGIN` | this engine's own origin | override to point a `declared` case at a mock in another process |
| `TSLAB_PROBE_CMD` | `node …/packages/probe/dist/probe.js` | set to `npx tsx …/probe.ts` to drive the probe from source and skip the build |
| `TSLAB_PROBE_JS` | — | just the script path, for a path containing spaces (no shell is involved anywhere, so `TSLAB_PROBE_CMD` is split on whitespace) |

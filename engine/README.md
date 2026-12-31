# The engine

The lab's backend. It holds the credentials, makes the calls, decides what the
answers mean, and serves the UI in the sibling `tokenshield-client-sdk` repo.

It used to be a Node/Fastify server, replaced here one endpoint at a time under
`docs/CONVERGENCE.md` in that repo. **That migration is complete**: as of
2026-09-08 the Node backend is deleted and what remains of it is a single
182-line CLI probe. All 32 endpoints are served here.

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

34 endpoints, in six groups.

| Group | Endpoints |
|---|---|
| **state** | `/api/health`, `/api/config`, `/api/gateway-kinds`, `/api/runs` (+ `/{id}`, DELETE) |
| **sending** | `/api/exchange`, `/api/models`, `/api/preflight`, `/api/stream` |
| **MCP** | `/api/mcp/{browse,test,call,aggregate}`, and the lab's own mock server at `/mock-mcp` with `/api/mock-mcp/{requests,mode,reset}` |
| **suites** | `/api/prompts/{cases,run}`, `/api/scenarios/{suites,run,export}`, `/api/tools/loop` |
| **governance** | `/api/keys/mint`, `/api/governance/{burst,probe-models}`, `/api/targets/{profiles,keys,wif}` (+ DELETE) |
| **SDK compare** | `/api/compare` — the only one that is not pure Python |
| **usage** | `/api/usage/lookup` — did the gateway write this exchange's OTEL usage row? Read-only |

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

## Workload identity (WIF)

A `TSLAB_WIF_<ALIAS>` line signs in with a workload identity token instead of a
`cg-ak-` key — the gateway's contract is its `docs/WORKLOAD_IDENTITY.md`. There
is no exchange endpoint: the token goes on every call, as
`Authorization: Bearer` or (scheme `x-api-key`) `x-api-key`, never both.
`engine/wif.py` builds it:

| Way | How the token is made |
|---|---|
| `aws` | signed here with hmac/hashlib from `aws configure export-credentials`: a SigV4 presigned `sts:GetCallerIdentity` that signs `x-tokenshield-server-id`, wrapped as `ts-aws-v1.…`. Pinned against AWS's published vector and botocore's output |
| `gcp` | `gcloud auth print-identity-token --impersonate-service-account=… --audiences=… --include-email` |
| `azure` | `az account get-access-token --resource <app id>`, wrapped as `ts-azure-v1.…`; a person's token (`scp`) is refused here, since the gateway would answer a bare 401 |
| `token` | pasted, sent as-is — also addable in the console as a key of kind `wif` |

The Connect page can also make one: **Add credential › Workload identity: make the token here** posts `POST /api/targets/wif {alias, provider, audience, subject, region}`. The engine makes the first token at once (a sign-in problem answers 400 `wif_token_unavailable` and adds nothing), keeps the identity as a session key that renews like a `TSLAB_WIF_` line, and returns that first token once, for copying into TokenShield's "Test a token". It is not recorded anywhere.

The CLIs run with an argv list, no shell and a 30 s timeout, with only names in
argv. A token is cached until a minute before it expires and is never logged.
If one cannot be built the call answers 400
`{"error":"wif_token_unavailable","message"}` with the command to run, and
nothing is sent or recorded. Keys are resolved first, so the API-key path never
reaches WIF code; tests pin its outgoing headers byte for byte.

Every exchange carries `credential: {kind, provider?, authMethod}` when one was
presented. `authMethod` is what the gateway should write on the usage row:
`api_key`, `workload_identity`, or `federated` for a pasted SSO JWT. Tokens are
masked by shape everywhere keys are: `ts-aws-v1.…wxyz`, `ts-azure-v1.…wxyz`,
`eyJ…wxyz`.

For a 200 the organization needs, in TokenShield: workload identity switched
on, an active issuer for that cloud (AWS account ids, GCP project ids, or Azure
tenant + app id), an active mapping from the identity to an active API key, and
that key's owner active. The gateway names no auth method in its headers; the
usage row's `tokenshield.auth.method = workload_identity` is the proof.

## Other gateways

The lab also tests LiteLLM Proxy, OpenRouter, TrueFoundry, Bifrost, Portkey and
any OpenAI-compatible gateway, so a proof of concept can run the same tests on
each. The design and the engine-web contract are `docs/GATEWAYS.md` in the
client-sdk repo.

`engine/gateways.py` holds every gateway fact and nothing else does: the catalog
served at `GET /api/gateway-kinds`, the block and budget shapes `classify()`
reads (`VERDICT_RULES`), and `plan_request()`, the one resolver that turns a
profile and a surface into the URL, the key header, the extra headers and the
SDK base URL. The transport, every endpoint and every client runner use it.
Anything the docs did not show is marked UNCONFIRMED there.

- **A gateway gets a kind.** `TSLAB_PROFILE_<ID>=Label|https://host|litellm`
  (no third part means `tokenshield`, so every old line works as before), with
  optional non-secret headers `TSLAB_HEADERS_<ID>=Name: value; Name2: value`, or
  `kind` and `headers` on `POST /api/targets/profiles`. `/api/config` shows
  `kind` and `headerNames`, never header values.
- **Sending.** The kind's path for each surface, its key header (Bearer,
  `x-api-key` on Messages, `x-portkey-api-key`, `x-bf-vk`) unless the request
  names a `scheme`, the profile's headers (the caller's win), and a Playground
  `sessionId` in the kind's session header. A surface the kind lacks answers 400
  `{"error": "<a sentence saying what to do instead>", "code": "not_available_for_gateway"}`
  before anything is sent.
- **Verdicts.** `classify(..., kind=)` knows each kind's guardrail and budget
  shapes. The verdict names `gatewayKind`, and the exchange carries
  `gatewayFacts`: the kind's response headers, plus OpenRouter's `usage.cost`.
- **TokenShield only.** Workload identity, the usage check, metrics, MCP,
  minting and model probing. Preflight on another kind checks reachable, key
  accepted and models listed on its models path, and lists the rest as "not
  checked".
- **Send with.** `/api/exchange` takes `client` (`raw`, `openai-python`,
  `openai-node`, `anthropic-python`, `anthropic-node`) and runs SDK compare's
  runner for it. Every runner gets the plan's SDK base URL and default headers;
  the Node probe job carries them as `sdkBaseUrl` and `headers`, beside the
  unchanged `baseUrl`.
- **POC runs.** In `/api/scenarios/run` each target may carry its own `model`;
  rows carry `gatewayKind`, and a scenario on a surface the gateway lacks is a
  `notAvailable` row. `/api/scenarios/export` with `{"format": "poc"}` writes
  the last run as a POC report (JSON, Markdown, CSV) and answers its
  per-gateway `summary`; with no body it exports exactly as before.

With kind `tokenshield` nothing changes: the same requests, headers, verdicts
and pages as before.

## The usage check

`POST /api/usage/lookup {"exchangeId"}` looks the exchange up in ClickHouse's
`ai_gateway_otel_spans` by its `X-Request-ID` (root row, not the classifier row,
±15 minutes), polling for up to 12 s, and checks the row against the exchange:
status, endpoint, model, tokens, sign-in method, OTEL status (Error only on
5xx, as the gateway writes it), cost, and whether the old `ai_gateway_usage` row
is there. It answers `not_recorded` without a query where the gateway writes
nothing: endpoints other than `/v1/chat/completions` and `/v1/responses`, sign-in
refusals, and the rate limiter's 429. It reads only the columns the gateway's
INSERT names — the repo has no CREATE TABLE for that table — and everything else
from `SpanAttributes`.

Strictly read-only: SELECT only, `readonly=1` on every request, values as query
parameters, credentials in headers. Settings come from
`TSLAB_CLICKHOUSE_<PROFILE_ID>` in `.env.local` only, and `/api/config` shows
just `usageLookup: true/false`.

## The gates

```bash
py -3 -m pytest engine/tests -q     # 745 tests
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
| `TSLAB_WIF_<ALIAS>` | — | `.env.local` only: a workload identity sign-in, see above |
| `TSLAB_CLICKHOUSE_<PROFILE_ID>` | — | `.env.local` only: read-only ClickHouse for the usage check, see above |

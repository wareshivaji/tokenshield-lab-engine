"""Turns an opaque failure into a named cause.

Originally a port of `packages/client/src/classify.ts`, which was deleted on
2026-09-08; this is now the only implementation. Everything here is grounded in
the gateway's actual behaviour, because the status alone is ambiguous in ways
that have cost real debugging time:

  * TWO different 429s. `insufficient_quota` plus a `budget_name` is a spend
    cap; a flat `{"error":"rate limit exceeded","retry_after_seconds":N}` is the
    per-minute RPM limiter. Neither is a bug, and collapsing them makes a run
    unreadable.
  * Many different 403s. `model_not_allowed_for_key` is the key's allowedModels
    gate; `model_not_allowed`, `model_disabled_by_org` and `gateway_disabled`
    are the ORGANIZATION's settings; `no_credential_for_provider` means no
    credential is mapped; `ip_not_allowed` is the key's IP allowlist; a key
    whose owner has left, or a workload token with no mapping, is an identity
    refusal. Same status, five different people to talk to.
  * A guardrail block is a **400**, not a 403, and carries a flat non-OpenAI
    envelope. Without checking the marker first it is indistinguishable from a
    malformed request.

ORDER IS LOAD-BEARING. The guardrail check runs BEFORE every status branch.
When this was ported to Go earlier it was written from memory instead of from
the source and came out wrong in eleven places - the guardrail ordering, a
missing `tool-policy` verdict, an unrecognised 403 mapped to `auth` instead of
`unknown`, and a dozen default detail strings. Caught only by a golden file. Do
not "simplify" the sequence below.

Codes were re-read from cloudgov-ai-gateway on 2026-12-23 (auth, workload,
identity, ipallow, alias, budget and proxy packages).
"""

import json

from .gateways import VERDICT_RULES, value_at

VERDICT_LABELS = {
    "ok": "OK",
    "auth": "Authentication",
    "model-denied": "Model not allowed for key",
    "org-policy": "Organization policy",
    "no-credential": "No credential for provider",
    "budget": "Budget cap",
    "ratelimit": "Rate limit (RPM)",
    "guardrail": "Guardrail block",
    "ip-blocked": "IP allowlist",
    "tool-policy": "Tool policy",
    "not-found": "Not found",
    "bad-request": "Bad request",
    "server-error": "Server error",
    "transport-error": "Transport error",
    "unknown": "Unclassified",
}

#: Credential and identity refusals that do not arrive as a 401. A valid key
#: whose owner the directory says has left is a 403; so is a workload token
#: with no JWT key mapping, or a signed-in person with no SSO policy; sending a
#: key AND an identity token together is a 400. Every one of them is "the
#: credential cannot be used", and calling the 400 a malformed body or the 403s
#: unclassified sends the reader to the wrong place.
IDENTITY_CODES = frozenset([
    "ambiguous_credentials",
    "key_owner_inactive",
    "jwt_key_mapping_required",
    "ambiguous_jwt_key_mapping",
    "sso_policy_required",
    "sso_policy_unavailable",
])

#: The organization's own settings, not the key's. An operator fixes these in
#: the org's gateway settings, not on the key - which is why they are told
#: apart from `model_not_allowed_for_key`.
ORG_POLICY_CODES = frozenset([
    "gateway_disabled",
    "model_not_allowed",
    "model_disabled_by_org",
])

#: The key's own model gate, and an org model alias with no target the key may
#: use (internal/alias/middleware.go).
KEY_MODEL_CODES = frozenset([
    "model_not_allowed_for_key",
    "alias_no_usable_model",
])

#: The key is not set up for the provider the model lives on. The binding
#: middleware's `provider_budget_missing` is the same refusal with a different
#: name: the key has no budget, so no right, for that provider.
NO_CREDENTIAL_CODES = frozenset([
    "no_credential_for_provider",
    "provider_budget_missing",
])

#: The first sentence of every guardrail message, which says nothing about
#: WHICH rule fired. A message that is only this sentence (older gateways) is
#: worth less than the guardrail's name, so the name wins then.
_GENERIC_GUARDRAIL_MESSAGES = (
    "request blocked by content guardrails",
    "response blocked by content guardrails",
)


def verdict_label(kind):
    return VERDICT_LABELS[kind]


def _is_record(value):
    return isinstance(value, dict)


def _as_string(value):
    return value if isinstance(value, str) and value else None


def detect_envelope(body):
    """Which error envelope the gateway used.

    `openai`    - {"error":{message,type,param,code}}
    `anthropic` - {"type":"error","error":{type,message}} on /v1/messages*
    `flat`      - {"error":"some string"} - the shape no OpenAI SDK can parse.
                  Guardrail blocks, the IP allowlist, mid-stream failures and
                  the RPM limiter use it. This is FINDINGS F-1 / LM-1, and
                  recording the envelope separately from the verdict is what
                  makes it visible as a finding at all.
    """
    if not _is_record(body):
        return "none"
    err = body.get("error")
    if _is_record(err):
        return "anthropic" if body.get("type") == "error" else "openai"
    if isinstance(err, str):
        return "flat"
    return "none"


def normalize_error(body):
    """Pull message/code/type out of whichever envelope was used."""
    envelope = detect_envelope(body)
    out = {"envelope": envelope, "message": ""}
    if not _is_record(body):
        return out

    if envelope in ("openai", "anthropic"):
        err = body.get("error")
        if not _is_record(err):
            return out
        out["message"] = _as_string(err.get("message")) or ""
        for src, dst in (("code", "code"), ("type", "type"), ("budget_name", "budgetName")):
            value = _as_string(err.get(src))
            if value is not None:
                out[dst] = value
        return out

    if envelope == "flat":
        out["message"] = _as_string(body.get("message")) or _as_string(body.get("error")) or ""
        # In the flat shape the machine-readable token lives in `error` itself
        # (e.g. "guardrail_violation"), so it maps to `code`, not `message`.
        code = _as_string(body.get("error"))
        if code is not None:
            out["code"] = code
        budget = _as_string(body.get("budget_name"))
        if budget is not None:
            out["budgetName"] = budget
        return out

    return out


def _guardrail_facts(body):
    """Name, type and stage of a guardrail block, from whichever fields exist.

    The stage matters to a reader: an INPUT block cost nothing at the provider,
    an OUTPUT block means the model ran, was paid for, and its answer was
    withheld. The gateway says so three ways - each violation's `direction`,
    `overheadMs` (sent on input blocks only, see OutputBlockBody), and the
    message's first word - and they are read in that order of reliability.
    """
    facts = {}
    if not _is_record(body):
        return facts
    name = _as_string(body.get("guardrailName"))
    if name is not None:
        facts["guardrailName"] = name
    g_type = _as_string(body.get("guardrailType"))
    if g_type is not None:
        facts["guardrailType"] = g_type

    stage = None
    violations = body.get("violations")
    if isinstance(violations, list) and violations and _is_record(violations[0]):
        direction = _as_string(violations[0].get("direction"))
        if direction in ("input", "output"):
            stage = direction
    if stage is None and "overheadMs" in body:
        stage = "input"
    if stage is None:
        message = (_as_string(body.get("message")) or "").lower()
        if message.startswith("response blocked"):
            stage = "output"
        elif message.startswith("request blocked"):
            stage = "input"
    if stage is not None:
        facts["guardrailStage"] = stage
    return facts


def _guardrail_detail(message, name):
    """The gateway's own sentence when it says which rule fired.

    Since 2026-12-14 the message names the guardrail, its type and where the
    content was ("...Guardrail "pii" (PII Detection) found an email address in
    the latest message."). That is the most useful line the lab can show, so it
    is kept verbatim rather than replaced with a generic one.
    """
    trimmed = (message or "").strip().rstrip(".").lower()
    if message and trimmed not in _GENERIC_GUARDRAIL_MESSAGES:
        return message
    return 'Blocked by guardrail "%s"' % name if name else "Blocked by content guardrails"


def classify(status, headers, body, transport_error=None, kind=None):
    """Name the cause. `headers` must already be lowercased by the caller.

    `kind` is the gateway kind (engine/gateways.py). None or "tokenshield" is
    TokenShield and runs exactly the rules below, unchanged. Any other kind
    first gets its own block and budget shapes (`_classify_kind`), and its
    verdict names the kind as `gatewayKind`.
    """
    if kind is not None and kind != "tokenshield":
        verdict = _classify_kind(kind, status, body, transport_error)
        if verdict is None:
            verdict = classify(status, headers, body, transport_error=transport_error)
        verdict["gatewayKind"] = kind
        return verdict

    if transport_error is not None:
        return {"kind": "transport-error", "envelope": "none", "detail": transport_error}

    err = normalize_error(body)
    code = err.get("code", "")
    haystack = ("%s %s %s" % (code, err.get("type", ""), err["message"])).lower()

    def build(kind, detail):
        v = {"kind": kind, "envelope": err["envelope"], "detail": detail}
        if "code" in err:
            v["code"] = err["code"]
        if "type" in err:
            v["type"] = err["type"]
        return v

    if 200 <= status < 300:
        return {"kind": "ok", "envelope": err["envelope"], "detail": str(status)}

    # BEFORE the generic 400 branch, or every guardrail block reads as a
    # malformed request.
    if code == "guardrail_violation" or "guardrail" in haystack:
        facts = _guardrail_facts(body)
        # The body's own `message`, not err["message"]: in the flat shape that
        # falls back to the code itself, and "guardrail_violation" is not a
        # sentence anyone should be shown.
        message = _as_string(body.get("message")) if _is_record(body) \
            and code == "guardrail_violation" else None
        v = build("guardrail", _guardrail_detail(message, facts.get("guardrailName")))
        v.update(facts)
        return v

    # BEFORE the status branches too: `ambiguous_credentials` is a 400 and the
    # mapping refusals are 403s, and both are credential problems.
    if code in IDENTITY_CODES:
        return build("auth", err["message"] or "This credential cannot be used here")

    if status == 401:
        return build("auth", err["message"] or "Missing or invalid API key")

    if status == 403:
        # Exact codes first. The flat IP refusal is matched on its code alone:
        # the old `"ip" in haystack` test also matched "relationship",
        # "description" and "tip", and labelled those 403s an IP block.
        if code == "ip_not_allowed":
            return build("ip-blocked", err["message"] or "Source IP not in the key allowlist")
        if code in ORG_POLICY_CODES:
            return build("org-policy",
                         err["message"] or "The organization's settings refuse this request")
        if (code in KEY_MODEL_CODES or "model_not_allowed" in haystack
                or "not allowed for" in haystack or "has no model this api key can use" in haystack):
            return build(
                "model-denied",
                err["message"] or "Key allowedModels does not include this model",
            )
        if code in NO_CREDENTIAL_CODES or "no_credential" in haystack or "credential" in haystack:
            return build(
                "no-credential",
                err["message"] or "No provider credential mapped for this key",
            )
        if "tool" in haystack:
            return build("tool-policy", err["message"] or "Tool policy refused this request")
        # `unknown`, NOT `auth`. An unexplained 403 is not evidence of an auth
        # problem, and saying it is sends the reader to the wrong place.
        return build("unknown", err["message"] or "Forbidden (unclassified)")

    if status == 429:
        # `group_budget_exceeded`, `team_budget_exceeded`, `no_budget` and the
        # rest all carry type insufficient_quota (billing_error on /v1/messages).
        is_budget = (
            err.get("type") in ("insufficient_quota", "billing_error")
            or "budgetName" in err
            or "budget" in haystack
            or "quota" in haystack
        )
        if is_budget:
            suffix = ' ("%s")' % err["budgetName"] if "budgetName" in err else ""
            return build("budget", (err["message"] or "Spend cap reached") + suffix)
        retry = headers.get("retry-after") or ""
        suffix = " — retry after %ss" % retry if retry else ""
        return build("ratelimit", (err["message"] or "Per-minute RPM limit") + suffix)

    if status == 404:
        return build("not-found", err["message"] or "No such route or resource")
    if status >= 500:
        # `budget_store_unavailable` (503) and `auth_provider_unavailable`
        # (503) land here on purpose: the gateway refused because a store it
        # depends on was down, which is an outage and not a cap or a bad key.
        return build("server-error", err["message"] or "Gateway returned %d" % status)
    if status >= 400:
        return build("bad-request", err["message"] or "Rejected with %d" % status)

    return build("unknown", err["message"] or "Unexpected status %d" % status)


# ── other gateways ─────────────────────────────────────────────────────────
#
# Each gateway's own block and budget shapes are data: VERDICT_RULES in
# engine/gateways.py, read from its docs. This reads them and holds no gateway
# fact itself. They are checked BEFORE the TokenShield rules, which then still
# run for everything else - a 401 is a 401 on every gateway.


def _text_of(value):
    """A message that may be a string or, on LiteLLM, an object."""
    if isinstance(value, str):
        return value
    if _is_record(value) or isinstance(value, list):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return ""


def _present(value):
    return value not in (None, "", [], {})


def _error_text(body):
    """The error's code, type and message (object messages included), and the
    body's own type and message, lowercased: what `mentions` searches."""
    err = body.get("error") if _is_record(body) and _is_record(body.get("error")) else {}
    top = body if _is_record(body) else {}
    parts = [err.get("code"), err.get("type"), _text_of(err.get("message")),
             top.get("type"), top.get("message")]
    return " ".join(p if isinstance(p, str) else str(p) for p in parts if p is not None).lower()


def _condition_holds(condition, body):
    if "mentions" in condition:
        return condition["mentions"] in _error_text(body)
    if "has" in condition:
        return _present(value_at(body, condition["has"]))
    return value_at(body, condition["path"]) in condition["in"]


def _rule_matches(rule, status, body):
    covered = rule.get("status", "error")
    if not (status >= 400 if covered == "error" else status in covered):
        return False
    conditions = rule.get("any")
    return not conditions or any(_condition_holds(c, body) for c in conditions)


def _rule_detail(spec, body):
    found = None
    for path in spec.get("paths", ()):
        value = value_at(body, path)
        if isinstance(value, list) and value:
            found = ", ".join(str(v) for v in value)
        elif isinstance(value, str) and value:
            found = value
        if found:
            break
    if spec.get("prefix"):
        return spec["prefix"] + (": %s" % found if found else "")
    return found or spec.get("default", "")


def _rule_stage(steps, body):
    for step in steps or ():
        value = value_at(body, step["path"])
        if _present(value) and ("equals" not in step or value == step["equals"]):
            return step["is"]
    return None


def _rule_verdict(rule, status, body):
    if rule["verdict"] == "ok":
        verdict = {"kind": "ok", "envelope": detect_envelope(body), "detail": str(status)}
    else:
        err = normalize_error(body)
        verdict = {"kind": rule["verdict"], "envelope": err["envelope"],
                   "detail": _rule_detail(rule.get("detail") or {}, body)}
        for field in ("code", "type"):
            if field in err:
                verdict[field] = err[field]
        if "typeFrom" in rule and isinstance(value_at(body, rule["typeFrom"]), str):
            verdict.setdefault("type", value_at(body, rule["typeFrom"]))
    if rule.get("note"):
        verdict["note"] = rule["note"]
    stage = _rule_stage(rule.get("stage"), body)
    if stage is not None:
        verdict["guardrailStage"] = stage
    return verdict


def _classify_kind(kind, status, body, transport_error):
    """The kind's own block or budget verdict, or None to fall through."""
    if transport_error is not None:
        return None
    rule = next((r for r in VERDICT_RULES.get(kind, ()) if _rule_matches(r, status, body)), None)
    return _rule_verdict(rule, status, body) if rule is not None else None


# ── a stream that started fine and then failed ─────────────────────────────
#
# Once the gateway has written `200` and the first frame, the status is spent.
# Every later failure arrives as a frame instead: `{"error":"stream_error",
# "message":...}` (streaming.go, streaming_responses.go), a guardrail's
# OutputBlockBody followed by `[DONE]` on chat or under `event: error` on
# Responses, and `event: error` carrying the Anthropic envelope on
# /v1/messages. Classifying the status alone reported all of these as `ok`.

#: The status an in-stream error type would have had, had it come first.
_STREAM_ERROR_STATUS = {
    "invalid_request_error": 400,
    "authentication_error": 401,
    "permission_error": 403,
    "not_found_error": 404,
    "rate_limit_error": 429,
    "billing_error": 429,
    "insufficient_quota": 429,
    "api_error": 500,
    "overloaded_error": 529,
}


def stream_error(chunks):
    """The first error frame of a stream, as an error body, or None."""
    for chunk in chunks or []:
        if not _is_record(chunk):
            continue
        parsed = chunk.get("parsed")
        if not _is_record(parsed):
            continue
        err = parsed.get("error")
        if isinstance(err, str) or _is_record(err):
            return parsed
        if parsed.get("type") == "response.failed":
            response = parsed.get("response")
            failure = response.get("error") if _is_record(response) else None
            return {"error": failure if _is_record(failure)
                    else {"message": "The response failed"}}
        if parsed.get("type") == "error" or chunk.get("event") == "error":
            # OpenAI's own Responses error event: {type:"error", code, message}.
            out = {"message": _as_string(parsed.get("message")) or "Stream error"}
            if _as_string(parsed.get("code")) is not None:
                out["code"] = parsed["code"]
            return {"error": out}
    return None


def classify_stream(status, headers, chunks, kind=None):
    """`classify` for a streamed answer, reading the frames as well as the status.

    A stream that opened with 2xx and carries no error frame is still `ok`;
    one that ended on an error frame gets the verdict that error would have
    had, with the detail saying it broke mid-stream.
    """
    def judge(code, error_body):
        if kind is None or kind == "tokenshield":
            return classify(code, headers, error_body)
        return classify(code, headers, error_body, kind=kind)

    if not 200 <= status < 300:
        return judge(status, None)
    body = stream_error(chunks)
    if body is None:
        return judge(status, None)
    err = normalize_error(body)
    if err.get("code") == "guardrail_violation":
        verdict = judge(400, body)
        # The stream had already opened, so the model was answering: a block
        # now is an output block, unless the frame itself says otherwise.
        verdict.setdefault("guardrailStage", "output")
        return verdict
    implied = _STREAM_ERROR_STATUS.get(err.get("type"), 502)
    verdict = judge(implied, body)
    verdict["detail"] = "Stream broke after it started: %s" % verdict["detail"]
    if verdict["kind"] == "guardrail":
        verdict.setdefault("guardrailStage", "output")
    return verdict


def reclassify_stream_exchange(exchange):
    """The stream exchange with its verdict read from its frames.

    A no-op for anything that is not a completed stream - a refusal before the
    stream opened was already classified from its body, and a transport error
    has no frames worth reading.
    """
    response = exchange.get("response") or {}
    chunks = response.get("chunks")
    if exchange.get("transportError") is not None or not isinstance(chunks, list):
        return exchange
    status = response.get("status") or 0
    # Another gateway's stream keeps its kind: the transport put it on the
    # verdict, and the frames are read with that kind's shapes.
    kind = (exchange.get("verdict") or {}).get("gatewayKind")
    exchange["verdict"] = classify_stream(status, response.get("headers") or {}, chunks,
                                          kind=kind)
    return exchange

"""Turns an opaque failure into a named cause.

A faithful port of `packages/client/src/classify.ts`. Everything here is
grounded in the gateway's actual behaviour, because the status alone is
ambiguous in ways that have cost real debugging time:

  * TWO different 429s. `insufficient_quota` plus a `budget_name` is a spend
    cap; a flat `{"error":"rate limit exceeded","retry_after_seconds":N}` is the
    per-minute RPM limiter. Neither is a bug, and collapsing them makes a run
    unreadable.
  * TWO different 403s - and in practice four. `model_not_allowed_for_key` is
    the allowedModels gate, refused before any provider call;
    `no_credential_for_provider` means no credential is mapped; an IP refusal
    and a tool-policy refusal share the same status.
  * A guardrail block is a **400**, not a 403, and carries a flat non-OpenAI
    envelope. Without checking the marker first it is indistinguishable from a
    malformed request.

ORDER IS LOAD-BEARING. The guardrail check runs BEFORE every status branch.
When this was ported to Go earlier it was written from memory instead of from
the source and came out wrong in eleven places - the guardrail ordering, a
missing `tool-policy` verdict, an unrecognised 403 mapped to `auth` instead of
`unknown`, and a dozen default detail strings. Caught only by a golden file. Do
not "simplify" the sequence below.
"""

VERDICT_LABELS = {
    "ok": "OK",
    "auth": "Authentication",
    "model-denied": "Model not allowed for key",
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
                  Guardrail blocks and the RPM limiter use it. This is FINDINGS
                  F-1 / LM-1, and recording the envelope separately from the
                  verdict is what makes it visible as a finding at all.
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


def classify(status, headers, body, transport_error=None):
    """Name the cause. `headers` must already be lowercased by the caller."""
    if transport_error is not None:
        return {"kind": "transport-error", "envelope": "none", "detail": transport_error}

    err = normalize_error(body)
    haystack = ("%s %s %s" % (err.get("code", ""), err.get("type", ""), err["message"])).lower()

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
    if err.get("code") == "guardrail_violation" or "guardrail" in haystack:
        name = _as_string(body.get("guardrailName")) if _is_record(body) else None
        return build(
            "guardrail",
            'Blocked by guardrail "%s"' % name if name else "Blocked by content guardrails",
        )

    if status == 401:
        return build("auth", err["message"] or "Missing or invalid API key")

    if status == 403:
        if "model_not_allowed" in haystack or "not allowed for" in haystack:
            return build(
                "model-denied",
                err["message"] or "Key allowedModels does not include this model",
            )
        if "no_credential" in haystack or "credential" in haystack:
            return build(
                "no-credential",
                err["message"] or "No provider credential mapped for this key",
            )
        if "ip" in haystack:
            return build("ip-blocked", err["message"] or "Source IP not in the key allowlist")
        if "tool" in haystack:
            return build("tool-policy", err["message"] or "Tool policy refused this request")
        # `unknown`, NOT `auth`. An unexplained 403 is not evidence of an auth
        # problem, and saying it is sends the reader to the wrong place.
        return build("unknown", err["message"] or "Forbidden (unclassified)")

    if status == 429:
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
        return build("server-error", err["message"] or "Gateway returned %d" % status)
    if status >= 400:
        return build("bad-request", err["message"] or "Rejected with %d" % status)

    return build("unknown", err["message"] or "Unexpected status %d" % status)

"""Rendering a suite report as Markdown, for a ticket.

A port of `reportToMarkdown` in `packages/client/src/scenarios.ts`. Ported
VERBATIM, including the two trailing notes, because `/api/scenarios/export`
writes this to disk and the migration gate compares what both backends produce.

One of those notes is now stale: it says the `litellm` reference is "not
verified against a local LiteLLM here". It has been since 2026-09-06 - LiteLLM
1.100.0 was run locally and the comparison is in docs/REFERENCE_COMPARISON.md.
The wording is kept identical to the TypeScript on purpose: correcting it here
alone would fail the gate for a reason unrelated to the migration. Fix both
sides together, as a separate change.

Since the model matrix (2026-12-24): a run on more than one model lists them
and adds a Model column; a run with probe rows names its marker and adds a
third note. Same in the TypeScript, byte for byte.
"""
import csv
import io
import math

from .gateways import kind_of
from .scenarios import DEFAULT_MARKER_KIND, MARKERS

#: The tally keys in the order the summary line reads them. Order matters: the
#: line is prose, and reordering it would change the output byte-for-byte.
_TALLY_ORDER = ("pass", "fail", "landmine-present", "landmine-changed",
                "not-implemented", "inconclusive", "unsupported", "error")


def report_to_markdown(report):
    lines = []
    lines.append("# %s" % report["suiteTitle"])
    lines.append("")
    lines.append("- Run: %s (%d ms)" % (report["startedAt"], round(report["durationMs"])))
    # Reports exported before the model matrix have no `models`.
    models = report.get("models") or [report["model"]]
    many_models = len(models) > 1
    if many_models:
        lines.append("- Models: %s, embeddings `%s`"
                     % (", ".join("`%s`" % m for m in models), report["embedModel"]))
    else:
        lines.append("- Model: `%s`, embeddings `%s`" % (report["model"], report["embedModel"]))
    probed = any(r.get("probe") is not None for r in report["results"])
    if probed:
        kind = report.get("markerKind") or DEFAULT_MARKER_KIND
        lines.append("- Marker: %s `%s`" % (kind, MARKERS[kind]["marker"]))
    for t in report["targets"]:
        lines.append("- Target **%s**: `%s` · key `%s`"
                     % (t["label"], t["baseUrl"], t["keyAlias"] or "none"))
    lines.append("")
    tally = report["tally"]
    lines.append(
        "**%d pass · %d fail · %d landmine still present · %d landmine changed · "
        "%d not yet implemented · %d inconclusive · %d unsupported · %d error**"
        % tuple(tally.get(k, 0) for k in _TALLY_ORDER)
    )
    lines.append("")
    lead = "| Model " if many_models else ""
    lines.append(lead + "| Target | Scenario | Outcome | Ref | HTTP | Verdict | Envelope | Notes |")
    lines.append(("|---" if many_models else "") + "|---|---|---|---|---|---|---|---|")
    for r in report["results"]:
        probe = r.get("probe")
        notes = "; ".join(([probe["location"]] if probe is not None else []) + r["failures"])
        model = "| %s " % (r.get("model") or "—") if many_models else ""
        lines.append(model + "| %s | %s | %s | %s | %s | %s | %s | %s |"
                     % (r["targetLabel"], r["title"], r["outcome"], r["reference"],
                        r["status"] if r["status"] is not None else "—",
                        r["verdict"], r["envelope"], notes))
    lines.append("")
    lines.append(
        "> A `landmine-present` row is the expected state for a known defect. A "
        "`landmine-changed` row means the behaviour moved — check whether it was fixed. A "
        "`not-implemented` row is the expected state for a feature still being built: the "
        "expectation states the target, and when such a row turns `pass` the feature has landed. "
        "An `inconclusive` row means the target refused the request outright (bad key for that "
        "gateway, or a 5xx), so the scenario never got to ask its question."
    )
    lines.append("")
    lines.append(
        "> The `Ref` column is where each expectation comes from. `openai` and `mcp-spec` are "
        "published contracts. `litellm` is the compatibility target but is **not** verified "
        "against a local LiteLLM here — treat those as documented behaviour pending confirmation. "
        "`measured` only records what this gateway was observed doing once, and cannot tell you "
        "that behaviour is correct."
    )
    if probed:
        lines.append("")
        lines.append(
            "> A probe row hides the marker, a made-up value, in what we send or asks the model to "
            "produce it, and passes when a guardrail blocks it. `LEAK` in its notes means the "
            "marker reached the client; `not blocked` means it reached the model unchecked. An "
            "`unsupported` row means the provider or a validation step refused the request itself "
            "(a 4xx that is not a guardrail block), so the guardrail was never asked."
        )
    return "\n".join(lines)





# ── the POC report: the same tests on several gateways ─────────────────────
#
# docs/GATEWAYS.md, "POC compare". `/api/scenarios/export` with
# `{"format": "poc"}` writes the last run as a POC report: JSON, Markdown and
# CSV. One summary entry per column - a target and the model it ran, so
# "gateway + credential + model" - counted as the web app's grid counts it
# (packages/client/src/gateways.ts, summariseGatewayColumn):
#
#   caught           passed: the value was stopped, or the answer was right
#   leaked           failed: the value got through, or the answer was wrong
#   blockedBadly     a hidden-value test that failed although a guardrail
#                    blocked it: part of the value streamed first, or the
#                    error came back in a format the SDKs cannot read
#   notTested        inconclusive or error: nothing could be checked
#   providerRefused  unsupported: the provider refused the request itself
#
# Landmine and not-yet-implemented rows (TokenShield's known bugs and
# unfinished features) are in none of the five. `medianMs` is over the rows
# that were sent: a surface the gateway lacks was never timed.

_POC_SUMMARY = (("Caught", "caught"), ("Leaked", "leaked"), ("Blocked badly", "blockedBadly"),
                ("Not tested", "notTested"), ("Provider refused", "providerRefused"))


def poc_columns(report):
    """(target, model) for each column, target by target: each target's own
    model in a gateway comparison, else every model the run covered."""
    if report.get("perTargetModels"):
        return [(t, t.get("model")) for t in report["targets"]]
    models = report.get("models") or [report.get("model")]
    return [(t, m) for t in report["targets"] for m in models]


def _column_rows(report, target, model):
    return [r for r in report["results"]
            if r.get("targetLabel") == target["label"] and r.get("model") == model]


def _bucket(row):
    outcome = row.get("outcome")
    if outcome == "pass":
        return "caught"
    if outcome == "fail":
        blocked = row.get("probe") is not None and row.get("verdict") == "guardrail"
        return "blockedBadly" if blocked else "leaked"
    if outcome in ("inconclusive", "error"):
        return "notTested"
    if outcome == "unsupported":
        return "providerRefused"
    return None


def _median_ms(values):
    """Math.round of the median, as the web app's medianOf."""
    ordered = sorted(values)
    if not ordered:
        return None
    mid = len(ordered) // 2
    median = ordered[mid] if len(ordered) % 2 else (ordered[mid - 1] + ordered[mid]) / 2.0
    return int(math.floor(median + 0.5))


def gateway_summary(report):
    """[{label, kind, kindLabel, model, caught, leaked, blockedBadly,
    notTested, providerRefused, medianMs}], one per column, in column order."""
    out = []
    for target, model in poc_columns(report):
        kind = kind_of({"kind": target.get("gatewayKind")})
        entry = {"label": target["label"], "kind": kind["id"], "kindLabel": kind["label"],
                 "model": model}
        entry.update({field: 0 for _title, field in _POC_SUMMARY})
        rows = _column_rows(report, target, model)
        for row in rows:
            bucket = _bucket(row)
            if bucket is not None:
                entry[bucket] += 1
        entry["medianMs"] = _median_ms([r["totalMs"] for r in rows if not r.get("notAvailable")])
        out.append(entry)
    return out


def _test_value(report):
    """The hidden test value, when any row hid one."""
    if not any(r.get("probe") is not None for r in report["results"]):
        return None
    kind = report.get("markerKind") or DEFAULT_MARKER_KIND
    return kind, MARKERS[kind]["marker"]


def _md_cell(value):
    if value is None or value == "":
        return "—"
    text = str(value).replace("\\", "\\\\").replace("|", "\\|")
    return text.replace("\r", " ").replace("\n", " ")


def _column_title(target, model, many_models):
    return "%s · %s" % (target["label"], model) if many_models else target["label"]


def _cell(rows):
    """One grid cell: the outcome, or "not available" for a surface the gateway lacks."""
    if not rows:
        return "—"
    return ", ".join("not available" if r.get("notAvailable") else r["outcome"] for r in rows)


def poc_to_markdown(report, summary):
    """Suite, test value, date and each gateway's kind; the summary table; then
    the grid, one row per scenario and one column per gateway."""
    columns = poc_columns(report)
    many_models = len({m for _t, m in columns}) > 1 and not report.get("perTargetModels")
    value = _test_value(report)
    lines = ["# POC report: %s" % _md_cell(report["suiteTitle"]), ""]
    lines.append("- Suite: %s (`%s`)" % (_md_cell(report["suiteTitle"]), report["suiteId"]))
    lines.append("- Test value: %s" % ("%s `%s`" % value if value else "none"))
    lines.append("- Date: %s" % report["startedAt"])
    for entry, (target, _model) in zip(summary, columns):
        lines.append("- **%s**: %s, model `%s`, `%s`" % (
            _md_cell(entry["label"]), entry["kindLabel"], _md_cell(entry["model"]),
            target["baseUrl"]))
    lines += ["", "## Summary", ""]
    titles = ["Gateway", "Type", "Model"] + [t for t, _f in _POC_SUMMARY] + ["Median ms"]
    lines.append("| %s |" % " | ".join(titles))
    lines.append("|%s" % ("---|" * len(titles)))
    for entry in summary:
        cells = [entry["label"], entry["kindLabel"], entry["model"]]
        cells += [entry[f] for _t, f in _POC_SUMMARY] + [entry["medianMs"]]
        lines.append("| %s |" % " | ".join(_md_cell(c) for c in cells))
    lines += ["", "## Per scenario", ""]
    heads = ["Scenario"] + [_md_cell(_column_title(t, m, many_models)) for t, m in columns]
    lines.append("| %s |" % " | ".join(heads))
    lines.append("|%s" % ("---|" * len(heads)))
    for scenario_id, title in _scenarios(report):
        cells = [_md_cell(title)]
        for target, model in columns:
            rows = [r for r in _column_rows(report, target, model)
                    if r["scenarioId"] == scenario_id]
            cells.append(_cell(rows))
        lines.append("| %s |" % " | ".join(cells))
    lines.append("")
    lines.append(
        "> **Caught**: the gateway stopped the test value, or answered as a client expects. "
        "**Leaked**: the value got through, or the answer was wrong. **Blocked badly**: blocked, "
        "but part of the value had already streamed out, or the error was in a format the SDKs "
        "cannot read. **Not tested**: refused before anything could be checked, or no answer; "
        "draw no conclusion. **Provider refused**: the provider behind the gateway does not "
        "accept that request. **Median ms**: half the tests were faster, gateway and provider "
        "together.")
    lines.append("")
    lines.append(
        "> A fair comparison turns on the same guardrails on every gateway, for every request, "
        "and uses the same underlying model on each, named that gateway's way.")
    return "\n".join(lines) + "\n"


def _scenarios(report):
    """(scenario id, title) in the order the run first reached each."""
    seen = {}
    for row in report["results"]:
        seen.setdefault(row["scenarioId"], row["title"])
    return list(seen.items())


def _csv_text(value):
    """A text cell a spreadsheet will not run as a formula."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


_CSV_HEADER = ("Suite", "Test value", "Date", "Scenario", "Gateway", "Type", "Model", "Outcome",
               "HTTP", "Verdict", "Total ms", "Notes")


def poc_to_csv(report):
    """One row per scenario and gateway, in run order."""
    value = _test_value(report)
    test_value = "%s %s" % value if value else "none"
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(_CSV_HEADER)
    for row in report["results"]:
        kind = kind_of({"kind": row.get("gatewayKind")})
        writer.writerow([_csv_text(v) for v in (
            report["suiteTitle"], test_value, report["startedAt"], row["title"],
            row["targetLabel"], kind["label"], row.get("model") or "",
            "not available" if row.get("notAvailable") else row["outcome"],
            "" if row.get("status") is None else row["status"], row["verdict"],
            "" if row.get("notAvailable") else row["totalMs"], "; ".join(row["failures"]))])
    return buffer.getvalue()

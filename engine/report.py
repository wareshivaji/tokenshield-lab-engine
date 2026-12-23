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

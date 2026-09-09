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
"""

#: The tally keys in the order the summary line reads them. Order matters: the
#: line is prose, and reordering it would change the output byte-for-byte.
_TALLY_ORDER = ("pass", "fail", "landmine-present", "landmine-changed",
                "not-implemented", "inconclusive", "error")


def report_to_markdown(report):
    lines = []
    lines.append("# %s" % report["suiteTitle"])
    lines.append("")
    lines.append("- Run: %s (%d ms)" % (report["startedAt"], round(report["durationMs"])))
    lines.append("- Model: `%s`, embeddings `%s`" % (report["model"], report["embedModel"]))
    for t in report["targets"]:
        lines.append("- Target **%s**: `%s` · key `%s`"
                     % (t["label"], t["baseUrl"], t["keyAlias"] or "none"))
    lines.append("")
    tally = report["tally"]
    lines.append(
        "**%d pass · %d fail · %d landmine still present · %d landmine changed · "
        "%d not yet implemented · %d inconclusive · %d error**"
        % tuple(tally[k] for k in _TALLY_ORDER)
    )
    lines.append("")
    lines.append("| Target | Scenario | Outcome | Ref | HTTP | Verdict | Envelope | Notes |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for r in report["results"]:
        notes = "; ".join(r["failures"]) if r["failures"] else ""
        lines.append("| %s | %s | %s | %s | %s | %s | %s | %s |"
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
    return "\n".join(lines)

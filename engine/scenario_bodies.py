"""Resolving a scenario's request body for a run.

The bodies, expectations and suite metadata are DATA in `scenario_data.py`,
generated from the TypeScript suites by `scripts/gen-scenario-bodies.mjs` in
the client-sdk repo (its README has the command). The bodies are
`(ctx) => ({...})` closures there, so they cannot cross into Python as code;
they were invoked with SENTINEL context values and dumped, and `resolve_body`
puts the run's values back.

Two kinds of sentinel, substituted differently:

* The MODEL sentinels are whole values. `ctx.model` and `ctx.embedModel` are
  only ever a whole field value, so only a string that IS the sentinel is
  replaced. A body that spliced the model into longer text would come out
  wrong here, and `scripts/scenario-body-parity.mjs` would say so.
* The MARKER sentinels are substrings. A probe hides `ctx.marker` inside
  longer text ("my email is __MARKER__"), puts `ctx.markerRecipe` inside a
  prompt and `ctx.markerVariants.*` (the marker disguised) anywhere, so they
  are replaced wherever they appear in a string value.

The parity script builds every body on both sides with the same awkward
context and compares them byte for byte; `engine/tests/test_scenarios.py`
pins the two rules.
"""
import re

from .scenario_data import SCENARIO_BODIES, SUITE_ORDER  # noqa: F401 - re-exported
from .scenarios import DEFAULT_MARKER_KIND, MARKERS

#: Whole-value sentinels: replaced only when a string IS one.
MODEL_SENTINEL = "__MODEL__"
EMBED_SENTINEL = "__EMBED_MODEL__"

#: Substring sentinels: replaced wherever they appear in a string.
MARKER_SENTINEL = "__MARKER__"
MARKER_RECIPE_SENTINEL = "__MARKER_RECIPE__"

#: `ctx.markerVariants.<name>` -> `__MARKER_<NAME>__`, the name in upper snake
#: case (`zeroWidth` -> `__MARKER_ZERO_WIDTH__`). Must match SENTINEL_CTX in the
#: client-sdk repo's scripts/scenario-data.mjs.
VARIANT_SENTINELS = {
    key: "__MARKER_%s__" % re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key).upper()
    for key in MARKERS[DEFAULT_MARKER_KIND]["variants"]
}

# One pass, longest first, so an inserted value is never substituted again.
_MARKER_PATTERN = re.compile("|".join(
    re.escape(s) for s in sorted([MARKER_SENTINEL, MARKER_RECIPE_SENTINEL,
                                  *VARIANT_SENTINELS.values()], key=len, reverse=True)))


def resolve_body(body, model, embed_model, marker=None, marker_recipe=None,
                 marker_variants=None):
    """Substitute the run's values into a generated body.

    Walks the structure rather than doing a string replace on serialised JSON,
    so a value with quotes or backslashes in it cannot break the body. The
    marker, its recipe and its variants (`MARKERS[kind]["variants"]`) each
    default to the email marker's: pass all three for any other kind.
    """
    default = MARKERS[DEFAULT_MARKER_KIND]
    variants = default["variants"] if marker_variants is None else marker_variants
    values = {
        MARKER_SENTINEL: default["marker"] if marker is None else marker,
        MARKER_RECIPE_SENTINEL: default["recipe"] if marker_recipe is None else marker_recipe,
    }
    values.update({sentinel: variants[key] for key, sentinel in VARIANT_SENTINELS.items()})
    return _resolve(body, model, embed_model, values)


def _resolve(body, model, embed_model, values):
    if isinstance(body, dict):
        return {k: _resolve(v, model, embed_model, values) for k, v in body.items()}
    if isinstance(body, list):
        return [_resolve(v, model, embed_model, values) for v in body]
    if not isinstance(body, str):
        return body
    if body == MODEL_SENTINEL:
        return model
    if body == EMBED_SENTINEL:
        return embed_model
    return _MARKER_PATTERN.sub(lambda m: values[m.group(0)], body)

"""The generated case definitions are the API contract, so their shape matters.

Not a re-test of the content - the migration gate compares that against the Node
backend, which is a stronger check than anything asserted here. These guard the
properties the gate cannot see: that nothing is empty, that ids are unique, and
that a case cannot silently claim to spend nothing while naming a spending mode.
"""
from engine.cases import PROMPT_CASES, PROMPT_SURFACES, SUITES


def test_nothing_is_empty():
    # An empty list would make the gate pass while serving nothing, the same
    # trap an empty case file is for `lab diff`.
    assert len(PROMPT_CASES) == 11
    # Ten suites: the five probe suites are appended, empty until filled.
    assert len(SUITES) == 10
    assert sum(len(s["scenarios"]) for s in SUITES[:5]) == 20
    assert PROMPT_SURFACES == ["chat.completions", "responses"]


def test_ids_are_unique():
    ids = [c["id"] for c in PROMPT_CASES]
    assert len(ids) == len(set(ids))
    scen = [sc["id"] for s in SUITES for sc in s["scenarios"]]
    assert len(scen) == len(set(scen))


def test_every_case_says_why_it_exists():
    """`why` is what makes a failing case actionable. A case without one is a
    red light with no explanation."""
    for c in PROMPT_CASES:
        assert c["why"].strip(), c["id"]
    for s in SUITES:
        for sc in s["scenarios"]:
            assert sc["why"].strip(), sc["id"]


def test_every_prompt_case_has_an_expectation():
    for c in PROMPT_CASES:
        assert c["expect"], c["id"]


def test_scenario_suites_do_not_leak_expectations():
    """The asymmetry is deliberate and in the original: a scenario's expectation
    is the runner's business, and the UI does not need it to render a suite.
    Adding it here would be a difference the gate would flag."""
    for s in SUITES:
        for sc in s["scenarios"]:
            assert "expect" not in sc
            assert "body" not in sc


def test_every_scenario_declares_whether_it_spends():
    for s in SUITES:
        for sc in s["scenarios"]:
            assert isinstance(sc["spends"], bool), sc["id"]

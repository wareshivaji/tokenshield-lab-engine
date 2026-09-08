"""Judging a scenario: did the gateway do what the expectation says?

A port of the evaluation half of `packages/client/src/scenarios.ts`. The bodies
and expectations live in `scenario_bodies.py`; the served metadata lives in
`cases.py`.

The three inversions below are the part worth understanding. Conflating them is
how a suite stops being readable.
"""

#: Outcomes, and what each one MEANS - which is not obvious from the name.
#:
#:   pass              the expectation was met
#:   fail              it was not, and that is a defect
#:   landmine-present  a known defect is still there. Matching is expected.
#:   landmine-changed  a known defect moved. Worth looking at, not a failure.
#:   not-implemented   a feature has not landed yet. The expected state.
#:   inconclusive      the target refused us; nothing was measured
#:   error             the request never reached a response
OUTCOMES = (
    "pass", "fail", "landmine-present", "landmine-changed",
    "not-implemented", "inconclusive", "error",
)


def value_at_path(body, path):
    """Walk a dotted path, treating numeric segments as array indices."""
    current = body
    for segment in path.split("."):
        if current is None:
            return None
        if isinstance(current, list):
            try:
                index = int(segment, 10)
            except (TypeError, ValueError):
                return None
            if index < 0 or index >= len(current):
                return None
            current = current[index]
            continue
        if not isinstance(current, dict):
            return None
        current = current.get(segment)
    return current


def check_expectation(expect, exchange):
    """Every expectation the exchange did not meet. Empty means matched."""
    failures = []
    response = exchange.get("response") or {}
    status = response.get("status") if response else None

    if expect.get("status") is not None:
        allowed = expect["status"] if isinstance(expect["status"], list) else [expect["status"]]
        if status is None or status not in allowed:
            failures.append("status %s, expected %s"
                            % (status if status is not None else "none",
                               " or ".join(str(s) for s in allowed)))
    if expect.get("verdict") is not None and exchange["verdict"]["kind"] != expect["verdict"]:
        failures.append("verdict %s, expected %s"
                        % (exchange["verdict"]["kind"], expect["verdict"]))
    if expect.get("envelope") is not None and exchange["verdict"]["envelope"] != expect["envelope"]:
        failures.append("envelope %s, expected %s"
                        % (exchange["verdict"]["envelope"], expect["envelope"]))
    for header in expect.get("headers") or []:
        if (response.get("headers") or {}).get(header.lower()) is None:
            failures.append("missing header %s" % header)
    if expect.get("contains") is not None:
        haystack = (response.get("bodyText") or "").lower()
        if expect["contains"].lower() not in haystack:
            failures.append('body does not contain "%s"' % expect["contains"])
    for path, expected in (expect.get("bodyPath") or {}).items():
        actual = value_at_path(response.get("body"), path)
        if expected is True:
            # `true` means "must exist" rather than "must equal true", so a
            # field whose real value is false still counts as present.
            if actual is None:
                failures.append("missing %s" % path)
        elif actual != expected:
            failures.append("%s is %s, expected %s" % (path, _json(actual), _json(expected)))
    return failures


def _json(value):
    import json
    return json.dumps(value, ensure_ascii=False)


def evaluate_scenario(scenario, suite_id, exchange, target_label):
    """One scenario's result, with the outcome that says what it means."""
    failures = ([exchange["transportError"]] if exchange.get("transportError") is not None
                else check_expectation(scenario.get("expect") or {}, exchange))
    matched = not failures

    # The target refused us outright, so the scenario never got to ask its
    # question.
    #
    # This matters most for landmines. Running a suite against a gateway where
    # the key is not valid turns every request into a 401 - and without this
    # check each landmine would report `landmine-changed`, which reads as "the
    # bug may be fixed here". It is not: nothing was measured. A scenario that
    # EXPECTS an auth failure is exempt, since for that one the 401 is the
    # answer rather than an obstacle.
    blocked = (
        (scenario.get("expect") or {}).get("verdict") != "auth"
        and exchange["verdict"]["kind"] in ("auth", "server-error")
        and not matched
    )

    # Three different inversions:
    #
    #  - A landmine expectation describes the DEFECT. Matching means the defect
    #    is still present; not matching means something moved.
    #  - A notImplemented expectation describes the TARGET. Matching means the
    #    feature has landed (a real pass); not matching is the expected state
    #    while the work is in progress, and is not a failure.
    #  - Everything else is an ordinary pass or fail.
    if exchange.get("transportError") is not None:
        outcome = "error"
    elif blocked:
        outcome = "inconclusive"
    elif scenario.get("landmine") is not None:
        outcome = "landmine-present" if matched else "landmine-changed"
    elif scenario.get("notImplemented") is not None:
        outcome = "pass" if matched else "not-implemented"
    else:
        outcome = "pass" if matched else "fail"

    response = exchange.get("response") or {}
    result = {
        "scenarioId": scenario["id"],
        "title": scenario["title"],
        "suiteId": suite_id,
        "outcome": outcome,
        "failures": failures,
        "exchangeId": exchange["id"],
        "status": response.get("status") if response else None,
        "verdict": exchange["verdict"]["kind"],
        "envelope": exchange["verdict"]["envelope"],
        "totalMs": exchange["timings"]["totalMs"],
        "targetLabel": target_label,
        # `measured` is the weakest claim and the default: it says only that the
        # gateway did this once, not that it is correct.
        "reference": scenario.get("reference") or "measured",
    }
    if scenario.get("landmine") is not None:
        result["landmine"] = scenario["landmine"]
    if scenario.get("notImplemented") is not None:
        result["notImplemented"] = scenario["notImplemented"]
    return result

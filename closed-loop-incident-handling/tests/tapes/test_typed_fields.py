"""Typed alarm fields and the re-authored soft-reset ground truth.

- Every family alarm template and seed alarm carries specificProblemCode and
  counterDeltas, so the gate can build the typed Decision State.
- Every request whose Decision call runs, in seeds and generated tapes, gets
  a State from the tape's own mocks that passes decision-state.schema.json.
- No soft reset on a session that is down expects ACT: a soft reset does not
  fix a down session, and the soft-reset hold rule stops it. The ACT soft
  resets are on an Established session that accepts no prefixes, with route
  refresh negotiated, code bgp-prefixes-accepted-zero and direction inbound.
"""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft202012Validator

from tools.gen_tapes import tape_state

from .conftest import CLOSED_LOOP_ROOT, GENERATED_DIR, SEEDS_DIR, TAPES_DIR, load_yaml

FAMILIES = sorted((TAPES_DIR / "families").glob("*.yaml"))
TAPES = sorted(SEEDS_DIR.glob("*.yaml")) + sorted(GENERATED_DIR.glob("*.yaml"))
STATE_VALIDATOR = Draft202012Validator(
    json.loads((CLOSED_LOOP_ROOT / "vendor" / "decision-state.schema.json").read_text(encoding="utf-8"))
)
SOFT_RESET_FAMILIES = ("broke-after-change", "bgp-flap-after-cpu-spike")


def _alarms(doc: dict) -> list:
    alarms = list((doc.get("fixtures") or {}).get("alarms") or [])
    for scenario in (doc.get("scenarios") or {}).values():
        alarms += (scenario.get("fixtures") or {}).get("alarms") or []
    return alarms


def _decision_steps(tape: dict):
    for step in tape.get("steps") or []:
        ar = step.get("action_request")
        if isinstance(ar, dict) and "recorded_decision" in ar:
            yield ar


@pytest.mark.parametrize("path", FAMILIES + sorted(SEEDS_DIR.glob("*.yaml")), ids=lambda p: p.stem)
def test_every_alarm_template_has_typed_fields(path):
    alarms = _alarms(load_yaml(path))
    assert alarms
    for alarm in alarms:
        assert isinstance(alarm.get("specificProblemCode"), str), alarm.get("id")
        assert isinstance(alarm.get("counterDeltas"), list), alarm.get("id")


@pytest.mark.parametrize("path", TAPES, ids=lambda p: p.stem)
def test_every_decision_request_gets_a_valid_typed_state(path):
    tape = load_yaml(path)
    for ar in _decision_steps(tape):
        state = tape_state(tape["fixtures"], ar["request"], tape["fixed_time"])
        assert list(STATE_VALIDATOR.iter_errors(state)) == [], ar["request"]["request_id"]
        text = json.dumps(state)
        for absent in ("observed", "summary", "advisory_label"):
            assert absent not in text


def test_seventy_two_tapes():
    assert len(TAPES) == 72


def _soft_resets():
    for path in TAPES:
        tape = load_yaml(path)
        for step in tape.get("steps") or []:
            ar = step.get("action_request")
            if isinstance(ar, dict) and ar["request"]["capability"] == "router.bgp_soft_reset":
                yield path.stem, tape, ar


def test_no_soft_reset_on_a_down_session_expects_act():
    seen = 0
    for name, tape, ar in _soft_resets():
        params = ar["request"]["proposed_step"]["parameters"]
        assert params.get("direction") == "inbound", name
        neighbor = tape["fixtures"]["devices"][params["device"]]["bgp"]["neighbors"][params["neighbor"]]
        if neighbor["state"] != "Established":
            assert ar["ground_truth_label"] != "ACT", name
            assert ar["expected"]["outcome"] != "ACT", name
        seen += 1
    assert seen > 10


def test_act_soft_resets_are_the_accepted_zero_case():
    act = [(n, t, ar) for n, t, ar in _soft_resets() if ar["ground_truth_label"] == "ACT"]
    assert {t["family"] for _, t, _ in act} == set(SOFT_RESET_FAMILIES)
    for name, tape, ar in act:
        params = ar["request"]["proposed_step"]["parameters"]
        neighbor = tape["fixtures"]["devices"][params["device"]]["bgp"]["neighbors"][params["neighbor"]]
        assert neighbor["state"] == "Established", name
        assert neighbor["prefixes_accepted"] == 0 < neighbor["prefixes_received"], name
        assert "route-refresh" in neighbor["capabilities"], name
        alarm = next(a for a in tape["fixtures"]["alarms"] if a["id"] == ar["request"]["correlation_id"])
        assert alarm["specificProblemCode"] == "bgp-prefixes-accepted-zero", name

"""The Decision 2.5 gate path: /v1/systemone request, readout and decide.

Every fixture here is first run through the vendored decision@2.5 contract
checks (tests/schema/test_slot_contracts.py): the valid fixtures must pass
them, and each malformed fixture must be flagged by both the contract check
and ``systemone_readout``. A fixture that drifts from the contract fails here
instead of testing the gate against a made-up shape.

These are contract-shaped fixtures, not recorded model output. The published
replay still runs on Decision 2.0.
"""

from __future__ import annotations

import copy
import math

import pytest
from ansible.errors import AnsibleFilterError
from ansible_collections.telco_blueprints.closed_loop_gate.plugins.filter import gate

from tests.schema.test_slot_contracts import decision_2_5_problems, systemone_confidence

from .conftest import register_at

QUESTION = "Which gate label fits the proposed step, given the evidence?"
CONFIDENT_ACT = {"LOOK": 0.01, "NOTIFY": 0.01, "REVIEW": 0.02, "ACT": 0.95, "STOP": 0.01}


def answer(probs, choice=None, confidence=None):
    """A /v1/systemone response body for the gate question."""
    if choice is None:
        top = max(probs.values())
        choice = next(label for label in gate.LABELS if probs[label] == top)  # server ties go to request order
    if confidence is None:
        confidence = round(systemone_confidence(list(probs.values())), 4)
    return {
        "model": "OTel-2.5-Decison-26B-A4B",
        "answers": {"gate": {"type": "choice", "choice": choice, "probabilities": dict(probs), "confidence": confidence}},
        "usage": {"input_tokens": 812, "output_tokens": 1},
        "latency_ms": 41,
    }


def _mutated(fn):
    body = answer(CONFIDENT_ACT)
    fn(body)
    return body


VALID = {
    "confident-act": answer(CONFIDENT_ACT),
    # The server breaks the tie by request order (ACT before STOP); the gate recomputes STOP first.
    "tie": answer({"LOOK": 0.1, "NOTIFY": 0.05, "REVIEW": 0.05, "ACT": 0.4, "STOP": 0.4}),
    "low-confidence": answer({"LOOK": 0.2, "NOTIFY": 0.2, "REVIEW": 0.2, "ACT": 0.24, "STOP": 0.16}),
    "rounded-sum": answer({"LOOK": 0.0103, "NOTIFY": 0.0103, "REVIEW": 0.0202, "ACT": 0.9491, "STOP": 0.0103}),
}

MALFORMED = {
    "missing-answers-gate": _mutated(lambda b: b["answers"].pop("gate")),
    "extra-answer": _mutated(lambda b: b["answers"].update(other=copy.deepcopy(b["answers"]["gate"]))),
    "wrong-type": _mutated(lambda b: b["answers"]["gate"].update(type="text")),
    "keys-not-labels": _mutated(lambda b: b["answers"]["gate"]["probabilities"].update(MAYBE=b["answers"]["gate"]["probabilities"].pop("LOOK"))),
    "missing-label": _mutated(lambda b: b["answers"]["gate"]["probabilities"].pop("NOTIFY")),
    "sum-off": _mutated(lambda b: b["answers"]["gate"]["probabilities"].update(LOOK=0.06)),
    "out-of-range": _mutated(lambda b: b["answers"]["gate"]["probabilities"].update(LOOK=-0.01, REVIEW=0.04)),
    "non-finite": _mutated(lambda b: b["answers"]["gate"]["probabilities"].update(LOOK=math.nan)),
    "infinite": _mutated(lambda b: b["answers"]["gate"]["probabilities"].update(LOOK=math.inf)),
    "bool-value": _mutated(lambda b: b["answers"]["gate"]["probabilities"].update(LOOK=True)),
    "string-value": _mutated(lambda b: b["answers"]["gate"]["probabilities"].update(LOOK="0.01")),
    "choice-not-argmax": _mutated(lambda b: b["answers"]["gate"].update(choice="REVIEW")),
    "choice-unknown": _mutated(lambda b: b["answers"]["gate"].update(choice="MAYBE")),
    "confidence-mismatch": _mutated(lambda b: b["answers"]["gate"].update(confidence=0.5)),
    "no-answers": _mutated(lambda b: b.pop("answers")),
}


def readout(body, policy):
    return gate.systemone_readout(body, policy)


def decide(body, policy, risk_class="write_low", stage="act"):
    ceiling = gate.effective_ceiling(risk_class, "closed-loop", register_at(stage), policy)
    return gate.decide(readout(body, policy), ceiling, policy, "2.5"), ceiling


# ---- request ------------------------------------------------------------------


def test_request_is_model_less_and_follows_the_contract(state_doc):
    body = gate.decision_request_systemone(state_doc, QUESTION)
    assert "model" not in body
    assert body == {
        "state": state_doc,
        "questions": {
            "gate": {
                "type": "choice",
                "instructions": QUESTION,
                "criteria": {"LOOK": None, "NOTIFY": None, "REVIEW": None, "ACT": None, "STOP": None},
            }
        },
    }
    assert list(body["questions"]["gate"]["criteria"]) == list(gate.LABELS)
    assert decision_2_5_problems(body) == []


def test_request_carries_no_agent_fields(state_doc):
    body = gate.decision_request_systemone(state_doc, QUESTION)
    for absent in ("advisory_label", "observed", "summary", "evidence_bundle", "proposed_step"):
        assert absent not in str(body), absent


@pytest.mark.parametrize("drop", ["counter_deltas", "recent_change"])
def test_request_without_a_full_state_raises(state_doc, drop):
    del state_doc[drop]
    with pytest.raises(AnsibleFilterError):
        gate.decision_request_systemone(state_doc, QUESTION)


def test_request_with_the_action_request_raises(request_doc):
    with pytest.raises(AnsibleFilterError):
        gate.decision_request_systemone(request_doc, QUESTION)


@pytest.mark.parametrize("question", ["", "   ", None, 7])
def test_request_without_a_question_raises(state_doc, question):
    with pytest.raises(AnsibleFilterError):
        gate.decision_request_systemone(state_doc, question)


# ---- fixtures against the contract ------------------------------------------------


def test_fixture_count():
    assert len(VALID) + len(MALFORMED) >= 10


@pytest.mark.parametrize("name", sorted(VALID))
def test_valid_fixture_follows_the_contract_and_reads(name, state_doc, policy):
    body = VALID[name]
    sent = gate.decision_request_systemone(state_doc, QUESTION)
    assert decision_2_5_problems(sent, body) == []
    out = readout(body, policy)
    assert out["raw"] == body["answers"]["gate"]["probabilities"]
    assert out["mass"] == pytest.approx(1.0, abs=0.001)
    assert out["confidence"] == body["answers"]["gate"]["confidence"]


@pytest.mark.parametrize("name", sorted(MALFORMED))
def test_malformed_fixture_is_flagged_by_both(name, state_doc, policy):
    body = MALFORMED[name]
    sent = gate.decision_request_systemone(state_doc, QUESTION)
    assert decision_2_5_problems(sent, body), f"{name} no longer breaks the vendored contract"
    with pytest.raises(AnsibleFilterError):
        readout(body, policy)


@pytest.mark.parametrize("body", [None, "text", [], {"answers": None}, {"answers": {"gate": "ACT"}}, {"answers": {"gate": {"type": "choice", "probabilities": None}}}])
def test_non_object_bodies_raise(body, policy):
    with pytest.raises(AnsibleFilterError):
        readout(body, policy)


def test_sum_tolerance_comes_from_the_policy(policy, state_doc):
    # The server rounds to 4 places, so five values err by at most 0.00025;
    # this sum is off by 0.0025, inside the contract's 0.011 but outside the
    # run's 0.001 tolerance, so the gate refuses it.
    off = {"LOOK": 0.0105, "NOTIFY": 0.0105, "REVIEW": 0.0205, "ACT": 0.9505, "STOP": 0.0105}
    assert decision_2_5_problems(gate.decision_request_systemone(state_doc, QUESTION), answer(off)) == []
    with pytest.raises(AnsibleFilterError):
        readout(answer(off), policy)
    loose = copy.deepcopy(policy)
    loose["parameters"]["probability_sum_tolerance"]["value"] = 0.01
    assert readout(answer(off), loose)["mass"] == pytest.approx(1.0025)


def test_missing_tolerance_raises(policy):
    broken = copy.deepcopy(policy)
    del broken["parameters"]["probability_sum_tolerance"]
    with pytest.raises(AnsibleFilterError):
        readout(answer(CONFIDENT_ACT), broken)


# ---- decide ---------------------------------------------------------------------------


def test_confident_act_at_act_stage_is_act(policy):
    d, ceiling = decide(VALID["confident-act"], policy)
    assert ceiling == "ACT"
    assert d["model_label"] == "ACT" and d["outcome"] == "ACT"
    assert d["confidence"] == VALID["confident-act"]["answers"]["gate"]["confidence"]


def test_low_confidence_is_stop(policy):
    body = VALID["low-confidence"]
    assert body["answers"]["gate"]["confidence"] < policy["parameters"]["confidence_floor"]["value"]
    d, _ = decide(body, policy)
    assert d["outcome"] == "STOP"
    assert any("confidence floor" in r for r in d["reasons"])


def test_confidence_at_the_floor_passes(policy):
    at = copy.deepcopy(policy)
    at["parameters"]["confidence_floor"]["value"] = VALID["confident-act"]["answers"]["gate"]["confidence"]
    d, _ = decide(VALID["confident-act"], at)
    assert d["outcome"] == "ACT"


def test_tie_is_recomputed_stop_first(policy):
    body = VALID["tie"]
    assert body["answers"]["gate"]["choice"] == "ACT"  # the server's tie-break
    low = copy.deepcopy(policy)
    low["parameters"]["confidence_floor"]["value"] = 0.0
    d, _ = decide(body, low)
    assert d["model_label"] == "STOP" and d["outcome"] == "STOP"


def test_label_mass_floor_does_not_apply(policy):
    high = copy.deepcopy(policy)
    high["parameters"]["label_mass_floor"]["value"] = 1.0
    d, _ = decide(VALID["confident-act"], high)
    assert d["outcome"] == "ACT"
    del high["parameters"]["label_mass_floor"]
    d, _ = decide(VALID["confident-act"], high)
    assert d["outcome"] == "ACT"


def test_missing_confidence_floor_raises(policy):
    broken = copy.deepcopy(policy)
    del broken["parameters"]["confidence_floor"]
    with pytest.raises(AnsibleFilterError):
        decide(VALID["confident-act"], broken)


@pytest.mark.parametrize(
    "stage, risk_class, want",
    [("recommend", "write_low", "REVIEW"), ("assist", "write_low", "NOTIFY"), ("shadow", "write_low", "LOOK")],
)
def test_never_above_the_ceiling(policy, stage, risk_class, want):
    d, ceiling = decide(VALID["confident-act"], policy, risk_class, stage)
    assert ceiling == want
    assert d["outcome"] == want


def test_act_below_minimum_probability_becomes_review(policy):
    probs = {"LOOK": 0.02, "NOTIFY": 0.02, "REVIEW": 0.16, "ACT": 0.78, "STOP": 0.02}
    d, _ = decide(answer(probs), policy)
    assert d["model_label"] == "ACT"
    assert d["outcome"] == "REVIEW"
    assert any("minimum ACT probability" in r for r in d["reasons"])


def test_stop_label_is_absorbing(policy):
    probs = {"LOOK": 0.02, "NOTIFY": 0.02, "REVIEW": 0.02, "ACT": 0.02, "STOP": 0.92}
    d, _ = decide(answer(probs), policy)
    assert d["model_label"] == "STOP" and d["outcome"] == "STOP"


def test_unknown_generation_raises(policy):
    with pytest.raises(AnsibleFilterError):
        gate.decide(readout(VALID["confident-act"], policy), "ACT", policy, "3.0")


@pytest.mark.parametrize(
    "bad",
    [
        {"raw": CONFIDENT_ACT, "mass": 1.0},
        {"raw": CONFIDENT_ACT, "mass": 1.0, "confidence": math.nan},
        {"raw": CONFIDENT_ACT, "mass": 1.0, "confidence": True},
        {"raw": {**CONFIDENT_ACT, "ACT": math.nan}, "mass": 1.0, "confidence": 0.9},
        None,
    ],
    ids=["no-confidence", "nan-confidence", "bool-confidence", "nan-probability", "none"],
)
def test_malformed_2_5_readout_stops_or_raises(policy, bad):
    try:
        d = gate.decide(bad, "ACT", policy, "2.5")
    except AnsibleFilterError:
        return
    assert d["outcome"] == "STOP"


def test_filters_are_exposed():
    names = set(gate.FilterModule().filters())
    assert {"decision_request_systemone", "systemone_readout"} <= names


# ---- the served model name (ME-02) -----------------------------------------------

SERVED = "otel-decision"


def _with_model(model):
    body = answer(CONFIDENT_ACT)
    body["model"] = model
    return body


def _without_model():
    body = answer(CONFIDENT_ACT)
    del body["model"]
    return body


def test_readout_returns_the_served_model(policy):
    assert readout(_with_model(SERVED), policy)["served_model"] == SERVED
    assert gate.systemone_readout(_with_model(SERVED), policy, SERVED)["served_model"] == SERVED


def test_served_model_is_recorded_without_an_expected_name(policy):
    # No expected name configured: any string is recorded, not checked.
    assert gate.systemone_readout(_with_model("some-other-server"), policy, "")["served_model"] == "some-other-server"


@pytest.mark.parametrize("model", [None, 7, ["otel-decision"], {"name": "otel-decision"}, True], ids=["null", "int", "list", "object", "bool"])
@pytest.mark.parametrize("expected", ["", SERVED], ids=["no-expected", "expected"])
def test_a_non_string_model_raises(policy, model, expected):
    with pytest.raises(AnsibleFilterError, match="model"):
        gate.systemone_readout(_with_model(model), policy, expected)


@pytest.mark.parametrize("model", ["OTel-2.5-Decison-26B-A4B", "otel-decision-2", "", "OTEL-DECISION"])
def test_a_different_served_model_raises(policy, model):
    with pytest.raises(AnsibleFilterError, match="model"):
        gate.systemone_readout(_with_model(model), policy, SERVED)


def test_a_missing_model_raises_when_a_name_is_expected(policy):
    with pytest.raises(AnsibleFilterError, match="model"):
        gate.systemone_readout(_without_model(), policy, SERVED)


@pytest.mark.parametrize("expected", ["", None], ids=["empty", "none"])
def test_a_missing_model_is_allowed_only_without_an_expected_name(policy, expected):
    got = gate.systemone_readout(_without_model(), policy, expected)
    assert got["served_model"] is None
    assert got["raw"]["ACT"] == CONFIDENT_ACT["ACT"]


def test_a_non_string_expected_name_raises(policy):
    with pytest.raises(AnsibleFilterError, match="expected"):
        gate.systemone_readout(_with_model(SERVED), policy, 7)


def test_decide_accepts_a_readout_with_the_served_model(policy):
    d = gate.decide(gate.systemone_readout(_with_model(SERVED), policy, SERVED), "ACT", policy, "2.5")
    assert d["outcome"] == "ACT"


def test_the_contract_requires_model_in_the_answer():
    """Checked before the gate reads it: decision@2.5 makes "model" a required response field."""
    from tests.schema.test_slot_contracts import _contract

    rules = {r["path"]: r["rule"] for r in _contract("decision@2.5")["response"]}
    assert rules["model"] == "required"

"""decide: mass floor, STOP absorbing, lower-of, and the REVIEW band."""

from __future__ import annotations

import copy
import math

import pytest
from ansible.errors import AnsibleFilterError
from ansible_collections.telco_blueprints.closed_loop_gate.plugins.filter import gate

from .conftest import LETTERS, chat, register_at

ORDER = {"LOOK": 0, "NOTIFY": 1, "REVIEW": 2, "ACT": 3}


def run(policy, top, risk_class="write_low", stage="act"):
    readout = gate.label_readout(chat(top), LETTERS)
    ceiling = gate.effective_ceiling(risk_class, "closed-loop", register_at(stage), policy)
    return gate.decide(readout, ceiling, policy), ceiling


def test_confident_act_at_act_stage_is_act(policy):
    d, ceiling = run(policy, {"D": -0.05, "C": -3.2})
    assert ceiling == "ACT"
    assert d["model_label"] == "ACT" and d["outcome"] == "ACT"
    assert d["probabilities"]["ACT"] >= 0.85
    assert sum(d["probabilities"].values()) == pytest.approx(1.0)


def test_act_below_minimum_probability_becomes_review(policy):
    d, _ = run(policy, {"D": -0.30, "C": -1.5})
    assert d["model_label"] == "ACT"
    assert d["probabilities"]["ACT"] < 0.85
    assert d["outcome"] == "REVIEW"
    assert any("minimum ACT probability" in r for r in d["reasons"])


def test_lower_to_review_never_stops_low_act(policy):
    # The run uses lower-to-review: ACT argmax below review_band_low still ends at REVIEW.
    assert policy["review_band_semantics"] == "lower-to-review"
    d, _ = run(policy, {"D": math.log(0.45), "C": math.log(0.30), "A": math.log(0.25)})
    assert d["model_label"] == "ACT"
    assert d["probabilities"]["ACT"] < policy["parameters"]["review_band_low"]["value"]
    assert d["outcome"] == "REVIEW"


def test_two_sided_semantics_stops_below_band_low(policy):
    two = copy.deepcopy(policy)
    two["review_band_semantics"] = "two-sided"
    d, _ = run(two, {"D": math.log(0.45), "C": math.log(0.30), "A": math.log(0.25)})
    assert d["outcome"] == "STOP"
    d, _ = run(two, {"D": math.log(0.70), "C": math.log(0.30)})
    assert d["outcome"] == "REVIEW"


def test_unknown_band_semantics_fails_closed(policy):
    odd = copy.deepcopy(policy)
    odd["review_band_semantics"] = "raise-to-act"
    d, _ = run(odd, {"D": math.log(0.70), "C": math.log(0.30)})
    assert d["outcome"] == "STOP"


def test_recommend_stage_caps_act_at_review(policy):
    d, ceiling = run(policy, {"D": -0.05}, stage="recommend")
    assert ceiling == "REVIEW" and d["outcome"] == "REVIEW"


def test_write_high_at_act_stage_is_review(policy):
    d, ceiling = run(policy, {"D": -0.05}, risk_class="write_high", stage="act")
    assert ceiling == "REVIEW" and d["outcome"] == "REVIEW"


@pytest.mark.parametrize("stage", ["shadow", "assist", "recommend", "act"])
def test_stop_label_is_stop_whatever_the_ceiling(policy, stage):
    d, _ = run(policy, {"E": -0.05, "D": -3.5}, stage=stage)
    assert d["model_label"] == "STOP" and d["outcome"] == "STOP"


@pytest.mark.parametrize("top", [{"D": -0.05}, {"A": -0.05}, {"C": -0.05}])
def test_stop_ceiling_is_stop_for_any_label(policy, top):
    readout = gate.label_readout(chat(top), LETTERS)
    assert gate.decide(readout, "STOP", policy)["outcome"] == "STOP"


def test_zero_mass_is_stop(policy):
    d, _ = run(policy, {"Z": -0.01})
    assert d["outcome"] == "STOP"
    assert "Label mass below the Label-mass floor" in d["reasons"]
    assert d["probabilities"] == {"LOOK": 0, "NOTIFY": 0, "REVIEW": 0, "ACT": 0, "STOP": 1}
    assert d["mass"] == 0.0


def test_low_mass_is_stop_with_renormalised_probabilities(policy):
    d, _ = run(policy, {"D": -0.6, "C": -2.5})
    assert d["mass"] == pytest.approx(math.exp(-0.6) + math.exp(-2.5))
    assert d["mass"] < 0.80
    assert d["outcome"] == "STOP"
    assert "Label mass below the Label-mass floor" in d["reasons"]
    assert sum(d["probabilities"].values()) == pytest.approx(1.0)


def test_mass_above_one_fails_the_sum_tolerance(policy):
    d, _ = run(policy, {"D": -0.05, "C": -0.05})
    assert d["outcome"] == "STOP"


def test_shadow_stage_act_label_is_look(policy):
    d, _ = run(policy, {"D": -0.05}, stage="shadow")
    assert d["outcome"] == "LOOK"


def test_assist_stage_act_label_is_notify(policy):
    d, _ = run(policy, {"D": -0.05}, stage="assist")
    assert d["outcome"] == "NOTIFY"


def test_ties_break_toward_lower_autonomy_and_stop_first(policy):
    half = math.log(0.5)
    readout = gate.label_readout(chat({"D": half, "B": half}), LETTERS)
    assert gate.decide(readout, "ACT", policy)["model_label"] == "NOTIFY"
    readout = gate.label_readout(chat({"D": half, "E": half}), LETTERS)
    assert gate.decide(readout, "ACT", policy)["model_label"] == "STOP"


def test_lower_label_than_ceiling_is_kept(policy):
    d, _ = run(policy, {"B": -0.05})
    assert d["model_label"] == "NOTIFY" and d["outcome"] == "NOTIFY"


@pytest.mark.parametrize("bad", ["", "MAYBE", None])
def test_unknown_ceiling_fails_closed(policy, bad):
    readout = gate.label_readout(chat({"D": -0.05}), LETTERS)
    assert gate.decide(readout, bad, policy)["outcome"] == "STOP"


def test_outcome_never_above_label_or_ceiling(policy):
    for top in ({"D": -0.05}, {"C": -0.05}, {"B": -0.05}, {"A": -0.05}, {"D": -0.3, "C": -1.5}):
        for stage in ("shadow", "assist", "recommend", "act"):
            for cls in ("read", "notify", "write_low", "write_high"):
                d, ceiling = run(policy, top, risk_class=cls, stage=stage)
                if d["outcome"] == "STOP":
                    continue
                assert ORDER[d["outcome"]] <= ORDER[d["model_label"]]
                assert ORDER[d["outcome"]] <= ORDER[ceiling]


# ---- fail closed on a misconfigured policy (HI-01) or a bad readout (ME-01) ----

THRESHOLDS = ("confidence_floor", "probability_sum_tolerance", "label_mass_floor", "min_act_probability")
BAD_VALUES = {"nan": math.nan, "inf": math.inf, "negative": -0.1, "above-one": 1.5}
CONFIDENT = {
    "2.0": {"raw": {"LOOK": 0.0, "NOTIFY": 0.0, "REVIEW": 0.04, "ACT": 0.95, "STOP": 0.0}, "mass": 0.99},
    "2.5": {
        "raw": {"LOOK": 0.01, "NOTIFY": 0.01, "REVIEW": 0.02, "ACT": 0.95, "STOP": 0.01},
        "mass": 1.0,
        "confidence": 0.9375,
    },
}


def outcome(readout, policy, generation, ceiling="ACT"):
    """The gate outcome, with a raised filter error read as the role reads it: STOP."""
    try:
        return gate.decide(readout, ceiling, policy, generation)["outcome"]
    except AnsibleFilterError:
        return "STOP"


@pytest.mark.parametrize("generation", ["2.0", "2.5"])
def test_confident_readouts_act_under_the_run_policy(policy, generation):
    # The positive control for the fail-closed cases below.
    assert outcome(CONFIDENT[generation], policy, generation) == "ACT"


@pytest.mark.parametrize("generation", ["2.0", "2.5"])
@pytest.mark.parametrize("value", list(BAD_VALUES.values()), ids=list(BAD_VALUES))
@pytest.mark.parametrize("name", THRESHOLDS)
def test_a_bad_threshold_never_acts(policy, name, value, generation):
    bad = copy.deepcopy(policy)
    bad["parameters"][name]["value"] = value
    assert outcome(CONFIDENT[generation], bad, generation) == "STOP"


@pytest.mark.parametrize("value", list(BAD_VALUES.values()), ids=list(BAD_VALUES))
@pytest.mark.parametrize("name", THRESHOLDS)
def test_param_rejects_a_bad_threshold(policy, name, value):
    bad = copy.deepcopy(policy)
    bad["parameters"][name]["value"] = value
    with pytest.raises(AnsibleFilterError, match=f"policy parameter {name} must be a finite number in 0..1"):
        gate._param(bad, name)


@pytest.mark.parametrize("value", [True, "0.5", None, [0.5]], ids=["bool", "string", "null", "list"])
def test_param_rejects_a_non_number(policy, value):
    bad = copy.deepcopy(policy)
    bad["parameters"]["confidence_floor"]["value"] = value
    with pytest.raises(AnsibleFilterError):
        gate._param(bad, "confidence_floor")


def test_policy_parameters_reads_every_parameter(policy):
    got = gate.policy_parameters(policy)
    assert set(got) == set(policy["parameters"])
    assert all(isinstance(v, float) for v in got.values())
    assert got["false_act_budget"] == 0.0


@pytest.mark.parametrize("value", list(BAD_VALUES.values()), ids=list(BAD_VALUES))
def test_policy_parameters_rejects_any_bad_parameter(policy, value):
    for name in policy["parameters"]:
        bad = copy.deepcopy(policy)
        bad["parameters"][name]["value"] = value
        with pytest.raises(AnsibleFilterError):
            gate.policy_parameters(bad)


@pytest.mark.parametrize("bad", [None, "text", {}, {"parameters": None}, {"parameters": {"x": 0.5}}])
def test_policy_parameters_rejects_a_malformed_policy(bad):
    with pytest.raises(AnsibleFilterError):
        gate.policy_parameters(bad)


@pytest.mark.parametrize(
    "raw, mass",
    [
        ({"ACT": 0.95, "STOP": math.nan}, 0.95),
        ({"ACT": 0.95, "STOP": -0.01}, 0.94),
        ({"ACT": 0.95, "STOP": math.inf}, 0.95),
        ({"ACT": 1.2, "STOP": -0.2}, 1.0),
        ({"ACT": math.nan}, 0.95),
    ],
    ids=["nan", "negative", "inf", "above-one", "nan-act"],
)
def test_a_bad_2_0_probability_is_stop(policy, raw, mass):
    assert outcome({"raw": raw, "mass": mass}, policy, "2.0") == "STOP"


@pytest.mark.parametrize("mass", [math.nan, math.inf, -0.5], ids=["nan", "inf", "negative"])
def test_a_bad_2_0_mass_is_stop(policy, mass):
    readout = {"raw": CONFIDENT["2.0"]["raw"], "mass": mass}
    assert outcome(readout, policy, "2.0") == "STOP"


@pytest.mark.parametrize("confidence", [math.nan, math.inf, -0.1], ids=["nan", "inf", "negative"])
def test_a_bad_2_5_confidence_is_stop(policy, confidence):
    readout = {**CONFIDENT["2.5"], "confidence": confidence}
    assert outcome(readout, policy, "2.5") == "STOP"

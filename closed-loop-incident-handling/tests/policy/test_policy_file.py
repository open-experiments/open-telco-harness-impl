"""The run policy file: schema-valid, every parameter named and pending sign-off."""

from __future__ import annotations

import copy

import pytest

from .conftest import CLOSED_LOOP_ROOT, POLICY_FILE, schema_validator

RUN_VALUES = {
    "label_mass_floor": (0.80, "platform team"),
    "min_act_probability": (0.85, "risk owner"),
    "review_band_low": (0.50, "risk owner"),
    "probability_sum_tolerance": (0.001, "platform team"),
    "false_act_budget": (0, "risk owner"),
    "min_no_write_share": (0.40, "SME"),
    "confidence_floor": (0.5, "risk owner"),
}


def test_policy_validates(policy):
    v = schema_validator(CLOSED_LOOP_ROOT / "schemas" / "policy.schema.json")
    assert [e.message for e in v.iter_errors(policy)] == []


def test_every_parameter_is_pending_sign_off(policy):
    for name, param in policy["parameters"].items():
        assert param["status"] == "pending operator SME sign-off", name
        assert param["owner_role"], name


def test_run_values_and_owners(policy):
    for name, (value, owner) in RUN_VALUES.items():
        assert policy["parameters"][name]["value"] == value, name
        assert policy["parameters"][name]["owner_role"] == owner, name


def test_header_says_not_recommendations():
    text = POLICY_FILE.read_text(encoding="utf-8")
    assert "These values configure this run; they are not recommendations." in text
    assert text.count("pending operator SME sign-off") >= 7


def test_confidence_floor_is_marked_as_not_a_recommendation():
    text = POLICY_FILE.read_text(encoding="utf-8")
    block = text[text.index("  confidence_floor:") - 200 : text.index("  confidence_floor:")]
    assert "not a recommendation" in block
    assert "golden set" in block


@pytest.mark.parametrize(
    "field, value",
    [("value", 1.5), ("value", -0.1), ("value", "0.5"), ("status", "approved"), ("owner_role", "Jane Doe")],
    ids=["above-one", "negative", "string", "approved", "named-person"],
)
def test_schema_validates_the_confidence_floor(policy, field, value):
    v = schema_validator(CLOSED_LOOP_ROOT / "schemas" / "policy.schema.json")
    broken = copy.deepcopy(policy)
    broken["parameters"]["confidence_floor"][field] = value
    assert list(v.iter_errors(broken))


def test_a_decision_2_0_policy_without_the_confidence_floor_still_validates(policy):
    v = schema_validator(CLOSED_LOOP_ROOT / "schemas" / "policy.schema.json")
    older = copy.deepcopy(policy)
    del older["parameters"]["confidence_floor"]
    assert list(v.iter_errors(older)) == []


def test_ceilings_and_approvers(policy):
    assert policy["policy_version"] == "noc-gate-policy-1"
    assert policy["review_band_semantics"] == "lower-to-review"
    assert policy["class_ceilings"]["write_high"] == "REVIEW"
    assert policy["stage_ceilings"] == {"shadow": "LOOK", "assist": "NOTIFY", "recommend": "REVIEW", "act": "ACT"}
    assert policy["approvers"]["write_high"] == "approver"

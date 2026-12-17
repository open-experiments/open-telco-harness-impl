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


@pytest.mark.parametrize("value", [1.5, -0.1, "0.5", True], ids=["above-one", "negative", "string", "bool"])
@pytest.mark.parametrize("name", sorted(RUN_VALUES))
def test_schema_rejects_an_out_of_range_parameter(policy, name, value):
    v = schema_validator(CLOSED_LOOP_ROOT / "schemas" / "policy.schema.json")
    broken = copy.deepcopy(policy)
    broken["parameters"][name]["value"] = value
    assert list(v.iter_errors(broken)), name


def test_schema_alone_lets_nan_through(policy):
    """Why the gate also checks finiteness: jsonschema passes NaN through minimum and maximum."""
    v = schema_validator(CLOSED_LOOP_ROOT / "schemas" / "policy.schema.json")
    broken = copy.deepcopy(policy)
    broken["parameters"]["confidence_floor"]["value"] = float("nan")
    assert list(v.iter_errors(broken)) == []


def test_the_gate_role_validates_the_policy():
    """The role checks the loaded policy against the schema, then for finite 0..1 parameters."""
    tasks = (CLOSED_LOOP_ROOT / "ansible" / "roles" / "gate" / "tasks" / "main.yml").read_text(encoding="utf-8")
    load = tasks.index("from_yaml")
    check = tasks.index("data: \"{{ gate_policy }}\"")
    assert "policy.schema.json" in tasks[load:check]
    finite = tasks.index("closed_loop_gate.policy_parameters")
    reject = tasks.index("Gate policy failed validation")
    assert load < check < finite < reject
    # The policy is refused before the skip table and any Decision call.
    assert reject < tasks.index("effective_ceiling")

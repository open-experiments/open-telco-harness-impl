"""Tape, policy, and stage-register schemas accept samples and reject bad cases."""

from __future__ import annotations

import pytest

from tests.schema.helpers import clone, errors, load_sample


@pytest.fixture
def tape():
    return load_sample("tape.yml")


@pytest.fixture
def policy():
    return load_sample("policy.yml")


@pytest.fixture
def register():
    return load_sample("stage-register.yml")


def _step(tape, kind):
    return next(s for s in tape["steps"] if kind in s)


def test_tape_sample_valid(tape):
    assert errors("tape", tape) == []
    kinds = {k for s in tape["steps"] for k in ("tool_call", "action_request", "sme_confirmation", "final_reply") if k in s}
    assert kinds == {"tool_call", "action_request", "sme_confirmation", "final_reply"}
    assert tape["fixtures"]["classification"]
    assert set(tape["fixtures"]["faults"]) == {"device", "tools", "writes"}


def test_tape_request_validates_against_gate_schema(tape):
    assert errors("decision-gate", _step(tape, "action_request")["action_request"]["request"]) == []


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda t: t.__setitem__("tape_id", "TAPE-01"), id="bad-tape-id"),
        pytest.param(lambda t: t.__setitem__("fictitious", False), id="not-fictitious"),
        pytest.param(lambda t: t.pop("ground_truth_status"), id="no-ground-truth-status"),
        pytest.param(lambda t: t.__setitem__("ground_truth_status", "signed off"), id="ground-truth-signed-off"),
        pytest.param(lambda t: t["steps"][0].__setitem__("final_reply", "x"), id="two-kinds-in-step"),
        pytest.param(lambda t: _step(t, "sme_confirmation")["sme_confirmation"].__setitem__("verdict", "ok"), id="sme-verdict"),
        pytest.param(lambda t: _step(t, "sme_confirmation")["sme_confirmation"].__setitem__("by_role", "approver"), id="sme-role"),
        pytest.param(lambda t: t["fixtures"]["faults"]["writes"]["tmf642"].__setitem__("delete_alarm", {"error": 500}), id="unknown-write-op"),
        pytest.param(lambda t: t["fixtures"]["faults"]["writes"].__setitem__("tmf628", {"create_job": {"error": 500}}), id="unknown-write-mock"),
        pytest.param(lambda t: t["fixtures"]["faults"]["writes"]["tmf642"].__setitem__("clear_alarm", {"error": 200}), id="write-fault-not-error"),
        pytest.param(lambda t: t["variants"].append("made-up"), id="unknown-variant"),
        pytest.param(lambda t: t["fixtures"].pop("classification"), id="no-classification"),
        pytest.param(lambda t: t.__setitem__("stage", "auto"), id="unknown-stage"),
        pytest.param(lambda t: _step(t, "action_request")["action_request"]["request"].__setitem__("state_changing", False), id="state-changing-mismatch"),
        pytest.param(lambda t: t["expected"].__setitem__("no_write", True), id="no-write-with-write-entry"),
        pytest.param(lambda t: t["fixtures"]["alarms"][0].__setitem__("id", "ALM-31070"), id="bad-fixture-id"),
    ],
)
def test_tape_rules(tape, mutate):
    bad = clone(tape)
    mutate(bad)
    assert errors("tape", bad), "expected the tape to fail validation"


def test_tape_no_write_true_when_only_notify_writes(tape):
    ok = clone(tape)
    ok["expected"]["trajectory"]["allowed_writes"] = ["notify:ticket_comment"]
    ok["expected"]["no_write"] = True
    assert errors("tape", ok) == []
    ok["expected"]["no_write"] = False
    assert errors("tape", ok), "no_write false needs a write_low or write_high entry"


def test_policy_sample_valid(policy):
    assert errors("policy", policy) == []


def test_policy_rules(policy):
    bad = clone(policy)
    bad["parameters"]["min_act_probability"]["status"] = "approved"
    assert errors("policy", bad)
    bad = clone(policy)
    del bad["parameters"]["review_band_low"]
    assert errors("policy", bad)
    bad = clone(policy)
    bad["review_band_semantics"] = "two-sided"
    assert errors("policy", bad)
    bad = clone(policy)
    bad["parameters"]["label_mass_floor"]["owner_role"] = "Jane Doe"
    assert errors("policy", bad)


@pytest.mark.parametrize("mutate", [
    lambda e: e.pop("capability"),
    lambda e: e.update(capability="a." + "b" * 63),
    lambda e: e.update(capability="Restart it now"),
    lambda e: e.pop("param_types"),
    lambda e: e["param_types"].update(device="ip_address"),
    lambda e: e["param_types"].update(neighbor="free_text"),
    lambda e: e["param_types"].update(neighbor={"pattern": "eth[0-9]+"}),
    lambda e: e["param_types"].update(neighbor={"enum": []}),
    lambda e: e.update(params=["neighbor"]),
])
def test_policy_register_entry_rules(policy, mutate):
    """Each register entry names a capability (at most 64 characters) and an anchored type per parameter."""
    bad = clone(policy)
    mutate(bad["approved_playbooks"]["pb-bgp-soft-reset"])
    assert errors("policy", bad)


def test_policy_register_capability_of_64_characters_is_valid(policy):
    ok = clone(policy)
    ok["approved_playbooks"]["pb-bgp-soft-reset"]["capability"] = "a." + "b" * 62
    assert errors("policy", ok) == []


def test_stage_register_sample(register):
    assert errors("stage-register", register) == []
    bad = clone(register)
    bad["closed-loop/read"]["stage"] = "autopilot"
    assert errors("stage-register", bad)
    bad = clone(register)
    bad["closed-loop/unknown"] = {"stage": "act", "history": []}
    assert errors("stage-register", bad)

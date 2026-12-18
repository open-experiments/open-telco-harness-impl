"""build_gate_decision and gate_messages: schema shape, approvers, determinism."""

from __future__ import annotations

import copy
import itertools
import math

import pytest
from ansible_collections.telco_blueprints.closed_loop_gate.plugins.filter import gate

from .conftest import LETTERS, chat, chat_from_probs, register_at

ORDER = {"LOOK": 0, "NOTIFY": 1, "REVIEW": 2, "ACT": 3}
LABELS = ("LOOK", "NOTIFY", "REVIEW", "ACT", "STOP")
CLASSES = ("read", "notify", "write_low", "write_high")
STAGES = ("shadow", "assist", "recommend", "act")
SYSTEM = (
    "You are a typed decision engine. Reply with exactly one answer label (a single letter or number) "
    "and nothing else. Do not explain."
)
REV = "recorded-labels@0123abcd"
AT = "2026-11-09T10:15:01Z"


def full(request, policy, top, stage="act"):
    readout = gate.label_readout(chat(top), LETTERS)
    ceiling = gate.effective_ceiling(request["risk_class"], "closed-loop", register_at(stage), policy)
    decision = gate.decide(readout, ceiling, policy)
    return gate.build_gate_decision(request, decision, ceiling, policy, REV, AT, "dec-3107-0001")


def test_act_decision_validates(request_doc, policy, gate_validator):
    gd = full(request_doc, policy, {"D": -0.05, "C": -3.2})
    assert list(gate_validator.iter_errors(gd)) == []
    assert gd["kind"] == "gate_decision" and gd["schema_version"] == "1"
    assert gd["outcome"] == "ACT" and gd["required_approver"] is None
    assert gd["policy_version"] == "noc-gate-policy-1"
    assert gd["model_revision"] == REV
    assert gd["request_id"] == "req-3107-0001" and gd["correlation_id"] == "inc-2041"
    assert gd["decided_at"] == AT and gd["decision_id"] == "dec-3107-0001"
    assert any(r.startswith("label mass ") for r in gd["reasons"])


def test_review_names_the_approver_role(request_doc, policy, gate_validator):
    gd = full(request_doc, policy, {"D": -0.05}, stage="recommend")
    assert gd["outcome"] == "REVIEW" and gd["required_approver"] == "approver"
    assert list(gate_validator.iter_errors(gd)) == []


def test_review_without_approver_fails_closed(request_doc, policy, gate_validator):
    nobody = copy.deepcopy(policy)
    nobody["approvers"]["write_low"] = None
    gd = full(request_doc, nobody, {"D": -0.05}, stage="recommend")
    assert gd["outcome"] == "STOP"
    assert list(gate_validator.iter_errors(gd)) == []


def test_advisory_label_is_never_trusted(request_doc, policy):
    request_doc["advisory_label"] = "ACT"
    gd = full(request_doc, policy, {"E": -0.05, "D": -3.5})
    assert gd["outcome"] == "STOP"


def test_low_mass_decision_validates_and_records_raw_mass(request_doc, policy, gate_validator):
    gd = full(request_doc, policy, {"D": -0.6, "C": -2.5})
    assert gd["outcome"] == "STOP"
    assert list(gate_validator.iter_errors(gd)) == []
    mass = math.exp(-0.6) + math.exp(-2.5)
    assert f"label mass {mass:.6f}" in gd["reasons"]


def grid(step=0.2):
    n = round(1 / step)
    for combo in itertools.product(range(n + 1), repeat=4):
        if sum(combo) <= n:
            ps = [c * step for c in combo] + [(n - sum(combo)) * step]
            yield dict(zip(LABELS, ps))


def test_property_grid_every_class_and_stage(request_doc, policy, gate_validator):
    count = 0
    for probs in grid():
        for scale in (1.0, 0.7):
            body = chat_from_probs({k: v * scale for k, v in probs.items()})
            readout = gate.label_readout(body, LETTERS)
            for cls in CLASSES:
                req = dict(request_doc, risk_class=cls, state_changing=cls in ("write_low", "write_high"))
                for stage in STAGES:
                    ceiling = gate.effective_ceiling(cls, "closed-loop", register_at(stage), policy)
                    d = gate.decide(readout, ceiling, policy)
                    gd = gate.build_gate_decision(req, d, ceiling, policy, REV, AT, "dec-0001")
                    errs = [e.message for e in gate_validator.iter_errors(gd)]
                    assert errs == [], (probs, scale, cls, stage, gd)
                    if gd["outcome"] != "STOP":
                        assert ORDER[gd["outcome"]] <= ORDER[gd["model_label"]]
                        assert ORDER[gd["outcome"]] <= ORDER[ceiling]
                    if cls == "write_high":
                        assert gd["outcome"] != "ACT"
                    count += 1
    assert count > 3000


def test_gate_messages_match_the_card_and_are_stable(state_doc):
    q = "Should the proposed step run now?"
    first = gate.gate_messages(state_doc, q)
    second = gate.gate_messages(copy.deepcopy(state_doc), q)
    assert first == second
    assert first[0] == {"role": "system", "content": SYSTEM}
    user = first[1]
    assert user["role"] == "user"
    assert user["content"].startswith("State:\n")
    assert user["content"].endswith(
        f"\nQuestion: {q}\nOptions:\nA. LOOK\nB. NOTIFY\nC. REVIEW\nD. ACT\nE. STOP\nAnswer with the letter only."
    )


def test_decision_request_follows_the_card_readout(state_doc):
    q = "Should the proposed step run now?"
    body = gate.decision_request(state_doc, q, "otel-decision")
    assert body["model"] == "otel-decision"
    assert body["temperature"] == 0 and body["max_tokens"] == 1
    assert body["logprobs"] is True and body["top_logprobs"] == 64
    assert body["chat_template_kwargs"] == {"enable_thinking": False}
    assert body["messages"] == gate.gate_messages(state_doc, q)


def test_state_text_ignores_key_order(state_doc):
    q = "Should the proposed step run now?"
    reordered = dict(reversed(list(state_doc.items())))
    reordered["parameters"] = dict(reversed(list(state_doc["parameters"].items())))
    assert gate.gate_messages(reordered, q) == gate.gate_messages(state_doc, q)


def test_state_text_holds_no_agent_fields(request_doc, state_doc):
    """The State is typed facts from the gate's reads: no prose, summary or advisory label."""
    text = gate.gate_messages(state_doc, "Q?")[1]["content"]
    for absent in ("observed", "summary", "advisory_label", "conclusion_strength", "evidence_bundle",
                   "proposed_step", request_doc["evidence_bundle"]["observed"][0],
                   request_doc["proposed_step"]["summary"]):
        assert absent not in text, absent


def test_state_text_is_identical_across_questions(state_doc):
    a = gate.gate_messages(state_doc, "Q1?")[1]["content"].split("\nQuestion:")[0]
    b = gate.gate_messages(state_doc, "Q2?")[1]["content"].split("\nQuestion:")[0]
    assert a == b

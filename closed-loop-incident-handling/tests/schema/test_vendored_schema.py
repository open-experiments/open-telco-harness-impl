"""The vendored gate schema is a byte copy pinned by sha256 and commit."""

from __future__ import annotations

import hashlib
import json
import re

from jsonschema import Draft202012Validator

from tests.schema.helpers import VENDOR, clone, errors, load_sample


def _blocks() -> dict:
    """PROVENANCE.txt blocks keyed by their "Vendored file" value, in file order."""
    blocks: dict = {}
    current = None
    for line in (VENDOR / "PROVENANCE.txt").read_text(encoding="utf-8").splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key, value = key.strip(), value.strip()
        if key == "Vendored file":
            current = blocks.setdefault(value, {})
        if current is not None:
            current[key] = value
    return blocks


def _provenance() -> dict:
    return _blocks()["decision-gate.schema.json"]


def test_vendored_schema_hash():
    prov = _provenance()
    actual = hashlib.sha256((VENDOR / "decision-gate.schema.json").read_bytes()).hexdigest()
    assert prov["sha256"] == actual
    assert re.fullmatch(r"[0-9a-f]{40}", prov["Source commit"])
    assert prov["Source path"] == "schemas/decision-gate.schema.json"


# The typed Decision State contract, pinned at the docs commit that states the recorded-trigger gate.
STATE_COMMIT = "cd8500aea0398458f82dca8c2159ee87c65cf914"
STATE_SHA256 = "20fcd23ac5762ee24f401bce159a8965b3e1bc5046e6304346fcfe56b37c4f63"


def test_vendored_state_schema_hash():
    prov = _blocks()["decision-state.schema.json"]
    actual = hashlib.sha256((VENDOR / "decision-state.schema.json").read_bytes()).hexdigest()
    assert actual == prov["sha256"] == STATE_SHA256
    assert prov["Source commit"] == STATE_COMMIT
    assert prov["Source path"] == "schemas/decision-state.schema.json"


def test_gate_schema_block_stays_first():
    """The report reads the gate schema commit from the first "Source commit:" line."""
    text = (VENDOR / "PROVENANCE.txt").read_text(encoding="utf-8")
    assert list(_blocks()) == ["decision-gate.schema.json", "decision-state.schema.json"]
    first = re.search(r"^Source commit: ([0-9a-f]{40})$", text, re.M).group(1)
    assert first == _provenance()["Source commit"]


def test_state_schema_is_a_whole_schema():
    """The role validates against the whole file, not a sub-schema of the gate schema."""
    schema = json.loads((VENDOR / "decision-state.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    assert schema["type"] == "object" and schema["additionalProperties"] is False
    gate = json.loads((VENDOR / "decision-gate.schema.json").read_text(encoding="utf-8"))
    assert "decision_state" not in gate.get("$defs", {})


def test_vendored_schema_examples():
    assert errors("decision-gate", load_sample("gate-action-request.json")) == []
    assert errors("decision-gate", load_sample("gate-decision.json")) == []


def test_outcome_above_label_fails():
    bad = clone(load_sample("gate-decision.json"))
    bad["outcome"] = "ACT"  # label REVIEW, ceiling REVIEW
    assert errors("decision-gate", bad)


def test_skipped_decision_sample_validates():
    assert errors("decision-gate", load_sample("gate-decision-skipped.json")) == []


def test_ran_decision_needs_model_fields_and_no_skip_rule():
    ran = load_sample("gate-decision.json")
    for field in ("model_label", "label_probabilities", "model_revision"):
        bad = clone(ran)
        del bad[field]
        assert errors("decision-gate", bad), field
    with_rule = clone(ran)
    with_rule["skip_rule"] = "write_high capped at REVIEW"
    assert errors("decision-gate", with_rule)


def test_skipped_decision_needs_a_rule_and_no_model_fields():
    skipped = load_sample("gate-decision-skipped.json")
    no_rule = clone(skipped)
    del no_rule["skip_rule"]
    assert errors("decision-gate", no_rule)
    ran = load_sample("gate-decision.json")
    for field in ("model_label", "label_probabilities", "model_revision"):
        bad = clone(skipped)
        bad[field] = ran[field]
        assert errors("decision-gate", bad), field


def test_skipped_decision_is_never_act():
    act = clone(load_sample("gate-decision-skipped.json"))
    act["policy_ceiling"] = "ACT"
    act["outcome"] = "ACT"
    act["required_approver"] = None
    assert errors("decision-gate", act)


def test_decision_call_is_required():
    bad = clone(load_sample("gate-decision.json"))
    del bad["decision_call"]
    assert errors("decision-gate", bad)


def test_tool_results_need_a_hex_sha256():
    bad = clone(load_sample("gate-action-request.json"))
    bad["evidence_bundle"]["tool_results"][0]["sha256"] = "not-a-hash"
    assert errors("decision-gate", bad)

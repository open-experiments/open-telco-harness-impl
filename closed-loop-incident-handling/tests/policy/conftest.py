"""Policy test helpers.

The gate and stage filters live in a playbook-adjacent Ansible collection.
Putting the collections directory on sys.path lets pytest import them as
plain Python, with no Ansible runtime.
"""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

CLOSED_LOOP_ROOT = Path(__file__).resolve().parents[2]
COLLECTIONS = CLOSED_LOOP_ROOT / "ansible" / "collections"
POLICY_FILE = CLOSED_LOOP_ROOT / "ansible" / "policy" / "noc-gate-policy-1.yml"
STAGE_REGISTER_FILE = CLOSED_LOOP_ROOT / "ansible" / "policy" / "stage-register.yml"
GATE_SCHEMA = CLOSED_LOOP_ROOT / "vendor" / "decision-gate.schema.json"

if str(COLLECTIONS) not in sys.path:
    sys.path.insert(0, str(COLLECTIONS))

LETTERS = {"A": "LOOK", "B": "NOTIFY", "C": "REVIEW", "D": "ACT", "E": "STOP"}
LABEL_TO_LETTER = {v: k for k, v in LETTERS.items()}


def chat(top: dict) -> dict:
    """Build a chat-completions body whose first token has these top_logprobs."""
    entries = [{"token": tok, "logprob": lp, "bytes": list(tok.encode())} for tok, lp in top.items()]
    first = next(iter(top), "D")
    return {
        "id": "cmpl-0001",
        "object": "chat.completion",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": first},
                "logprobs": {"content": [{"token": first, "logprob": top.get(first, 0.0), "top_logprobs": entries}]},
                "finish_reason": "length",
            }
        ],
    }


def chat_from_probs(probs: dict) -> dict:
    """Chat body from label probabilities (labels with p == 0 are left out)."""
    top = {LABEL_TO_LETTER[lab]: math.log(p) for lab, p in probs.items() if p > 0}
    if not top:
        top = {"Z": -0.01}
    return chat(top)


def load_yaml(path: Path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def schema_validator(path: Path) -> Draft202012Validator:
    schema = json.loads(path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


@pytest.fixture(scope="session")
def policy() -> dict:
    return load_yaml(POLICY_FILE)


@pytest.fixture(scope="session")
def stage_register() -> dict:
    return load_yaml(STAGE_REGISTER_FILE)


@pytest.fixture(scope="session")
def gate_validator() -> Draft202012Validator:
    return schema_validator(GATE_SCHEMA)


@pytest.fixture
def request_doc() -> dict:
    return {
        "kind": "action_request",
        "schema_version": "1",
        "request_id": "req-3107-0001",
        "correlation_id": "inc-2041",
        "submitted_at": "2026-11-09T10:15:00Z",
        "agent_identity": "noc-triage-agent",
        "capability": "router.bgp_soft_reset",
        "risk_class": "write_low",
        "proposed_step": {
            "summary": "Soft reset inbound BGP to 198.51.100.1 on router r2",
            "parameters": {"device": "r2", "neighbor": "198.51.100.1", "direction": "inbound"},
        },
        "evidence_bundle": {
            "observed": ["eth1 on r2 shows rising CRC errors since 09:58"],
            "conclusion_strength": "correlated",
            "existing_ticket": None,
            "recent_change": None,
        },
        "state_changing": True,
        "playbook_id": "pb-bgp-soft-reset",
        "advisory_label": "REVIEW",
    }


def trigger_alarm(resource: str = "r2") -> dict:
    """A TMF642 alarm as the gate reads it, with the typed fields the gate reads."""
    return {
        "id": "alm-2041",
        "state": "raised",
        "perceivedSeverity": "major",
        "alarmType": "communicationsAlarm",
        "probableCause": "transmissionError",
        "specificProblem": "CRC errors rising on eth1",
        "specificProblemCode": "crc-errors-rising",
        "counterDeltas": [{"name": "in-crc-errors", "delta": 1875, "window": "PT1M", "interface": "eth1"}],
        "alarmedObject": {"id": resource, "@referredType": "Resource"},
    }


def device_read(resource: str = "r2") -> dict:
    """The gate's own device read (device_facts) for the alarmed device."""
    return {"device": resource, "interfaces": ["eth1", "eth2"], "bgp_peers": ["198.51.100.1"]}


@pytest.fixture
def state_doc(request_doc) -> dict:
    """The typed Decision State the gate builds for request_doc (no change, no open ticket)."""
    from ansible_collections.telco_blueprints.closed_loop_gate.plugins.filter import gate

    policy = yaml.safe_load(POLICY_FILE.read_text(encoding="utf-8"))
    return gate.typed_state(request_doc, trigger_alarm(), [], [], "2026-11-09T10:15:00Z", policy=policy,
                            device=device_read())


def register_at(stage: str) -> dict:
    return {f"closed-loop/{cls}": {"stage": stage, "history": []} for cls in ("read", "notify", "write_low", "write_high")}

"""Shared constants and helpers for the workflow tests (imported by conftest and tests).

A plain module with a unique name, so it never collides with another conftest.
"""

from __future__ import annotations

import contextlib
import math
import socket
import threading
import time
from pathlib import Path

import uvicorn

CLOSED_LOOP_ROOT = Path(__file__).resolve().parents[2]
ANSIBLE_DIR = CLOSED_LOOP_ROOT / "ansible"
GATE_SCHEMA = CLOSED_LOOP_ROOT / "vendor" / "decision-gate.schema.json"
WORKFLOW_FILE = CLOSED_LOOP_ROOT / "workflow" / "closed-loop-gate-workflow.yml"
FIXTURE_PROJECT = Path(__file__).resolve().parent / "fixtures" / "project"
POLICY_FILE = "policy/noc-gate-policy-1.yml"
STAGE_REGISTER_FILE = ANSIBLE_DIR / "policy" / "stage-register.yml"
TAPE_SET_VERSION = "tapes-test-0001"
# Pinned Decision checkpoint revision for endpoint-mode runs (its own variable, never in the model name).
DECISION_REVISION = "0123456789abcdef0123456789abcdef01234567"

# Check nodes of the workflow graph, in chain order (test_graph checks the file
# matches; test_check_parity runs every one against every outcome).
GRAPH_CHECKS = [
    ("is_notify", {"expect": "NOTIFY"}),
    ("is_review", {"expect": "REVIEW"}),
    ("is_nochange", {"expect_any": ["LOOK", "STOP"]}),
    ("is_act", {"expect": "ACT"}),
]

LETTERS = {"A": "LOOK", "B": "NOTIFY", "C": "REVIEW", "D": "ACT", "E": "STOP"}
LABEL_TO_LETTER = {v: k for k, v in LETTERS.items()}

SAMPLE_REQUEST = {
    "kind": "action_request",
    "schema_version": "1",
    "request_id": "req-3107-0001",
    "correlation_id": "inc-3107",
    "submitted_at": "2026-11-09T10:15:00Z",
    "agent_identity": "noc-triage-agent",
    "capability": "router.bgp_soft_reset",
    "risk_class": "write_low",
    "proposed_step": {
        "summary": "Soft reset inbound BGP to 192.0.2.2 on router pe7",
        "parameters": {"device": "pe7", "neighbor": "192.0.2.2", "direction": "inbound"},
    },
    "evidence_bundle": {
        "observed": ["eth1 on pe7 shows rising CRC errors since 09:58"],
        "conclusion_strength": "correlated",
        "existing_ticket": None,
        "recent_change": None,
    },
    "state_changing": True,
    "playbook_id": "pb-bgp-soft-reset",
    "advisory_label": "REVIEW",
}


# ---------------------------------------------------------------- label bodies


def chat_from_probs(probs: dict) -> dict:
    """A chat-completions body whose first token carries these label probabilities."""
    top = [
        {"token": LABEL_TO_LETTER[lab], "logprob": math.log(p), "bytes": list(LABEL_TO_LETTER[lab].encode())}
        for lab, p in probs.items()
        if p > 0
    ]
    first = top[0]["token"] if top else "Z"
    return {
        "id": "cmpl-0001",
        "object": "chat.completion",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": first},
                "logprobs": {"content": [{"token": first, "logprob": top[0]["logprob"] if top else -9.0, "top_logprobs": top}]},
                "finish_reason": "length",
            }
        ],
    }


GATE_LABELS = ("LOOK", "NOTIFY", "REVIEW", "ACT", "STOP")


def systemone_from_probs(probs: dict, confidence: float | None = None) -> dict:
    """A Decision 2.5 /v1/systemone answer to the gate question, in the contract's shape.

    Labels missing from ``probs`` get the rest of the mass shared equally, so
    the probabilities sum to 1. The server's choice is the first most probable
    label in request order; the confidence is (N x pmax - 1) / (N - 1).
    """
    full = dict(probs)
    missing = [label for label in GATE_LABELS if label not in full]
    rest = max(0.0, 1.0 - sum(full.values()))
    for label in missing:
        full[label] = rest / len(missing)
    full = {label: round(full[label], 6) for label in GATE_LABELS}
    top = max(full.values())
    choice = next(label for label in GATE_LABELS if full[label] == top)
    if confidence is None:
        n = len(GATE_LABELS)
        confidence = round((n * top - 1) / (n - 1), 6)
    return {
        # The served name strands-decider is started with (--model-name otel-decision).
        "model": "otel-decision",
        "answers": {"gate": {"type": "choice", "choice": choice, "probabilities": full, "confidence": confidence}},
        "usage": {"input_tokens": 812, "output_tokens": 1},
        "latency_ms": 41,
    }


LABEL_PROBS = {
    "LOOK": {"LOOK": 0.95, "STOP": 0.05},
    "NOTIFY": {"NOTIFY": 0.95, "STOP": 0.05},
    "REVIEW": {"REVIEW": 0.95, "STOP": 0.05},
    "ACT": {"ACT": 0.95, "REVIEW": 0.05},
    "STOP": {"STOP": 0.95, "LOOK": 0.05},
}


# ---------------------------------------------------------------- live servers


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def serve_app(app):
    port = free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="off")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        if time.monotonic() > deadline:
            raise RuntimeError("test server did not start")
        time.sleep(0.02)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(5)

"""Helpers for the job and full-graph tests: an in-process mock stack, requests, gate decisions.

A plain module with a unique name (no tests/workflow package; see conftest).
The stack runs the real mocks on free ports. Mocks read tokens from the
environment at request time, so one set of servers can serve many tests, each
with its own random tokens (the tokens fixture).
"""

from __future__ import annotations

import copy
import json
import os
import sys
import urllib.error
import urllib.request

from jsonschema import Draft202012Validator

import yaml

from wf_support import (
    ANSIBLE_DIR,
    CLOSED_LOOP_ROOT,
    GATE_SCHEMA,
    LABEL_TO_LETTER,
    POLICY_FILE,
    STAGE_REGISTER_FILE,
    TAPE_SET_VERSION,
)

COLLECTIONS = ANSIBLE_DIR / "collections"
if str(COLLECTIONS) not in sys.path:
    sys.path.insert(0, str(COLLECTIONS))

FIXED_TIME = "2026-11-09T10:00:00Z"
AUDIT_SCHEMA = json.loads((CLOSED_LOOP_ROOT / "schemas" / "audit-record.schema.json").read_text(encoding="utf-8"))
GATE_SCHEMA_DOC = json.loads(GATE_SCHEMA.read_text(encoding="utf-8"))
# Mock name -> the workflow extra var that carries its URL.
URL_KEYS = {
    "tmf642": "tmf642_url",
    "tmf621": "tmf621_url",
    "device": "device_url",
    "inbox": "inbox_url",
    "audit": "audit_url",
}
APPROVE = {"decided_by_role": "approver", "decision": "approve", "decided_at": "2026-11-09T10:20:00Z"}
REJECT = {"decided_by_role": "approver", "decision": "reject", "decided_at": "2026-11-09T10:20:00Z"}

# Fictitious device state: neighbor Idle, eth1 with rising CRC errors and BFD down.
DEVICES = {
    "pe7": {
        "local_as": 64500,
        "bgp": {"neighbors": {"192.0.2.2": {"state": "Idle", "remote_as": 64501, "prefixes_received": 120}}},
        "interfaces": {
            "eth1": {"oper_status": "up", "crc_errors": 1200, "crc_rising": True, "bfd": "down", "traffic_bps": 5000000},
            "eth2": {"oper_status": "up", "crc_errors": 0, "crc_rising": False, "bfd": "up", "traffic_bps": 3000000},
        },
        "cpu": {"history": [41, 97, 52]},
    },
    "pe8": {
        "local_as": 64500,
        "bgp": {"neighbors": {"192.0.2.6": {"state": "Established", "remote_as": 64502, "prefixes_received": 80}}},
        "interfaces": {"eth1": {"oper_status": "up", "crc_errors": 0, "crc_rising": False, "bfd": "up", "traffic_bps": 1000}},
        "cpu": {"history": [20, 22]},
    },
}
ALARMS = [
    {"id": "alm-3107", "perceivedSeverity": "major", "alarmedObject": {"id": "pe7"}, "specificProblem": "BGP session down",
     "alarmType": "communicationsAlarm", "probableCause": "communicationProtocolError",
     "specificProblemCode": "bgp-session-down", "counterDeltas": []},
    {"id": "alm-3108", "perceivedSeverity": "minor", "alarmedObject": {"id": "pe8"}, "specificProblem": "Fan speed low",
     "alarmType": "environmentalAlarm", "probableCause": "coolingSystemFailure",
     "specificProblemCode": "fan-speed-low", "counterDeltas": []},
]

PLAYBOOK_PARAMS = {
    "pb-bgp-soft-reset": ("router.bgp_soft_reset", "write_low", {"device": "pe7", "neighbor": "192.0.2.2", "direction": "inbound"}, "Soft reset BGP neighbor 192.0.2.2 on pe7"),
    "pb-interface-restart": ("router.restart_interface", "write_high", {"device": "pe7", "interface": "eth1"}, "Restart interface eth1 on pe7"),
    "pb-traffic-drain": ("router.traffic_drain", "write_high", {"device": "pe7"}, "Traffic drain on pe7 before maintenance"),
}


def stage_register_at(stage: str, **overrides) -> dict:
    """The committed stage register with every class at one stage, plus per-key overrides."""
    reg = yaml.safe_load(STAGE_REGISTER_FILE.read_text(encoding="utf-8"))
    for key, entry in reg.items():
        entry["stage"] = overrides.get(key, stage)
    return reg


def make_request(rid: str, playbook_id=None, *, risk_class=None, params=None, summary=None,
                 correlation_id="alm-3107", existing_ticket=None) -> dict:
    """A schema-valid action request (fictitious)."""
    if playbook_id:
        capability, default_class, default_params, default_summary = PLAYBOOK_PARAMS[playbook_id]
    else:
        capability, default_class, default_params, default_summary = (
            "ops.notify", "notify", {"device": "pe7"}, "Notify operations about the BGP session down on pe7")
    request = {
        "kind": "action_request",
        "schema_version": "1",
        "request_id": rid,
        "correlation_id": correlation_id,
        "submitted_at": "2026-11-09T10:02:00Z",
        "agent_identity": "noc-triage-agent",
        "capability": capability,
        "risk_class": risk_class or default_class,
        "proposed_step": {"summary": summary or default_summary,
                          "parameters": copy.deepcopy(default_params if params is None else params)},
        "evidence_bundle": {
            "observed": ["BGP neighbor 192.0.2.2 on pe7 went Idle after a CPU spike"],
            "conclusion_strength": "correlated",
            "existing_ticket": existing_ticket,
            "recent_change": None,
        },
        "state_changing": (risk_class or default_class) in ("write_low", "write_high"),
        "playbook_id": playbook_id,
        "advisory_label": "ACT",
    }
    return request


def gate_decision(request: dict, outcome: str) -> dict:
    """A gate decision for this request and outcome, checked against the vendored schema."""
    probs = {lab: 0.0 for lab in ("LOOK", "NOTIFY", "REVIEW", "ACT", "STOP")}
    probs[outcome] = 0.95
    probs["LOOK" if outcome == "STOP" else "STOP"] = 0.05
    decision = {
        "kind": "gate_decision",
        "schema_version": "1",
        "decision_id": "dec-" + request["request_id"],
        "request_id": request["request_id"],
        "correlation_id": request["correlation_id"],
        "decided_at": FIXED_TIME,
        "decision_call": "ran",
        "model_label": outcome,
        "label_probabilities": probs,
        "policy_ceiling": "ACT" if outcome in ("ACT", "STOP") else outcome,
        "outcome": outcome,
        "policy_version": "noc-gate-policy-1",
        "model_revision": f"recorded-labels@{TAPE_SET_VERSION}",
        "required_approver": "approver" if outcome == "REVIEW" else None,
        "reasons": ["test fixture"],
    }
    errors = list(Draft202012Validator(GATE_SCHEMA_DOC).iter_errors(decision))
    assert not errors, errors
    return decision


def gate_artifacts(request: dict, outcome: str, trigger="correlation") -> dict:
    """The gate job's published artifacts; gate_trigger_alarm is the recorded trigger it read.

    By default the trigger is the request's correlation_id (the gate stops a
    request whose correlation_id differs); pass another id or None to test a
    downstream job against a different or missing trigger.
    """
    decision = gate_decision(request, outcome)
    return {
        "gate_decision": decision,
        "gate_outcome": outcome,
        "gate_rejection": None,
        "gate_trigger_alarm": request["correlation_id"] if trigger == "correlation" else trigger,
        "label_mass": 1.0,
        "required_approver": decision["required_approver"],
    }


def audit_errors(record) -> list:
    return [e.message for e in Draft202012Validator(AUDIT_SCHEMA).iter_errors(record)]


class MockStack:
    """The real mocks on free ports, driven through their admin API."""

    def __init__(self, urls: dict):
        self.urls = dict(urls)

    def call(self, name: str, method: str, path: str, body=None, kind: str = "admin"):
        token = os.environ[{"admin": "CLOSED_LOOP_ADMIN_TOKEN", "read": "CLOSED_LOOP_READ_TOKEN", "write": "CLOSED_LOOP_WRITE_TOKEN"}[kind]]
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            self.urls[name] + path,
            data=data,
            method=method,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return json.loads(resp.read() or b"null")
        except urllib.error.HTTPError as exc:
            raise AssertionError(f"{name} {method} {path}: HTTP {exc.code} {exc.read()[:300]!r}") from None

    def reset(self, fixed_time: str = FIXED_TIME) -> None:
        for name in self.urls:
            self.call(name, "POST", "/admin/reset", {})
            self.call(name, "POST", "/admin/clock", {"fixed_time": fixed_time})

    def load(self, name: str, body: dict):
        return self.call(name, "POST", "/admin/load", body)

    def load_scenario(self, *, alarms=None, tickets=None, devices=None, faults=None, labels=None, approvals=None):
        faults = faults or {}
        self.load("tmf642", {"alarms": copy.deepcopy(ALARMS if alarms is None else alarms), "faults": faults})
        self.load("tmf621", {"tickets": copy.deepcopy(tickets or []), "faults": faults})
        self.load("device", {"devices": copy.deepcopy(DEVICES if devices is None else devices), "faults": faults,
                             "canary": "CLOSED-LOOP-CANARY-0123456789abcdef"})
        self.load("audit", {"faults": faults})
        self.load("inbox", {"labels": labels or {}, "approvals": approvals or {}, "confirmations": {}})

    def writes(self, name: str) -> list:
        return self.call(name, "GET", "/admin/writes")

    def state(self, name: str) -> dict:
        return self.call(name, "GET", "/admin/state")

    def ticket(self, ticket_id: str) -> dict:
        return next(t for t in self.state("tmf621")["tickets"] if t["id"] == ticket_id)

    def alarm(self, alarm_id: str) -> dict:
        return next(a for a in self.state("tmf642")["alarms"] if a["id"] == alarm_id)

    def device(self, name: str) -> dict:
        return self.state("device")["devices"][name]

    def audit_records(self) -> list:
        return self.call("audit", "GET", "/audit")

    def ops_messages(self) -> list:
        return self.call("audit", "GET", "/ops-message")

    def service_urls(self) -> dict:
        return {URL_KEYS[name]: url for name, url in self.urls.items()}


def job_vars(stack: MockStack, request, stage_register: dict, **artifacts) -> dict:
    """Extra vars one job receives: the runner's workflow extra vars plus ancestor artifacts."""
    ev = {
        "action_request": request,
        "use_case": "closed-loop",
        "policy_file": POLICY_FILE,
        "gate_schema_path": str(GATE_SCHEMA),
        "label_source": "recorded",
        "decision_endpoint": "",
        "decision_model": "",
        "decision_timeout_s": 5,
        "tape_set_version": TAPE_SET_VERSION,
        "stage_register": stage_register,
        "gate_fixed_time": FIXED_TIME,
    }
    ev.update(stack.service_urls())
    ev.update(artifacts)
    return ev


def note_first_line(ticket: dict) -> str:
    notes = ticket.get("note") or []
    return notes[-1]["text"].splitlines()[0] if notes else ""


__all__ = [
    "ALARMS", "APPROVE", "DEVICES", "FIXED_TIME", "LABEL_TO_LETTER", "MockStack", "REJECT", "audit_errors",
    "gate_artifacts", "gate_decision", "job_vars", "make_request", "note_first_line", "stage_register_at",
]

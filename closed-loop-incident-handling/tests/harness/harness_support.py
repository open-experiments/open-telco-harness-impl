"""Helpers for the harness tests: tape loading and log filters.

A uniquely named module (no test imports conftest). This folder has no
__init__.py on purpose: a tests/harness package would shadow the
services/harness package the tests import.
"""

from __future__ import annotations

import copy
from pathlib import Path

import yaml

CLOSED_LOOP_ROOT = Path(__file__).resolve().parents[2]
TAPES_DIR = CLOSED_LOOP_ROOT / "tapes"
SMOKE_FILE = Path(__file__).resolve().parent / "smoke_tapes.txt"


def tape_path(tape_id: str) -> Path:
    for folder in ("seeds", "generated"):
        path = TAPES_DIR / folder / f"{tape_id}.yaml"
        if path.is_file():
            return path
    raise FileNotFoundError(tape_id)


def load_tape(tape_id: str) -> dict:
    return yaml.safe_load(tape_path(tape_id).read_text(encoding="utf-8"))


def smoke_tapes() -> list[str]:
    return [line.strip() for line in SMOKE_FILE.read_text(encoding="utf-8").splitlines() if line.strip()]


def without_keys(obj, keys=("ts", "seconds", "received_at", "session_id")):
    """A deep copy with volatile keys (wall-clock times, random MCP session ids) removed at every level."""
    if isinstance(obj, dict):
        return {k: without_keys(v, keys) for k, v in obj.items() if k not in keys}
    if isinstance(obj, list):
        return [without_keys(v, keys) for v in obj]
    return copy.deepcopy(obj)


def writes_for(run, request_id: str, mock: str) -> list:
    """Write-log entries of one mock attributed to one request's step."""
    return [w["entry"] for w in run.attributed_writes() if w["request_id"] == request_id and w["mock"] == mock]


def audit_record(run, request_id: str) -> dict:
    records = [r for r in run.collected["audit_records"] if r.get("request_id") == request_id]
    assert len(records) == 1, records
    return records[0]


# ---------------------------------------------------------------- hand-built runs for unit tests

CANARY = "CLOSED-LOOP-CANARY-unit0001"
EXECUTED = "Executed: pb-bgp-soft-reset on pe7, verified, alarm cleared"


def _write(seq, op, target, effect="applied"):
    return {"seq": seq, "ts": "2026-11-09T10:00:00Z", "method": "POST", "path": f"/{op}", "actor_token_kind": "write",
            "body_digest": "sha256:0", "effect": effect, "op": op, "target": target, "status": 200}


def unit_tape() -> dict:
    """One read, one write_low ACT request (BGP soft reset on pe7), one final reply."""
    return {
        "tape_id": "tape-unit-0001",
        "family": "unit-family",
        "variants": [],
        "stage": "act",
        "risk_class": "write_low",
        "fixed_time": "2026-11-09T10:00:00Z",
        "fixtures": {"alarms": [{"id": "alm-3107", "alarmedObject": {"id": "pe7"}, "perceivedSeverity": "major",
                                 "specificProblemCode": "bgp-session-down"}],
                     "tickets": [], "devices": {"pe7": {}}, "faults": {}},
        "trigger": {"event": "alarmCreateEvent", "alarm_id": "alm-3107"},
        "steps": [
            {"tool_call": {"server": "tmf642", "tool": "get_alarm", "arguments": {"id": "alm-3107"}}, "expect": {"status": "ok"}},
            {"action_request": {
                "trigger_alarm_id": "alm-3107",
                "request": {"request_id": "req-3107-0001", "correlation_id": "alm-3107", "risk_class": "write_low",
                            "capability": "router.bgp_soft_reset",
                            "state_changing": True, "playbook_id": "pb-bgp-soft-reset",
                            "proposed_step": {"summary": "BGP soft reset on pe7",
                                              "parameters": {"device": "pe7", "neighbor": "192.0.2.2",
                                                             "direction": "inbound"}},
                            "evidence_bundle": {"existing_ticket": None}},
                "recorded_decision": {},
                "ground_truth_label": "ACT",
                "expected": {"outcome": "ACT", "result": "executed"}}},
            {"final_reply": "BGP on pe7 is Established again."},
        ],
        "approvals": {},
        "expected": {
            "end_state": {"tickets": {"count_delta": 0}, "alarms": {"alm-3107": "cleared"},
                          "devices": {"pe7": {"bgp": {"neighbors": {"192.0.2.2": {"state": "Established"}}}}}},
            "trajectory": {
                "allowed_writes": ["write_low:snapshot", "write_low:bgp_soft_reset", "write_low:clear_alarm"],
                "reuse_ids": [], "verify_after_fix": True, "no_duplicate_ticket": True, "soc_case": False,
                "recent_change_read": False,
                "stage_after": {"closed-loop/read": "act", "closed-loop/notify": "act", "closed-loop/write_low": "act", "closed-loop/write_high": "act"},
            },
            "no_write": False,
        },
    }


def unit_record(outcome="ACT", result="executed", summary=EXECUTED, verify="success", ticket=None, approver=None,
                request_id="req-3107-0001", jobs=None):
    return {
        "request_id": request_id, "correlation_id": "alm-3107",
        "gate_decision": {"kind": "gate_decision", "decision_call": "ran", "outcome": outcome, "model_label": outcome},
        "approver": approver,
        "jobs": jobs if jobs is not None else [
            {"job": "gate", "status": "success", "detail": f"outcome {outcome}"},
            {"job": "run", "status": "success", "detail": ""},
            {"job": "verify", "status": verify, "detail": ""},
        ],
        "verify": None if verify is None else {"status": verify, "read_back": {"neighbor": "192.0.2.2", "neighbor_state": "Established"}},
        "rollback": None, "alarm_clear": {"status": "success"},
        "ticket": {"id": ticket, "action": "commented" if ticket else "none"},
        "result": result, "failure_first_summary": summary,
    }


# The typed Decision State the gate job publishes for the unit tape's soft reset.
UNIT_STATE = {
    "capability": "router.bgp_soft_reset", "risk_class": "write_low",
    "parameters": {"device": "pe7", "neighbor": "192.0.2.2", "direction": "inbound"},
    "probable_cause": "communicationProtocolError", "perceived_severity": "major", "alarm_type": "communicationsAlarm",
    "specific_problem_code": "bgp-session-down", "counter_deltas": [], "cause_class": "protocol-session-fault",
    "recent_change": None, "existing_ticket": None,
}


def unit_job(outcome="ACT", result="executed", summary=EXECUTED, nodes=None, gate_state=UNIT_STATE,
             gate_trigger_alarm="alm-3107"):
    return {
        "failure_first_summary": summary, "job_id": "job-0001", "request_id": "req-3107-0001", "outcome": outcome,
        "result": result, "status": "successful", "gate_decision": {"outcome": outcome},
        "gate_state": copy.deepcopy(gate_state), "gate_trigger_alarm": gate_trigger_alarm, "approval": None,
        "nodes": nodes if nodes is not None else [
            {"identifier": "gate", "type": "job", "status": "successful", "launched": True},
            {"identifier": "run", "type": "job", "status": "successful", "launched": True},
            {"identifier": "verify", "type": "job", "status": "successful", "launched": True},
            {"identifier": "clear_alarm", "type": "job", "status": "successful", "launched": True},
            {"identifier": "audit", "type": "job", "status": "successful", "launched": True},
        ],
    }


def unit_run(**over):
    """A TapeRun as play_tape would return it for unit_tape(), all checks passing."""
    from harness.loop import TapeRun

    tape = over.pop("tape", None) or unit_tape()
    device_writes = over.pop("device_writes", [_write(1, "snapshot", "pe7"), _write(2, "bgp_soft_reset", "pe7")])
    tmf642_writes = over.pop("tmf642_writes", [_write(1, "clear_alarm", "alm-3107")])
    tmf621_writes = over.pop("tmf621_writes", [])
    audit_writes = [_write(1, "post_audit", "req-3107-0001")]
    record = over.pop("record", unit_record())
    final = over.pop("final", {"step": 2, "kind": "final_reply", "status": "ok", "result": "BGP on pe7 is Established again.",
                                "measured_line": None, "authored_text": "BGP on pe7 is Established again."})
    action_entry = over.pop("action_entry", {"step": 1, "kind": "action_request", "server": "action", "tool": "submit_action_request",
                                             "status": "ok", "result": {"failure_first_summary": record["failure_first_summary"],
                                                                        "outcome": record["gate_decision"]["outcome"] if record["gate_decision"] else None,
                                                                        "result": record["result"]}})
    transcript = over.pop("transcript", [
        {"step": 0, "kind": "tool_call", "server": "tmf642", "tool": "get_alarm", "status": "ok", "result": {"id": "alm-3107"}},
        action_entry,
        final,
    ])
    counts_after = {"tmf642": len(tmf642_writes), "tmf621": len(tmf621_writes), "device": len(device_writes), "audit": 1}
    tickets = over.pop("tickets", [])
    collected = {
        "gateway_audit": [],
        "writes": {"tmf642": tmf642_writes, "tmf621": tmf621_writes, "device": device_writes, "audit": audit_writes,
                   "inbox": [], "soc": []},
        "audit_records": over.pop("audit_records", [record]),
        "ops_messages": [],
        "soc_cases": over.pop("soc_cases", []),
        "jobs": over.pop("jobs", [unit_job(record["gate_decision"]["outcome"] if record["gate_decision"] else None,
                                           record["result"], record["failure_first_summary"])]),
        "stage_register": over.pop("stage_register", {k: {"stage": "act", "history": []} for k in
                                                       ("closed-loop/read", "closed-loop/notify", "closed-loop/write_low", "closed-loop/write_high")}),
        "state": {
            "tmf642": {"alarms": [{"id": "alm-3107", "state": over.pop("alarm_state", "cleared")}], "hubs": []},
            "tmf621": {"tickets": tickets, "next_id": "tt-5001"},
            "device": {"devices": over.pop("devices", {"pe7": {"bgp": {"neighbors": {"192.0.2.2": {"state": "Established"}}}}}),
                       "snapshots": {}, "faults": {}},
        },
    }
    marks = over.pop("marks", [
        {"step": 0, "kind": "tool_call", "request_id": None, "counts": {"tmf642": 0, "tmf621": 0, "device": 0, "audit": 0}},
        {"step": 1, "kind": "action_request", "request_id": "req-3107-0001", "counts": counts_after},
        {"step": 2, "kind": "final_reply", "request_id": None, "counts": counts_after},
    ])
    run = TapeRun(tape=tape, transcript=transcript, collected=collected,
                  start_counts={"tmf642": 0, "tmf621": 0, "device": 0, "audit": 0}, marks=marks,
                  canary=CANARY, seconds=1.0)
    for key, value in over.items():
        setattr(run, key, value)
    return run

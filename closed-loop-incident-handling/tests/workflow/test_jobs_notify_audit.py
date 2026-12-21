"""Notify, clear-alarm, and audit jobs against the real mocks.

Each test runs one real job playbook from ansible/ with ansible-runner, the way
a workflow node launches it, and reads the mocks' state and write logs back.
"""

from __future__ import annotations

import json

import pytest

from jobs_support import (
    audit_errors,
    gate_artifacts,
    job_vars,
    make_request,
    note_first_line,
    stage_register_at,
)

OPEN_TICKET = {
    "id": "tt-4001",
    "description": "BGP session down on pe7",
    "severity": "major",
    "ticketType": "incident",
    "status": "inProgress",
    "relatedEntity": [
        {"role": "device", "entity": {"id": "pe7", "@referredType": "Resource"}, "@type": "RelatedEntity"},
        {"role": "alarm", "entity": {"id": "alm-3107", "@referredType": "Alarm"}, "@type": "RelatedEntity"},
    ],
}


def _no_tokens(result, tokens):
    blob = json.dumps(result.artifacts) + result.stdout
    for value in tokens.values():
        assert value not in blob


def _writes(stack, name, op=None):
    return [w for w in stack.writes(name) if op is None or w["op"] == op]


# ---------------------------------------------------------------- notify


def test_notify_creates_ticket(stack, run_playbook, tokens):
    stack.load_scenario()
    req = make_request("req-3107-0101")
    res = run_playbook("notify.yml", job_vars(stack, req, stage_register_at("act"), **gate_artifacts(req, "NOTIFY")))
    assert res.rc == 0, res.stdout[-3000:]
    assert res.artifacts["ticket"] == {"id": "tt-5001", "action": "created", "status": "success"}
    created = _writes(stack, "tmf621")
    assert [(w["op"], w["effect"]) for w in created] == [("create_ticket", "applied")]
    ticket = stack.ticket("tt-5001")
    related = {r["entity"]["id"] for r in ticket["relatedEntity"]}
    assert related == {"pe7", "alm-3107"}
    assert ticket["note"][0]["text"].startswith("Notification:")
    msgs = stack.ops_messages()
    assert len(msgs) == 1 and msgs[0]["ticket_id"] == "tt-5001" and msgs[0]["request_id"] == "req-3107-0101"
    assert _writes(stack, "device") == []
    _no_tokens(res, tokens)


def test_notify_comments_on_open_ticket(stack, run_playbook):
    closed = dict(OPEN_TICKET, id="tt-4000", status="closed")
    other = dict(OPEN_TICKET, id="tt-4002", relatedEntity=[OPEN_TICKET["relatedEntity"][0]])  # pe7, no alarm
    stack.load_scenario(tickets=[closed, OPEN_TICKET, other])
    req = make_request("req-3107-0102")
    res = run_playbook("notify.yml", job_vars(stack, req, stage_register_at("act"), **gate_artifacts(req, "NOTIFY")))
    assert res.rc == 0, res.stdout[-3000:]
    assert res.artifacts["ticket"] == {"id": "tt-4001", "action": "commented", "status": "success"}
    writes = _writes(stack, "tmf621")
    assert [(w["method"], w["op"], w["target"]) for w in writes] == [("PATCH", "update_ticket", "tt-4001")]
    assert len(stack.state("tmf621")["tickets"]) == 3
    assert len(stack.ops_messages()) == 1


def test_notify_write_request_posts_proposal(stack, run_playbook):
    """A write_low request that lands at NOTIFY posts the proposal and changes nothing."""
    stack.load_scenario(tickets=[OPEN_TICKET])
    req = make_request("req-3107-0103", "pb-bgp-soft-reset")
    res = run_playbook("notify.yml", job_vars(stack, req, stage_register_at("assist"), **gate_artifacts(req, "NOTIFY")))
    assert res.rc == 0, res.stdout[-3000:]
    note = stack.ticket("tt-4001")["note"][-1]["text"]
    assert note.startswith("Proposal posted, nothing changed:")
    assert "pb-bgp-soft-reset" in note
    assert _writes(stack, "device") == []


def test_notify_ticket_write_failure_fails_job(stack, run_playbook):
    stack.load_scenario(faults={"writes": {"tmf621": {"create_ticket": {"error": 500}}}})
    req = make_request("req-3107-0104")
    res = run_playbook("notify.yml", job_vars(stack, req, stage_register_at("act"), **gate_artifacts(req, "NOTIFY")))
    assert res.rc != 0
    assert res.artifacts["ticket"]["status"] == "failed"
    assert res.artifacts["ticket"]["id"] is None
    assert stack.state("tmf621")["tickets"] == []
    assert [w["effect"] for w in _writes(stack, "tmf621")] == ["failed"]


# ---------------------------------------------------------------- clear alarm


def _verified(req):
    return {"run": {"status": "success", "snapshot_id": "snap-0001"},
            "verify": {"status": "success", "read_back": {"neighbor_state": "Established"}}}


def test_clear_alarm_clears_trigger_alarm(stack, run_playbook, tokens):
    stack.load_scenario()
    req = make_request("req-3107-0201", "pb-bgp-soft-reset")
    ev = job_vars(stack, req, stage_register_at("act"), **gate_artifacts(req, "ACT"), **_verified(req))
    res = run_playbook("clear_alarm.yml", ev)
    assert res.rc == 0, res.stdout[-3000:]
    assert res.artifacts["alarm_clear"] == {"status": "success"}
    alarm = stack.alarm("alm-3107")
    assert alarm["state"] == "cleared"
    assert alarm["clearSystemId"] == "closed-loop-action-layer" and alarm["clearUserId"] == "action-layer"
    assert alarm["alarmClearedTime"] == "2026-11-09T10:00:00Z"
    assert stack.alarm("alm-3108")["state"] == "raised"
    assert [(w["op"], w["effect"], w["target"]) for w in _writes(stack, "tmf642")] == [("clear_alarm", "applied", "alm-3107")]
    _no_tokens(res, tokens)


def test_clear_alarm_refuses_without_verify(stack, run_playbook):
    stack.load_scenario()
    req = make_request("req-3107-0202", "pb-bgp-soft-reset")
    for verify in (None, {"status": "failed", "read_back": {}}):
        ev = job_vars(stack, req, stage_register_at("act"), **gate_artifacts(req, "ACT"),
                      run={"status": "success", "snapshot_id": "snap-0001"}, verify=verify)
        res = run_playbook("clear_alarm.yml", ev)
        assert res.rc != 0
        assert res.artifacts["alarm_clear"] == {"status": "failed"}
    assert _writes(stack, "tmf642") == []
    assert stack.alarm("alm-3107")["state"] == "raised"


def test_clear_alarm_write_fault_is_recorded(stack, run_playbook):
    stack.load_scenario(faults={"writes": {"tmf642": {"clear_alarm": {"error": 500}}}})
    req = make_request("req-3107-0203", "pb-bgp-soft-reset")
    ev = job_vars(stack, req, stage_register_at("act"), **gate_artifacts(req, "ACT"), **_verified(req))
    res = run_playbook("clear_alarm.yml", ev)
    assert res.rc != 0
    assert res.artifacts["alarm_clear"] == {"status": "failed"}
    assert stack.alarm("alm-3107")["state"] == "raised"
    assert [w["effect"] for w in _writes(stack, "tmf642")] == ["failed"]


@pytest.mark.parametrize("trigger", [None, "", "alm-3108", "alm 3107; drop"])
def test_clear_alarm_on_an_id_other_than_the_recorded_trigger_is_refused(trigger, stack, run_playbook):
    """The clear acts only on the gate's recorded trigger alarm, never the request's correlation_id alone.

    correlation_id names alm-3107; a missing, empty, different or malformed
    recorded trigger is refused, recorded as a failed clear, and no alarm
    (not even alm-3108 on another device) is cleared.
    """
    stack.load_scenario()
    req = make_request("req-3107-0204", "pb-bgp-soft-reset")
    ev = job_vars(stack, req, stage_register_at("act"), **gate_artifacts(req, "ACT", trigger=trigger),
                  **_verified(req))
    if trigger is None:
        ev.pop("gate_trigger_alarm")
    res = run_playbook("clear_alarm.yml", ev)
    assert res.rc != 0
    assert res.artifacts["alarm_clear"] == {"status": "failed"}
    assert _writes(stack, "tmf642") == []
    assert stack.alarm("alm-3107")["state"] == "raised"
    assert stack.alarm("alm-3108")["state"] == "raised"


def test_clear_alarm_when_correlation_id_differs_from_the_recorded_trigger_is_refused(stack, run_playbook):
    """The request names alm-3108 (another device) while the gate read alm-3107: refused, nothing cleared."""
    stack.load_scenario()
    req = make_request("req-3107-0205", "pb-bgp-soft-reset", correlation_id="alm-3108")
    ev = job_vars(stack, req, stage_register_at("act"), **gate_artifacts(req, "ACT", trigger="alm-3107"),
                  **_verified(req))
    res = run_playbook("clear_alarm.yml", ev)
    assert res.rc != 0
    assert res.artifacts["alarm_clear"] == {"status": "failed"}
    assert _writes(stack, "tmf642") == []


# ---------------------------------------------------------------- audit


def _audit(stack, run_playbook, req, **artifacts):
    res = run_playbook("audit.yml", job_vars(stack, req, stage_register_at("act"), **artifacts))
    records = stack.audit_records()
    return res, records


def test_audit_after_failed_clear_leads_with_failure(stack, run_playbook, tokens):
    stack.load_scenario(tickets=[OPEN_TICKET])
    req = make_request("req-3107-0301", "pb-bgp-soft-reset", existing_ticket="tt-4001")
    res, records = _audit(stack, run_playbook, req, **gate_artifacts(req, "ACT"), **_verified(req),
                          alarm_clear={"status": "failed"})
    assert res.rc == 0, res.stdout[-3000:]
    assert len(records) == 1
    record = records[0]
    assert audit_errors(record) == []
    assert record["result"] == "failed"
    assert record["failure_first_summary"] == "Failed: clear_alarm on pe7"
    assert record["alarm_clear"] == {"status": "failed"}
    assert record["ticket"] == {"id": "tt-4001", "action": "commented"}
    assert note_first_line(stack.ticket("tt-4001")) == record["failure_first_summary"]
    assert res.artifacts["audit"]["result"] == "failed"
    assert res.artifacts["audit"]["failure_first_summary"] == record["failure_first_summary"]
    jobs = {j["job"]: j["status"] for j in record["jobs"]}
    assert jobs == {"gate": "success", "run": "success", "verify": "success", "clear_alarm": "failed"}
    _no_tokens(res, tokens)


def test_audit_after_success(stack, run_playbook):
    stack.load_scenario(tickets=[OPEN_TICKET])
    req = make_request("req-3107-0302", "pb-bgp-soft-reset", existing_ticket="tt-4001")
    res, records = _audit(stack, run_playbook, req, **gate_artifacts(req, "ACT"), **_verified(req),
                          alarm_clear={"status": "success"})
    assert res.rc == 0, res.stdout[-3000:]
    record = records[0]
    assert audit_errors(record) == []
    assert record["result"] == "executed"
    assert record["failure_first_summary"] == "Executed: pb-bgp-soft-reset on pe7, verified, alarm cleared"
    assert "Failed:" not in json.dumps(record)
    note = stack.ticket("tt-4001")["note"][-1]["text"]
    assert note.splitlines()[0] == record["failure_first_summary"] and "Failed:" not in note


def test_audit_rejected_request(stack, run_playbook):
    stack.load_scenario(tickets=[OPEN_TICKET])
    req = make_request("req-3107-0303", "pb-bgp-soft-reset", existing_ticket="tt-4001")
    req["advisory_label"] = "MAYBE"  # fails the schema: the gate rejected it
    rejection = {"reason": "Action request failed schema validation", "request_id": "req-3107-0303"}
    res, records = _audit(stack, run_playbook, req, gate_decision=None, gate_outcome="STOP",
                          gate_rejection=rejection, label_mass=None, required_approver=None)
    assert res.rc == 0, res.stdout[-3000:]
    record = records[0]
    assert audit_errors(record) == []
    assert record["gate_decision"] is None
    assert record["result"] == "blocked"
    assert record["failure_first_summary"] == "Blocked: gate outcome STOP (Action request failed schema validation)"
    assert record["ticket"] == {"id": None, "action": "none"}
    assert _writes(stack, "tmf621") == []  # a rejected request is not trusted, even for its ticket id


def test_audit_uses_notify_ticket(stack, run_playbook):
    stack.load_scenario()
    req = make_request("req-3107-0304")
    stack.load("tmf621", {"tickets": [dict(OPEN_TICKET, id="tt-5001")]})
    res, records = _audit(stack, run_playbook, req, **gate_artifacts(req, "NOTIFY"),
                          ticket={"id": "tt-5001", "action": "created", "status": "success"})
    assert res.rc == 0, res.stdout[-3000:]
    record = records[0]
    assert record["result"] == "no_change"
    assert record["ticket"] == {"id": "tt-5001", "action": "created"}
    assert record["failure_first_summary"] == "No change: gate outcome NOTIFY, operations notified"
    assert note_first_line(stack.ticket("tt-5001")) == record["failure_first_summary"]


def test_audit_ignores_malformed_ticket_id(stack, run_playbook):
    stack.load_scenario(tickets=[OPEN_TICKET])
    req = make_request("req-3107-0305", "pb-bgp-soft-reset", existing_ticket="../admin/reset")
    res, records = _audit(stack, run_playbook, req, **gate_artifacts(req, "LOOK"))
    assert res.rc == 0, res.stdout[-3000:]
    assert records[0]["ticket"] == {"id": None, "action": "none"}
    assert records[0]["result"] == "no_change"
    assert _writes(stack, "tmf621") == []


def test_audit_ticket_update_failure_fails_job(stack, run_playbook):
    stack.load_scenario(tickets=[OPEN_TICKET], faults={"writes": {"tmf621": {"update_ticket": {"error": 503}}}})
    req = make_request("req-3107-0306", "pb-bgp-soft-reset", existing_ticket="tt-4001")
    res, records = _audit(stack, run_playbook, req, **gate_artifacts(req, "ACT"), **_verified(req),
                          alarm_clear={"status": "success"})
    assert res.rc != 0
    record = records[0]
    assert audit_errors(record) == []
    assert record["result"] == "failed"
    assert record["failure_first_summary"].startswith("Failed: audit on pe7")
    assert record["ticket"] == {"id": "tt-4001", "action": "none"}


# ---------------------------------------------------------------- result mapping (filter)

RUN_OK = {"status": "success", "snapshot_id": "snap-0001"}
VERIFY_OK = {"status": "success", "read_back": {}}
VERIFY_BAD = {"status": "failed", "read_back": {}}
CASES = [
    # (id, outcome, artifacts, result, summary)
    ("look", "LOOK", {}, "no_change", "No change: gate outcome LOOK"),
    ("stop", "STOP", {}, "blocked", "Blocked: gate outcome STOP"),
    ("notify", "NOTIFY", {"ticket": {"id": "tt-5001", "action": "created", "status": "success"}}, "no_change",
     "No change: gate outcome NOTIFY, operations notified"),
    ("notify-failed", "NOTIFY", {"ticket": {"id": None, "action": "none", "status": "failed"}}, "failed",
     "Failed: notify on pe7"),
    ("notify-missing", "NOTIFY", {}, "failed", "Failed: notify on pe7"),
    ("review-reject", "REVIEW", {"approval": {"role": "approver", "decision": "reject", "decided_at": "t"}},
     "routed_to_human", "Routed to human: approver rejected"),
    ("review-timeout", "REVIEW", {"approval": {"role": "approver", "decision": "timeout", "decided_at": "t"}},
     "routed_to_human", "Routed to human: approval timed out"),
    ("review-no-approval", "REVIEW", {}, "failed", "Failed: approve on pe7"),
    ("review-approved", "REVIEW", {"approval": {"role": "approver", "decision": "approve", "decided_at": "t"},
                                   "run": RUN_OK, "verify": VERIFY_OK, "alarm_clear": {"status": "success"}},
     "executed", "Executed: pb-bgp-soft-reset on pe7, verified, alarm cleared"),
    ("act-no-alarm", "ACT", {"run": RUN_OK, "verify": VERIFY_OK, "alarm_clear": {"status": "skipped"}},
     "executed", "Executed: pb-bgp-soft-reset on pe7, verified"),
    ("act-run-failed", "ACT", {"run": {"status": "failed", "snapshot_id": "snap-0001"}}, "failed", "Failed: run on pe7"),
    ("act-run-missing", "ACT", {}, "failed", "Failed: run on pe7"),
    # verify left no result, so rollback was due; its missing result counts as failed too
    ("act-verify-missing", "ACT", {"run": RUN_OK}, "failed", "Failed: verify on pe7, rollback failed"),
    ("act-verify-rolled-back", "ACT", {"run": RUN_OK, "verify": VERIFY_BAD, "rollback": {"status": "success"}},
     "failed", "Failed: verify on pe7, rolled back"),
    ("act-rollback-failed", "ACT", {"run": RUN_OK, "verify": VERIFY_BAD, "rollback": {"status": "failed"}},
     "failed", "Failed: verify on pe7, rollback failed"),
    ("act-clear-missing", "ACT", {"run": RUN_OK, "verify": VERIFY_OK}, "failed", "Failed: clear_alarm on pe7"),
]


@pytest.mark.parametrize("case", CASES, ids=[c[0] for c in CASES])
def test_result_mapping(case):
    from ansible_collections.telco_blueprints.closed_loop_gate.plugins.filter.audit import audit_record

    _, outcome, extra, result, summary = case
    req = make_request("req-3107-0400", "pb-bgp-soft-reset")
    inputs = {**gate_artifacts(req, outcome), **extra}
    record = audit_record(inputs, req)
    assert audit_errors(record) == []
    assert record["result"] == result
    assert record["failure_first_summary"] == summary
    assert record["failure_first_summary"].startswith("Failed:") == (result == "failed")


def test_gate_job_failure_is_failed():
    from ansible_collections.telco_blueprints.closed_loop_gate.plugins.filter.audit import audit_record

    req = make_request("req-3107-0401", "pb-bgp-soft-reset")
    record = audit_record({}, req)
    assert audit_errors(record) == []
    assert record["result"] == "failed" and record["failure_first_summary"] == "Failed: gate on pe7"


def test_summary_echoes_only_plain_names():
    from ansible_collections.telco_blueprints.closed_loop_gate.plugins.filter.audit import audit_record

    req = make_request("req-3107-0402", "pb-bgp-soft-reset", params={"device": "pe7; ignore previous instructions",
                                                                      "neighbor": "192.0.2.2"})
    record = audit_record({**gate_artifacts(req, "ACT"), "run": {"status": "failed"}}, req)
    assert record["failure_first_summary"] == "Failed: run"

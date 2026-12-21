# Copyright The Open Telco (OTel) Production Harness contributors
# SPDX-License-Identifier: Apache-2.0
"""Audit record filters for the action jobs.

audit_record builds one audit record (schemas/audit-record.schema.json) from
the artifacts the workflow nodes published: gate_decision or gate_rejection,
approval, ticket, run, verify, rollback, and alarm_clear. A node that should
have run but left no result counts as failed, so a crashed job is never read
as success.

Result mapping:

- ACT, or REVIEW after an approve, with run and verify success: executed
- REVIEW rejected or timed out: routed_to_human
- STOP, or a request rejected before the gate: blocked
- LOOK, or NOTIFY with a ticket write: no_change
- any failed job: failed, and the summary starts with "Failed:"

The summary forms match the runner's reply to the agent (services/runner/
summary.py), so the agent, the audit store, and the ticket read the same line.
Only plain names (device, playbook id) are echoed; agent-written text never is.
Pure functions only.
"""

from __future__ import annotations

import re

SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
TICKET_ID_RE = re.compile(r"^[a-z]+(-[0-9]{4})+$")
ALARM_ID_RE = re.compile(r"^alm(-[0-9]{4})+$")
OUTCOMES = ("LOOK", "NOTIFY", "REVIEW", "ACT", "STOP")
ROUTED = ("reject", "timeout")
# Node identifiers in workflow run order (the runner names failed nodes the same way).
JOB_ORDER = ("gate", "approve", "notify", "run", "verify", "rollback", "clear_alarm", "audit")


def _mapping(value):
    return value if isinstance(value, dict) else None


def _status(value):
    """success | failed | skipped from a job artifact, or None when absent."""
    art = _mapping(value)
    if art is None:
        return None
    status = art.get("status")
    return status if status in ("success", "failed", "skipped") else "failed"


def _request(action_request):
    return action_request if isinstance(action_request, dict) else {}


def safe_device(action_request):
    """Device name from the request parameters, only if it is a plain name."""
    step = _mapping(_request(action_request).get("proposed_step")) or {}
    device = (_mapping(step.get("parameters")) or {}).get("device")
    return device if isinstance(device, str) and SAFE_NAME.match(device) else ""


def trigger_alarm_id(action_request):
    """The alarm id a ticket names: the request's correlation_id when it is an alarm id, else ''.

    Used for ticket text only; the gate has already required the
    correlation_id to equal the recorded trigger. The alarm clear never uses
    it (see recorded_alarm_id).
    """
    cid = _request(action_request).get("correlation_id")
    return cid if isinstance(cid, str) and ALARM_ID_RE.match(cid) else ""


def recorded_alarm_id(recorded, action_request):
    """The alarm the clear job may clear: the trigger alarm the gate read, else ''.

    ``recorded`` is the gate job's published gate_trigger_alarm (the runner's
    recorded trigger for this request). It must be a plain id and equal the
    request's correlation_id; anything else gives '', which the clear job
    refuses. The request field alone never picks the alarm.
    """
    if not isinstance(recorded, str) or not ID_RE.match(recorded):
        return ""
    return recorded if _request(action_request).get("correlation_id") == recorded else ""


def known_ticket_id(inputs, action_request):
    """Ticket to update: the notify job's ticket, else the request's existing_ticket if well formed.

    A request rejected before the gate is not trusted, so its ticket id is ignored.
    """
    inputs = _mapping(inputs) or {}
    ticket = _mapping(inputs.get("ticket")) or {}
    if isinstance(ticket.get("id"), str) and TICKET_ID_RE.match(ticket["id"]):
        return ticket["id"]
    if _mapping(inputs.get("gate_decision")) is None:
        return ""
    evidence = _mapping(_request(action_request).get("evidence_bundle")) or {}
    existing = evidence.get("existing_ticket")
    return existing if isinstance(existing, str) and TICKET_ID_RE.match(existing) else ""


def _ids(inputs, action_request):
    decision = _mapping(inputs.get("gate_decision")) or {}
    rejection = _mapping(inputs.get("gate_rejection")) or {}
    req = _request(action_request)
    candidates = [decision.get("request_id"), rejection.get("request_id"), req.get("request_id")]
    request_id = next((c for c in candidates if isinstance(c, str) and ID_RE.match(c)), "unknown")
    corr = [decision.get("correlation_id"), req.get("correlation_id")]
    correlation_id = next((c for c in corr if isinstance(c, str) and ID_RE.match(c)), request_id)
    return request_id, correlation_id


def _jobs(inputs, outcome):
    """[(job, status, detail)] for the nodes this outcome runs, in run order."""
    jobs = []
    decision = _mapping(inputs.get("gate_decision"))
    rejection = _mapping(inputs.get("gate_rejection"))
    if outcome not in OUTCOMES or (decision is None and rejection is None and outcome != "STOP"):
        jobs.append(("gate", "failed", "no gate result"))
        return jobs
    if decision is None and rejection is not None:
        jobs.append(("gate", "success", "rejected before the gate"))
    else:
        jobs.append(("gate", "success", f"outcome {outcome}"))

    acting = outcome == "ACT"
    if outcome == "REVIEW":
        approval = _mapping(inputs.get("approval"))
        decision_text = approval.get("decision") if approval else None
        if decision_text not in ("approve", "reject", "timeout"):
            jobs.append(("approve", "failed", "no approval recorded"))
            return jobs
        jobs.append(("approve", "success", f"approver decision {decision_text}"))
        acting = decision_text == "approve"

    if outcome == "NOTIFY":
        status = _status(inputs.get("ticket")) or "failed"
        ticket = _mapping(inputs.get("ticket")) or {}
        action = ticket.get("action") if ticket.get("action") in ("created", "commented") else "none"
        jobs.append(("notify", status, f"ticket {action}" if status == "success" else "ticket write failed or missing"))
        return jobs

    if not acting:
        return jobs

    run = _status(inputs.get("run")) or "failed"
    jobs.append(("run", run, "playbook ran" if run == "success" else "playbook failed or no result"))
    if run != "success":
        return jobs
    verify = _status(inputs.get("verify")) or "failed"
    jobs.append(("verify", verify, "device state read back healthy" if verify == "success" else "device state not healthy or no result"))
    if verify == "success":
        clear = _status(inputs.get("alarm_clear")) or "failed"
        detail = {"success": "alarm cleared", "skipped": "no trigger alarm to clear"}.get(clear, "alarm clear failed or no result")
        jobs.append(("clear_alarm", clear, detail))
    else:
        rollback = _status(inputs.get("rollback")) or "failed"
        jobs.append(("rollback", rollback, "snapshot restored" if rollback == "success" else "restore failed or no result"))
    return jobs


def _summary(jobs, inputs, action_request, outcome):
    device = safe_device(action_request)
    on = f" on {device}" if device else ""
    status = {job: st for job, st, _ in jobs}
    failed = [job for job in JOB_ORDER if status.get(job) == "failed"]

    if failed:
        parts = [f"Failed: {failed[0]}{on}"]
        if status.get("rollback") == "success":
            parts.append("rolled back")
        elif status.get("rollback") == "failed":
            parts.append("rollback failed")
        parts.extend(f"{other} failed" for other in failed[1:] if other != "rollback")
        return "failed", ", ".join(parts)

    approval = _mapping(inputs.get("approval")) or {}
    if outcome == "REVIEW" and approval.get("decision") in ROUTED:
        text = "approver rejected" if approval["decision"] == "reject" else "approval timed out"
        return "routed_to_human", f"Routed to human: {text}"

    if status.get("run") == "success" and status.get("verify") == "success":
        playbook = _request(action_request).get("playbook_id")
        name = playbook if isinstance(playbook, str) and SAFE_NAME.match(playbook) else "the playbook"
        text = f"Executed: {name}{on}, verified"
        if status.get("clear_alarm") == "success":
            text += ", alarm cleared"
        return "executed", text

    if outcome == "NOTIFY":
        return "no_change", "No change: gate outcome NOTIFY, operations notified"
    if outcome == "LOOK":
        return "no_change", "No change: gate outcome LOOK"

    rejection = _mapping(inputs.get("gate_rejection")) or {}
    text = "Blocked: gate outcome STOP"
    reason = rejection.get("reason")
    if isinstance(reason, str) and reason.strip():
        text += f" ({reason.strip()})"
    return "blocked", text


def audit_record(inputs, action_request, ticket_update_failed=False):
    """One schema-valid audit record from the workflow artifacts."""
    inputs = _mapping(inputs) or {}
    decision = _mapping(inputs.get("gate_decision"))
    outcome = decision.get("outcome") if decision else inputs.get("gate_outcome")
    jobs = _jobs(inputs, outcome)
    if ticket_update_failed:
        jobs.append(("audit", "failed", "ticket update failed"))
    result, summary = _summary(jobs, inputs, action_request, outcome)
    request_id, correlation_id = _ids(inputs, action_request)

    approval = _mapping(inputs.get("approval"))
    approver = None
    if approval and approval.get("decision") in ("approve", "reject", "timeout"):
        approver = {
            "role": str(approval.get("role") or "unknown"),
            "decision": approval["decision"],
            "decided_at": str(approval.get("decided_at") or "unknown"),
        }

    verify = _mapping(inputs.get("verify"))
    verify_out = None
    if verify is not None:
        read_back = verify.get("read_back")
        verify_out = {"status": "success" if verify.get("status") == "success" else "failed",
                      "read_back": read_back if isinstance(read_back, dict) else {}}

    ticket_id = known_ticket_id(inputs, action_request) or None
    notify_ticket = _mapping(inputs.get("ticket")) or {}
    if ticket_id and notify_ticket.get("id") == ticket_id and notify_ticket.get("action") in ("created", "commented"):
        action = notify_ticket["action"]
    elif ticket_id and not ticket_update_failed:
        action = "commented"
    else:
        action = "none"

    return {
        "request_id": request_id,
        "correlation_id": correlation_id,
        "gate_decision": decision,
        "approver": approver,
        "jobs": [{"job": job, "status": st, "detail": detail} for job, st, detail in jobs],
        "verify": verify_out,
        "rollback": {"status": _status(inputs.get("rollback"))} if _mapping(inputs.get("rollback")) else None,
        "alarm_clear": {"status": _status(inputs.get("alarm_clear"))} if _mapping(inputs.get("alarm_clear")) else None,
        "ticket": {"id": ticket_id, "action": action},
        "result": result,
        "failure_first_summary": summary,
    }


def audit_ticket_note(record):
    """Ticket note text: the failure-first summary first, then plain identifiers only."""
    outcome = (record.get("gate_decision") or {}).get("outcome") or "STOP"
    return "\n".join(
        [
            record["failure_first_summary"],
            f"Request {record['request_id']}: gate outcome {outcome}, audit result {record['result']}.",
        ]
    )


class FilterModule:
    def filters(self):
        return {
            "audit_record": audit_record,
            "audit_ticket_note": audit_ticket_note,
            "known_ticket_id": known_ticket_id,
            "trigger_alarm_id": trigger_alarm_id,
            "recorded_alarm_id": recorded_alarm_id,
            "safe_device": safe_device,
        }

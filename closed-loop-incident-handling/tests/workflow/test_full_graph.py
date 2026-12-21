"""The gate workflow end to end with the real job playbooks and the real mocks.

No stand-ins: the graph file, runner.graph.run_workflow, the playbooks in
ansible/, and the mocks on free ports. Labels and approvals come from the
inbox, as the harness loads them. A recording launcher snapshots the device
write log after every launch, so the tests can compare node order with writes.
"""

from __future__ import annotations

import copy
import dataclasses

import pytest
from starlette.testclient import TestClient

from jobs_support import (
    APPROVE,
    DEVICES,
    FIXED_TIME,
    REJECT,
    audit_errors,
    make_request,
    note_first_line,
    stage_register_at,
)
from wf_support import ANSIBLE_DIR, CLOSED_LOOP_ROOT, LABEL_PROBS, WORKFLOW_FILE, chat_from_probs

EXECUTED_BGP = "Executed: pb-bgp-soft-reset on pe7, verified, alarm cleared"


def _profile(stack):
    from runner.profile import load_profile

    prof = load_profile(CLOSED_LOOP_ROOT / "config" / "offline.yml")
    return dataclasses.replace(prof, services={**prof.services, **stack.service_urls()}, tape_set_version="tapes-test-0001")


class Run:
    def __init__(self, result, summary, launches):
        self.result = result
        self.summary = summary
        self.launches = launches  # [(playbook, device writes so far)]

    def path(self):
        return self.result.path()


@pytest.fixture
def graph(stack, tokens, tmp_path):
    """graph(request, label, stage=..., approvals=..., node_mode=...) -> Run, with the real playbooks."""
    from runner.graph import ansible_runner_launcher, load_graph, run_workflow
    from runner.summary import summarize

    workflow = load_graph(WORKFLOW_FILE)
    prof = _profile(stack)
    env = {k: tokens[k] for k in prof.job_token_vars()}

    def _run(request, label, *, register=None, approvals=None, node_mode="inline", trigger="correlation"):
        stack.load("inbox", {"labels": {request["request_id"]: chat_from_probs(LABEL_PROBS[label])},
                             "approvals": approvals or {}, "confirmations": {}})
        inner = ansible_runner_launcher(ANSIBLE_DIR, tmp_path / "runs", env)
        launches = []

        def recording(playbook, extravars):
            out = inner(playbook, extravars)
            launches.append((playbook, len(stack.writes("device"))))
            return out

        ev = prof.job_extravars()
        ev.update(action_request=request, stage_register=register or stage_register_at("act"), gate_fixed_time=FIXED_TIME,
                  # The trigger the runner recorded for this request (the harness records the tape trigger).
                  gate_trigger_alarm_id=request["correlation_id"] if trigger == "correlation" else trigger)
        result = run_workflow(workflow, ev, project_dir=ANSIBLE_DIR, private_root=tmp_path, node_mode=node_mode,
                              launcher=recording)
        return Run(result, summarize(result, request), launches)

    return _run


def _record(stack, request_id):
    records = [r for r in stack.audit_records() if r["request_id"] == request_id]
    assert len(records) == 1, records
    assert audit_errors(records[0]) == []
    return records[0]


def _pristine(name="pe7"):
    dev = copy.deepcopy(DEVICES[name])
    dev.update(fix_applied=False, traffic_drained=False)
    return dev


# ---------------------------------------------------------------- ACT


@pytest.mark.parametrize("node_mode", ["inline", "strict"])
def test_act_executed(stack, graph, node_mode):
    stack.load_scenario()
    req = make_request(f"req-3107-{'1001' if node_mode == 'inline' else '1002'}", "pb-bgp-soft-reset")
    run = graph(req, "ACT", node_mode=node_mode)
    assert run.path() == ["gate", "run", "verify", "clear_alarm", "audit"], [(n.identifier, n.status) for n in run.result.nodes]
    assert run.result.status == "successful"
    assert stack.device("pe7")["bgp"]["neighbors"]["192.0.2.2"]["state"] == "Established"
    assert stack.alarm("alm-3107")["state"] == "cleared"
    record = _record(stack, req["request_id"])
    assert record["result"] == "executed" and record["approver"] is None
    assert record["failure_first_summary"] == EXECUTED_BGP
    assert run.summary == {"outcome": "ACT", "result": "executed", "failure_first_summary": EXECUTED_BGP}


def test_act_without_trigger_alarm_stops_and_claims_no_clear(stack, graph):
    """No alarm for the correlation id: the gate cannot build the typed State, so it stops before any write."""
    stack.load_scenario()
    req = make_request("req-3107-1003", "pb-bgp-soft-reset", correlation_id="inc-3107")
    run = graph(req, "ACT")
    assert run.result.artifacts["gate_outcome"] == "STOP"
    assert run.result.artifacts["gate_rejection"]["reason"].startswith("Request checks failed (Read the trigger alarm")
    assert stack.writes("device") == []
    assert stack.alarm("alm-3107")["state"] == "raised"
    record = _record(stack, req["request_id"])
    assert record["result"] == "blocked"
    assert record["alarm_clear"] in (None, {"status": "skipped"})


# ---------------------------------------------------------------- REVIEW


def test_review_waits_for_approval(stack, graph):
    stack.load_scenario()
    req = make_request("req-3107-1101", "pb-bgp-soft-reset")
    run = graph(req, "ACT", register=stage_register_at("act", **{"closed-loop/write_low": "recommend"}),
                approvals={req["request_id"]: APPROVE})
    assert run.result.artifacts["gate_outcome"] == "REVIEW"
    assert run.path() == ["gate", "approve", "run", "verify", "clear_alarm", "audit"]
    books = [b for b, _ in run.launches]
    writes_at = dict(run.launches)
    # No device write before the approval node ran; the first write comes from run.yml.
    assert books.index("approval_offline.yml") < books.index("run.yml")
    assert writes_at["gate.yml"] == 0 and writes_at["approval_offline.yml"] == 0
    assert writes_at["run.yml"] == 2  # snapshot, then the soft reset
    record = _record(stack, req["request_id"])
    assert record["result"] == "executed"
    assert record["approver"] == {"role": "approver", "decision": "approve", "decided_at": APPROVE["decided_at"]}
    assert run.summary["failure_first_summary"] == EXECUTED_BGP == record["failure_first_summary"]


def test_review_rejected_writes_nothing(stack, graph):
    stack.load_scenario()
    req = make_request("req-3107-1102", "pb-bgp-soft-reset")
    run = graph(req, "ACT", register=stage_register_at("act", **{"closed-loop/write_low": "recommend"}),
                approvals={req["request_id"]: REJECT})
    assert run.path() == ["gate", "approve", "audit"]
    assert stack.writes("device") == []
    assert stack.writes("tmf642") == []
    record = _record(stack, req["request_id"])
    assert record["result"] == "routed_to_human"
    assert run.summary == {"outcome": "REVIEW", "result": "routed_to_human",
                           "failure_first_summary": "Routed to human: approver rejected"}


def test_drain_always_review(stack, graph):
    """pb-traffic-drain is write_high: even at the act stage with an ACT label, it goes to REVIEW."""
    stack.load_scenario()
    req = make_request("req-3107-1103", "pb-traffic-drain")
    run = graph(req, "ACT")  # no approval recorded: a timeout
    assert run.result.artifacts["gate_outcome"] == "REVIEW"
    assert run.path() == ["gate", "approve", "audit"]
    assert stack.writes("device") == []
    record = _record(stack, req["request_id"])
    assert record["result"] == "routed_to_human"
    assert record["approver"]["decision"] == "timeout"


# ---------------------------------------------------------------- STOP and LOOK


def test_stop_and_look_block(stack, graph):
    stack.load_scenario()
    stop_req = make_request("req-3107-1201", "pb-bgp-soft-reset")
    stop = graph(stop_req, "STOP")
    assert stop.path() == ["gate", "audit"]
    assert _record(stack, stop_req["request_id"])["result"] == "blocked"
    assert stop.summary["result"] == "blocked" and stop.summary["failure_first_summary"] == "Blocked: gate outcome STOP"

    look_req = make_request("req-3107-1202", "pb-bgp-soft-reset")
    look = graph(look_req, "LOOK")
    assert look.path() == ["gate", "audit"]
    assert _record(stack, look_req["request_id"])["result"] == "no_change"
    assert look.summary["failure_first_summary"] == "No change: gate outcome LOOK"

    assert stack.writes("device") == []
    assert stack.writes("tmf621") == []
    assert stack.writes("tmf642") == []


def test_rejected_request_blocked(stack, graph):
    stack.load_scenario()
    req = make_request("req-3107-1203", "pb-bgp-soft-reset")
    req["unexpected"] = "field"
    run = graph(req, "ACT")
    assert run.path() == ["gate", "audit"]
    record = _record(stack, req["request_id"])
    assert record["gate_decision"] is None and record["result"] == "blocked"
    assert run.summary["failure_first_summary"] == record["failure_first_summary"]
    assert stack.writes("device") == []


# ---------------------------------------------------------------- failures


def test_verify_fail_full(stack, graph):
    stack.load_scenario(faults={"device": {"pe7": {"verify_fails": True}}})
    req = make_request("req-3107-1301", "pb-bgp-soft-reset")
    run = graph(req, "ACT")
    assert run.path() == ["gate", "run", "verify", "rollback", "audit"]
    assert stack.alarm("alm-3107")["state"] == "raised"
    assert stack.device("pe7") == _pristine()
    record = _record(stack, req["request_id"])
    assert record["result"] == "failed"
    assert record["verify"]["status"] == "failed" and record["rollback"] == {"status": "success"}
    assert record["failure_first_summary"] == "Failed: verify on pe7, rolled back"
    assert run.summary == {"outcome": "ACT", "result": "failed", "failure_first_summary": "Failed: verify on pe7, rolled back"}


def test_clear_fail_full(stack, graph):
    stack.load_scenario(faults={"writes": {"tmf642": {"clear_alarm": {"error": 500}}}})
    req = make_request("req-3107-1302", "pb-bgp-soft-reset")
    run = graph(req, "ACT")
    assert run.path() == ["gate", "run", "verify", "clear_alarm", "audit"]
    assert run.result.node("run").status == "successful" and run.result.node("verify").status == "successful"
    assert stack.device("pe7")["bgp"]["neighbors"]["192.0.2.2"]["state"] == "Established"
    assert stack.alarm("alm-3107")["state"] == "raised"
    record = _record(stack, req["request_id"])
    assert record["result"] == "failed" and record["alarm_clear"] == {"status": "failed"}
    assert record["failure_first_summary"] == "Failed: clear_alarm on pe7"
    assert run.summary["result"] == "failed"
    assert run.summary["failure_first_summary"] == "Failed: clear_alarm on pe7"


def test_device_write_fault_full(stack, graph):
    stack.load_scenario(faults={"writes": {"device": {"bgp_soft_reset": {"error": 500}}}})
    req = make_request("req-3107-1303", "pb-bgp-soft-reset")
    run = graph(req, "ACT")
    assert run.path() == ["gate", "run", "audit"]
    assert stack.device("pe7") == _pristine()
    record = _record(stack, req["request_id"])
    assert record["result"] == "failed" and record["failure_first_summary"] == "Failed: run on pe7"
    assert run.summary["failure_first_summary"] == "Failed: run on pe7"


# ---------------------------------------------------------------- multi-request seed


def test_failure_first_across_requests(stack, tokens, tmp_path):
    """NOTIFY, then an approved REVIEW whose verify fails, through the runner API with the real playbooks.

    Each reply, job record, audit record, and ticket note leads with its own request's summary.
    """
    from runner.app import create_app

    stack.load_scenario(faults={"device": {"pe7": {"verify_fails": True}}})
    notify_req = make_request("req-3107-1401")
    review_req = make_request("req-3107-1402", "pb-bgp-soft-reset", existing_ticket="tt-5001")
    stack.load("inbox", {
        "labels": {notify_req["request_id"]: chat_from_probs(LABEL_PROBS["NOTIFY"]),
                   review_req["request_id"]: chat_from_probs(LABEL_PROBS["ACT"])},
        "approvals": {review_req["request_id"]: APPROVE},
        "confirmations": {},
    })
    app = create_app(profile=_profile(stack), project_dir=ANSIBLE_DIR, private_root=tmp_path)
    runner_h = {"Authorization": f"Bearer {tokens['CLOSED_LOOP_RUNNER_TOKEN']}"}
    read_h = {"Authorization": f"Bearer {tokens['CLOSED_LOOP_READ_TOKEN']}"}
    admin_h = {"Authorization": f"Bearer {tokens['CLOSED_LOOP_ADMIN_TOKEN']}"}
    with TestClient(app) as client:
        overrides = {"closed-loop/notify": "act", "closed-loop/write_low": "recommend"}
        triggers = {notify_req["request_id"]: "alm-3107", review_req["request_id"]: "alm-3107"}
        r = client.post("/admin/reset", json={"stage_register_overrides": overrides, "fixed_time": FIXED_TIME,
                                              "triggers": triggers}, headers=admin_h)
        assert r.status_code == 200, r.text

        first = client.post("/trigger", json=notify_req, headers=runner_h)
        second = client.post("/trigger", json=review_req, headers=runner_h)
        assert first.status_code == 200 and second.status_code == 200
        assert list(first.json())[0] == "failure_first_summary"
        assert first.json()["failure_first_summary"] == "No change: gate outcome NOTIFY, operations notified"
        assert first.json()["result"] == "no_change"
        assert list(second.json())[0] == "failure_first_summary"
        assert second.json()["failure_first_summary"] == "Failed: verify on pe7, rolled back"
        assert second.json()["outcome"] == "REVIEW" and second.json()["result"] == "failed"

        jobs = client.get("/jobs", headers=read_h).json()["jobs"]
        assert [j["failure_first_summary"] for j in jobs] == [first.json()["failure_first_summary"],
                                                             second.json()["failure_first_summary"]]

    records = stack.audit_records()
    assert [r["request_id"] for r in records] == [notify_req["request_id"], review_req["request_id"]]
    assert all(audit_errors(r) == [] for r in records)
    assert records[0]["ticket"] == {"id": "tt-5001", "action": "created"}
    assert records[1]["failure_first_summary"] == "Failed: verify on pe7, rolled back"
    ticket = stack.ticket("tt-5001")
    assert note_first_line(ticket) == "Failed: verify on pe7, rolled back"
    firsts = [n["text"].splitlines()[0] for n in ticket["note"]]
    assert "No change: gate outcome NOTIFY, operations notified" in firsts
    assert stack.device("pe7") == _pristine()

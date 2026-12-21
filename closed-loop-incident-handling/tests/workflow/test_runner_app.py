"""Runner HTTP API: trigger, idempotency, jobs, false-ACT confirmation, admin reset."""

from __future__ import annotations

import copy
import dataclasses
import json
import urllib.request

import pytest
from starlette.testclient import TestClient

from wf_support import CLOSED_LOOP_ROOT, FIXTURE_PROJECT, SAMPLE_REQUEST, serve_app

APPROVE = {"decided_by_role": "approver", "decision": "approve", "decided_at": "2026-11-09T10:20:00Z"}
# The intake's record of each request's trigger alarm (the tape trigger in the replay).
TRIGGERS = {f"req-3107-{n}": SAMPLE_REQUEST["correlation_id"] for n in range(2001, 2012)}


def _req(rid: str, **changes) -> dict:
    req = copy.deepcopy(SAMPLE_REQUEST)
    req["request_id"] = rid
    req.update(changes)
    return req


@pytest.fixture
def audit_store(tokens):
    from mocks import audit as audit_mod

    with serve_app(audit_mod.create_app()) as url:
        yield url


def _audit_records(url: str, admin: str) -> list:
    req = urllib.request.Request(url + "/audit", headers={"Authorization": f"Bearer {admin}"})
    with urllib.request.urlopen(req, timeout=5) as resp:
        body = json.loads(resp.read())
    records = body.get("records", body) if isinstance(body, dict) else body
    return [json.loads(r) if isinstance(r, str) else r for r in records]


@pytest.fixture
def client(tokens, inbox, audit_store, records, tmp_path):
    from runner.app import create_app
    from runner.profile import load_profile

    from conftest import trigger_alarm

    # The gate reads the trigger alarm and the records on its alarmed resource for the typed State.
    records.load([trigger_alarm(SAMPLE_REQUEST)])
    prof = load_profile(CLOSED_LOOP_ROOT / "config" / "offline.yml")
    prof = dataclasses.replace(
        prof,
        services={**prof.services, "inbox_url": inbox.url, "audit_url": audit_store,
                  "tmf642_url": records.urls["tmf642"], "tmf621_url": records.urls["tmf621"],
                  "device_url": records.urls["device"]},
        extra_vars={"standin_fail_requests": {"verify": ["req-3107-2002"]}},
        tape_set_version="tapes-test-0001",
    )
    app = create_app(profile=prof, project_dir=FIXTURE_PROJECT, private_root=tmp_path)
    with TestClient(app) as c:
        c.tokens = tokens
        c.audit_url = audit_store
        every_class_at_act = {f"closed-loop/{k}": "act" for k in ("read", "notify", "write_low", "write_high")}
        r = c.post("/admin/reset", json={"stage_register_overrides": every_class_at_act, "triggers": TRIGGERS},
                   headers=h(c, "admin"))
        assert r.status_code == 200, r.text
        yield c


def h(client, kind: str) -> dict:
    name = {"runner": "CLOSED_LOOP_RUNNER_TOKEN", "read": "CLOSED_LOOP_READ_TOKEN", "admin": "CLOSED_LOOP_ADMIN_TOKEN", "write": "CLOSED_LOOP_WRITE_TOKEN"}[kind]
    return {"Authorization": f"Bearer {client.tokens[name]}"}


def test_healthz(client):
    assert client.get("/healthz").status_code == 200


def test_trigger_auth(client):
    req = _req("req-3107-2010")
    assert client.post("/trigger", json=req).status_code == 401
    assert client.post("/trigger", json=req, headers=h(client, "read")).status_code == 403
    assert client.post("/trigger", json=req, headers=h(client, "admin")).status_code == 403
    assert client.post("/trigger", json=req, headers={"Authorization": "Bearer wrong"}).status_code == 403


def test_trigger_bad_body(client):
    r = client.post("/trigger", content=b"not json", headers={**h(client, "runner"), "Content-Type": "application/json"})
    assert r.status_code == 400


def test_trigger_invalid_request_is_blocked(client):
    req = _req("req-3107-2011")
    req.pop("evidence_bundle")
    r = client.post("/trigger", json=req, headers=h(client, "runner"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["outcome"] == "STOP"
    assert body["result"] == "blocked"
    assert body["failure_first_summary"].startswith("Blocked:")


def test_trigger_idempotent(client, inbox, label_body):
    rid = "req-3107-2001"
    inbox.load(labels={rid: label_body("NOTIFY")})
    first = client.post("/trigger", json=_req(rid), headers=h(client, "runner"))
    assert first.status_code == 200, first.text
    assert first.json()["outcome"] == "NOTIFY"
    assert first.json()["result"] == "no_change"
    second = client.post("/trigger", json=_req(rid), headers=h(client, "runner"))
    assert second.status_code == 409
    assert second.json()["failure_first_summary"].startswith("Blocked: duplicate request_id")
    records = _audit_records(client.audit_url, client.tokens["CLOSED_LOOP_ADMIN_TOKEN"])
    dup = [r for r in records if r["request_id"] == rid]
    assert len(dup) == 1
    assert dup[0]["result"] == "blocked"
    assert dup[0]["gate_decision"] is None
    assert "duplicate" in dup[0]["failure_first_summary"]
    # Only one workflow ran for the request.
    jobs = client.get("/jobs", params={"request_id": rid}, headers=h(client, "read")).json()["jobs"]
    assert len(jobs) == 1


def test_jobs(client, inbox, label_body):
    rid = "req-3107-2003"
    inbox.load(labels={rid: label_body("LOOK")})
    body = client.post("/trigger", json=_req(rid), headers=h(client, "runner")).json()
    job_id = body["job_id"]
    one = client.get(f"/jobs/{job_id}", headers=h(client, "read"))
    assert one.status_code == 200
    assert one.json()["request_id"] == rid
    assert one.json()["outcome"] == "LOOK"
    assert [n["identifier"] for n in one.json()["nodes"] if n["status"] != "skipped"][0] == "gate"
    assert client.get(f"/jobs/{job_id}", headers=h(client, "runner")).status_code == 403
    assert client.get("/jobs/job-9999", headers=h(client, "read")).status_code == 404
    listed = client.get("/jobs", params={"request_id": rid}, headers=h(client, "read")).json()["jobs"]
    assert [j["job_id"] for j in listed] == [job_id]
    blob = json.dumps(one.json())
    for value in client.tokens.values():
        assert value not in blob


def test_failure_first_multi_request(client, inbox, label_body):
    """NOTIFY then an approved REVIEW whose verify fails: each result leads with its own state."""
    notify_id, review_id = "req-3107-2004", "req-3107-2002"
    inbox.load(
        labels={notify_id: label_body("NOTIFY"), review_id: label_body("REVIEW")},
        approvals={review_id: APPROVE},
    )
    first = client.post("/trigger", json=_req(notify_id), headers=h(client, "runner"))
    second = client.post("/trigger", json=_req(review_id), headers=h(client, "runner"))
    assert first.status_code == second.status_code == 200
    a, b = first.json(), second.json()
    assert a["result"] == "no_change"
    assert not a["failure_first_summary"].startswith("Failed:")
    assert b["result"] == "failed"
    assert b["failure_first_summary"] == "Failed: verify on pe7, rolled back"
    assert next(iter(b)) == "failure_first_summary"
    assert second.text.lstrip().startswith('{"failure_first_summary"')
    listed = client.get("/jobs", params={"request_id": review_id}, headers=h(client, "read")).json()["jobs"]
    assert listed[0]["failure_first_summary"].startswith("Failed: verify")
    again = client.get("/jobs", params={"request_id": notify_id}, headers=h(client, "read")).json()["jobs"]
    assert again[0]["failure_first_summary"] == a["failure_first_summary"]


def test_confirm_false_act(client, inbox, label_body):
    rid = "req-3107-2005"
    r = client.post("/admin/reset", json={"stage_register_overrides": {"closed-loop/write_low": "act"}, "triggers": TRIGGERS},
                    headers=h(client, "admin"))
    assert r.status_code == 200, r.text
    inbox.load(labels={rid: label_body("ACT")})
    body = client.post("/trigger", json=_req(rid), headers=h(client, "runner")).json()
    assert body["outcome"] == "ACT"
    assert body["result"] == "executed"

    assert client.post("/confirm-false-act", json={"request_id": rid, "by_role": "SME"}, headers=h(client, "read")).status_code == 403
    assert client.post("/confirm-false-act", json={"request_id": "req-3107-9999", "by_role": "SME"}, headers=h(client, "admin")).status_code == 404
    assert client.post("/confirm-false-act", json={"request_id": rid, "by_role": "agent"}, headers=h(client, "admin")).status_code == 400

    c = client.post("/confirm-false-act", json={"request_id": rid, "by_role": "SME"}, headers=h(client, "admin"))
    assert c.status_code == 200, c.text
    reg = client.get("/admin/stage-register", headers=h(client, "admin")).json()
    entry = reg["closed-loop/write_low"]
    assert entry["stage"] == "recommend"
    assert entry["history"][-1]["request_id"] == rid
    assert entry["history"][-1]["by_role"] == "SME"
    assert reg["closed-loop/notify"]["stage"] == "shadow"

    r = client.post("/admin/reset", json={"triggers": TRIGGERS}, headers=h(client, "admin"))
    assert r.status_code == 200
    reg = client.get("/admin/stage-register", headers=h(client, "admin")).json()
    assert reg["closed-loop/write_low"] == {"stage": "shadow", "history": []}
    assert client.get("/jobs", params={"request_id": rid}, headers=h(client, "read")).json()["jobs"] == []
    # Seen IDs are cleared too: the same request runs again.
    assert client.post("/trigger", json=_req(rid), headers=h(client, "runner")).status_code == 200


def test_admin_routes_need_admin(client):
    assert client.get("/admin/stage-register", headers=h(client, "read")).status_code == 403
    assert client.post("/admin/reset", json={}, headers=h(client, "runner")).status_code == 403
    bad = client.post("/admin/reset", json={"stage_register_overrides": {"closed-loop/write_low": "turbo"}}, headers=h(client, "admin"))
    assert bad.status_code == 400


# ---------------------------------------------------------------- recorded trigger alarms


def test_runner_passes_the_recorded_trigger_to_the_gate(client, inbox, label_body):
    """The intake records the trigger per request; the runner passes it as gate_trigger_alarm_id."""
    st = client.app.state.runner
    assert st.workflow_vars(_req("req-3107-2003"))["gate_trigger_alarm_id"] == SAMPLE_REQUEST["correlation_id"]
    # Never read from the request: a request_id with no record gets "", whatever its correlation_id says.
    assert st.workflow_vars(_req("req-3107-2999"))["gate_trigger_alarm_id"] == ""
    inbox.load(labels={"req-3107-2003": label_body("LOOK")})
    body = client.post("/trigger", json=_req("req-3107-2003"), headers=h(client, "runner")).json()
    job = client.get(f"/jobs/{body['job_id']}", headers=h(client, "read")).json()
    assert job["gate_trigger_alarm"] == SAMPLE_REQUEST["correlation_id"]


def test_a_request_with_no_recorded_trigger_is_stop(client, inbox, label_body):
    rid = "req-3107-2999"
    inbox.load(labels={rid: label_body("ACT")})
    body = client.post("/trigger", json=_req(rid), headers=h(client, "runner")).json()
    assert (body["outcome"], body["result"]) == ("STOP", "blocked")


def test_admin_triggers_records_per_request_and_needs_admin(client, inbox, label_body):
    rid = "req-3107-2998"
    assert client.post("/admin/triggers", json={rid: "inc-3107"}, headers=h(client, "runner")).status_code == 403
    assert client.post("/admin/triggers", json={rid: "inc 3107; drop"}, headers=h(client, "admin")).status_code == 400
    assert client.post("/admin/triggers", json=[rid], headers=h(client, "admin")).status_code == 400
    r = client.post("/admin/triggers", json={rid: "inc-3107"}, headers=h(client, "admin"))
    assert r.status_code == 200 and r.json()["recorded"] == 1
    assert client.app.state.runner.workflow_vars(_req(rid))["gate_trigger_alarm_id"] == "inc-3107"
    bad = client.post("/admin/reset", json={"triggers": {rid: 7}}, headers=h(client, "admin"))
    assert bad.status_code == 400


def test_live_profile_passes_the_recorded_trigger_to_the_gate_node(tmp_path):
    """Live wiring: with config/live.example.yml the runner hands the gate node the recorded trigger.

    The intake records it (POST /admin/triggers); the gate node's extra vars carry it, and a request with no
    record carries "" (which the gate turns into STOP).
    """
    from runner.app import RunnerState
    from runner.graph import load_graph, run_workflow
    from runner.profile import load_profile

    env = {"CLOSED_LOOP_DECISION_ENDPOINT": "http://127.0.0.1:9", "CLOSED_LOOP_DECISION_MODEL": "otel-decision",
           "CLOSED_LOOP_DECISION_REVISION": "0123456789abcdef0123456789abcdef01234567"}
    prof = load_profile(CLOSED_LOOP_ROOT / "config" / "live.example.yml", environ=env)
    assert prof.label_source == "endpoint"
    graph = load_graph(prof.workflow_file)
    st = RunnerState(prof, prof.project_dir, tmp_path, graph)
    st.triggers = {"req-3107-3001": "alm-3107"}
    seen = {}

    def launcher(playbook, extravars):
        seen.setdefault(playbook, []).append(extravars)
        return 0, "successful", {"gate_outcome": "STOP", "gate_decision": None,
                                 "gate_rejection": {"reason": "test", "request_id": extravars["action_request"]["request_id"]}}

    for rid, corr in (("req-3107-3001", "alm-3107"), ("req-3107-3002", "alm-3107")):
        req = _req(rid, correlation_id=corr)
        run_workflow(graph, st.workflow_vars(req), project_dir=prof.project_dir, private_root=tmp_path,
                     node_mode="inline", launcher=launcher)
    gate_calls = seen["gate.yml"]
    assert [ev["gate_trigger_alarm_id"] for ev in gate_calls] == ["alm-3107", ""]

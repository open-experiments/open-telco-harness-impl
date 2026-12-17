"""The workflow graph file and the offline interpreter's AAP link and artifact semantics."""

from __future__ import annotations

import copy
import json
from concurrent.futures import ThreadPoolExecutor

import pytest
import yaml
from jsonschema import Draft202012Validator

from wf_support import CLOSED_LOOP_ROOT, FIXTURE_PROJECT, GRAPH_CHECKS, SAMPLE_REQUEST, WORKFLOW_FILE

LINK_KEYS = ("success", "failure", "always")


def load_graph() -> dict:
    return yaml.safe_load(WORKFLOW_FILE.read_text(encoding="utf-8"))


def test_graph_file_valid():
    from common.workflow_check import check

    graph = load_graph()
    schema = json.loads((CLOSED_LOOP_ROOT / "schemas" / "workflow.schema.json").read_text(encoding="utf-8"))
    errors = sorted(Draft202012Validator(schema).iter_errors(graph), key=str)
    assert not errors, errors
    assert check(graph) == []
    for node in graph["nodes"]:
        links = {k for k in node if k in LINK_KEYS or k.endswith("_nodes")}
        assert links <= set(LINK_KEYS), node["identifier"]
        for key in ("job", "offline_job"):
            assert "{{" not in node.get(key, ""), node["identifier"]
    checks = [(n["identifier"], n["extra_vars"]) for n in graph["nodes"] if n["type"] == "check"]
    assert checks == GRAPH_CHECKS
    by_id = {n["identifier"]: n for n in graph["nodes"]}
    # The chain: each failed check falls through to the next one, so exactly one branch fires.
    assert by_id["gate"]["success"] == ["is_notify"]
    assert by_id["is_notify"]["failure"] == ["is_review"]
    assert by_id["is_review"]["failure"] == ["is_nochange"]
    assert by_id["is_nochange"]["failure"] == ["is_act"]
    assert by_id["is_act"]["failure"] == ["audit"]
    assert by_id["approve"]["type"] == "approval" and by_id["approve"]["role"] == "approver"


# ---------------------------------------------------------------- one branch fires

PATHS = {
    "LOOK": ["gate", "audit"],
    "STOP": ["gate", "audit"],
    "NOTIFY": ["gate", "notify", "audit"],
    "REVIEW-approve": ["gate", "approve", "run", "verify", "clear_alarm", "audit"],
    "REVIEW-reject": ["gate", "approve", "audit"],
    "ACT": ["gate", "run", "verify", "clear_alarm", "audit"],
}
REQ_IDS = {case: f"req-3107-{1001 + i:04d}" for i, case in enumerate(PATHS)}


def _request(case: str) -> dict:
    req = copy.deepcopy(SAMPLE_REQUEST)
    req["request_id"] = REQ_IDS[case]
    return req


def _load_cases(inbox, label_body):
    labels = {rid: label_body(case.split("-")[0]) for case, rid in REQ_IDS.items()}
    approvals = {
        REQ_IDS["REVIEW-approve"]: {"decided_by_role": "approver", "decision": "approve", "decided_at": "2026-11-09T10:20:00Z"},
        REQ_IDS["REVIEW-reject"]: {"decided_by_role": "approver", "decision": "reject", "decided_at": "2026-11-09T10:20:00Z"},
    }
    inbox.load(labels=labels, approvals=approvals)


@pytest.fixture
def run_graph(tokens, tmp_path):
    from runner.graph import run_workflow

    def _run(graph, extravars, node_mode="inline", project_dir=FIXTURE_PROJECT):
        return run_workflow(
            graph,
            extravars,
            project_dir=project_dir,
            private_root=tmp_path,
            node_mode=node_mode,
            envvars={k: tokens[k] for k in ("CLOSED_LOOP_READ_TOKEN", "CLOSED_LOOP_WRITE_TOKEN")},
        )

    return _run


@pytest.mark.parametrize("node_mode", ["inline", "strict"])
def test_one_branch_fires(node_mode, inbox, gate_vars, label_body, run_graph, tokens):
    _load_cases(inbox, label_body)
    graph = load_graph()
    cases = sorted(PATHS)
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(lambda c: run_graph(graph, gate_vars(_request(c)), node_mode), cases))
    for case, res in zip(cases, results):
        assert res.path() == PATHS[case], (case, [(n.identifier, n.status) for n in res.nodes])
        assert res.status == "successful", case
        assert res.artifacts["gate_outcome"] == case.split("-")[0]
        checks = [n for n in res.nodes if n.type == "check" and n.status != "skipped"]
        assert checks, case
        assert all(n.launched is (node_mode == "strict") for n in checks), case
        blob = json.dumps(res.as_dict())
        for value in tokens.values():
            assert value not in blob


def test_launch_count(inbox, gate_vars, label_body, run_graph):
    _load_cases(inbox, label_body)
    graph = load_graph()
    notify = run_graph(graph, gate_vars(_request("NOTIFY")))
    act = run_graph(graph, gate_vars(_request("ACT")))
    assert notify.launches() == 3
    assert [n.identifier for n in notify.nodes if n.launched] == ["gate", "notify", "audit"]
    assert act.launches() == 5
    assert [n.identifier for n in act.nodes if n.launched] == ["gate", "run", "verify", "clear_alarm", "audit"]


def test_verify_failure_rolls_back(inbox, gate_vars, label_body, run_graph):
    _load_cases(inbox, label_body)
    res = run_graph(load_graph(), gate_vars(_request("ACT"), standin_fail=["verify"]))
    assert res.path() == ["gate", "run", "verify", "rollback", "audit"]
    assert "clear_alarm" not in res.path()
    assert res.status == "successful"
    assert res.node("verify").status == "failed"
    assert res.failed_nodes() == ["verify"]


def test_artifacts_flow(inbox, gate_vars, label_body, run_graph):
    _load_cases(inbox, label_body)
    res = run_graph(load_graph(), gate_vars(_request("ACT")))
    gate_art = res.node("gate").artifacts
    seen = res.node("audit").artifacts["seen_by_audit"]
    assert seen["gate_outcome"] == "ACT"
    assert seen["decision_id"] == gate_art["gate_decision"]["decision_id"]
    # run, verify and clear_alarm each publish last_node; the parent (clear_alarm) wins.
    assert seen["last_node"] == "clear_alarm"
    assert res.node("verify").artifacts["seen_by_verify"]["last_node"] == "run"
    assert res.artifacts["last_node"] == "audit"


def test_workflow_extra_vars_beat_artifacts(gate_vars, inbox, run_graph):
    """AAP: workflow extra vars take precedence over ancestor artifacts."""
    graph = {
        "name": "precedence",
        "nodes": [
            {"identifier": "run", "type": "job", "job": "run.yml", "success": ["audit"]},
            {"identifier": "audit", "type": "job", "job": "audit.yml"},
        ],
    }
    res = run_graph(graph, {"last_node": "from-workflow", "action_request": {}})
    assert res.node("audit").artifacts["seen_by_audit"]["last_node"] == "from-workflow"


def test_workflow_failed_without_handler(run_graph):
    graph = {
        "name": "no-handler",
        "nodes": [
            {"identifier": "run", "type": "job", "job": "run.yml", "success": ["audit"]},
            {"identifier": "audit", "type": "job", "job": "audit.yml"},
        ],
    }
    res = run_graph(graph, {"standin_fail": ["run"], "action_request": {}})
    assert res.status == "failed"
    assert res.path() == ["run"]
    assert res.node("audit") is None

    handled = copy.deepcopy(graph)
    handled["nodes"][0]["failure"] = ["audit"]
    res2 = run_graph(handled, {"standin_fail": ["run"], "action_request": {}})
    assert res2.status == "successful"
    assert res2.path() == ["run", "audit"]


def test_strict_mode_from_env(monkeypatch):
    from runner.profile import load_profile

    monkeypatch.setenv("CLOSED_LOOP_NODE_MODE", "strict")
    assert load_profile(CLOSED_LOOP_ROOT / "config" / "offline.yml").node_mode == "strict"
    monkeypatch.delenv("CLOSED_LOOP_NODE_MODE")
    prof = load_profile(CLOSED_LOOP_ROOT / "config" / "offline.yml")
    assert prof.node_mode == "inline"
    assert prof.label_source == "recorded"
    assert prof.agent_driver == "planner"


def test_endpoint_profile_needs_env(tmp_path, monkeypatch):
    from runner.profile import ProfileError, load_profile

    data = yaml.safe_load((CLOSED_LOOP_ROOT / "config" / "offline.yml").read_text(encoding="utf-8"))
    data["label_source"] = "endpoint"
    path = tmp_path / "live.yml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    monkeypatch.delenv("CLOSED_LOOP_DECISION_ENDPOINT", raising=False)
    monkeypatch.delenv("CLOSED_LOOP_DECISION_MODEL", raising=False)
    monkeypatch.delenv("CLOSED_LOOP_DECISION_GENERATION", raising=False)
    with pytest.raises(ProfileError):
        load_profile(path)
    monkeypatch.setenv("CLOSED_LOOP_DECISION_ENDPOINT", "https://decision.example.invalid")
    monkeypatch.setenv("CLOSED_LOOP_DECISION_MODEL", "otel-decision")
    monkeypatch.setenv("CLOSED_LOOP_DECISION_REVISION", "0123456789abcdef0123456789abcdef01234567")
    prof = load_profile(path)
    ev = prof.job_extravars()
    assert ev["label_source"] == "endpoint"
    assert ev["decision_endpoint"] == "https://decision.example.invalid"
    assert ev["decision_model"] == "otel-decision"
    assert ev["decision_revision"] == "0123456789abcdef0123456789abcdef01234567"
    assert "CLOSED_LOOP_DECISION_TOKEN" not in json.dumps(ev)

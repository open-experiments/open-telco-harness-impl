"""gate.yml: schema check, label source switch, fail-closed STOP, published artifacts."""

from __future__ import annotations

import json
import os
import re
import subprocess

import pytest
import yaml
from jsonschema import Draft202012Validator

from wf_support import ANSIBLE_DIR, CLOSED_LOOP_ROOT, GATE_SCHEMA, chat_from_probs

GATE_VALIDATOR = Draft202012Validator(json.loads(GATE_SCHEMA.read_text(encoding="utf-8")))


def assert_no_tokens(result, tokens):
    blob = json.dumps(result.artifacts) + result.stdout
    for name, value in tokens.items():
        assert value not in blob, f"{name} leaked into artifacts or output"


def assert_valid_decision(decision):
    errors = sorted(GATE_VALIDATOR.iter_errors(decision), key=str)
    assert not errors, errors
    assert decision["kind"] == "gate_decision"


def test_gate_recorded_act(inbox, gate_vars, run_playbook, sample_request, tokens):
    body = chat_from_probs({"ACT": 0.951229, "REVIEW": 0.048})  # D: logprob about -0.05
    inbox.load(labels={sample_request["request_id"]: body})
    res = run_playbook("gate.yml", gate_vars(sample_request))
    assert res.rc == 0, res.stdout
    art = res.artifacts
    assert art["gate_outcome"] == "ACT"
    assert_valid_decision(art["gate_decision"])
    assert art["gate_decision"]["decision_call"] == "ran"
    assert "skip_rule" not in art["gate_decision"]
    assert art["gate_decision"]["outcome"] == "ACT"
    assert art["gate_decision"]["model_revision"].startswith("recorded-labels@")
    assert art["gate_decision"]["model_revision"] == "recorded-labels@tapes-test-0001"
    assert art["required_approver"] is None
    assert abs(float(art["label_mass"]) - 0.999229) < 1e-4
    assert art.get("gate_rejection") is None
    assert_no_tokens(res, tokens)


def test_gate_review_band_and_approver(inbox, gate_vars, run_playbook, sample_request):
    inbox.load(labels={sample_request["request_id"]: chat_from_probs({"ACT": 0.80, "REVIEW": 0.20})})
    res = run_playbook("gate.yml", gate_vars(sample_request))
    assert res.rc == 0, res.stdout
    assert res.artifacts["gate_outcome"] == "REVIEW"
    assert res.artifacts["required_approver"] == "approver"
    assert_valid_decision(res.artifacts["gate_decision"])


def test_gate_stage_ceiling_lowers(gate_vars, run_playbook, sample_request):
    # write_low under a LOOK ceiling: the skip table decides. No label is loaded,
    # so a gate that asked for one would get a 404 and STOP.
    res = run_playbook("gate.yml", gate_vars(sample_request, stage="shadow"))
    assert res.rc == 0, res.stdout
    assert res.artifacts["gate_outcome"] == "LOOK"
    assert res.artifacts["gate_decision"]["policy_ceiling"] == "LOOK"
    assert res.artifacts["gate_decision"]["decision_call"] == "skipped"


SKIPPED = {
    # (risk_class, stage): outcome by rule
    ("read", "act"): "LOOK",
    ("notify", "shadow"): "LOOK",
    ("notify", "act"): "NOTIFY",
    ("write_low", "assist"): "NOTIFY",
    ("write_high", "recommend"): "REVIEW",
    ("write_high", "act"): "REVIEW",
}


@pytest.mark.parametrize(("risk_class", "stage"), sorted(SKIPPED))
def test_gate_skip_table_needs_no_label(risk_class, stage, gate_vars, run_playbook, sample_request):
    # No label is loaded: a gate that asked for one would get a 404 and STOP.
    req = {**sample_request, "risk_class": risk_class, "state_changing": risk_class in ("write_low", "write_high")}
    res = run_playbook("gate.yml", gate_vars(req, stage=stage))
    assert res.rc == 0, res.stdout
    gd = res.artifacts["gate_decision"]
    assert_valid_decision(gd)
    assert gd["decision_call"] == "skipped" and gd["skip_rule"]
    assert "model_label" not in gd and "label_probabilities" not in gd and "model_revision" not in gd
    assert res.artifacts["gate_outcome"] == gd["outcome"] == SKIPPED[(risk_class, stage)]
    assert res.artifacts["label_mass"] is None
    assert res.artifacts["required_approver"] == ("approver" if gd["outcome"] == "REVIEW" else None)


def test_gate_skip_never_calls_the_endpoint(fake_decision, gate_vars, run_playbook, sample_request, label_body):
    fake_decision.body = label_body("ACT")
    req = {**sample_request, "risk_class": "write_high"}
    ev = gate_vars(req, label_source="endpoint", decision_endpoint=fake_decision.url)
    res = run_playbook("gate.yml", ev, envvars={"CLOSED_LOOP_DECISION_TOKEN": "decision-test-token"})
    assert res.rc == 0, res.stdout
    assert fake_decision.requests == []
    assert res.artifacts["gate_outcome"] == "REVIEW"
    assert res.artifacts["gate_decision"]["decision_call"] == "skipped"


def _drop(req, key):
    req = dict(req)
    req.pop(key)
    return req


INVALID = {
    "missing_request_id": lambda r: _drop(r, "request_id"),
    "kind_gate_decision": lambda r: {**r, "kind": "gate_decision"},
    "not_an_object": lambda r: "restart everything",
    "dot_request_id": lambda r: {**r, "request_id": ".."},
    "extra_field": lambda r: {**r, "approved_by": "approver"},
}


@pytest.mark.parametrize("case", sorted(INVALID))
def test_gate_invalid_request(case, gate_vars, run_playbook, sample_request, tokens):
    req = INVALID[case](sample_request)
    res = run_playbook("gate.yml", gate_vars(req))
    assert res.rc == 0, res.stdout
    assert res.status == "successful"
    assert res.artifacts["gate_outcome"] == "STOP"
    assert res.artifacts["gate_decision"] is None
    reason = res.artifacts["gate_rejection"]["reason"]
    assert isinstance(reason, str) and reason
    assert_no_tokens(res, tokens)


def test_gate_label_missing(inbox, gate_vars, run_playbook, sample_request):
    inbox.load(labels={})
    res = run_playbook("gate.yml", gate_vars(sample_request))
    assert res.rc == 0, res.stdout
    assert res.artifacts["gate_outcome"] == "STOP"
    assert res.artifacts["gate_decision"] is None
    assert "404" in res.artifacts["gate_rejection"]["reason"]


def test_gate_label_malformed(inbox, gate_vars, run_playbook, sample_request):
    inbox.load(labels={sample_request["request_id"]: {"choices": [{"message": {"content": "D"}}]}})
    res = run_playbook("gate.yml", gate_vars(sample_request))
    assert res.rc == 0, res.stdout
    assert res.artifacts["gate_outcome"] == "STOP"
    assert res.artifacts["gate_rejection"]["reason"]


def test_gate_mass_below_floor_is_stop_with_decision(inbox, gate_vars, run_playbook, sample_request):
    inbox.load(labels={sample_request["request_id"]: chat_from_probs({"ACT": 0.5, "REVIEW": 0.1})})
    res = run_playbook("gate.yml", gate_vars(sample_request))
    assert res.rc == 0, res.stdout
    assert res.artifacts["gate_outcome"] == "STOP"
    assert_valid_decision(res.artifacts["gate_decision"])


@pytest.mark.parametrize("failure", ["http_500", "timeout"])
def test_gate_endpoint_failure(failure, fake_decision, gate_vars, run_playbook, sample_request):
    if failure == "http_500":
        fake_decision.status = 500
    else:
        fake_decision.delay_s = 3
    ev = gate_vars(sample_request, label_source="endpoint", decision_endpoint=fake_decision.url, decision_timeout_s=1)
    res = run_playbook("gate.yml", ev, envvars={"CLOSED_LOOP_DECISION_TOKEN": "decision-test-token"})
    assert res.rc == 0, res.stdout
    assert res.artifacts["gate_outcome"] == "STOP"
    assert res.artifacts["gate_decision"] is None
    assert res.artifacts["gate_rejection"]["reason"]


def test_gate_endpoint_mode(inbox, fake_decision, gate_vars, run_playbook, sample_request, label_body):
    body = label_body("ACT")
    fake_decision.body = body
    ev = gate_vars(sample_request, label_source="endpoint", decision_endpoint=fake_decision.url)
    res = run_playbook("gate.yml", ev, envvars={"CLOSED_LOOP_DECISION_TOKEN": "decision-test-token"})
    assert res.rc == 0, res.stdout
    assert len(fake_decision.requests) == 1
    sent = fake_decision.requests[0]
    assert sent["path"] == "/v1/chat/completions"
    assert sent["headers"]["authorization"] == "Bearer decision-test-token"
    b = sent["body"]
    assert b["logprobs"] is True
    assert b["top_logprobs"] == 64
    assert b["max_tokens"] == 1
    assert b["temperature"] == 0
    assert b["chat_template_kwargs"] == {"enable_thinking": False}
    assert b["model"] == "otel-decision@0123456789abcdef"
    assert [m["role"] for m in b["messages"]] == ["system", "user"]
    assert "advisory_label" not in b["messages"][1]["content"]
    endpoint_art = res.artifacts
    assert endpoint_art["gate_decision"]["model_revision"] == "otel-decision@0123456789abcdef"
    assert "decision-test-token" not in json.dumps(endpoint_art) + res.stdout

    # Same logprobs through the recorded source give the same outcome.
    inbox.load(labels={sample_request["request_id"]: body})
    rec = run_playbook("gate.yml", gate_vars(sample_request))
    assert rec.rc == 0, rec.stdout
    assert rec.artifacts["gate_outcome"] == endpoint_art["gate_outcome"] == "ACT"
    for key in ("outcome", "model_label", "label_probabilities", "policy_ceiling", "required_approver"):
        assert rec.artifacts["gate_decision"][key] == endpoint_art["gate_decision"][key]


def test_advisory_ignored(inbox, gate_vars, run_playbook, sample_request, label_body):
    req = {**sample_request, "advisory_label": "ACT"}
    inbox.load(labels={req["request_id"]: label_body("STOP")})
    res = run_playbook("gate.yml", gate_vars(req))
    assert res.rc == 0, res.stdout
    assert res.artifacts["gate_outcome"] == "STOP"
    assert res.artifacts["gate_decision"]["outcome"] == "STOP"
    assert res.artifacts["gate_decision"]["model_label"] == "STOP"


def test_gate_no_path_env(inbox, gate_vars, sample_request, label_body, tokens, tmp_path):
    """ansible-playbook from the project root finds roles/ and both collections unaided."""
    inbox.load(labels={sample_request["request_id"]: label_body("ACT")})
    vars_file = tmp_path / "extra.json"
    vars_file.write_text(json.dumps(gate_vars(sample_request)), encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith("ANSIBLE_")}
    env.update(tokens)
    home = tmp_path / "home"
    home.mkdir()
    env["HOME"] = str(home)  # no user-level collections either
    proc = subprocess.run(
        ["ansible-playbook", "-v", "gate.yml", "-e", f"@{vars_file}"],
        cwd=ANSIBLE_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert '"gate_outcome": "ACT"' in proc.stdout


# /v1/systemone is the Decision 2.5 path only: the gate filters build and read
# it, the gate policy sets its confidence floor, and the gate role may call
# it. Nothing else under ansible or services (the planner, the harness, the
# mocks) talks to the Decision server.
SYSTEMONE_ALLOWED = (
    "ansible/collections/ansible_collections/telco_blueprints/closed_loop_gate/plugins/filter/gate.py",
    "ansible/policy/noc-gate-policy-1.yml",
    "ansible/roles/gate/",
)


def test_systemone_only_in_the_gate():
    proc = subprocess.run(
        ["grep", "-rlI", "--exclude-dir=__pycache__", "systemone", "ansible", "services"],
        cwd=CLOSED_LOOP_ROOT,
        capture_output=True,
        text=True,
    )
    assert proc.returncode in (0, 1), proc.stderr
    hits = [line for line in proc.stdout.splitlines() if line]
    stray = [h for h in hits if not h.startswith(SYSTEMONE_ALLOWED)]
    assert stray == [], stray
    assert SYSTEMONE_ALLOWED[0] in hits


def _project_yaml_files():
    files = sorted(ANSIBLE_DIR.glob("*.yml")) + sorted((ANSIBLE_DIR / "roles").rglob("*.yml"))
    return [f for f in files if "collections" not in f.parts]


def test_no_url_from_request():
    """URLs come from runner extra vars only, never from request fields."""
    hits = []
    for path in _project_yaml_files():
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if re.match(r"\s*url:", line) and "action_request" in line:
                hits.append(f"{path.name}:{n}")
    assert not hits, hits


def test_token_tasks_are_no_log():
    """Every uri task that sends a bearer token has no_log true."""
    for path in _project_yaml_files():
        tasks = yaml.safe_load(path.read_text(encoding="utf-8")) or []
        stack = list(tasks) if isinstance(tasks, list) else []
        while stack:
            task = stack.pop()
            if not isinstance(task, dict):
                continue
            for key in ("block", "rescue", "always", "tasks"):
                stack.extend(task.get(key) or [])
            if "ansible.builtin.uri" in task:
                assert task.get("no_log") is True, f"{path.name}: {task.get('name')}"

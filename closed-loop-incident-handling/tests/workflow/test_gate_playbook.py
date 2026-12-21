"""gate.yml: schema check, label source switch, fail-closed STOP, published artifacts."""

from __future__ import annotations

import json
import os
import re
import subprocess

import pytest
import yaml
from jsonschema import Draft202012Validator

from tests.schema.test_slot_contracts import decision_2_5_problems
from wf_support import (
    ANSIBLE_DIR,
    CLOSED_LOOP_ROOT,
    DECISION_REVISION,
    GATE_SCHEMA,
    LABEL_PROBS,
    POLICY_FILE,
    chat_from_probs,
    systemone_from_probs,
)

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


def request_for_class(sample: dict, risk_class: str) -> dict:
    """A request whose class matches the policy register (the gate checks it before the skip table)."""
    if risk_class in ("read", "notify"):
        capability = "noc.record_finding" if risk_class == "read" else "noc.notify"
        return {**sample, "risk_class": risk_class, "state_changing": False, "capability": capability,
                "playbook_id": None, "proposed_step": {"summary": "Note on pe7", "parameters": {"device": "pe7"}}}
    if risk_class == "write_high":
        return {**sample, "risk_class": "write_high", "capability": "router.traffic_drain",
                "playbook_id": "pb-traffic-drain",
                "proposed_step": {"summary": "Drain pe7", "parameters": {"device": "pe7"}}}
    return dict(sample)


@pytest.mark.parametrize(("risk_class", "stage"), sorted(SKIPPED))
def test_gate_skip_table_needs_no_label(risk_class, stage, gate_vars, run_playbook, sample_request):
    # No label is loaded: a gate that asked for one would get a 404 and STOP.
    req = request_for_class(sample_request, risk_class)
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
    req = request_for_class(sample_request, "write_high")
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


DECISION_ENV = {"CLOSED_LOOP_DECISION_TOKEN": "decision-test-token"}
GENERATIONS = ["2.0", "2.5"]
DECISION_PATHS = {"2.0": "/v1/chat/completions", "2.5": "/v1/systemone"}


def decision_body(generation: str, label: str) -> dict:
    """A contract-shaped Decision answer with this label at p 0.95."""
    probs = LABEL_PROBS[label]
    return chat_from_probs(probs) if generation == "2.0" else systemone_from_probs(probs)


def endpoint_vars(gate_vars, request, fake, generation, **extra):
    return gate_vars(
        request, label_source="endpoint", decision_endpoint=fake.url, decision_generation=generation, **extra
    )


@pytest.mark.parametrize("generation", GENERATIONS)
@pytest.mark.parametrize("failure", ["http_500", "http_422", "http_503", "timeout", "not_json"])
def test_gate_endpoint_failure(failure, generation, fake_decision, gate_vars, run_playbook, sample_request):
    """Any non-200 status, a timeout, or a body that is not JSON ends as a fail-closed STOP."""
    fake_decision.body = decision_body(generation, "ACT")
    if failure.startswith("http_"):
        fake_decision.status = int(failure[5:])
    elif failure == "timeout":
        fake_decision.delay_s = 3
    else:
        fake_decision.raw_body = b"ACT"
    ev = endpoint_vars(gate_vars, sample_request, fake_decision, generation, decision_timeout_s=1)
    res = run_playbook("gate.yml", ev, envvars=DECISION_ENV)
    assert res.rc == 0, res.stdout
    assert [r["path"] for r in fake_decision.requests] == [DECISION_PATHS[generation]]
    assert res.artifacts["gate_outcome"] == "STOP"
    assert res.artifacts["gate_decision"] is None
    assert res.artifacts["gate_rejection"]["reason"]
    assert "decision-test-token" not in json.dumps(res.artifacts) + res.stdout


def test_gate_endpoint_mode(inbox, fake_decision, gate_vars, run_playbook, sample_request, label_body):
    body = label_body("ACT")
    fake_decision.body = body
    ev = gate_vars(sample_request, label_source="endpoint", decision_endpoint=fake_decision.url)
    res = run_playbook("gate.yml", ev, envvars=DECISION_ENV)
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
    assert b["model"] == "otel-decision"
    assert [m["role"] for m in b["messages"]] == ["system", "user"]
    assert "advisory_label" not in b["messages"][1]["content"]
    endpoint_art = res.artifacts
    assert_valid_decision(endpoint_art["gate_decision"])
    assert endpoint_art["gate_decision"]["model_revision"] == DECISION_REVISION
    assert "decision-test-token" not in json.dumps(endpoint_art) + res.stdout

    # Same logprobs through the recorded source give the same outcome.
    inbox.load(labels={sample_request["request_id"]: body})
    rec = run_playbook("gate.yml", gate_vars(sample_request))
    assert rec.rc == 0, rec.stdout
    assert rec.artifacts["gate_outcome"] == endpoint_art["gate_outcome"] == "ACT"
    for key in ("outcome", "model_label", "label_probabilities", "policy_ceiling", "required_approver"):
        assert rec.artifacts["gate_decision"][key] == endpoint_art["gate_decision"][key]


@pytest.mark.parametrize("label", ["ACT", "REVIEW", "STOP"])
def test_gate_endpoint_mode_systemone(label, fake_decision, gate_vars, run_playbook, sample_request):
    """Decision 2.5: a model-less /v1/systemone request through the gateway, read with the confidence floor."""
    body = decision_body("2.5", label)
    fake_decision.body = body
    res = run_playbook("gate.yml", endpoint_vars(gate_vars, sample_request, fake_decision, "2.5"), envvars=DECISION_ENV)
    assert res.rc == 0, res.stdout
    assert len(fake_decision.requests) == 1
    sent = fake_decision.requests[0]
    assert sent["path"] == "/v1/systemone"
    assert sent["headers"]["authorization"] == "Bearer decision-test-token"
    b = sent["body"]
    assert "model" not in b
    assert list(b["questions"]) == ["gate"]
    assert list(b["questions"]["gate"]["criteria"]) == ["LOOK", "NOTIFY", "REVIEW", "ACT", "STOP"]
    assert "advisory_label" not in json.dumps(b)
    # The request the gate sent and the stub's answer both follow the vendored decision@2.5 contract.
    assert decision_2_5_problems(b, body) == []
    art = res.artifacts
    assert_valid_decision(art["gate_decision"])
    assert art["gate_outcome"] == art["gate_decision"]["outcome"] == label
    assert art["gate_decision"]["model_label"] == label
    assert art["gate_decision"]["model_revision"] == DECISION_REVISION
    assert "decision-test-token" not in json.dumps(art) + res.stdout


def test_gate_systemone_low_confidence_is_stop(fake_decision, gate_vars, run_playbook, sample_request):
    fake_decision.body = systemone_from_probs({"LOOK": 0.2, "NOTIFY": 0.2, "REVIEW": 0.2, "ACT": 0.24, "STOP": 0.16})
    res = run_playbook("gate.yml", endpoint_vars(gate_vars, sample_request, fake_decision, "2.5"), envvars=DECISION_ENV)
    assert res.rc == 0, res.stdout
    assert res.artifacts["gate_outcome"] == "STOP"
    assert_valid_decision(res.artifacts["gate_decision"])
    assert any("onfidence" in r for r in res.artifacts["gate_decision"]["reasons"])


def _confidence_mismatch(body):
    body["answers"]["gate"]["confidence"] = 0.5
    return body


@pytest.mark.parametrize(
    "make_body",
    [
        lambda: chat_from_probs(LABEL_PROBS["ACT"]),  # a 2.0 body on the 2.5 path
        lambda: {"answers": {}},
        lambda: _confidence_mismatch(systemone_from_probs(LABEL_PROBS["ACT"])),
    ],
    ids=["chat-body", "no-gate-answer", "confidence-mismatch"],
)
def test_gate_systemone_malformed_is_stop(make_body, fake_decision, gate_vars, run_playbook, sample_request):
    fake_decision.body = make_body()
    res = run_playbook("gate.yml", endpoint_vars(gate_vars, sample_request, fake_decision, "2.5"), envvars=DECISION_ENV)
    assert res.rc == 0, res.stdout
    assert res.artifacts["gate_outcome"] == "STOP"
    assert res.artifacts["gate_decision"] is None
    assert res.artifacts["gate_rejection"]["reason"] == "Label response is malformed"


def test_gate_records_the_served_model(fake_decision, gate_vars, run_playbook, sample_request):
    """Decision 2.5: the served model name is checked against decision_model and published."""
    fake_decision.body = decision_body("2.5", "ACT")
    res = run_playbook("gate.yml", endpoint_vars(gate_vars, sample_request, fake_decision, "2.5"), envvars=DECISION_ENV)
    assert res.rc == 0, res.stdout
    assert res.artifacts["gate_outcome"] == "ACT"
    assert res.artifacts["gate_served_model"] == "otel-decision"
    assert res.artifacts["gate_decision"]["model_revision"] == DECISION_REVISION


def test_gate_records_no_served_model_for_recorded_labels(inbox, gate_vars, run_playbook, sample_request, label_body):
    """The offline replay (recorded Decision 2.0 labels) keeps its behaviour and records no served model."""
    inbox.load(labels={sample_request["request_id"]: label_body("ACT")})
    res = run_playbook("gate.yml", gate_vars(sample_request))
    assert res.rc == 0, res.stdout
    assert res.artifacts["gate_outcome"] == "ACT"
    assert res.artifacts["gate_served_model"] is None


def _systemone_with_model(model):
    body = decision_body("2.5", "ACT")
    if model is _MISSING:
        del body["model"]
    else:
        body["model"] = model
    return body


_MISSING = object()


@pytest.mark.parametrize(
    "model",
    ["OTel-2.5-Decison-26B-A4B", 7, None, _MISSING],
    ids=["other-name", "int", "null", "missing"],
)
def test_gate_stops_on_a_wrong_served_model(model, fake_decision, gate_vars, run_playbook, sample_request):
    """A misrouted gateway (another served name, or none when one is expected) ends as a recorded STOP."""
    fake_decision.body = _systemone_with_model(model)
    res = run_playbook("gate.yml", endpoint_vars(gate_vars, sample_request, fake_decision, "2.5"), envvars=DECISION_ENV)
    assert res.rc == 0, res.stdout
    assert res.artifacts["gate_outcome"] == "STOP"
    assert res.artifacts["gate_decision"] is None
    assert res.artifacts["gate_rejection"]["reason"] == "Label response is malformed"
    assert res.artifacts["gate_rejection"]["request_id"] == sample_request["request_id"]


def test_gate_allows_a_missing_model_without_an_expected_name(fake_decision, gate_vars, run_playbook, sample_request):
    """With no decision_model configured (2.5 needs none), a missing served name is allowed and recorded as null."""
    fake_decision.body = _systemone_with_model(_MISSING)
    ev = endpoint_vars(gate_vars, sample_request, fake_decision, "2.5", decision_model="")
    res = run_playbook("gate.yml", ev, envvars=DECISION_ENV)
    assert res.rc == 0, res.stdout
    assert res.artifacts["gate_outcome"] == "ACT"
    assert res.artifacts["gate_served_model"] is None


def test_gate_records_any_served_model_without_an_expected_name(fake_decision, gate_vars, run_playbook, sample_request):
    fake_decision.body = _systemone_with_model("OTel-2.5-Decison-26B-A4B")
    ev = endpoint_vars(gate_vars, sample_request, fake_decision, "2.5", decision_model="")
    res = run_playbook("gate.yml", ev, envvars=DECISION_ENV)
    assert res.rc == 0, res.stdout
    assert res.artifacts["gate_outcome"] == "ACT"
    assert res.artifacts["gate_served_model"] == "OTel-2.5-Decison-26B-A4B"


def test_gate_stops_when_decide_raises(fake_decision, gate_vars, run_playbook, sample_request, tmp_path):
    """A filter exception from decide (here a 2.5 run whose policy has no confidence floor) is a recorded STOP."""
    text = (ANSIBLE_DIR / POLICY_FILE).read_text(encoding="utf-8")
    head, rest = text.split("  confidence_floor:\n", 1)
    tail = "".join(line + "\n" for line in rest.splitlines()[3:])
    policy = tmp_path / "policy-no-floor.yml"
    policy.write_text(head + tail, encoding="utf-8")
    assert "confidence_floor" not in yaml.safe_load(policy.read_text(encoding="utf-8"))["parameters"]
    fake_decision.body = decision_body("2.5", "ACT")
    ev = endpoint_vars(gate_vars, sample_request, fake_decision, "2.5", policy_file=str(policy))
    res = run_playbook("gate.yml", ev, envvars=DECISION_ENV)
    assert res.rc == 0, res.stdout
    assert len(fake_decision.requests) == 1
    assert res.artifacts["gate_outcome"] == "STOP"
    assert res.artifacts["gate_decision"] is None
    assert res.artifacts["gate_rejection"]["reason"] == "Label response is malformed"


def test_every_raising_gate_filter_runs_inside_the_rescued_block():
    """decide, systemone_readout and label_readout run only inside the block whose rescue records STOP."""
    tasks = yaml.safe_load((ANSIBLE_DIR / "roles" / "gate" / "tasks" / "main.yml").read_text(encoding="utf-8"))
    raising = ("closed_loop_gate.decide(", "closed_loop_gate.systemone_readout(", "closed_loop_gate.label_readout(")
    rescued = [t for t in tasks if "block" in t and "rescue" in t and any(
        f in json.dumps(t["block"]) for f in raising)]
    assert len(rescued) == 1
    inside = json.dumps(rescued[0]["block"])
    assert all(f in inside for f in raising)
    outside = json.dumps([t for t in tasks if t is not rescued[0]])
    assert not any(f in outside for f in raising)
    assert "gate_label_malformed" in json.dumps(rescued[0]["rescue"])


def _policy_with(tmp_path, name, value_text):
    """A copy of the run policy with one parameter value replaced, written as YAML text."""
    text = (ANSIBLE_DIR / POLICY_FILE).read_text(encoding="utf-8")
    head, rest = text.split(f"  {name}:\n", 1)
    line, tail = rest.split("\n", 1)
    assert line.strip().startswith("value:"), line
    path = tmp_path / "policy.yml"
    path.write_text(f"{head}  {name}:\n    value: {value_text}\n{tail}", encoding="utf-8")
    return str(path)


@pytest.mark.parametrize(
    "name, value_text",
    [
        ("min_act_probability", "1.5"),
        ("confidence_floor", "-0.1"),
        ("confidence_floor", ".nan"),
        ("probability_sum_tolerance", ".nan"),
        ("label_mass_floor", ".inf"),
    ],
    ids=["above-one", "negative", "nan-floor", "nan-tolerance", "inf-floor"],
)
def test_gate_stops_on_an_invalid_policy(name, value_text, inbox, gate_vars, run_playbook, sample_request, tmp_path):
    """A misconfigured policy ends every request as a recorded STOP, never ACT.

    Either check may catch a NaN (the schema check sees it after templating,
    the parameter check in plain Python), so only the common prefix is pinned.
    """
    inbox.load(labels={sample_request["request_id"]: chat_from_probs({"ACT": 0.951229, "REVIEW": 0.048})})
    res = run_playbook("gate.yml", gate_vars(sample_request, policy_file=_policy_with(tmp_path, name, value_text)))
    assert res.rc == 0, res.stdout
    assert res.artifacts["gate_outcome"] == "STOP"
    assert res.artifacts["gate_decision"] is None
    assert res.artifacts["gate_rejection"]["reason"].startswith("Gate policy failed validation")
    assert res.artifacts["gate_rejection"]["request_id"] == sample_request["request_id"]


UNPINNED = [
    "", "  ", "main", "Latest", "unpinned", "dev", "v2", "refs/heads/main", "HEAD~1", "0123abc",
    DECISION_REVISION.upper(), DECISION_REVISION[:-1],
]


@pytest.mark.parametrize("revision", UNPINNED)
@pytest.mark.parametrize("generation", GENERATIONS)
def test_gate_stops_without_a_pinned_revision(generation, revision, fake_decision, gate_vars, run_playbook, sample_request):
    """Endpoint mode fails closed without a pinned revision, and never calls the Decision slot."""
    fake_decision.body = decision_body(generation, "ACT")
    ev = endpoint_vars(gate_vars, sample_request, fake_decision, generation, decision_revision=revision)
    res = run_playbook("gate.yml", ev, envvars=DECISION_ENV)
    assert res.rc == 0, res.stdout
    assert fake_decision.requests == []
    assert res.artifacts["gate_outcome"] == "STOP"
    assert res.artifacts["gate_decision"] is None
    assert res.artifacts["gate_rejection"]["reason"].startswith("Endpoint mode needs a pinned decision_revision")
    assert res.artifacts["gate_rejection"]["request_id"] == sample_request["request_id"]


def test_gate_revision_pattern_is_the_profile_allowlist():
    """The role's revision test and services/runner/profile.py use one pattern."""
    from runner.profile import REVISION_RE

    tasks = (ANSIBLE_DIR / "roles" / "gate" / "tasks" / "main.yml").read_text(encoding="utf-8")
    assert f"is match('{REVISION_RE.pattern}')" in tasks
    assert "'unpinned'" not in tasks


def test_gate_stops_a_skip_table_request_without_a_pinned_revision(fake_decision, gate_vars, run_playbook, sample_request):
    """The refusal covers every request in endpoint mode, not only those that reach the Decision call."""
    req = {**sample_request, "risk_class": "write_high"}
    ev = gate_vars(req, label_source="endpoint", decision_endpoint=fake_decision.url, decision_revision="")
    res = run_playbook("gate.yml", ev, envvars=DECISION_ENV)
    assert res.rc == 0, res.stdout
    assert fake_decision.requests == []
    assert res.artifacts["gate_outcome"] == "STOP"
    assert res.artifacts["gate_rejection"]["reason"].startswith("Endpoint mode needs a pinned decision_revision")


def test_recorded_labels_need_no_revision(inbox, gate_vars, run_playbook, sample_request, label_body):
    """The offline replay reads recorded labels and records the tape set, so no revision is needed."""
    inbox.load(labels={sample_request["request_id"]: label_body("ACT")})
    res = run_playbook("gate.yml", gate_vars(sample_request, decision_revision=""))
    assert res.rc == 0, res.stdout
    assert res.artifacts["gate_outcome"] == "ACT"
    assert res.artifacts["gate_decision"]["model_revision"].startswith("recorded-labels@")


def test_recorded_labels_stay_decision_2_0(inbox, gate_vars, run_playbook, sample_request, label_body):
    """The published replay reads recorded Decision 2.0 labels whatever decision_generation says."""
    inbox.load(labels={sample_request["request_id"]: label_body("ACT")})
    res = run_playbook("gate.yml", gate_vars(sample_request, decision_generation="2.5"))
    assert res.rc == 0, res.stdout
    assert res.artifacts["gate_outcome"] == "ACT"
    assert res.artifacts["gate_decision"]["model_revision"].startswith("recorded-labels@")


def test_unknown_generation_fails_the_job(fake_decision, gate_vars, run_playbook, sample_request):
    """An operator setting outside 2.0 and 2.5 is a configuration error, not a request to read."""
    fake_decision.body = decision_body("2.0", "ACT")
    res = run_playbook("gate.yml", endpoint_vars(gate_vars, sample_request, fake_decision, "3.0"), envvars=DECISION_ENV)
    assert res.rc != 0
    assert fake_decision.requests == []
    assert res.artifacts.get("gate_outcome") in (None, "STOP")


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

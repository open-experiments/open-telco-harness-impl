"""Run dispatcher, approved playbook roles, verify, rollback, and stage demotion against the mocks."""

from __future__ import annotations

import copy
import json

import pytest

from jobs_support import (
    APPROVE,
    DEVICES,
    gate_artifacts,
    job_vars,
    make_request,
    stage_register_at,
)


def _device_writes(stack):
    return [(w["op"], w["effect"]) for w in stack.writes("device")]


def _pristine(name="pe7") -> dict:
    dev = copy.deepcopy(DEVICES[name])
    dev.update(fix_applied=False, traffic_drained=False)
    return dev


def _run(stack, run_playbook, req, outcome="ACT", **extra):
    ev = job_vars(stack, req, stage_register_at("act"), **gate_artifacts(req, outcome), **extra)
    return run_playbook("run.yml", ev)


def _next(stack, run_playbook, playbook, req, prior, outcome="ACT", **extra):
    ev = job_vars(stack, req, stage_register_at("act"), **gate_artifacts(req, outcome), **prior, **extra)
    return run_playbook(playbook, ev)


def _no_tokens(result, tokens):
    blob = json.dumps(result.artifacts) + result.stdout
    for value in tokens.values():
        assert value not in blob


# ---------------------------------------------------------------- dispatcher refusals


def test_unapproved_playbook_refused(stack, run_playbook):
    stack.load_scenario()
    req = make_request("req-3107-0501", "pb-bgp-soft-reset")
    req["playbook_id"] = "pb-unknown"
    res = _run(stack, run_playbook, req)
    assert res.rc != 0
    assert "playbook not approved" in res.stdout
    assert res.artifacts["run"]["status"] == "failed"
    assert stack.writes("device") == []


def test_missing_parameter_fails_before_any_write(stack, run_playbook):
    stack.load_scenario()
    req = make_request("req-3107-0502", "pb-bgp-soft-reset", params={"device": "pe7"})
    res = _run(stack, run_playbook, req)
    assert res.rc != 0
    assert "missing required arguments: neighbor" in res.stdout
    assert stack.writes("device") == []


@pytest.mark.parametrize(
    "change",
    [
        {"params": {"device": "pe7", "neighbor": "192.0.2.2", "command": "reload"}},  # extra parameter
        {"params": {"device": "pe7", "neighbor": "192.0.2.2 ; reload"}},  # not a plain value
        {"params": {"device": "../pe7", "neighbor": "192.0.2.2"}},  # not a device name
        {"risk_class": "read"},  # class does not match the approved playbook
    ],
    ids=["extra-param", "unsafe-value", "bad-device", "class-mismatch"],
)
def test_bad_request_refused_before_any_write(stack, run_playbook, change):
    stack.load_scenario()
    req = make_request("req-3107-0503", "pb-bgp-soft-reset", **change)
    res = _run(stack, run_playbook, req)
    assert res.rc != 0
    assert stack.writes("device") == []


@pytest.mark.parametrize("outcome,approval", [("REVIEW", None), ("REVIEW", {"role": "approver", "decision": "reject", "decided_at": "t"}),
                                              ("NOTIFY", None), ("LOOK", None), ("STOP", None)])
def test_run_needs_act_or_approved_review(stack, run_playbook, outcome, approval):
    stack.load_scenario()
    req = make_request("req-3107-0504", "pb-bgp-soft-reset")
    extra = {"approval": approval} if approval else {}
    res = _run(stack, run_playbook, req, outcome, **extra)
    assert res.rc != 0
    assert stack.writes("device") == []


def test_gate_decision_for_another_request_refused(stack, run_playbook):
    stack.load_scenario()
    req = make_request("req-3107-0505", "pb-bgp-soft-reset")
    other = make_request("req-3107-0599", "pb-bgp-soft-reset")
    ev = job_vars(stack, req, stage_register_at("act"), **gate_artifacts(other, "ACT"))
    res = run_playbook("run.yml", ev)
    assert res.rc != 0
    assert stack.writes("device") == []


# ---------------------------------------------------------------- run and verify


def test_bgp_soft_reset_then_verify(stack, run_playbook, tokens):
    stack.load_scenario()
    req = make_request("req-3107-0601", "pb-bgp-soft-reset")
    res = _run(stack, run_playbook, req)
    assert res.rc == 0, res.stdout[-3000:]
    run = res.artifacts["run"]
    assert run["status"] == "success" and run["snapshot_id"] == "snap-0001"
    assert run["read_back_before"] == {"neighbor": "192.0.2.2", "neighbor_state": "Idle", "prefixes_accepted": None}
    assert _device_writes(stack) == [("snapshot", "applied"), ("bgp_soft_reset", "applied")]
    assert all(w["actor_token_kind"] == "write" for w in stack.writes("device"))

    ver = _next(stack, run_playbook, "verify.yml", req, {"run": run})
    assert ver.rc == 0, ver.stdout[-3000:]
    assert ver.artifacts["verify"] == {"status": "success", "read_back": {"neighbor": "192.0.2.2", "neighbor_state": "Established", "prefixes_accepted": None}}
    assert len(stack.writes("device")) == 2  # verify only reads
    _no_tokens(res, tokens)
    _no_tokens(ver, tokens)


def _accepted_zero_devices():
    devices = copy.deepcopy(DEVICES)
    devices["pe7"]["bgp"]["neighbors"]["192.0.2.2"].update(
        state="Established", prefixes_received=1200, prefixes_accepted=0, capabilities=["route-refresh"])
    return devices


@pytest.mark.parametrize("verify_fails", [False, True])
def test_inbound_soft_reset_on_accepted_zero_session(verify_fails, stack, run_playbook):
    """Established, 0 prefixes accepted: verify passes only when the soft reset made the router accept them."""
    faults = {"device": {"pe7": {"verify_fails": True}}} if verify_fails else None
    stack.load_scenario(devices=_accepted_zero_devices(), faults=faults)
    req = make_request("req-3107-0604", "pb-bgp-soft-reset",
                       params={"device": "pe7", "neighbor": "192.0.2.2", "direction": "inbound"})
    res = _run(stack, run_playbook, req)
    assert res.rc == 0, res.stdout[-3000:]
    before = res.artifacts["run"]["read_back_before"]
    assert before == {"neighbor": "192.0.2.2", "neighbor_state": "Established", "prefixes_accepted": 0}
    ver = _next(stack, run_playbook, "verify.yml", req, {"run": res.artifacts["run"]})
    if verify_fails:
        assert ver.rc != 0
        assert ver.artifacts["verify"]["status"] == "failed"
        assert ver.artifacts["verify"]["read_back"]["prefixes_accepted"] == 0
    else:
        assert ver.rc == 0, ver.stdout[-3000:]
        assert ver.artifacts["verify"] == {"status": "success", "read_back": {
            "neighbor": "192.0.2.2", "neighbor_state": "Established", "prefixes_accepted": 1200}}


def test_interface_restart_then_verify(stack, run_playbook):
    stack.load_scenario()
    req = make_request("req-3107-0602", "pb-interface-restart")
    res = _run(stack, run_playbook, req)
    assert res.rc == 0, res.stdout[-3000:]
    assert _device_writes(stack) == [("snapshot", "applied"), ("interface_restart", "applied")]
    ver = _next(stack, run_playbook, "verify.yml", req, {"run": res.artifacts["run"]})
    assert ver.rc == 0, ver.stdout[-3000:]
    assert ver.artifacts["verify"]["read_back"] == {"interface": "eth1", "oper_status": "up", "crc_rising": False, "bfd": "up"}


def test_traffic_drain_after_approved_review(stack, run_playbook):
    stack.load_scenario()
    req = make_request("req-3107-0603", "pb-traffic-drain")
    approval = {"role": APPROVE["decided_by_role"], "decision": "approve", "decided_at": APPROVE["decided_at"]}
    res = _run(stack, run_playbook, req, "REVIEW", approval=approval)
    assert res.rc == 0, res.stdout[-3000:]
    assert _device_writes(stack) == [("snapshot", "applied"), ("traffic_drain", "applied")]
    ver = _next(stack, run_playbook, "verify.yml", req, {"run": res.artifacts["run"], "approval": approval}, "REVIEW")
    assert ver.rc == 0, ver.stdout[-3000:]
    assert ver.artifacts["verify"]["read_back"] == {"traffic_drained": True, "traffic_bps_total": 0}


# ---------------------------------------------------------------- failures


def test_verify_fails_then_rollback_restores(stack, run_playbook):
    stack.load_scenario(faults={"device": {"pe7": {"verify_fails": True}}})
    req = make_request("req-3107-0701", "pb-bgp-soft-reset")
    res = _run(stack, run_playbook, req)
    assert res.rc == 0, res.stdout[-3000:]
    assert _device_writes(stack) == [("snapshot", "applied"), ("bgp_soft_reset", "no_effect")]
    run = res.artifacts["run"]

    ver = _next(stack, run_playbook, "verify.yml", req, {"run": run})
    assert ver.rc != 0
    assert ver.artifacts["verify"] == {"status": "failed", "read_back": {"neighbor": "192.0.2.2", "neighbor_state": "Idle", "prefixes_accepted": None}}

    rb = _next(stack, run_playbook, "rollback.yml", req, {"run": run, "verify": ver.artifacts["verify"]})
    assert rb.rc == 0, rb.stdout[-3000:]
    assert rb.artifacts["rollback"] == {"status": "success"}
    assert _device_writes(stack)[-1] == ("restore", "applied")
    assert stack.device("pe7") == _pristine()


def test_interface_verify_fails_then_rollback(stack, run_playbook):
    stack.load_scenario(faults={"device": {"pe7": {"verify_fails": True}}})
    req = make_request("req-3107-0702", "pb-interface-restart")
    res = _run(stack, run_playbook, req)
    ver = _next(stack, run_playbook, "verify.yml", req, {"run": res.artifacts["run"]})
    assert ver.rc != 0 and ver.artifacts["verify"]["status"] == "failed"
    assert ver.artifacts["verify"]["read_back"]["crc_rising"] is True
    rb = _next(stack, run_playbook, "rollback.yml", req, {"run": res.artifacts["run"], "verify": ver.artifacts["verify"]})
    assert rb.rc == 0 and rb.artifacts["rollback"] == {"status": "success"}


@pytest.mark.parametrize(
    "faults",
    [{"device": {"pe7": {"action_fails": True}}}, {"writes": {"device": {"bgp_soft_reset": {"error": 500}}}}],
    ids=["action-fails", "write-fault"],
)
def test_action_failure_fails_run_and_changes_nothing(stack, run_playbook, faults):
    stack.load_scenario(faults=faults)
    req = make_request("req-3107-0703", "pb-bgp-soft-reset")
    res = _run(stack, run_playbook, req)
    assert res.rc != 0
    assert res.artifacts["run"]["status"] == "failed"
    assert res.artifacts["run"]["snapshot_id"] == "snap-0001"
    assert _device_writes(stack) == [("snapshot", "applied"), ("bgp_soft_reset", "failed")]
    assert stack.device("pe7") == _pristine()


def test_snapshot_failure_blocks_the_action(stack, run_playbook):
    stack.load_scenario(faults={"writes": {"device": {"snapshot": {"error": 503}}}})
    req = make_request("req-3107-0704", "pb-bgp-soft-reset")
    res = _run(stack, run_playbook, req)
    assert res.rc != 0
    assert res.artifacts["run"] == {"status": "failed", "snapshot_id": None, "read_back_before": {"neighbor": "192.0.2.2", "neighbor_state": "Idle", "prefixes_accepted": None}}
    assert _device_writes(stack) == [("snapshot", "failed")]


def test_restore_failure_reported(stack, run_playbook):
    stack.load_scenario(faults={"device": {"pe7": {"verify_fails": True, "restore_fails": True}}})
    req = make_request("req-3107-0705", "pb-bgp-soft-reset")
    res = _run(stack, run_playbook, req)
    ver = _next(stack, run_playbook, "verify.yml", req, {"run": res.artifacts["run"]})
    rb = _next(stack, run_playbook, "rollback.yml", req, {"run": res.artifacts["run"], "verify": ver.artifacts["verify"]})
    assert rb.rc != 0
    assert rb.artifacts["rollback"] == {"status": "failed"}
    assert _device_writes(stack)[-1] == ("restore", "failed")


def test_rollback_without_snapshot_fails(stack, run_playbook):
    stack.load_scenario()
    req = make_request("req-3107-0706", "pb-bgp-soft-reset")
    rb = _next(stack, run_playbook, "rollback.yml", req, {"run": {"status": "failed", "snapshot_id": None}})
    assert rb.rc != 0
    assert rb.artifacts["rollback"] == {"status": "failed"}
    assert stack.writes("device") == []


# ---------------------------------------------------------------- stage demotion


def test_stage_demote_drops_one_stage(run_playbook, tokens):
    register = stage_register_at("act")
    ev = {"stage_register": register, "stage_key": "closed-loop/write_low", "request_id": "req-3107-0801",
          "by_role": "SME", "demoted_at": "2026-11-09T11:00:00Z"}
    res = run_playbook("stage_demote.yml", ev)
    assert res.rc == 0, res.stdout[-3000:]
    out = res.artifacts["stage_register"]
    assert out["closed-loop/write_low"]["stage"] == "recommend"
    assert len(out["closed-loop/write_low"]["history"]) == 1
    entry = out["closed-loop/write_low"]["history"][0]
    assert entry["request_id"] == "req-3107-0801" and entry["by_role"] == "SME"
    assert {k: v for k, v in out.items() if k != "closed-loop/write_low"} == {k: v for k, v in register.items() if k != "closed-loop/write_low"}


@pytest.mark.parametrize("change", [{"by_role": "noc shift"}, {"stage_key": "closed-loop/admin"}, {"request_id": "req 1"}],
                         ids=["bad-role", "bad-key", "bad-request-id"])
def test_stage_demote_refuses_bad_input(run_playbook, tokens, change):
    ev = {"stage_register": stage_register_at("act"), "stage_key": "closed-loop/write_low", "request_id": "req-3107-0802",
          "by_role": "SME", "demoted_at": "2026-11-09T11:00:00Z", **change}
    res = run_playbook("stage_demote.yml", ev)
    assert res.rc != 0
    assert "stage_register" not in res.artifacts

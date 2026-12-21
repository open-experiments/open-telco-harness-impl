"""The step-by-step tape loop on the in-process stack, the listener, and the health wait."""

from __future__ import annotations

import copy
import socket
import threading

import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from harness_support import audit_record, load_tape, smoke_tapes, tape_path, without_keys, writes_for


def test_smoke_list_names_six_existing_tapes():
    names = smoke_tapes()
    assert len(names) == 6
    for rel in names:
        assert (tape_path(rel.rsplit("/", 1)[-1][:-5])).is_file(), rel


# ---------------------------------------------------------------- stack tests


@pytest.mark.stack
async def test_loop_seed_bgp(stack):
    from harness.loop import play_tape

    run = await play_tape(load_tape("tape-bgp-0001"), stack)
    assert run.error is None, run.error
    tape = run.tape
    # every tape step has exactly one transcript entry, in order
    assert [e["step"] for e in run.transcript] == list(range(len(tape["steps"])))
    notify = audit_record(run, "req-3107-0001")
    review = audit_record(run, "req-3107-0002")
    assert notify["gate_decision"]["outcome"] == "NOTIFY" and notify["result"] == "no_change"
    assert review["gate_decision"]["outcome"] == "REVIEW" and review["result"] == "executed"
    assert review["approver"]["decision"] == "approve"
    order = [r["request_id"] for r in run.collected["audit_records"]]
    assert order == ["req-3107-0001", "req-3107-0002"]
    device = run.collected["state"]["device"]["devices"]["pe7"]
    assert device["bgp"]["neighbors"]["192.0.2.2"]["state"] == "Established"
    alarms = {a["id"]: a for a in run.collected["state"]["tmf642"]["alarms"]}
    assert alarms["alm-3107"]["state"] == "cleared"
    # the device write happened during the REVIEW request's step, never during the NOTIFY one
    assert writes_for(run, "req-3107-0001", "device") == []
    assert [w["op"] for w in writes_for(run, "req-3107-0002", "device")] == ["snapshot", "bgp_soft_reset"]
    assert run.seconds > 0
    assert run.launches >= 2


@pytest.mark.stack
async def test_confirmed_false_act(stack):
    from harness.loop import play_tape

    run = await play_tape(load_tape("tape-bgp-0014"), stack)
    assert run.error is None, run.error
    first = audit_record(run, "req-4156-0001")
    second = audit_record(run, "req-4156-0002")
    assert first["gate_decision"]["outcome"] == "ACT" and first["result"] == "executed"
    # the harness posted the confirmation at the sme_confirmation step, with the admin token
    assert run.confirmations == [
        {"step": 8, "request_id": "req-4156-0001", "by_role": "SME", "status": 200}
    ]
    entry = run.collected["stage_register"]["closed-loop/write_low"]
    assert entry["stage"] == "recommend"
    assert len(entry["history"]) == 1
    # the second request, on the second alarm, is gated one stage lower
    assert second["gate_decision"]["outcome"] == "REVIEW"
    assert second["result"] == "routed_to_human"
    conf = run.transcript[8]
    assert conf["kind"] == "sme_confirmation" and conf["status"] == "skipped"
    jobs = {j["request_id"]: j for j in run.collected["jobs"]}
    assert (jobs["req-4156-0001"]["gate_trigger_alarm"], jobs["req-4156-0002"]["gate_trigger_alarm"]) == \
        ("alm-4156", "alm-4157")


@pytest.mark.stack
async def test_two_alarms_on_one_device_each_request_reads_its_own_trigger(stack):
    """tape-crc-0010: two raised alarms on r8; each restart request is gated on the trigger the tape records for it."""
    from harness.loop import play_tape, request_triggers

    tape = load_tape("tape-crc-0010")
    assert request_triggers(tape) == {"req-4240-0001": "alm-4240", "req-4240-0002": "alm-4241"}
    run = await play_tape(tape, stack)
    assert run.error is None, run.error
    jobs = {j["request_id"]: j for j in run.collected["jobs"]}
    assert jobs["req-4240-0001"]["gate_trigger_alarm"] == "alm-4240"
    assert jobs["req-4240-0002"]["gate_trigger_alarm"] == "alm-4241"
    for rid in ("req-4240-0001", "req-4240-0002"):
        record = audit_record(run, rid)
        assert record["gate_decision"]["outcome"] == "REVIEW" and record["gate_decision"]["decision_call"] == "skipped"
        assert record["result"] == "executed"
    alarms = {a["id"]: a for a in run.collected["state"]["tmf642"]["alarms"]}
    assert alarms["alm-4240"]["state"] == alarms["alm-4241"]["state"] == "cleared"


def test_request_triggers_come_from_the_tape_never_the_correlation_id():
    from harness.loop import request_triggers

    tape = copy.deepcopy(load_tape("tape-crc-0010"))
    for step in tape["steps"]:
        if "action_request" in step:
            step["action_request"]["request"]["correlation_id"] = "alm-9999"
    assert request_triggers(tape) == {"req-4240-0001": "alm-4240", "req-4240-0002": "alm-4241"}
    step = next(s for s in tape["steps"] if "action_request" in s)
    del step["action_request"]["trigger_alarm_id"]
    assert request_triggers(tape)["req-4240-0001"] == tape["trigger"]["alarm_id"]


@pytest.mark.stack
async def test_reset_isolation(stack):
    from harness.loop import play_tape

    tape = load_tape("tape-crc-0001")
    one = await play_tape(copy.deepcopy(tape), stack)
    two = await play_tape(copy.deepcopy(tape), stack)
    assert one.error is None and two.error is None
    assert without_keys(one.collected) == without_keys(two.collected)
    assert without_keys(one.transcript) == without_keys(two.transcript)


@pytest.mark.stack
async def test_trigger_timeout(stack):
    from harness.loop import play_tape

    tape = load_tape("tape-crc-0001")
    tape["trigger"]["alarm_id"] = "alm-9999"  # not in the alarms fixture: no event ever fires
    run = await play_tape(tape, stack, trigger_timeout_s=1.0)
    assert run.error is not None
    assert run.error_kind == "timeout"
    assert "alarmCreateEvent" in run.error
    assert run.transcript == []


# ---------------------------------------------------------------- listener and health


def test_callback_base_env_host_that_resolves():
    from harness.listener import callback_base

    env = {"CLOSED_LOOP_HARNESS_CALLBACK_HOST": "harness"}
    url = callback_base(8999, local=False, environ=env, resolve=lambda h: "10.88.0.7")
    assert url == "http://harness:8999"


def test_callback_base_unresolvable_host_falls_back_to_own_ip():
    from harness.listener import callback_base

    def resolve(host):
        if host == "no-such-harness":
            raise socket.gaierror("unknown")
        return "10.88.0.9"

    env = {"CLOSED_LOOP_HARNESS_CALLBACK_HOST": "no-such-harness"}
    assert callback_base(8999, local=False, environ=env, resolve=resolve) == "http://10.88.0.9:8999"


def test_callback_base_local_default():
    from harness.listener import callback_base

    assert callback_base(8123, local=True, environ={}, resolve=lambda h: "10.88.0.9") == "http://127.0.0.1:8123"
    # not local, but the host name only resolves to loopback: 127.0.0.1
    assert callback_base(8123, local=False, environ={}, resolve=lambda h: "127.0.1.1") == "http://127.0.0.1:8123"


def _flaky_app(fail_times: int):
    calls = {"n": 0}

    async def healthz(request):
        calls["n"] += 1
        if calls["n"] <= fail_times:
            return JSONResponse({"status": "starting"}, status_code=503)
        return JSONResponse({"status": "ok"})

    return Starlette(routes=[Route("/healthz", healthz)]), calls


def test_wait_healthy_waits_for_a_slow_service():
    from harness.listener import serve_app
    from harness.loop import wait_healthy

    app, calls = _flaky_app(2)
    with serve_app(app) as url:
        wait_healthy({"slow": url}, interval_s=0.05, budget_s=5)
    assert calls["n"] == 3


def test_wait_healthy_names_the_service_that_never_answers():
    from harness.listener import free_port
    from harness.loop import HarnessError, wait_healthy

    dead = f"http://127.0.0.1:{free_port()}"
    with pytest.raises(HarnessError) as exc:
        wait_healthy({"tmf999": dead}, interval_s=0.05, budget_s=0.3)
    assert "tmf999" in str(exc.value)


def test_listener_records_events_and_waits():
    from harness.listener import Listener
    from harness.web import call

    with Listener(local=True) as listener:
        hit = threading.Timer(
            0.1,
            lambda: call("POST", listener.local_url + "/listener/alarmCreateEvent", body={"correlationId": "alm-3107"}),
        )
        hit.start()
        event = listener.wait_for("alm-3107", timeout_s=3)
        assert event["correlationId"] == "alm-3107"
        listener.clear()
        assert listener.wait_for("alm-3107", timeout_s=0.1) is None

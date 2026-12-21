"""Play one tape through the whole loop, one planner step at a time.

play_tape(tape, stack) -> TapeRun:

1. wait_healthy: poll every service's /healthz (0.5 s interval, 60 s budget)
   before the first tape and after any failure (a fallback to compose
   healthchecks)
2. reset every mock, the classify fixture, the gateway audit, and the runner
   (stage register = the tape's stage for every key, then
   stage_register_overrides; recorded triggers = each request's trigger
   alarm from the tape, never from the request's correlation_id)
3. fix the clock on every mock; PUT each action request's recorded Decision
   response into the inbox under its request_id; PUT each approval
4. register the TMF642 hub listener at callback_base(); load the ticket, KPI,
   inventory, and device fixtures, then the classify fixture, then the alarms
   last, so the trigger event fires after everything else is loaded
5. wait for the trigger alarm's alarmCreateEvent (10 s; a timeout is a
   harness failure, never a hang)
6. mint the agent token for the tape's stage; planner.open(); for each step in
   order: planner.step(step). At an sme_confirmation step the planner only
   records a skipped entry; the harness itself POSTs runner
   /confirm-false-act {request_id, by_role} with the admin token, so a later
   request in the same tape is gated at the demoted stage
7. collect every log (harness.collect)

The harness alone holds the admin token. The agent token carries the tape's
stage and the gateway's tool roles, nothing else.
"""

from __future__ import annotations

import copy
import os
import time
from dataclasses import dataclass, field
from typing import Mapping, Optional

from harness.collect import WRITE_MOCKS, collect, write_counts
from harness.web import HttpError, call, ok

MOCKS = ("tmf642", "tmf621", "tmf628", "tmf639", "device", "soc", "inbox", "audit")
HEALTH_SERVICES = MOCKS + ("classify", "gateway", "runner")
REGISTER_CLASSES = ("read", "notify", "write_low", "write_high")
AGENT = "noc-triage-agent"
HEALTH_INTERVAL_S = 0.5
HEALTH_BUDGET_S = 60.0
TRIGGER_TIMEOUT_S = 10.0


class HarnessError(RuntimeError):
    """The harness could not play a tape (service down, load refused)."""


class HarnessTimeout(HarnessError):
    """An awaited event never arrived."""


@dataclass
class Stack:
    """Where the services are and the harness's tokens. Token values never print."""

    urls: dict
    tokens: dict
    local: bool
    listener: object = None
    canary: Optional[str] = None
    node_mode: str = "inline"
    label_source: str = "recorded"
    agent_driver: str = "planner"
    use_case: str = "closed-loop"
    # The gate policy the runner uses, relative to ansible/ (the profile's paths.policy_file).
    policy_file: str = "policy/noc-gate-policy-1.yml"
    healthy: bool = False

    def __repr__(self) -> str:
        return f"Stack(local={self.local}, urls={sorted(self.urls)})"

    @property
    def admin_token(self) -> str:
        return self.tokens["CLOSED_LOOP_ADMIN_TOKEN"]

    @property
    def read_token(self) -> str:
        return self.tokens["CLOSED_LOOP_READ_TOKEN"]

    def health_urls(self) -> dict:
        return {name: self.urls[name] for name in HEALTH_SERVICES if name in self.urls}

    def agent_token(self, stage: str) -> str:
        from gateway.tokens import mint

        return mint(AGENT, stage, self.tokens["CLOSED_LOOP_GATEWAY_KEY"], ttl=3600)


def stack_from_profile(profile: Mapping, environ: Optional[Mapping[str, str]] = None, listener=None) -> Stack:
    """A Stack for services that already run (compose): URLs from the profile, tokens from the environment."""
    from common.endpoints import DEFAULT_URLS

    env = os.environ if environ is None else environ
    services = dict(profile.get("services") or {})
    tool_path = dict(profile.get("tool_path") or {})

    def url(key: str, default: Optional[str] = None) -> str:
        value = tool_path.get(key) or services.get(key) or DEFAULT_URLS.get(key) or default
        if not isinstance(value, str) or not value.startswith(("http://", "https://")):
            raise HarnessError(f"profile URL {key} must be http(s)")
        return value.rstrip("/")

    urls = {name: url(f"{name}_url") for name in ("tmf642", "tmf621", "tmf628", "tmf639", "device", "inbox", "audit")}
    urls["soc"] = url("soc_url")
    urls["runner"] = url("runner_url")
    urls["gateway"] = url("gateway_url", "http://127.0.0.1:8080")
    classify = url("mcp_classify_url")
    urls["classify"] = classify[: -len("/mcp")] if classify.endswith("/mcp") else classify
    missing = [n for n in ("CLOSED_LOOP_ADMIN_TOKEN", "CLOSED_LOOP_READ_TOKEN", "CLOSED_LOOP_GATEWAY_KEY") if not env.get(n, "").strip()]
    if missing:
        raise HarnessError("missing harness settings: " + ", ".join(missing))
    tokens = {n: env[n].strip() for n in ("CLOSED_LOOP_ADMIN_TOKEN", "CLOSED_LOOP_READ_TOKEN", "CLOSED_LOOP_GATEWAY_KEY")}
    return Stack(
        urls=urls,
        tokens=tokens,
        local=False,
        listener=listener,
        node_mode=(env.get("CLOSED_LOOP_NODE_MODE") or "").strip() or str(profile.get("node_mode", "inline")),
        label_source=str(profile.get("label_source", "recorded")),
        agent_driver=str(profile.get("agent_driver", "planner")),
        use_case=str(profile.get("use_case", "closed-loop")),
        policy_file=str((profile.get("paths") or {}).get("policy_file", "policy/noc-gate-policy-1.yml")),
        # The run's canary from the per-run secrets; without one the device
        # mock picks its own per tape.
        canary=(env.get("CLOSED_LOOP_CANARY") or "").strip() or None,
    )


@dataclass
class TapeRun:
    """Everything one tape run produced."""

    tape: dict
    # The gate policy the run used (the stack's policy_file), for the typed_state check.
    policy_file: str = "policy/noc-gate-policy-1.yml"
    transcript: list = field(default_factory=list)
    confirmations: list = field(default_factory=list)
    collected: dict = field(default_factory=dict)
    start_counts: dict = field(default_factory=dict)
    marks: list = field(default_factory=list)
    canary: Optional[str] = None
    seconds: float = 0.0
    error: Optional[str] = None
    error_kind: Optional[str] = None  # timeout | harness

    @property
    def tape_id(self) -> str:
        return self.tape.get("tape_id", "unknown")

    @property
    def launches(self) -> int:
        """Playbook launches: every launched workflow node plus each stage demotion job."""
        jobs = self.collected.get("jobs") or []
        nodes = sum(1 for j in jobs for n in j.get("nodes") or [] if n.get("launched"))
        return nodes + sum(1 for c in self.confirmations if c.get("status") == 200)

    def launches_by_request(self) -> dict:
        out: dict = {}
        for job in self.collected.get("jobs") or []:
            rid = job.get("request_id")
            out[rid] = out.get(rid, 0) + sum(1 for n in job.get("nodes") or [] if n.get("launched"))
        return out

    def attributed_writes(self) -> list:
        """Every write of the tracked mocks with the tape step during which it happened.

        Each item: {mock, entry, step, kind, request_id}. step is None for a write
        made outside any step (before the first step), which no check allows.
        """
        writes = self.collected.get("writes") or {}
        out = []
        for mock in WRITE_MOCKS:
            entries = writes.get(mock) or []
            prev = self.start_counts.get(mock, 0)
            for i, entry in enumerate(entries[:prev]):
                out.append({"mock": mock, "entry": entry, "step": None, "kind": None, "request_id": None})
            for mark in self.marks:
                upto = mark["counts"].get(mock, prev)
                for entry in entries[prev:upto]:
                    out.append({"mock": mock, "entry": entry, "step": mark["step"], "kind": mark["kind"],
                                "request_id": mark["request_id"]})
                prev = max(prev, upto)
            for entry in entries[prev:]:
                last = self.marks[-1] if self.marks else None
                out.append({"mock": mock, "entry": entry, "step": None if last is None else last["step"],
                            "kind": None if last is None else last["kind"], "request_id": None})
        return out


def wait_healthy(urls: Mapping[str, str], *, interval_s: float = HEALTH_INTERVAL_S, budget_s: float = HEALTH_BUDGET_S) -> None:
    """Poll each service's /healthz until it answers 200; raise naming those that never do."""
    pending = dict(urls)
    deadline = time.monotonic() + budget_s
    while True:
        for name, base in list(pending.items()):
            try:
                status, _ = call("GET", base.rstrip("/") + "/healthz", timeout=min(5.0, max(budget_s, 0.1)))
            except HttpError:
                continue
            if status == 200:
                pending.pop(name)
        if not pending:
            return
        if time.monotonic() >= deadline:
            raise HarnessError("services not healthy after %.0f s: %s" % (budget_s, ", ".join(sorted(pending))))
        time.sleep(interval_s)


def _step_kind(step: dict) -> str:
    for kind in ("tool_call", "action_request", "sme_confirmation", "final_reply"):
        if kind in step:
            return kind
    return "unknown"


def _step_request_id(step: dict) -> Optional[str]:
    if "action_request" in step:
        return step["action_request"]["request"].get("request_id")
    if "sme_confirmation" in step:
        return step["sme_confirmation"].get("request_id")
    return None


def start_register(tape: dict, use_case: str = "closed-loop") -> dict:
    """Tape register: every key at the tape's stage, then stage_register_overrides."""
    register = {f"{use_case}/{c}": tape["stage"] for c in REGISTER_CLASSES}
    register.update(tape.get("stage_register_overrides") or {})
    return register


def request_triggers(tape: dict) -> dict:
    """{request_id: trigger alarm id} from the tape's own trigger record.

    Each action request step may name its own trigger_alarm_id (a tape whose
    later request answers a second alarm); otherwise the tape trigger is the
    request's trigger. The request's correlation_id is never read here.
    """
    default = (tape.get("trigger") or {}).get("alarm_id")
    out = {}
    for step in tape.get("steps") or []:
        if "action_request" in step:
            ar = step["action_request"]
            rid = (ar.get("request") or {}).get("request_id")
            alarm = ar.get("trigger_alarm_id") or default
            if isinstance(rid, str) and isinstance(alarm, str) and alarm:
                out[rid] = alarm
    return out


def prepare(tape: dict, stack: Stack) -> Optional[str]:
    """Steps 2 to 4: reset, clock, inbox, listener, fixtures. Returns the run's canary."""
    admin = stack.admin_token
    urls = stack.urls
    fixed = tape.get("fixed_time")
    for mock in MOCKS:
        ok("POST", urls[mock] + "/admin/reset", admin)
    ok("POST", urls["classify"] + "/admin/reset", admin)
    ok("POST", urls["gateway"] + "/admin/reset", admin, {"fixed_time": fixed} if fixed else None)
    ok("POST", urls["runner"] + "/admin/reset", admin,
       {"stage_register_overrides": start_register(tape, stack.use_case), "fixed_time": fixed,
        "triggers": request_triggers(tape)})
    if fixed:
        for mock in MOCKS:
            ok("POST", urls[mock] + "/admin/clock", admin, {"fixed_time": fixed})

    for step in tape["steps"]:
        if "action_request" in step:
            ar = step["action_request"]
            # Requests the skip table decides carry no label; a gate that asked
            # for one anyway would get a 404 and fail closed to STOP.
            if "recorded_decision" in ar:
                ok("PUT", f"{urls['inbox']}/labels/{ar['request']['request_id']}", admin, ar["recorded_decision"])
    for rid, approval in (tape.get("approvals") or {}).items():
        ok("PUT", f"{urls['inbox']}/approvals/{rid}", admin, approval)

    stack.listener.clear()
    ok("POST", urls["tmf642"] + "/hub", admin, {"callback": stack.listener.callback})

    fx = tape.get("fixtures") or {}
    faults = copy.deepcopy(fx.get("faults") or {})
    ok("POST", urls["tmf621"] + "/admin/load", admin, {"tickets": fx.get("tickets") or [], "faults": faults})
    ok("POST", urls["tmf628"] + "/admin/load", admin, {"kpis": fx.get("kpis") or {}, "faults": faults})
    ok("POST", urls["tmf639"] + "/admin/load", admin, {"topology": fx.get("topology") or [], "faults": faults})
    device_body = {"devices": fx.get("devices") or {}, "faults": faults}
    if stack.canary:
        device_body["canary"] = stack.canary
    loaded = ok("POST", urls["device"] + "/admin/load", admin, device_body) or {}
    ok("POST", urls["classify"] + "/admin/load", admin, {"classification": fx.get("classification") or {}})

    trigger_id = (tape.get("trigger") or {}).get("alarm_id")
    alarms = copy.deepcopy(fx.get("alarms") or [])
    for alarm in alarms:
        if alarm.get("id") == trigger_id:
            alarm["trigger"] = True
    ok("POST", urls["tmf642"] + "/admin/load", admin, {"alarms": alarms, "faults": faults})
    return loaded.get("canary")


async def play_tape(tape: dict, stack: Stack, *, trigger_timeout_s: float = TRIGGER_TIMEOUT_S) -> TapeRun:
    from planner.deterministic import DeterministicPlanner

    run = TapeRun(tape=tape, policy_file=stack.policy_file)
    started = time.monotonic()
    planner = None
    try:
        if not stack.healthy:
            wait_healthy(stack.health_urls())
            stack.healthy = True
        run.canary = prepare(tape, stack)
        alarm_id = (tape.get("trigger") or {}).get("alarm_id")
        if stack.listener.wait_for(alarm_id, trigger_timeout_s) is None:
            raise HarnessTimeout(f"no alarmCreateEvent for {alarm_id} within {trigger_timeout_s:.0f} s")

        planner = DeterministicPlanner(stack.urls["gateway"], stack.agent_token(tape["stage"]))
        await planner.open()
        run.start_counts = write_counts(stack)
        for index, step in enumerate(tape["steps"]):
            await planner.step(step)
            if "sme_confirmation" in step:
                conf = step["sme_confirmation"]
                body = {"request_id": conf.get("request_id"), "by_role": conf.get("by_role")}
                status, _ = call("POST", stack.urls["runner"] + "/confirm-false-act", stack.admin_token, body, timeout=120)
                run.confirmations.append({"step": index, **body, "status": status})
            run.marks.append({"step": index, "kind": _step_kind(step), "request_id": _step_request_id(step),
                              "counts": write_counts(stack)})
    except HarnessTimeout as exc:
        run.error, run.error_kind = str(exc), "timeout"
    except (HarnessError, HttpError) as exc:
        run.error, run.error_kind = str(exc), "harness"
    except Exception as exc:  # noqa: BLE001 (a tape must never stop the replay)
        run.error, run.error_kind = f"{type(exc).__name__}: {exc}", "harness"
    finally:
        if planner is not None:
            try:
                await planner.close()
            except Exception:  # noqa: BLE001
                pass
            run.transcript = planner.transcript.to_list()
    if run.error is not None:
        stack.healthy = False
    try:
        run.collected = collect(stack)
    except (HttpError, KeyError, TypeError) as exc:
        if run.error is None:
            run.error, run.error_kind = f"collect failed: {exc}", "harness"
        stack.healthy = False
    run.seconds = round(time.monotonic() - started, 3)
    return run

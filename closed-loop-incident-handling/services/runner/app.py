"""Runner HTTP API: the orchestrator end of the agent's only write path.

- POST /trigger (CLOSED_LOOP_RUNNER_TOKEN): body is an action request. A request_id
  seen before gives 409 and an audit record of the duplicate; otherwise the
  workflow runs synchronously and the reply leads with failure_first_summary,
  then request_id, outcome, result, job_id, status.
- GET /jobs/{job_id}, GET /jobs?request_id= (CLOSED_LOOP_READ_TOKEN): job records.
- POST /confirm-false-act {request_id, by_role} (CLOSED_LOOP_ADMIN_TOKEN): runs
  stage_demote.yml and stores the demoted runtime stage register.
- POST /admin/reset (CLOSED_LOOP_ADMIN_TOKEN): stage register from the policy file plus
  {stage_register_overrides, fixed_time?, tape_set_version?, triggers?}; clears jobs,
  seen request IDs, and recorded triggers.
- POST /admin/triggers {request_id: alarm_id, ...} (CLOSED_LOOP_ADMIN_TOKEN): records the
  trigger alarm for each request from the intake (the alarm event that opened
  the incident; in the replay, the tape trigger). The agent never holds this
  token, so it cannot choose the alarm.
- GET /admin/stage-register (CLOSED_LOOP_ADMIN_TOKEN), GET /healthz (no auth).

Workflows run one at a time (state is shared). Jobs get only the read and
write tokens (plus the Decision token in endpoint mode), as environment.

Each workflow run gets gate_trigger_alarm_id: the trigger alarm recorded for
its request_id, else "". The gate reads that alarm and stops the request when
it is empty or differs from the request's correlation_id, in every mode.
"""

from __future__ import annotations

import copy
import dataclasses
import hmac
import json
import os
import re
import tempfile
import threading
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import yaml
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from runner.graph import ansible_runner_launcher, load_graph, run_workflow
from runner.profile import Profile, load_profile
from runner.summary import summarize

ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
REGISTER_KEY_RE = re.compile(r"^closed-loop/(read|notify|write_low|write_high)$")
STAGES = ("shadow", "assist", "recommend", "act")
OWNER_ROLES = ("risk owner", "platform team", "SME", "business owner", "model owner")
TOKEN_ENV = {"runner": "CLOSED_LOOP_RUNNER_TOKEN", "read": "CLOSED_LOOP_READ_TOKEN", "admin": "CLOSED_LOOP_ADMIN_TOKEN", "write": "CLOSED_LOOP_WRITE_TOKEN"}
TIMESTAMP_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$")


def _error(status: int, message: str) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status)


def _check_token(request: Request, kind: str) -> Optional[JSONResponse]:
    expected = os.environ.get(TOKEN_ENV[kind], "").strip()
    if not expected:
        return _error(503, f"{TOKEN_ENV[kind]} is not set; refusing {kind} calls")
    scheme, _, presented = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not presented.strip():
        return _error(401, "A bearer token is required")
    if not hmac.compare_digest(presented.strip().encode("utf-8"), expected.encode("utf-8")):
        return _error(403, f"This endpoint needs the {kind} token")
    return None


async def _json_body(request: Request):
    raw = await request.body()
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        return None


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class RunnerState:
    def __init__(self, profile: Profile, project_dir: Path, private_root: Path, graph: dict):
        self.profile = profile
        self.project_dir = Path(project_dir)
        self.private_root = Path(private_root)
        self.graph = graph
        self.lock = threading.Lock()
        self.fixed_time: Optional[str] = None
        self.reset({})

    # -------------------------------------------------------------- state

    def base_register(self) -> dict:
        data = yaml.safe_load(self.profile.stage_register_file.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}

    def reset(self, overrides: dict) -> None:
        register = self.base_register()
        for key, stage in overrides.items():
            register.setdefault(key, {"stage": stage, "history": []})["stage"] = stage
        self.stage_register = register
        self.jobs: dict = {}
        self.seen: set = set()
        self.triggers: dict = {}
        self.counter = 0

    def token_env(self) -> dict:
        return {n: os.environ[n] for n in self.profile.job_token_vars() if os.environ.get(n, "").strip()}

    def launcher(self):
        return ansible_runner_launcher(self.project_dir, self.private_root, self.token_env())

    def workflow_vars(self, action_request) -> dict:
        ev = self.profile.job_extravars()
        ev["action_request"] = action_request
        ev["stage_register"] = copy.deepcopy(self.stage_register)
        rid = action_request.get("request_id") if isinstance(action_request, dict) else None
        # The recorded trigger for this request, never read from the request itself.
        ev["gate_trigger_alarm_id"] = self.triggers.get(rid, "") if isinstance(rid, str) else ""
        if self.fixed_time:
            ev["gate_fixed_time"] = self.fixed_time
        return ev

    # -------------------------------------------------------------- runs

    def run(self, action_request) -> dict:
        self.counter += 1
        job_id = f"job-{self.counter:04d}"
        result = run_workflow(
            self.graph,
            self.workflow_vars(action_request),
            project_dir=self.project_dir,
            private_root=self.private_root,
            node_mode=self.profile.node_mode,
            launcher=self.launcher(),
        )
        summary = summarize(result, action_request)
        request_id = action_request.get("request_id") if isinstance(action_request, dict) else None
        record = {
            "failure_first_summary": summary["failure_first_summary"],
            "job_id": job_id,
            "request_id": request_id if isinstance(request_id, str) else None,
            "outcome": summary["outcome"],
            "result": summary["result"],
            "status": result.status,
            "gate_decision": result.artifacts.get("gate_decision"),
            # The typed Decision State the gate built and sent (or would send), else null.
            "gate_state": result.artifacts.get("gate_state"),
            # The recorded trigger alarm the gate read for this request, else null.
            "gate_trigger_alarm": result.artifacts.get("gate_trigger_alarm"),
            "approval": result.artifacts.get("approval"),
            "nodes": [
                {"identifier": n.identifier, "type": n.type, "status": n.status, "launched": n.launched}
                for n in result.nodes
            ],
        }
        self.jobs[job_id] = {"record": record, "action_request": action_request}
        return record

    def jobs_for(self, request_id: str) -> list:
        return [j for j in self.jobs.values() if j["record"]["request_id"] == request_id]

    def post_audit(self, record: dict) -> bool:
        url = self.profile.services.get("audit_url")
        token = os.environ.get("CLOSED_LOOP_WRITE_TOKEN", "").strip()
        if not url or not token:
            return False
        req = urllib.request.Request(
            url + "/audit",
            data=json.dumps(record).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 (URL from the profile)
                return 200 <= resp.status < 300
        except (urllib.error.URLError, OSError):
            return False


def duplicate_audit_record(action_request: dict, request_id: str) -> dict:
    correlation = action_request.get("correlation_id")
    if not (isinstance(correlation, str) and ID_RE.fullmatch(correlation)):
        correlation = request_id
    return {
        "request_id": request_id,
        "correlation_id": correlation,
        "gate_decision": None,
        "approver": None,
        "jobs": [],
        "verify": None,
        "rollback": None,
        "alarm_clear": None,
        "ticket": {"id": None, "action": "none"},
        "result": "blocked",
        "failure_first_summary": f"Blocked: duplicate request_id {request_id}, not run again",
    }


# ------------------------------------------------------------------ routes


def _ansible_core_version() -> Optional[str]:
    from importlib import metadata

    try:
        return metadata.version("ansible-core")
    except metadata.PackageNotFoundError:
        return None


async def healthz(request: Request):
    """Liveness, plus the ansible-core that runs the jobs (the report records it)."""
    return JSONResponse({"status": "ok", "ansible_core": _ansible_core_version()})


async def trigger(request: Request):
    bad = _check_token(request, "runner")
    if bad:
        return bad
    st: RunnerState = request.app.state.runner
    body = await _json_body(request)
    if body is None:
        return _error(400, "The body must be a JSON action request")
    rid = body.get("request_id") if isinstance(body, dict) else None
    tracked = isinstance(rid, str) and ID_RE.fullmatch(rid) is not None

    def _run():
        with st.lock:
            if tracked and rid in st.seen:
                return None
            if tracked:
                st.seen.add(rid)
            return st.run(body)

    record = await run_in_threadpool(_run)
    if record is None:
        audit = duplicate_audit_record(body, rid)
        posted = await run_in_threadpool(st.post_audit, audit)
        return JSONResponse(
            {
                "failure_first_summary": audit["failure_first_summary"],
                "request_id": rid,
                "outcome": None,
                "result": "blocked",
                "job_id": None,
                "audit_recorded": posted,
            },
            status_code=409,
        )
    return JSONResponse({k: record[k] for k in ("failure_first_summary", "request_id", "outcome", "result", "job_id", "status")})


async def get_job(request: Request):
    bad = _check_token(request, "read")
    if bad:
        return bad
    job = request.app.state.runner.jobs.get(request.path_params["job_id"])
    if job is None:
        return _error(404, "No such job")
    return JSONResponse(job["record"])


async def list_jobs(request: Request):
    bad = _check_token(request, "read")
    if bad:
        return bad
    rid = request.query_params.get("request_id", "")
    st: RunnerState = request.app.state.runner
    jobs = st.jobs_for(rid) if rid else list(st.jobs.values())
    return JSONResponse({"jobs": [j["record"] for j in jobs]})


async def confirm_false_act(request: Request):
    bad = _check_token(request, "admin")
    if bad:
        return bad
    st: RunnerState = request.app.state.runner
    body = await _json_body(request)
    if not isinstance(body, dict):
        return _error(400, "The body must be {request_id, by_role}")
    rid, by_role = body.get("request_id"), body.get("by_role")
    if by_role not in OWNER_ROLES:
        return _error(400, f"by_role must be one of: {', '.join(OWNER_ROLES)}")
    if not (isinstance(rid, str) and ID_RE.fullmatch(rid)):
        return _error(400, "request_id is missing or malformed")

    def _demote():
        with st.lock:
            jobs = st.jobs_for(rid)
            if not jobs:
                return 404, {"error": f"No job for {rid}"}
            job = jobs[-1]
            if job["record"]["outcome"] != "ACT" or not job["record"]["gate_decision"]:
                return 409, {"error": "Only an ACT outcome can be confirmed as a false ACT"}
            risk_class = job["action_request"].get("risk_class")
            key = f"{st.profile.use_case}/{risk_class}"
            if key not in st.stage_register:
                return 409, {"error": f"No stage register entry {key}"}
            extravars = st.profile.job_extravars()
            extravars.update(
                {
                    "stage_register": copy.deepcopy(st.stage_register),
                    "stage_key": key,
                    "request_id": rid,
                    "by_role": by_role,
                    "demoted_at": st.fixed_time or _now(),
                }
            )
            rc, status, artifacts = st.launcher()("stage_demote.yml", extravars)
            new = artifacts.get("stage_register")
            if rc != 0 or status != "successful" or not isinstance(new, dict) or key not in new:
                return 500, {"error": "Failed: stage demotion job failed; stage register unchanged"}
            st.stage_register = new
            return 200, {"stage_key": key, "entry": new[key]}

    status, payload = await run_in_threadpool(_demote)
    return JSONResponse(payload, status_code=status)


def _triggers(value):
    """{request_id: alarm_id} with plain ids only, else None."""
    if not isinstance(value, dict) or len(value) > 1000:
        return None
    for rid, alarm in value.items():
        if not (isinstance(rid, str) and ID_RE.fullmatch(rid) and isinstance(alarm, str) and ID_RE.fullmatch(alarm)):
            return None
    return dict(value)


async def admin_triggers(request: Request):
    bad = _check_token(request, "admin")
    if bad:
        return bad
    st: RunnerState = request.app.state.runner
    body = await _json_body(request)
    triggers = _triggers(body)
    if triggers is None:
        return _error(400, "The body maps request_id to the trigger alarm id (plain ids)")

    def _record():
        with st.lock:
            st.triggers.update(triggers)
            return len(st.triggers)

    count = await run_in_threadpool(_record)
    return JSONResponse({"recorded": len(triggers), "total": count})


async def admin_reset(request: Request):
    bad = _check_token(request, "admin")
    if bad:
        return bad
    st: RunnerState = request.app.state.runner
    body = await _json_body(request)
    body = body if body is not None else {}
    if not isinstance(body, dict):
        return _error(400, "The body must be a JSON object")
    overrides = body.get("stage_register_overrides") or {}
    if not isinstance(overrides, dict) or any(
        not REGISTER_KEY_RE.match(str(k)) or v not in STAGES for k, v in overrides.items()
    ):
        return _error(400, "stage_register_overrides maps closed-loop/<risk_class> to a stage")
    fixed_time = body.get("fixed_time")
    if fixed_time is not None and not (isinstance(fixed_time, str) and TIMESTAMP_RE.match(fixed_time)):
        return _error(400, "fixed_time must be an RFC 3339 timestamp or null")
    version = body.get("tape_set_version")
    if version is not None and not (isinstance(version, str) and ID_RE.fullmatch(version)):
        return _error(400, "tape_set_version is malformed")
    triggers = _triggers(body.get("triggers") or {})
    if triggers is None:
        return _error(400, "triggers maps request_id to the trigger alarm id (plain ids)")

    def _reset():
        with st.lock:
            st.reset(overrides)
            st.triggers = triggers
            st.fixed_time = fixed_time
            if version:
                st.profile = dataclasses.replace(st.profile, tape_set_version=version)
            return st.stage_register

    register = await run_in_threadpool(_reset)
    return JSONResponse({"reset": True, "stage_register": register})


async def admin_stage_register(request: Request):
    bad = _check_token(request, "admin")
    if bad:
        return bad
    return JSONResponse(request.app.state.runner.stage_register)


def create_app(profile: Optional[Profile] = None, project_dir=None, private_root=None, graph: Optional[dict] = None) -> Starlette:
    profile = profile or load_profile()
    project_dir = Path(project_dir) if project_dir else profile.project_dir
    private_root = Path(private_root) if private_root else Path(tempfile.mkdtemp(prefix="closed-loop-runner-"))
    graph = graph or load_graph(profile.workflow_file)
    app = Starlette(
        routes=[
            Route("/healthz", healthz, methods=["GET"]),
            Route("/trigger", trigger, methods=["POST"]),
            Route("/jobs", list_jobs, methods=["GET"]),
            Route("/jobs/{job_id}", get_job, methods=["GET"]),
            Route("/confirm-false-act", confirm_false_act, methods=["POST"]),
            Route("/admin/reset", admin_reset, methods=["POST"]),
            Route("/admin/triggers", admin_triggers, methods=["POST"]),
            Route("/admin/stage-register", admin_stage_register, methods=["GET"]),
        ]
    )
    app.state.runner = RunnerState(profile, project_dir, private_root, graph)
    return app

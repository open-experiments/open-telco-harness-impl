"""Workflow test helpers: playbook runs, a live inbox, and a fake Decision endpoint.

This folder has no __init__.py on purpose (same rule as tests/mocks): a
tests/workflow package would collide with the closed-loop-incident-handling/workflow folder
once "." is on sys.path.

The core-version fixture is autouse: when CLOSED_LOOP_EXPECT_ANSIBLE_CORE is set (make
closed-loop-test-cores sets it per run), the session asserts that the ansible-core the
tests import and the ansible-playbook they launch are that exact version.
"""

from __future__ import annotations

import contextlib
import copy
import json
import math
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import ansible_runner
from mocks.common import FIXTURE_ID_RE
import pytest
import uvicorn
import yaml
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from wf_support import (
    ANSIBLE_DIR,
    DECISION_REVISION,
    GATE_SCHEMA,
    LABEL_PROBS,
    POLICY_FILE,
    SAMPLE_REQUEST,
    STAGE_REGISTER_FILE,
    TAPE_SET_VERSION,
    chat_from_probs,
    serve_app,
)

# The fixture project links to the real collections (ansible.utils ships its own
# tests); never collect anything under fixtures/.
collect_ignore = ["fixtures"]

# ---------------------------------------------------------------- core version


@pytest.fixture(scope="session", autouse=True)
def assert_ansible_core_version():
    expected = os.environ.get("CLOSED_LOOP_EXPECT_ANSIBLE_CORE", "").strip()
    if not expected:
        yield None
        return
    from ansible.release import __version__ as loaded

    assert loaded == expected, f"imported ansible-core {loaded}, expected {expected}"
    out = subprocess.run(["ansible-playbook", "--version"], capture_output=True, text=True, check=True).stdout
    first = out.splitlines()[0]
    assert f"[core {expected}]" in first, f"ansible-playbook reports {first!r}, expected core {expected}"
    yield expected


@pytest.fixture
def label_body():
    """label_body("ACT") -> chat body with that label at p 0.95."""

    def _make(label: str) -> dict:
        return chat_from_probs(LABEL_PROBS[label])

    return _make


class Inbox:
    """The real inbox mock on a free port, loaded through its admin API."""

    def __init__(self, url: str, admin_token: str):
        self.url = url
        self._admin = admin_token

    def _call(self, method: str, path: str, body=None):
        import urllib.request

        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            self.url + path,
            data=data,
            method=method,
            headers={"Authorization": f"Bearer {self._admin}", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read() or b"null")

    def load(self, labels=None, approvals=None, confirmations=None):
        return self._call(
            "POST",
            "/admin/load",
            {"labels": labels or {}, "approvals": approvals or {}, "confirmations": confirmations or {}},
        )


@pytest.fixture
def inbox(tokens):
    from mocks import inbox as inbox_mod

    with serve_app(inbox_mod.create_app()) as url:
        yield Inbox(url, tokens["CLOSED_LOOP_ADMIN_TOKEN"])


class FakeDecision:
    """A Decision server stand-in that records requests.

    Serves /v1/chat/completions (Decision 2.0) and /v1/systemone (Decision
    2.5) with the same status and body, so a test sets the body in the shape
    of the generation it exercises. ``raw_body`` replaces the JSON body with
    raw bytes (a body that is not JSON).
    """

    def __init__(self):
        self.requests: list = []
        self.status = 200
        self.body: dict = {}
        self.delay_s = 0.0
        self.raw_body: bytes | None = None

    def app(self):
        async def completions(request: Request):
            raw = await request.body()
            self.requests.append(
                {"path": request.url.path, "headers": dict(request.headers), "body": json.loads(raw or b"null")}
            )
            if self.delay_s:
                import asyncio

                await asyncio.sleep(self.delay_s)
            if self.status != 200:
                return JSONResponse({"error": {"message": "fake failure"}}, status_code=self.status)
            if self.raw_body is not None:
                from starlette.responses import Response

                return Response(self.raw_body, media_type="text/plain")
            return JSONResponse(self.body)

        return Starlette(
            routes=[
                Route("/v1/chat/completions", completions, methods=["POST"]),
                Route("/v1/systemone", completions, methods=["POST"]),
            ]
        )


@pytest.fixture
def fake_decision():
    fake = FakeDecision()
    with serve_app(fake.app()) as url:
        fake.url = url
        yield fake


# ---------------------------------------------------------------- playbook runs


def stage_register_at(stage: str) -> dict:
    reg = yaml.safe_load(STAGE_REGISTER_FILE.read_text(encoding="utf-8"))
    for entry in reg.values():
        entry["stage"] = stage
    return reg


@pytest.fixture
def sample_request():
    return copy.deepcopy(SAMPLE_REQUEST)


# The device the gate reads before the skip table (interface list and BGP peers).
GATE_DEVICES = {
    "pe7": {
        "local_as": 64500,
        "bgp": {"neighbors": {"192.0.2.2": {"state": "Idle", "remote_as": 64501, "prefixes_received": 0},
                              "192.0.2.6": {"state": "Established", "remote_as": 64502, "prefixes_received": 80}}},
        "interfaces": {"eth1": {"oper_status": "up", "crc_errors": 1200, "crc_rising": True, "bfd": "down",
                                "traffic_bps": 5000000},
                       "eth2": {"oper_status": "up", "crc_errors": 0, "crc_rising": False, "bfd": "up",
                                "traffic_bps": 3000000}},
    },
    "pe8": {
        "local_as": 64500,
        "bgp": {"neighbors": {"192.0.2.10": {"state": "Established", "remote_as": 64503, "prefixes_received": 40}}},
        "interfaces": {"eth1": {"oper_status": "up", "crc_errors": 0, "crc_rising": False, "bfd": "up",
                                "traffic_bps": 1000}},
    },
}


class Records:
    """The real TMF642, TMF621 and device mocks the gate reads before the skip table and for the State."""

    def __init__(self, urls: dict, admin_token: str):
        self.urls = urls
        self._admin = admin_token

    def _call(self, name: str, path: str, body):
        import urllib.request

        req = urllib.request.Request(
            self.urls[name] + path,
            data=json.dumps(body).encode(),
            method="POST",
            headers={"Authorization": f"Bearer {self._admin}", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read() or b"null")

    def load(self, alarms: list, tickets: list | None = None, faults: dict | None = None,
             devices: dict | None = None):
        for name in ("tmf642", "tmf621", "device"):
            self._call(name, "/admin/reset", {})
            self._call(name, "/admin/clock", {"fixed_time": "2026-11-09T10:15:00Z"})
        self._call("tmf642", "/admin/load", {"alarms": alarms, "faults": faults or {}})
        self._call("tmf621", "/admin/load", {"tickets": tickets or [], "faults": faults or {}})
        device_faults = {k: v for k, v in (faults or {}).items() if k == "device"}
        self._call("device", "/admin/load", {"devices": GATE_DEVICES if devices is None else devices,
                                             "faults": device_faults})


def trigger_alarm(request: dict, **overrides) -> dict:
    """The trigger alarm for a request: id = correlation id, alarmed object = its device."""
    device = ((request.get("proposed_step") or {}).get("parameters") or {}).get("device", "pe7") \
        if isinstance(request, dict) else "pe7"
    alarm = {
        "id": request.get("correlation_id", "inc-3107") if isinstance(request, dict) else "inc-3107",
        "perceivedSeverity": "major",
        "alarmType": "communicationsAlarm",
        "probableCause": "transmissionError",
        "specificProblem": "CRC errors rising on eth1",
        "specificProblemCode": "crc-errors-rising",
        "counterDeltas": [{"name": "in-crc-errors", "delta": 1875, "window": "PT1M", "interface": "eth1"}],
        "alarmedObject": {"id": device, "@referredType": "Resource"},
    }
    alarm.update(overrides)
    return alarm


@pytest.fixture
def records(tokens):
    from mocks import device as device_mod
    from mocks import tmf621 as tmf621_mod
    from mocks import tmf642 as tmf642_mod

    with serve_app(tmf642_mod.create_app()) as alarms_url, serve_app(tmf621_mod.create_app()) as tickets_url, \
            serve_app(device_mod.create_app()) as device_url:
        yield Records({"tmf642": alarms_url, "tmf621": tickets_url, "device": device_url},
                      tokens["CLOSED_LOOP_ADMIN_TOKEN"])


@pytest.fixture
def gate_vars(inbox, records):
    """Extra vars the runner passes every job (recorded mode, every class at act).

    Loads the TMF642, TMF621 and device mocks with the request's trigger
    alarm (and ``alarms``/``tickets``/``devices`` when given), so the gate can
    run its checks and build the typed State. ``gate_trigger_alarm_id`` is
    the trigger the runner recorded: by default the request's correlation_id
    (as the harness records the tape trigger); pass it to override, or ""
    for a run with no recorded trigger.
    """

    def _make(request: dict, *, stage: str = "act", label_source: str = "recorded", decision_endpoint: str = "",
              alarms: list | None = None, tickets: list | None = None, faults: dict | None = None,
              devices: dict | None = None, **extra) -> dict:
        safe_alarm = isinstance(request, dict) and isinstance(request.get("correlation_id"), str) \
            and FIXTURE_ID_RE.match(request["correlation_id"])
        records.load(alarms if alarms is not None else ([trigger_alarm(request)] if safe_alarm else []), tickets,
                     faults, devices)
        ev = {
            "tmf642_url": records.urls["tmf642"],
            "tmf621_url": records.urls["tmf621"],
            "device_url": records.urls["device"],
            "gate_trigger_alarm_id": request["correlation_id"] if safe_alarm else "",
            "action_request": request,
            "use_case": "closed-loop",
            "policy_file": POLICY_FILE,
            "stage_register": stage_register_at(stage),
            "gate_schema_path": str(GATE_SCHEMA),
            "label_source": label_source,
            "inbox_url": inbox.url,
            "decision_endpoint": decision_endpoint,
            "decision_model": "otel-decision",
            "decision_revision": DECISION_REVISION,
            "decision_timeout_s": 5,
            "tape_set_version": TAPE_SET_VERSION,
        }
        ev.update(extra)
        return ev

    return _make


class PlaybookResult:
    def __init__(self, rc: int, status: str, artifacts: dict, stdout: str):
        self.rc = rc
        self.status = status
        self.artifacts = artifacts
        self.stdout = stdout


@pytest.fixture
def run_playbook(tokens, tmp_path):
    """run_playbook(playbook, extravars, project_dir=ANSIBLE_DIR) -> PlaybookResult."""

    def _run(playbook: str, extravars: dict, project_dir: Path = ANSIBLE_DIR, envvars: dict | None = None) -> PlaybookResult:
        pdd = tempfile.mkdtemp(prefix="pdd-", dir=tmp_path)
        env = dict(tokens)
        env.update(envvars or {})
        try:
            r = ansible_runner.run(
                private_data_dir=pdd,
                project_dir=str(project_dir),
                playbook=playbook,
                extravars=extravars,
                envvars=env,
                quiet=True,
            )
            artifacts = {}
            for ev in r.events:
                if ev.get("event") == "playbook_on_stats":
                    artifacts = ev.get("event_data", {}).get("artifact_data", {}) or {}
            stdout = r.stdout.read() if r.stdout else ""
            return PlaybookResult(r.rc, r.status, artifacts, stdout)
        finally:
            shutil.rmtree(pdd, ignore_errors=True)

    return _run


# ---------------------------------------------------------------- mock stack


@pytest.fixture(scope="module")
def mock_servers():
    """The real alarm, ticket, device, inbox, and audit mocks on free ports (one set per module)."""
    from mocks import audit as audit_mod
    from mocks import device as device_mod
    from mocks import inbox as inbox_mod
    from mocks import tmf621 as tmf621_mod
    from mocks import tmf642 as tmf642_mod

    apps = {
        "tmf642": tmf642_mod.create_app(),
        "tmf621": tmf621_mod.create_app(),
        "device": device_mod.create_app(),
        "inbox": inbox_mod.create_app(),
        "audit": audit_mod.create_app(),
    }
    with contextlib.ExitStack() as stack:
        urls = {name: stack.enter_context(serve_app(app)) for name, app in apps.items()}
        yield urls


@pytest.fixture
def stack(tokens, mock_servers):
    """A reset mock stack with the fixed clock, using this test's tokens."""
    from jobs_support import MockStack

    s = MockStack(mock_servers)
    s.reset()
    return s

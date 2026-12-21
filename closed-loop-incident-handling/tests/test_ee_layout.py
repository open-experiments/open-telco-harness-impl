"""The gate playbook runs inside the execution environment as after a project sync.

Runs `podman run --rm -w /runner/project closed-loop-ee ...` with every ANSIBLE_*
variable unset, so ansible-core finds roles/ and collections/ only next to the
playbooks and ansible.utils only on the image's default collection path.
Skipped when podman or the closed-loop-ee image is absent.
"""

from __future__ import annotations

import json
import math
import secrets
import shutil
import subprocess

import pytest
import yaml

from pathlib import Path

CLOSED_LOOP_ROOT = Path(__file__).resolve().parents[1]

pytestmark = pytest.mark.stack

IMAGE = "localhost/closed-loop-ee:latest"
REQUEST = {
    "kind": "action_request",
    "schema_version": "1",
    "request_id": "req-3107-0001",
    "correlation_id": "inc-3107",
    "submitted_at": "2026-11-09T10:15:00Z",
    "agent_identity": "noc-triage-agent",
    "capability": "router.bgp_soft_reset",
    "risk_class": "write_low",
    "proposed_step": {
        "summary": "Soft reset inbound BGP to 192.0.2.2 on router pe7",
        "parameters": {"device": "pe7", "neighbor": "192.0.2.2", "direction": "inbound"},
    },
    "evidence_bundle": {
        "observed": ["BGP neighbor 192.0.2.2 on pe7 went Idle at 09:58"],
        "conclusion_strength": "correlated",
        "existing_ticket": None,
        "recent_change": None,
    },
    "state_changing": True,
    "playbook_id": "pb-bgp-soft-reset",
}

# A recorded label whose first token puts 0.95 on D (ACT).
LABEL = {
    "id": "cmpl-0001",
    "object": "chat.completion",
    "choices": [{
        "index": 0,
        "message": {"role": "assistant", "content": "D"},
        "logprobs": {"content": [{"token": "D", "logprob": math.log(0.951229), "top_logprobs": [
            {"token": "D", "logprob": math.log(0.951229), "bytes": [68]},
            {"token": "C", "logprob": math.log(0.048), "bytes": [67]},
        ]}]},
        "finish_reason": "length",
    }],
}

# The trigger alarm the gate reads to build the typed Decision State (id = the correlation id).
ALARM = {
    "id": "inc-3107", "state": "raised", "perceivedSeverity": "major", "alarmType": "communicationsAlarm",
    "probableCause": "transmissionError", "specificProblem": "CRC errors rising on eth1",
    "specificProblemCode": "crc-errors-rising",
    "counterDeltas": [{"name": "in-crc-errors", "delta": 1875, "window": "PT1M", "interface": "eth1"}],
    "alarmedObject": {"id": "pe7", "@referredType": "Resource"},
}

# The gate's device read before the skip table: interface names and BGP peers.
DEVICE = {"device": "pe7", "interfaces": ["eth1"], "bgp_peers": ["192.0.2.2"]}

# A stand-in for the inbox, TMF642, TMF621 and the device API on one port: it
# serves the recorded label, the trigger alarm, the device inventory, and an
# empty ticket list (with X-Total-Count) to the read token only.
INBOX = r"""
import http.server, json, os
LABEL = os.environ["CLOSED_LOOP_TEST_LABEL"].encode()
ALARM = os.environ["CLOSED_LOOP_TEST_ALARM"].encode()
DEVICE = os.environ["CLOSED_LOOP_TEST_DEVICE"].encode()
TOKEN = os.environ["CLOSED_LOOP_READ_TOKEN"]
ROUTES = {"/labels/req-3107-0001": LABEL, "/alarm/inc-3107": ALARM, "/device/pe7/inventory": DEVICE}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        authed = self.headers.get("Authorization") == "Bearer " + TOKEN
        body = ROUTES.get(self.path) if authed else None
        if authed and self.path.startswith("/troubleTicket?relatedEntity.id=pe7"):
            body = b"[]"
        ok = body is not None
        body = body if ok else b'{"error": "not found"}'
        self.send_response(200 if ok else 404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if ok and body == b"[]":
            self.send_header("X-Total-Count", "0")
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
http.server.HTTPServer(("127.0.0.1", 8720), H).serve_forever()
"""

SCRIPT = r"""
set -e
for v in $(env | sed -n 's/^\(ANSIBLE_[A-Za-z0-9_]*\)=.*/\1/p'); do unset "$v"; done
if env | grep -q '^ANSIBLE_'; then echo "ANSIBLE variables still set"; exit 3; fi
test "$(pwd)" = /runner/project
test -f gate.yml && test -d roles/gate && test -d collections/ansible_collections/telco_blueprints
printf '%s' "$CLOSED_LOOP_TEST_INBOX" > /tmp/inbox.py
printf '%s' "$CLOSED_LOOP_TEST_VARS" > /tmp/vars.json
python3.12 /tmp/inbox.py &
for i in $(seq 1 50); do python3.12 -c "import socket; socket.create_connection(('127.0.0.1', 8720), 1)" 2>/dev/null && break; sleep 0.1; done
ansible-playbook --syntax-check gate.yml
ansible-playbook -v gate.yml -e @/tmp/vars.json
"""


def _have_image() -> bool:
    if not shutil.which("podman"):
        return False
    try:
        return subprocess.run(["podman", "image", "exists", IMAGE], capture_output=True, timeout=60).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


@pytest.fixture(scope="module")
def ee_image():
    if not _have_image():
        pytest.skip("podman or the closed-loop-ee image is not available (make closed-loop-images)")
    return IMAGE


def _vars() -> dict:
    register = yaml.safe_load((CLOSED_LOOP_ROOT / "ansible" / "policy" / "stage-register.yml").read_text(encoding="utf-8"))
    for entry in register.values():
        entry["stage"] = "act"
    return {
        "action_request": REQUEST,
        "use_case": "closed-loop",
        "policy_file": "policy/noc-gate-policy-1.yml",
        "stage_register": register,
        "gate_schema_path": "/runner/app/vendor/decision-gate.schema.json",
        "label_source": "recorded",
        "inbox_url": "http://127.0.0.1:8720",
        "tmf642_url": "http://127.0.0.1:8720",
        "tmf621_url": "http://127.0.0.1:8720",
        "device_url": "http://127.0.0.1:8720",
        # The trigger the runner recorded for this request.
        "gate_trigger_alarm_id": "inc-3107",
        "decision_endpoint": "",
        "decision_model": "",
        "decision_timeout_s": 5,
        "tape_set_version": "tapes-test-0001",
    }


def test_gate_runs_from_the_project_root_without_ansible_variables(ee_image):
    token = secrets.token_urlsafe(24)
    cmd = [
        "podman", "run", "--rm", "-w", "/runner/project",
        "-e", "ANSIBLE_ROLES_PATH=/nowhere", "-e", "ANSIBLE_COLLECTIONS_PATH=/nowhere",
        "-e", f"CLOSED_LOOP_READ_TOKEN={token}", "-e", f"CLOSED_LOOP_WRITE_TOKEN={secrets.token_urlsafe(24)}",
        "-e", f"CLOSED_LOOP_TEST_LABEL={json.dumps(LABEL)}",
        "-e", f"CLOSED_LOOP_TEST_VARS={json.dumps(_vars())}",
        "-e", f"CLOSED_LOOP_TEST_INBOX={INBOX}",
        "-e", f"CLOSED_LOOP_TEST_ALARM={json.dumps(ALARM)}",
        "-e", f"CLOSED_LOOP_TEST_DEVICE={json.dumps(DEVICE)}",
        ee_image, "sh", "-c", SCRIPT,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    out = res.stdout + res.stderr
    assert res.returncode == 0, out[-4000:]
    assert "playbook: gate.yml" in out
    assert '"gate_outcome": "ACT"' in out, out[-4000:]
    assert "recorded-labels@tapes-test-0001" in out
    assert '"specific_problem_code": "crc-errors-rising"' in out, out[-4000:]
    assert token not in out


def test_runner_dependencies_import(ee_image):
    res = subprocess.run(
        ["podman", "run", "--rm", ee_image, "python3.12", "-c",
         "import ansible_runner, jsonschema, starlette, uvicorn, yaml, runner.app; print('ok')"],
        capture_output=True, text=True, timeout=120)
    assert res.returncode == 0 and "ok" in res.stdout, res.stderr


def test_ansible_utils_on_the_default_collection_path(ee_image):
    res = subprocess.run(["podman", "run", "--rm", ee_image, "ansible-galaxy", "collection", "list", "ansible.utils"],
                         capture_output=True, text=True, timeout=120)
    assert res.returncode == 0, res.stderr
    assert "/usr/share/ansible/collections" in res.stdout and "6.1.1" in res.stdout


def test_arbitrary_uid_can_write_the_runner_dirs(ee_image):
    # An arbitrary UID the image does not know, with GID 0, as OpenShift assigns.
    # It stays below 65536 so rootless Podman (which maps only 65536 sub-UIDs on
    # CI runners) can start the container.
    res = subprocess.run(["podman", "run", "--rm", "--user", "54321:0", ee_image, "sh", "-c",
                          "touch /runner/project/.probe /runner/app/.probe && echo ok"],
                         capture_output=True, text=True, timeout=120)
    assert res.returncode == 0 and "ok" in res.stdout, res.stderr

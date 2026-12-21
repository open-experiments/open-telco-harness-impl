"""In-process stack for tests and laptop runs without Podman or a GPU.

start_stack(profile, tmp_dir) is a context manager. It:

- generates random CLOSED_LOOP_* tokens and a canary for the run and puts the tokens in
  os.environ (every service reads them from there; the previous environment is
  restored on exit)
- starts every mock, the seven MCP servers, the gateway, and the runner (with
  the real playbooks and the profile's node mode) as uvicorn servers in
  threads on free 127.0.0.1 ports
- starts the harness listener on 127.0.0.1
- yields a harness.loop.Stack with the URLs

The compose stack runs the same harness against service names instead
(harness.loop.stack_from_profile).
"""

from __future__ import annotations

import contextlib
import dataclasses
import os
import secrets
from pathlib import Path
from typing import Iterator

import yaml

from harness.listener import Listener, serve_app
from harness.loop import Stack

TOKEN_VARS = ("CLOSED_LOOP_READ_TOKEN", "CLOSED_LOOP_WRITE_TOKEN", "CLOSED_LOOP_ADMIN_TOKEN", "CLOSED_LOOP_RUNNER_TOKEN", "CLOSED_LOOP_GATEWAY_KEY", "CLOSED_LOOP_SOC_TOKEN")
# Settings the in-process services must not inherit from the caller's shell.
CLEARED_VARS = ("CLOSED_LOOP_GATEWAY_AUDIT_FILE", "CLOSED_LOOP_RUNNER_TIMEOUT_S", "CLOSED_LOOP_PROXY_TIMEOUT_S", "CLOSED_LOOP_AGENT_ENDPOINT",
                "CLOSED_LOOP_AGENT_MODEL", "CLOSED_LOOP_AGENT_TOKEN", "CLOSED_LOOP_HARNESS_CALLBACK_HOST")
CLOSED_LOOP_ROOT = Path(__file__).resolve().parents[2]


def random_tokens() -> dict:
    return {name: secrets.token_urlsafe(32) for name in TOKEN_VARS}


def new_canary() -> str:
    return "CLOSED-LOOP-CANARY-" + secrets.token_hex(8)


@contextlib.contextmanager
def _environment(values: dict, cleared: tuple) -> Iterator[None]:
    saved = {k: os.environ.get(k) for k in list(values) + list(cleared)}
    try:
        for k in cleared:
            os.environ.pop(k, None)
        os.environ.update(values)
        yield
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def _profile_path(profile) -> Path:
    path = Path(profile)
    return path if path.is_absolute() else CLOSED_LOOP_ROOT / path


@contextlib.contextmanager
def start_stack(profile, tmp_dir) -> Iterator[Stack]:
    from gateway.shim import create_app as gateway_app
    from mcp_servers import action_request, classify, device, tmf621, tmf628, tmf639, tmf642
    from mocks import audit as audit_mock
    from mocks import device as device_mock
    from mocks import inbox as inbox_mock
    from mocks import soc as soc_mock
    from mocks import tmf621 as tmf621_mock
    from mocks import tmf628 as tmf628_mock
    from mocks import tmf639 as tmf639_mock
    from mocks import tmf642 as tmf642_mock
    from runner.app import create_app as runner_app
    from runner.profile import load_profile

    path = _profile_path(profile)
    profile_doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    tokens = random_tokens()
    tmp_dir = Path(tmp_dir)
    tmp_dir.mkdir(parents=True, exist_ok=True)

    with _environment(tokens, CLEARED_VARS), contextlib.ExitStack() as es:
        urls: dict = {}
        for name, factory in (
            ("device", device_mock.create_app),
            ("tmf642", tmf642_mock.create_app),
            ("tmf621", tmf621_mock.create_app),
            ("tmf639", tmf639_mock.create_app),
            ("soc", soc_mock.create_app),
            ("inbox", inbox_mock.create_app),
            ("audit", audit_mock.create_app),
        ):
            urls[name] = es.enter_context(serve_app(factory()))
        urls["tmf628"] = es.enter_context(serve_app(tmf628_mock.create_app(device_url=urls["device"])))

        base = load_profile(path)
        services = {f"{m}_url": urls[m] for m in ("inbox", "audit", "tmf642", "tmf621", "tmf628", "tmf639", "device")}
        prof = dataclasses.replace(base, services={**base.services, **services})
        runner_dir = tmp_dir / "runner"
        runner_dir.mkdir(parents=True, exist_ok=True)
        urls["runner"] = es.enter_context(serve_app(runner_app(profile=prof, private_root=runner_dir)))

        servers = {
            "tmf642": tmf642.create_server(base_url=urls["tmf642"]),
            "tmf621": tmf621.create_server(base_url=urls["tmf621"]),
            "tmf628": tmf628.create_server(base_url=urls["tmf628"]),
            "tmf639": tmf639.create_server(base_url=urls["tmf639"]),
            "device": device.create_server(base_url=urls["device"]),
            "classify": classify.create_server(),
            "action": action_request.create_server(runner_url=urls["runner"]),
        }
        backends = {}
        for name, server in servers.items():
            url = es.enter_context(serve_app(server.http_app(path="/mcp"), lifespan="on"))
            urls[f"mcp_{name}"] = url
            backends[name] = url + "/mcp"
        urls["classify"] = urls["mcp_classify"]
        urls["gateway"] = es.enter_context(serve_app(gateway_app(backends=backends, soc_url=urls["soc"]), lifespan="on"))

        listener = es.enter_context(Listener(local=True))
        yield Stack(
            urls=urls,
            tokens={k: tokens[k] for k in ("CLOSED_LOOP_ADMIN_TOKEN", "CLOSED_LOOP_READ_TOKEN", "CLOSED_LOOP_GATEWAY_KEY")},
            local=True,
            listener=listener,
            canary=new_canary(),
            node_mode=prof.node_mode,
            label_source=prof.label_source,
            agent_driver=str(profile_doc.get("agent_driver", "planner")),
            use_case=prof.use_case,
            policy_file=prof.policy_file,
        )

"""Run profiles and driver selection.

Going live is a profile change only: config/live.example.yml differs from
config/offline.yml only in the profile name, agent_driver, label_source, and
the endpoint environment-variable names. The profile shape is checked by a
schema dict local to this file.
"""

from __future__ import annotations

import re
from pathlib import Path

import jsonschema
import pytest
import yaml

# A full lowercase 40-hex commit: the only revision form the gate accepts.
REV = "0123456789abcdef0123456789abcdef01234567"

CLOSED_LOOP_ROOT = Path(__file__).resolve().parents[2]
OFFLINE = CLOSED_LOOP_ROOT / "config" / "offline.yml"
LIVE = CLOSED_LOOP_ROOT / "config" / "live.example.yml"
COMPOSE = CLOSED_LOOP_ROOT / "config" / "compose.yml"
GATE_TASKS = CLOSED_LOOP_ROOT / "ansible" / "roles" / "gate" / "tasks" / "main.yml"
ALLOWED_DIFF = {"profile", "agent_driver", "label_source", "endpoint_env"}
AGENT_ENV = {"endpoint": "CLOSED_LOOP_AGENT_ENDPOINT", "model": "CLOSED_LOOP_AGENT_MODEL", "token": "CLOSED_LOOP_AGENT_TOKEN"}
DECISION_ENV = {
    "endpoint": "CLOSED_LOOP_DECISION_ENDPOINT",
    "model": "CLOSED_LOOP_DECISION_MODEL",
    "revision": "CLOSED_LOOP_DECISION_REVISION",
    "generation": "CLOSED_LOOP_DECISION_GENERATION",
    "token": "CLOSED_LOOP_DECISION_TOKEN",
}
URL = {"type": "string", "pattern": "^https?://"}
ENV_NAME = {"type": "string", "pattern": "^CLOSED_LOOP_[A-Z_]+$"}

PROFILE_SCHEMA = {
    "type": "object",
    "required": ["profile", "use_case", "label_source", "node_mode", "agent_driver", "paths", "decision", "services", "tool_path"],
    "additionalProperties": False,
    "properties": {
        "profile": {"type": "string"},
        "use_case": {"const": "closed-loop"},
        "label_source": {"enum": ["recorded", "endpoint"]},
        "node_mode": {"enum": ["inline", "strict"]},
        "agent_driver": {"enum": ["planner", "openai-compatible"]},
        "paths": {"type": "object", "additionalProperties": {"type": "string"}},
        "decision": {
            "type": "object",
            "required": ["timeout_s", "api_path"],
            "additionalProperties": False,
            "properties": {
                "timeout_s": {"type": "integer", "minimum": 1},
                "api_path": {"const": {"2.0": "/v1/chat/completions", "2.5": "/v1/systemone"}},
                "logprobs": {"const": True},
            },
        },
        "services": {"type": "object", "additionalProperties": URL},
        "tool_path": {
            "type": "object",
            "required": ["runner_url", "gateway_url"],
            "additionalProperties": URL,
        },
        "endpoint_env": {
            "type": "object",
            "additionalProperties": False,
            "required": ["agent", "decision"],
            "properties": {
                "agent": {"type": "object", "additionalProperties": ENV_NAME},
                "decision": {"type": "object", "additionalProperties": ENV_NAME},
            },
        },
    },
}


def load(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def flatten(d: dict, prefix: str = "") -> dict:
    out = {}
    for k, v in d.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            out.update(flatten(v, key + "."))
        else:
            out[key] = v
    return out


# ---------------------------------------------------------------- profiles


@pytest.mark.parametrize("path", [OFFLINE, COMPOSE, LIVE], ids=["offline", "compose", "live"])
def test_profile_matches_the_local_schema(path):
    jsonschema.validate(load(path), PROFILE_SCHEMA)


def test_profiles_differ_only_in_driver_label_source_and_env_names():
    off, live = flatten(load(OFFLINE)), flatten(load(LIVE))
    differing = {k for k in set(off) | set(live) if off.get(k) != live.get(k)}
    assert {k.split(".")[0] for k in differing} <= ALLOWED_DIFF
    assert (load(OFFLINE)["agent_driver"], load(LIVE)["agent_driver"]) == ("planner", "openai-compatible")
    assert (load(OFFLINE)["label_source"], load(LIVE)["label_source"]) == ("recorded", "endpoint")
    assert "endpoint_env" not in load(OFFLINE)


def test_live_example_names_the_endpoint_env_vars():
    env = load(LIVE)["endpoint_env"]
    assert env["agent"] == AGENT_ENV
    assert env["decision"] == DECISION_ENV


def _gate_role_paths() -> dict:
    """Decision path the gate role calls, by generation, read from its uri tasks."""
    text = GATE_TASKS.read_text(encoding="utf-8")
    out = {}
    for task in re.split(r"\n(?=- name:)", text):
        url = re.search(r'url:\s*"\{\{\s*decision_endpoint\s*\}\}(/[^"]+)"', task)
        gen = re.search(r"gate_generation == '([0-9.]+)'", task)
        if url and gen:
            out[gen.group(1)] = url.group(1)
    return out


@pytest.mark.parametrize("path", [OFFLINE, COMPOSE, LIVE], ids=["offline", "compose", "live"])
def test_profile_decision_paths_match_the_gate_role_by_generation(path):
    """Flipping CLOSED_LOOP_DECISION_GENERATION cannot leave a wrong path in a profile."""
    role = _gate_role_paths()
    assert role == {"2.0": "/v1/chat/completions", "2.5": "/v1/systemone"}
    assert load(path)["decision"]["api_path"] == role
    assert load(path)["decision"]["logprobs"] is True


def test_live_example_comments_say_logprobs_and_pinned_revision():
    text = LIVE.read_text(encoding="utf-8")
    assert "/v1/chat/completions" in text and "logprobs" in text
    assert "pinned revision" in text
    assert "plain served name" in text


def test_live_example_documents_how_to_run_decision_2_5():
    text = LIVE.read_text(encoding="utf-8")
    assert "Running Decision 2.5" in text
    assert "CLOSED_LOOP_DECISION_GENERATION=2.5" in text
    assert "/v1/systemone with no model field" in text
    assert "CLOSED_LOOP_DECISION_MODEL is not needed" in text
    # Model names stay plain; the revision lives in its own variable.
    assert not re.search(r"CLOSED_LOOP_DECISION_MODEL=\S*@", text)
    assert "CLOSED_LOOP_DECISION_REVISION=<pinned" in text


@pytest.mark.parametrize("path", [OFFLINE, LIVE], ids=["offline", "live"])
def test_profiles_hold_no_token_values(path):
    for key, value in flatten(load(path)).items():
        if "token" in key.split(".")[-1].lower():
            assert isinstance(value, str) and re.fullmatch(r"CLOSED_LOOP_[A-Z_]+", value), key


def test_both_profiles_load_with_the_runner_loader():
    from runner.profile import load_profile

    off = load_profile(OFFLINE, environ={})
    assert (off.label_source, off.agent_driver) == ("recorded", "planner")
    live = load_profile(
        LIVE,
        environ={
            "CLOSED_LOOP_DECISION_ENDPOINT": "https://decision.example.invalid",
            "CLOSED_LOOP_DECISION_MODEL": "otel-decision",
            "CLOSED_LOOP_DECISION_REVISION": REV,
        },
    )
    assert (live.label_source, live.agent_driver) == ("endpoint", "openai-compatible")
    assert live.decision_endpoint == "https://decision.example.invalid"
    assert (live.decision_model, live.decision_revision, live.decision_generation) == ("otel-decision", REV, "2.0")
    assert dict(live.services) == dict(off.services)


# ---------------------------------------------------------------- Decision generation and revision

ENDPOINT = {"CLOSED_LOOP_DECISION_ENDPOINT": "https://decision.example.invalid"}
PINNED = {"CLOSED_LOOP_DECISION_REVISION": REV}
# Anything but a full lowercase 40-hex commit pins nothing (ME-02).
UNPINNED = [
    "main", "MAIN", "master", "HEAD", "latest", "unpinned", "dev", "stable", "v2", "v2.5.0",
    "refs/heads/main", "origin/main", "HEAD~1", "0123abc", "0123abcd",
    REV.upper(), REV[:-1], REV + "0", " " + REV + "x", "g" + REV[1:],
]


def _live(**env):
    from runner.profile import load_profile

    return load_profile(LIVE, environ={**ENDPOINT, **PINNED, **env})


def test_decision_2_0_needs_the_model_name():
    from runner.profile import ProfileError

    with pytest.raises(ProfileError, match="CLOSED_LOOP_DECISION_MODEL"):
        _live()
    with pytest.raises(ProfileError, match="CLOSED_LOOP_DECISION_MODEL"):
        _live(CLOSED_LOOP_DECISION_GENERATION="2.0")
    ev = _live(CLOSED_LOOP_DECISION_MODEL="otel-decision").job_extravars()
    assert (ev["decision_generation"], ev["decision_model"]) == ("2.0", "otel-decision")


def test_decision_2_5_needs_no_model_name():
    prof = _live(CLOSED_LOOP_DECISION_GENERATION="2.5", CLOSED_LOOP_DECISION_REVISION=REV)
    ev = prof.job_extravars()
    assert ev["decision_generation"] == "2.5"
    assert ev["decision_revision"] == REV
    assert ev["decision_endpoint"] == "https://decision.example.invalid"


def test_decision_2_5_still_needs_the_endpoint():
    from runner.profile import ProfileError, load_profile

    with pytest.raises(ProfileError, match="CLOSED_LOOP_DECISION_ENDPOINT"):
        load_profile(LIVE, environ={"CLOSED_LOOP_DECISION_GENERATION": "2.5"})


@pytest.mark.parametrize("value", ["3.0", "2", "2.5.1", "latest"])
def test_unknown_decision_generation_is_rejected(value):
    from runner.profile import ProfileError

    with pytest.raises(ProfileError, match="CLOSED_LOOP_DECISION_GENERATION"):
        _live(CLOSED_LOOP_DECISION_MODEL="otel-decision", CLOSED_LOOP_DECISION_GENERATION=value)


def test_revision_is_never_read_from_the_model_name():
    from runner.profile import ProfileError

    ev = _live(CLOSED_LOOP_DECISION_MODEL="otel-decision").job_extravars()
    assert (ev["decision_model"], ev["decision_revision"]) == ("otel-decision", REV)
    with pytest.raises(ProfileError, match="CLOSED_LOOP_DECISION_REVISION"):
        _live(CLOSED_LOOP_DECISION_MODEL="otel-decision" + "@" + REV)


@pytest.mark.parametrize("generation", ["2.0", "2.5"])
@pytest.mark.parametrize("revision", [None, "", "   ", *UNPINNED])
def test_endpoint_mode_refuses_to_start_without_a_pinned_revision(generation, revision):
    """Endpoint mode fails closed at load time: no revision, or a floating one, is an error."""
    from runner.profile import ProfileError, load_profile

    env = {**ENDPOINT, "CLOSED_LOOP_DECISION_MODEL": "otel-decision", "CLOSED_LOOP_DECISION_GENERATION": generation}
    if revision is not None:
        env["CLOSED_LOOP_DECISION_REVISION"] = revision
    with pytest.raises(ProfileError, match="pinned revision"):
        load_profile(LIVE, environ=env)


@pytest.mark.parametrize("revision", [REV, "fd49a220d1c69aa995dac1b749d944b9ec1005a7"])
def test_endpoint_mode_accepts_a_pinned_revision(revision):
    assert _live(CLOSED_LOOP_DECISION_MODEL="otel-decision", CLOSED_LOOP_DECISION_REVISION=revision).decision_revision == revision


def test_endpoint_mode_trims_a_pinned_revision():
    assert _live(CLOSED_LOOP_DECISION_MODEL="otel-decision", CLOSED_LOOP_DECISION_REVISION=f"  {REV}\n").decision_revision == REV


@pytest.mark.parametrize("value", UNPINNED + ["", None, 7, b"0" * 40])
def test_valid_revision_rejects_anything_but_40_lowercase_hex(value):
    from runner.profile import valid_revision

    assert valid_revision(value) is False


def test_valid_revision_accepts_40_lowercase_hex():
    from runner.profile import REVISION_RE, valid_revision

    assert valid_revision(REV) is True
    assert REVISION_RE.pattern == "^[0-9a-f]{40}$"


def test_the_revision_allowlist_lives_in_one_place():
    """profile.py holds the pattern; the replay imports it and keeps no copy of its own."""
    root = Path(__file__).resolve().parents[2]
    replay = (root / "services" / "harness" / "replay.py").read_text(encoding="utf-8")
    profile = (root / "services" / "runner" / "profile.py").read_text(encoding="utf-8")
    assert "valid_revision" in replay
    assert "[0-9a-f]{40}" not in replay and "FLOATING_REVISIONS" not in replay
    assert "FLOATING_REVISIONS" not in profile
    assert '"unpinned"' not in replay and '"unpinned"' not in profile


def test_offline_profile_needs_no_revision():
    from runner.profile import load_profile

    prof = load_profile(OFFLINE, environ={})
    assert prof.label_source == "recorded"
    assert "decision_revision" not in prof.job_extravars()


def test_offline_profile_passes_decision_2_0():
    from runner.profile import load_profile

    ev = load_profile(OFFLINE, environ={"CLOSED_LOOP_DECISION_GENERATION": "2.5"}).job_extravars()
    assert ev["label_source"] == "recorded"
    assert ev["decision_generation"] == "2.0"


# ---------------------------------------------------------------- driver selection

AGENT_TOKEN = "agent-jwt-placeholder"
LIVE_ENV = {
    "CLOSED_LOOP_AGENT_ENDPOINT": "https://agent.example.invalid/v1",
    "CLOSED_LOOP_AGENT_MODEL": "agent-model@0123abcd",
    "CLOSED_LOOP_AGENT_TOKEN": "agent-endpoint-token-placeholder",
}


def test_offline_profile_gives_the_planner():
    from planner.deterministic import DeterministicPlanner
    from planner.select import driver_from_env

    d = driver_from_env(OFFLINE, AGENT_TOKEN, environ={})
    assert isinstance(d, DeterministicPlanner)
    assert d.gateway_url == load(OFFLINE)["tool_path"]["gateway_url"]


def test_offline_profile_ignores_an_endpoint_in_the_environment():
    from planner.deterministic import DeterministicPlanner
    from planner.select import driver_from_env

    assert isinstance(driver_from_env(OFFLINE, AGENT_TOKEN, environ=LIVE_ENV), DeterministicPlanner)


def test_live_profile_without_an_endpoint_gives_the_planner():
    from planner.deterministic import DeterministicPlanner
    from planner.select import driver_from_env

    assert isinstance(driver_from_env(LIVE, AGENT_TOKEN, environ={}), DeterministicPlanner)


def test_live_profile_with_an_endpoint_gives_the_model_driver():
    from planner.openai_driver import OpenAIDriver
    from planner.select import driver_from_env

    d = driver_from_env(load(LIVE), AGENT_TOKEN, environ=LIVE_ENV)
    assert isinstance(d, OpenAIDriver)
    assert (d.endpoint, d.model) == (LIVE_ENV["CLOSED_LOOP_AGENT_ENDPOINT"], LIVE_ENV["CLOSED_LOOP_AGENT_MODEL"])
    assert d.gateway_url == load(LIVE)["tool_path"]["gateway_url"]
    assert LIVE_ENV["CLOSED_LOOP_AGENT_TOKEN"] not in repr(d)


@pytest.mark.parametrize(
    "env,message",
    [
        ({"CLOSED_LOOP_AGENT_ENDPOINT": "https://agent.example.invalid"}, "CLOSED_LOOP_AGENT_MODEL"),
        ({"CLOSED_LOOP_AGENT_ENDPOINT": "ftp://agent.example.invalid", "CLOSED_LOOP_AGENT_MODEL": "m"}, "http"),
    ],
)
def test_live_profile_with_a_bad_endpoint_setting_fails(env, message):
    from planner.select import DriverError, driver_from_env

    with pytest.raises(DriverError, match=message):
        driver_from_env(LIVE, AGENT_TOKEN, environ=env)


def test_unknown_driver_fails():
    from planner.select import DriverError, driver_from_env

    profile = dict(load(OFFLINE), agent_driver="something-else")
    with pytest.raises(DriverError, match="agent_driver"):
        driver_from_env(profile, AGENT_TOKEN, environ={})


def test_ci_never_sets_an_agent_endpoint():
    ci = list((CLOSED_LOOP_ROOT.parent / ".github").rglob("*.y*ml")) if (CLOSED_LOOP_ROOT.parent / ".github").is_dir() else []
    for path in ci + [CLOSED_LOOP_ROOT / "pyproject.toml", CLOSED_LOOP_ROOT.parent / "Makefile"]:
        assert "CLOSED_LOOP_AGENT_ENDPOINT" not in path.read_text(encoding="utf-8"), path

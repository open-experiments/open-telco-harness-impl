"""Run profile: label source, node mode, paths, and service URLs.

CLOSED_LOOP_PROFILE names a YAML file (default config/offline.yml). Environment overrides:

- CLOSED_LOOP_NODE_MODE: inline or strict
- CLOSED_LOOP_TAPE_SET_VERSION: tape set version (else read from the profile's
  tape_set_version_file at run time, else "unknown")
- endpoint mode only:
  - CLOSED_LOOP_DECISION_ENDPOINT (required): the gateway base URL for the Decision slot.
  - CLOSED_LOOP_DECISION_GENERATION (optional, "2.0" or "2.5", default "2.0"): the
    Decision contract. 2.0 is chat completions with logprobs; 2.5 is the model-less
    Decision 2.5 request behind the gateway.
  - CLOSED_LOOP_DECISION_MODEL: the plain served name (for example otel-decision),
    required for 2.0 only, since 2.5 requests carry no model.
  - CLOSED_LOOP_DECISION_REVISION (required): the pinned checkpoint revision the gate
    records. It is never read from the model name. It must be a full 40-character
    lowercase commit hash (see REVISION_RE): endpoint mode refuses to start without
    one, so a branch, tag, short hash or floating name such as main never pins a
    run. Recorded (offline replay) mode does not need it.
  The token CLOSED_LOOP_DECISION_TOKEN reaches jobs only as an environment variable.

URLs reach the playbooks only from here, never from a request.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping, Optional

import yaml

CLOSED_LOOP_ROOT = Path(__file__).resolve().parents[2]
LABEL_SOURCES = ("recorded", "endpoint")
NODE_MODES = ("inline", "strict")
DECISION_GENERATIONS = ("2.0", "2.5")
# The one revision allowlist: a full lowercase 40-hex commit, which is also what
# Hugging Face --revision pinning needs. Branches, tags, short hashes and names
# such as main move or can be ambiguous, so they pin nothing. The replay imports
# valid_revision; the gate role applies the same pattern (a test keeps them equal).
REVISION_RE = re.compile(r"^[0-9a-f]{40}$")


def valid_revision(value) -> bool:
    """True only for a str that is exactly 40 lowercase hex characters."""
    return isinstance(value, str) and REVISION_RE.fullmatch(value) is not None


class ProfileError(ValueError):
    """The profile is missing a setting or has a bad value."""


@dataclass(frozen=True)
class Profile:
    name: str
    use_case: str
    label_source: str
    node_mode: str
    agent_driver: str
    project_dir: Path
    workflow_file: Path
    policy_file: str
    stage_register_file: Path
    gate_schema_path: Path
    tape_set_version: str
    decision_timeout_s: int
    services: Mapping[str, str] = field(default_factory=dict)
    decision_endpoint: str = ""
    decision_model: str = ""
    decision_revision: str = ""
    decision_generation: str = "2.0"
    extra_vars: Mapping[str, object] = field(default_factory=dict)

    def job_extravars(self) -> dict:
        """Workflow extra vars every job receives (no tokens, ever)."""
        ev = dict(self.extra_vars)
        ev.update(
            {
                "use_case": self.use_case,
                "policy_file": self.policy_file,
                "gate_schema_path": str(self.gate_schema_path),
                "label_source": self.label_source,
                "decision_endpoint": self.decision_endpoint,
                "decision_model": self.decision_model,
                "decision_generation": self.decision_generation,
                "decision_timeout_s": self.decision_timeout_s,
                "tape_set_version": self.tape_set_version,
            }
        )
        if self.decision_revision:
            ev["decision_revision"] = self.decision_revision
        ev.update(self.services)
        return ev

    def job_token_vars(self) -> tuple:
        """Token variables passed to jobs as environment (least privilege)."""
        names = ("CLOSED_LOOP_READ_TOKEN", "CLOSED_LOOP_WRITE_TOKEN")
        if self.label_source == "endpoint":
            names += ("CLOSED_LOOP_DECISION_TOKEN",)
        return names


def _path(value, base: Path) -> Path:
    p = Path(value)
    return p if p.is_absolute() else base / p


def _tape_set_version(env: Mapping[str, str], version_file: Optional[Path]) -> str:
    value = env.get("CLOSED_LOOP_TAPE_SET_VERSION", "").strip()
    if value:
        return value
    if version_file is not None and version_file.is_file():
        text = version_file.read_text(encoding="utf-8").strip()
        if text:
            return text.splitlines()[0].strip()
    return "unknown"


def load_profile(path=None, environ: Optional[Mapping[str, str]] = None) -> Profile:
    env = os.environ if environ is None else environ
    path = _path(path or env.get("CLOSED_LOOP_PROFILE", "").strip() or "config/offline.yml", CLOSED_LOOP_ROOT)
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise ProfileError(f"cannot read profile {path}: {exc.strerror}") from None
    if not isinstance(data, dict):
        raise ProfileError("profile must be a mapping")

    label_source = data.get("label_source", "recorded")
    if label_source not in LABEL_SOURCES:
        raise ProfileError(f"label_source must be one of {', '.join(LABEL_SOURCES)}")
    node_mode = env.get("CLOSED_LOOP_NODE_MODE", "").strip() or data.get("node_mode", "inline")
    if node_mode not in NODE_MODES:
        raise ProfileError(f"node_mode must be one of {', '.join(NODE_MODES)}")

    paths = data.get("paths") or {}
    services = data.get("services") or {}
    if not isinstance(paths, dict) or not isinstance(services, dict):
        raise ProfileError("paths and services must be mappings")
    for key, url in services.items():
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            raise ProfileError(f"service URL {key} must be http(s)")

    decision = data.get("decision") or {}
    endpoint = model = revision = ""
    generation = "2.0"
    if label_source == "endpoint":
        endpoint = env.get("CLOSED_LOOP_DECISION_ENDPOINT", "").strip().rstrip("/")
        model = env.get("CLOSED_LOOP_DECISION_MODEL", "").strip()
        revision = env.get("CLOSED_LOOP_DECISION_REVISION", "").strip()
        generation = env.get("CLOSED_LOOP_DECISION_GENERATION", "").strip() or "2.0"
        if generation not in DECISION_GENERATIONS:
            raise ProfileError(f"CLOSED_LOOP_DECISION_GENERATION must be one of {', '.join(DECISION_GENERATIONS)}")
        if not endpoint:
            raise ProfileError("endpoint mode needs CLOSED_LOOP_DECISION_ENDPOINT")
        if generation == "2.0" and not model:
            raise ProfileError("Decision 2.0 endpoint mode needs CLOSED_LOOP_DECISION_MODEL")
        if "@" in model:
            raise ProfileError(
                "CLOSED_LOOP_DECISION_MODEL is the plain served name; set the revision in CLOSED_LOOP_DECISION_REVISION"
            )
        if not endpoint.startswith(("http://", "https://")):
            raise ProfileError("CLOSED_LOOP_DECISION_ENDPOINT must be http(s)")
        if not valid_revision(revision):
            raise ProfileError(
                "endpoint mode needs CLOSED_LOOP_DECISION_REVISION set to the pinned revision of the "
                "Decision checkpoint (a full 40-character lowercase commit hash, never a branch, tag or unset)"
            )

    version_file = paths.get("tape_set_version_file")
    return Profile(
        name=str(data.get("profile", Path(path).stem)),
        use_case=str(data.get("use_case", "closed-loop")),
        label_source=label_source,
        node_mode=node_mode,
        agent_driver=str(data.get("agent_driver", "planner")),
        project_dir=_path(paths.get("project_dir", "ansible"), CLOSED_LOOP_ROOT),
        workflow_file=_path(paths.get("workflow", "workflow/closed-loop-gate-workflow.yml"), CLOSED_LOOP_ROOT),
        policy_file=str(paths.get("policy_file", "policy/noc-gate-policy-1.yml")),
        stage_register_file=_path(paths.get("stage_register", "ansible/policy/stage-register.yml"), CLOSED_LOOP_ROOT),
        gate_schema_path=_path(paths.get("gate_schema", "vendor/decision-gate.schema.json"), CLOSED_LOOP_ROOT),
        tape_set_version=_tape_set_version(env, _path(version_file, CLOSED_LOOP_ROOT) if version_file else None),
        decision_timeout_s=int(decision.get("timeout_s", 10)),
        services={str(k): str(v).rstrip("/") for k, v in services.items()},
        decision_endpoint=endpoint,
        decision_model=model,
        decision_revision=revision,
        decision_generation=generation,
        extra_vars=dict(data.get("extra_vars") or {}),
    )

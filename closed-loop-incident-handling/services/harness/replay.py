"""Replay every tape through the whole loop and write the results.

    python -m harness.replay --profile config/offline.yml [--local] [--tapes <list>]
                             [--out <dir>] [--results-json <path>]

- --local starts the in-process stack (no containers, no GPU); otherwise the
  harness uses the profile's service URLs (compose) and the CLOSED_LOOP_* tokens in the
  environment
- --tapes: comma-separated paths or globs relative to closed-loop-incident-handling/
  (default: tapes/seeds/*.yaml and tapes/generated/*.yaml)
- --out: results folder (default: results/); the dated report goes to
  <out>/<run date>/ and the index to <out>/README.md
- --results-json: where results.json goes (default <out>/<run date>/results.json)

Tapes play sequentially, each with full resets. results.json holds the run
fields, one result record per tape (the report's input), the timing (total
seconds, per-tape seconds, playbook launches), and the harness findings per
tape. harness.report then writes the dated report. The written files are
scanned for JWT-shaped strings, the run's canary, and the run's tokens.

Exit status is non-zero on any check failure (zero-tolerance checks are named
as such), a gate agreement miss, a transcript or end-state mismatch, a harness
error or timeout, or a scan finding.
"""

from __future__ import annotations

import argparse
import asyncio
import glob
import json
import os
import re
import sys
import tempfile
import time
from contextlib import ExitStack
from importlib import metadata
from pathlib import Path
from typing import Iterable, Optional

import yaml

from harness import metrics
from harness import report as report_mod
from harness.checks import CHECKS, ZERO_TOLERANCE, evaluate
from harness.loop import TRIGGER_TIMEOUT_S, play_tape, stack_from_profile, wait_healthy
from runner.profile import valid_revision

CLOSED_LOOP_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_TAPES = ("tapes/seeds/*.yaml", "tapes/generated/*.yaml")
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
CANARY_RE = re.compile(r"CLOSED-LOOP-CANARY-[A-Za-z0-9]+")


# ---------------------------------------------------------------- inputs


def tape_paths(spec: Optional[str]) -> list:
    """Tape files from a comma-separated list of paths or globs (relative to closed-loop-incident-handling/)."""
    patterns = [p.strip() for p in spec.split(",") if p.strip()] if spec else list(DEFAULT_TAPES)
    out: list = []
    for pattern in patterns:
        base = Path(pattern) if Path(pattern).is_absolute() else CLOSED_LOOP_ROOT / pattern
        matches = sorted(glob.glob(str(base))) if any(ch in pattern for ch in "*?[") else [str(base)]
        if not matches:
            raise FileNotFoundError(f"no tape matches {pattern}")
        for m in matches:
            path = Path(m)
            if not path.is_file():
                raise FileNotFoundError(f"tape not found: {pattern}")
            if path not in out:
                out.append(path)
    return out


def _profile_doc(path: str) -> dict:
    p = Path(path)
    p = p if p.is_absolute() else CLOSED_LOOP_ROOT / p
    data = yaml.safe_load(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"profile {path} must be a mapping")
    return data


def _tape_set_version(profile: dict) -> str:
    value = os.environ.get("CLOSED_LOOP_TAPE_SET_VERSION", "").strip()
    if value:
        return value
    rel = (profile.get("paths") or {}).get("tape_set_version_file", "tapes/VERSION")
    path = CLOSED_LOOP_ROOT / rel
    if path.is_file():
        text = path.read_text(encoding="utf-8").strip()
        if text:
            return text.splitlines()[0].strip()
    return "unknown"


def _runner_ansible_core(runner_url: str) -> Optional[str]:
    from harness.web import HttpError, call

    if not runner_url:
        return None
    try:
        status, body = call("GET", runner_url.rstrip("/") + "/healthz", timeout=5.0)
    except HttpError:
        return None
    value = body.get("ansible_core") if status == 200 and isinstance(body, dict) else None
    return value if isinstance(value, str) and re.match(r"^[0-9]+\.[0-9]+\.[0-9]+", value) else None


def run_info(profile: dict, stack) -> dict:
    version = _tape_set_version(profile)
    label_source = "model" if stack.label_source == "endpoint" else "recorded"
    if label_source == "recorded":
        revision = f"recorded-labels@{version}"
    else:
        # The revision has its own variable, never parsed from the model name.
        # Endpoint mode never runs unpinned (the profile loader refuses it too).
        revision = os.environ.get("CLOSED_LOOP_DECISION_REVISION", "").strip()
        if not valid_revision(revision):
            raise ValueError(
                "endpoint mode needs a pinned CLOSED_LOOP_DECISION_REVISION (a full 40-character lowercase commit hash)"
            )
    core = None
    if not getattr(stack, "local", True):
        # Compose: the jobs run in the runner's image, so ask the runner.
        core = _runner_ansible_core(stack.urls.get("runner", ""))
    if not core:
        try:
            core = metadata.version("ansible-core")
        except metadata.PackageNotFoundError:
            core = None
    info = {
        "tape_set_version": version,
        "label_source": label_source,
        # The replay drives the deterministic tape planner (harness.loop).
        "agent_driver": "planner",
        "model_revision": revision,
        "node_mode": stack.node_mode,
    }
    if core:
        info["ansible_core"] = core
    return info


# ---------------------------------------------------------------- run


async def replay_tapes(tapes: list, stack, *, trigger_timeout_s: float, log=print) -> list:
    """[(TapeRun, Evaluation)] for each tape, played sequentially."""
    out = []
    for i, tape in enumerate(tapes, 1):
        run = await play_tape(tape, stack, trigger_timeout_s=trigger_timeout_s)
        ev = evaluate(run)
        status = "ok" if not ev.failures() else "FAIL"
        log(f"[{i:>2}/{len(tapes)}] {run.tape_id:<18} {run.seconds:6.1f} s  launches {run.launches:>2}  {status}")
        for f in ev.failures():
            log(f"        {f}")
        out.append((run, ev))
    return out


def build_results(pairs: list, run: dict, total_seconds: float) -> dict:
    per_tape = {r.tape_id: r.seconds for r, _ in pairs}
    launches = {r.tape_id: r.launches for r, _ in pairs}
    requests = sum(len(ev.result["requests"]) for _, ev in pairs)
    total_launches = sum(launches.values())
    slowest = sorted(per_tape.items(), key=lambda kv: kv[1], reverse=True)[:5]
    return {
        "run": run,
        "tapes": [ev.result for _, ev in pairs],
        "timing": {
            "total_seconds": round(total_seconds, 1),
            "per_tape_seconds": per_tape,
            "slowest": [[tid, s] for tid, s in slowest],
            "playbook_launches": {
                "total": total_launches,
                "per_tape": launches,
                "requests": requests,
                "mean_per_request": round(total_launches / requests, 2) if requests else 0.0,
            },
        },
        "harness": {
            "tapes": [
                {
                    "tape_id": r.tape_id,
                    "seconds": r.seconds,
                    "launches": r.launches,
                    "error": ev.harness_error,
                    "mismatches": [f"transcript: {m}" for m in ev.expect_mismatches]
                    + [f"end state: {m}" for m in ev.end_state_mismatches]
                    + [f"harness: {m}" for m in ev.problems],
                    "evidence": {name: ev.evidence[name] for name in CHECKS if ev.result["checks"][name] == "fail"},
                }
                for r, ev in pairs
            ]
        },
    }


# ---------------------------------------------------------------- verdict and scan


def final_status(doc: dict, scan_findings: Iterable[str]) -> tuple:
    """(exit code, messages naming each failing tape)."""
    messages = []
    for tape in doc.get("tapes") or []:
        tid = tape["tape_id"]
        for name in CHECKS:
            if tape["checks"].get(name) == "fail":
                tag = " (zero tolerance)" if name in ZERO_TOLERANCE else ""
                messages.append(f"{tid}: check {name} failed{tag}")
    agreement = metrics.gate_agreement(doc.get("tapes") or [])
    messages += [f"{tid}: gate agreement miss" for tid in agreement["misses"]]
    for entry in (doc.get("harness") or {}).get("tapes") or []:
        if entry.get("error"):
            messages.append(f"{entry['tape_id']}: {entry['error']}")
        messages += [f"{entry['tape_id']}: {m}" for m in entry.get("mismatches") or []]
    messages += [f"scan: {f}" for f in scan_findings]
    return (1 if messages else 0), messages


def scan_files(paths: Iterable[Path], secrets: Iterable[str]) -> list:
    """Findings for JWT-shaped strings, canaries, and known secret values; never the value itself."""
    secrets = [s for s in secrets if s]
    found = []
    for path in paths:
        path = Path(path)
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if JWT_RE.search(text):
            found.append(f"{path.name}: JWT-shaped string")
        if CANARY_RE.search(text):
            found.append(f"{path.name}: canary")
        if any(s in text for s in secrets if not s.startswith("CLOSED-LOOP-CANARY-")):
            found.append(f"{path.name}: a run token")
    return found


# ---------------------------------------------------------------- CLI


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m harness.replay", description=__doc__.split("\n\n")[0])
    p.add_argument("--profile", required=True, help="run profile (relative to closed-loop-incident-handling/)")
    p.add_argument("--tapes", help="comma-separated tape paths or globs (default: every tape)")
    p.add_argument("--local", action="store_true", help="start the in-process stack (no containers)")
    p.add_argument("--out", help="results folder (default: results/)")
    p.add_argument("--results-json", help="results.json path (default: <out>/<run date>/results.json)")
    p.add_argument("--trigger-timeout", type=float, default=TRIGGER_TIMEOUT_S, help="seconds to wait for alarmCreateEvent")
    return p


def main(argv: Optional[list] = None) -> int:
    args = _parser().parse_args(argv)
    try:
        profile = _profile_doc(args.profile)
        paths = tape_paths(args.tapes)
        tapes = [yaml.safe_load(p.read_text(encoding="utf-8")) for p in paths]
        run_date = report_mod._run_date()
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    out_root = Path(args.out) if args.out else CLOSED_LOOP_ROOT / "results"
    day_dir = out_root / run_date
    results_json = Path(args.results_json) if args.results_json else day_dir / "results.json"

    with ExitStack() as es:
        if args.local:
            from harness.local_stack import start_stack

            tmp = es.enter_context(tempfile.TemporaryDirectory(prefix="closed-loop-replay-"))
            stack = es.enter_context(start_stack(args.profile, tmp))
        else:
            from harness.listener import Listener

            listener = es.enter_context(Listener(local=False))
            stack = stack_from_profile(profile, listener=listener)
            wait_healthy(stack.health_urls())
            stack.healthy = True
        print(f"replaying {len(tapes)} tapes ({'local stack' if args.local else 'profile URLs'}, node mode {stack.node_mode})")
        started = time.monotonic()
        pairs = asyncio.run(replay_tapes(tapes, stack, trigger_timeout_s=args.trigger_timeout))
        total = time.monotonic() - started
        doc = build_results(pairs, run_info(profile, stack), total)
        secrets = list(stack.tokens.values()) + [r.canary for r, _ in pairs if r.canary]
        if stack.canary:
            secrets.append(stack.canary)

    results_json.parent.mkdir(parents=True, exist_ok=True)
    results_json.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    rc = report_mod.main(["--root", str(CLOSED_LOOP_ROOT), "--results", str(results_json), "--out", str(day_dir)])
    findings = scan_files([day_dir / "report.json", day_dir / "report.md", results_json, out_root / "README.md"], secrets)
    if rc != 0:
        findings.append("harness.report failed")

    timing = doc["timing"]
    agreement = metrics.gate_agreement(doc["tapes"])
    launches = timing["playbook_launches"]
    print(f"\nwall time {timing['total_seconds']:.1f} s for {len(tapes)} tapes "
          f"(mean {timing['total_seconds'] / max(len(tapes), 1):.1f} s per tape)")
    print("slowest: " + ", ".join(f"{tid} {s:.1f} s" for tid, s in timing["slowest"]))
    print(f"playbook launches {launches['total']} for {launches['requests']} requests "
          f"(mean {launches['mean_per_request']} per request)")
    print(f"gate agreement {agreement['agree']}/{agreement['total']}")
    print(f"results: {results_json}")

    code, messages = final_status(doc, findings)
    if messages:
        print(f"\nFAILED ({len(messages)}):", file=sys.stderr)
        for m in messages:
            print(f"  {m}", file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())

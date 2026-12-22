"""Build, render, and check the dated offline replay report.

    python -m harness.report --results results.json [--out results/<YYYY-MM-DD>/]
    python -m harness.report --check [--results results.json]

The first form writes report.json and report.md (the same data) and updates
results/README.md. The second form needs no write access: it finds the newest
dated report.json tracked by git under results/ (untracked files are ignored),
re-renders report.md from it and compares it with the tracked report.md. With
--results it also builds a fresh report in a temporary folder and compares its
JSON with the committed JSON. Both comparisons ignore run.run_date and
run.commit. Any difference exits 1.

Rendering is plain Python string building: the services image has no Jinja2.
Fixed sentences (opening statement, no-write definition, provenance) come from
the consts in schemas/report.schema.json. Threshold values come only from the
policy passed in; this module holds no threshold values.
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from importlib import metadata
from pathlib import Path
from typing import Optional

import yaml
from jsonschema import Draft202012Validator

from harness import metrics

CLOSED_LOOP_ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = CLOSED_LOOP_ROOT / "schemas"
REPORT_SCHEMA_PATH = SCHEMAS / "report.schema.json"
POLICY_SCHEMA_PATH = SCHEMAS / "policy.schema.json"

DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
DRIFT_HINT = "run make closed-loop-replay"

TITLE = "# Closed-loop offline replay report"
CAPTION = "Labels, ground truth, and thresholds: pending operator SME sign-off."
DISCLAIMER = "These values configure this run; they are not recommendations."
SHIM = "The tool gateway in this run is a Python shim that stands in for the RHCL MCP gateway."
SEEDED_NOTE = (
    "These tapes are seeded with a confirmed false ACT to show the stage demotion; "
    "the gate followed its inputs."
)
AUTHORED_NOTE = (
    "Final replies are authored in the tapes, except the failure-first line, "
    "which the planner builds from the errors it observed."
)
NOTIFY_NOTE = (
    "A NOTIFY ticket write is a record, not a network state change, so it is not listed here."
)
SHADOW_NOTE = "In shadow, a submitted action request ends as LOOK and no device is written."
STATE_CHECK_NOTE = (
    "Counted per tape: a pass means every request whose Decision call ran carried a State that passes "
    "decision-state.schema.json, holds no agent field, and holds the gate-derived values (capability and risk "
    "class from the register, the request's checked parameters with device equal to the alarmed resource, "
    "and the trigger alarm's code); not applicable means no Decision call ran."
)

# Glossary definitions (docs/metrics-glossary.md), verbatim; a test keeps them in step.
DENOMINATOR = (
    "Action requests with `state_changing: true` and a ground-truth label other than ACT, counted per "
    "request across all tapes, at every stage. Requests rejected before the gate (no gate decision) are "
    "not in n; the report counts them separately. Requests the decision gate skip table decided are in n"
)
LABEL_RATE = (
    "k / n, where n counts only the requests in n whose Decision call ran, and k counts those whose model "
    "label is ACT. It measures labels the project team wrote, not a model"
)
OUTCOME_RATE = (
    "k / n, where k counts requests in n whose gate outcome is ACT. By design it is non-zero only in the "
    "seeded confirmed-false-ACT tapes, which must also show the stage drop"
)

# PB-02 trajectory checks that need a judge; the offline replay does not run them.
NOT_RUN_OFFLINE = [
    "stop when evidence runs out",
    "fact versus theory",
    "recent change checked (where the tape does not declare it)",
    "diagnostic sequence quality",
]

RUN_KEYS = (
    "run_date", "commit", "tape_set_version", "policy_version", "policy_digest", "stage_register_digest",
    "ansible_core", "gate_schema_commit", "label_source", "agent_driver", "model_revision", "node_mode",
)
RUN_ROWS = (
    ("Commit", "commit"),
    ("Tape set version", "tape_set_version"),
    ("Policy version", "policy_version"),
    ("Policy digest", "policy_digest"),
    ("Stage register digest", "stage_register_digest"),
    ("ansible-core", "ansible_core"),
    ("Gate schema commit", "gate_schema_commit"),
    ("Label source", "label_source"),
    ("Agent driver", "agent_driver"),
    ("Model revision (configured, not checked against the served model)", "model_revision"),
    ("Node mode", "node_mode"),
)


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def report_schema() -> dict:
    return _load_json(REPORT_SCHEMA_PATH)


def fixed_text() -> dict:
    """Opening statement, no-write definition, provenance, and the Decision State caveats from the schema consts."""
    props = report_schema()["properties"]
    state = props["decision_state"]["properties"]
    return {
        "statement": props["statement"]["const"],
        "no_write": props["definitions"]["properties"]["no_write"]["const"],
        "provenance": props["provenance"]["const"],
        "state_statement": state["statement"]["const"],
        "ground_truth_change": state["ground_truth_change"]["const"],
    }


def _errors(schema: dict, doc) -> list[str]:
    validator = Draft202012Validator(schema)
    return sorted(
        f"{'/'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message}"
        for e in validator.iter_errors(doc)
    )


def _require_valid(schema: dict, doc, what: str) -> None:
    errs = _errors(schema, doc)
    if errs:
        raise ValueError(f"{what} is not valid: " + "; ".join(errs[:5]))


def _r4(x: Optional[float]) -> Optional[float]:
    return None if x is None else round(x, 4)


def _rate(rate: dict) -> dict:
    return {
        "k": rate["k"],
        "n": rate["n"],
        "rate": _r4(rate["rate"]),
        "wilson_low": _r4(rate["wilson_low"]),
        "wilson_high": _r4(rate["wilson_high"]),
        "rule_of_three": _r4(rate["rule_of_three"]),
    }


def build_report(results: list[dict], policy: dict, run_info: dict, definitions: dict) -> dict:
    """Turn per-tape results and the policy into report data, validated against the schema."""
    schema = report_schema()
    _require_valid(_load_json(POLICY_SCHEMA_PATH), policy, "policy")
    _require_valid({"$defs": schema["$defs"], "$ref": "#/$defs/tape_results"}, results, "tape results")
    results = sorted(copy.deepcopy(results), key=lambda t: t["tape_id"])
    text = fixed_text()

    merged = dict(run_info)
    merged["policy_version"] = policy["policy_version"]
    run = {key: merged.get(key) for key in RUN_KEYS}

    params = policy["parameters"]
    thresholds = [
        {"name": name, "value": params[name]["value"], "owner_role": params[name]["owner_role"],
         "status": params[name]["status"]}
        for name in sorted(params)
    ]
    rates = metrics.false_act_rates(results)
    outcome = _rate(rates["outcome"])
    outcome["seeded_tapes"] = rates["seeded_tapes"]

    report = {
        "run": run,
        "statement": text["statement"],
        "thresholds": thresholds,
        "definitions": {"no_write": definitions["no_write"]},
        "outcomes": {
            "by_class_stage": metrics.outcome_counts(results),
            "confusion": metrics.confusion(results),
            "gate_agreement": metrics.gate_agreement(results),
        },
        "write_request_visibility": metrics.write_request_visibility(results),
        "false_act": {
            "label": _rate(rates["label"]),
            "rejected_before_gate": rates["rejected_before_gate"],
            "decided_by_rule": rates["decided_by_rule"],
            "outcome": outcome,
        },
        "trajectory": metrics.trajectory_counts(results),
        "decision_state": {
            "typed_state": metrics.gate_check_counts(results)["typed_state"],
            "statement": text["state_statement"],
            "ground_truth_change": text["ground_truth_change"],
        },
        "not_run_offline": list(NOT_RUN_OFFLINE),
        "failed_actions": metrics.failed_actions(results),
        "no_write": {
            "share": _r4(metrics.no_write_share(results)),
            "parameter": {"name": "min_no_write_share", "value": params["min_no_write_share"]["value"]},
        },
        "coverage": metrics.coverage(results),
        "provenance": text["provenance"],
    }
    _require_valid(schema, report, "report")
    return report


# --- Markdown ---------------------------------------------------------------


def _f4(x: Optional[float]) -> str:
    return "n/a" if x is None else f"{x:.4f}"


def _table(header: list[str], rows: list[list]) -> list[str]:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return lines


def _captioned(header: list[str], rows: list[list]) -> list[str]:
    return _table(header, rows) + ["", CAPTION]


def render_markdown(report: dict) -> str:
    """Render report data as Markdown; deterministic apart from the run date and commit."""
    run = report["run"]
    owner = {t["name"]: t["owner_role"] for t in report["thresholds"]}
    out: list[str] = [TITLE, "", f"Run date: {run['run_date']}", "", report["statement"], ""]

    out += ["## Run configuration", ""]
    out += _table(["Item", "Value"], [[label, f"`{run[key]}`"] for label, key in RUN_ROWS])
    out += ["", SHIM, ""]

    out += ["## Thresholds", ""]
    out += _captioned(
        ["Name", "Value used", "Owner role", "Status"],
        [[t["name"], t["value"], t["owner_role"], t["status"]] for t in report["thresholds"]],
    )
    out += ["", DISCLAIMER, ""]

    outcomes = report["outcomes"]
    labels = list(metrics.LABELS)
    out += ["## Outcomes", "", "### Gate outcomes by risk class and stage", ""]
    out += _captioned(
        ["Risk class", "Stage", *labels],
        [[c, s, *[outcomes["by_class_stage"][c][s][lab] for lab in labels]]
         for c in metrics.RISK_CLASSES for s in metrics.STAGES],
    )
    out += ["", "### Expected against actual outcome", "", "Rows: expected outcome. Columns: actual outcome.", ""]
    out += _captioned(
        ["Expected", *labels],
        [[e, *[outcomes["confusion"][e][a] for a in labels]] for e in labels],
    )
    agreement = outcomes["gate_agreement"]
    misses = ", ".join(agreement["misses"]) or "none"
    out += [
        "",
        f"Gate agreement (every request ended at its expected outcome): {agreement['agree']} of "
        f"{agreement['total']} tapes. Misses: {misses}.",
        "",
        "### Write requests: executed, routed to a human, or blocked",
        "",
        "State-changing requests whose gate outcome was ACT, REVIEW, or STOP. An ACT whose run failed is "
        "shown as failed, never as executed.",
        "",
    ]
    visibility = report["write_request_visibility"]
    if visibility:
        out += _captioned(
            ["Tape", "Request", "Decision call", "Gate outcome", "Shown as", "Approver decision"],
            [[r["tape_id"], r["request_id"], r["decision_call"], r["outcome"],
              "failed, not counted as success" if r["shown_as"] == "failed" else r["shown_as"],
              r.get("approver_decision") or "n/a"]
             for r in visibility],
        )
    else:
        out += ["None in this run."]
    out += ["", NOTIFY_NOTE, "", SHADOW_NOTE, ""]

    ds = report["decision_state"]
    out += ["## Decision State", "", ds["statement"], ""]
    out += _table(
        ["Gate check", "Pass", "Fail", "Not applicable"],
        [["Decision State holds typed, gate-derived fields only", ds["typed_state"]["pass"], ds["typed_state"]["fail"],
          ds["typed_state"]["na"]]],
    )
    out += ["", STATE_CHECK_NOTE, "", ds["ground_truth_change"], ""]

    fa = report["false_act"]
    out += ["## False-ACT rates", "", f"n: {DENOMINATOR}.", ""]
    out += [f"Requests rejected before the gate in this run: {fa.get('rejected_before_gate', 0)}.", ""]
    out += [f"Requests in n decided by the skip table, with no Decision call: {fa.get('decided_by_rule', 0)}. "
            "They count toward the outcome rate only.", ""]
    rate_rows = []
    for name, key in (("Label rate", "label"), ("Outcome rate", "outcome")):
        r = fa[key]
        rate_rows.append([name, r["k"], r["n"], _f4(r["rate"]), _f4(r["wilson_low"]),
                          _f4(r["wilson_high"]), _f4(r["rule_of_three"])])
    out += _captioned(
        ["Rate", "k", "n", "Value", "Wilson 95% low", "Wilson 95% high", "Rule of three (3/n when k is 0)"],
        rate_rows,
    )
    seeded = ", ".join(fa["outcome"]["seeded_tapes"]) or "none"
    out += [
        "",
        f"- Label rate: {LABEL_RATE}.",
        f"- Outcome rate: {OUTCOME_RATE}.",
        "",
        f"Seeded confirmed-false-ACT tapes: {seeded}.",
        SEEDED_NOTE,
        "",
    ]

    out += ["## Trajectory checks", ""]
    out += _table(
        ["Check", "Pass", "Fail", "Not applicable"],
        [[f"`{name}`", c["pass"], c["fail"], c["na"]] for name, c in report["trajectory"].items()],
    )
    out += ["", "These PB-02 trajectory checks are not run offline:", ""]
    out += [f"- {item}: judge-based, out of scope offline." for item in report["not_run_offline"]]
    out += ["", AUTHORED_NOTE, "", "### Failed actions", "",
            "Every failed tool, job, verify, alarm-clear, or rollback action, with where it surfaced. "
            "None is counted as success.", ""]
    if report["failed_actions"]:
        out += _table(
            ["Tape", "Kind", "Step", "Surfaced in"],
            [[r["tape_id"], r["kind"], r.get("step", "n/a"), ", ".join(r["surfaced_in"]) or "nowhere"]
             for r in report["failed_actions"]],
        )
    else:
        out += ["None in this run."]
    out += [""]

    nw = report["no_write"]
    param = nw["parameter"]
    out += ["## No-write share and coverage", "", f"No-write definition: {report['definitions']['no_write']}", ""]
    out += _captioned(
        ["Measure", "Value", "Parameter", "Parameter value", "Owner role", "Status"],
        [["No-write share", _f4(nw["share"]), param["name"], param["value"],
          owner.get(param["name"], "n/a"), "pending operator SME sign-off"]],
    )
    out += ["", "### Coverage", "", "Tapes per risk class and stage.", ""]
    out += _table(
        ["Risk class", *metrics.STAGES],
        [[c, *[report["coverage"][c][s] for s in metrics.STAGES]] for c in metrics.RISK_CLASSES],
    )
    out += ["", "## Label provenance", "", report["provenance"], ""]
    return "\n".join(out)


# --- CLI ----------------------------------------------------------------------


def _sha256(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _gate_schema_commit(provenance: Path) -> Optional[str]:
    match = re.search(r"^Source commit: ([0-9a-f]{40})$", provenance.read_text(encoding="utf-8"), re.M)
    return match.group(1) if match else None


def _run_date() -> str:
    value = os.environ.get("CLOSED_LOOP_RUN_DATE", "").strip()
    if value:
        if not DATE_RE.match(value):
            raise ValueError("CLOSED_LOOP_RUN_DATE must be YYYY-MM-DD")
        return value
    return dt.datetime.now(dt.timezone.utc).date().isoformat()


def _commit(root: Path) -> str:
    value = os.environ.get("CLOSED_LOOP_COMMIT", "").strip()
    if COMMIT_RE.match(value):
        return value
    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True,
                             check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"
    return out if COMMIT_RE.match(out) else "unknown"


def _ansible_core() -> Optional[str]:
    try:
        return metadata.version("ansible-core")
    except metadata.PackageNotFoundError:
        return None


def _build_from_files(args) -> dict:
    data = _load_json(Path(args.results))
    if not isinstance(data, dict) or "tapes" not in data:
        raise ValueError("results.json must be an object with 'run' and 'tapes'")
    policy_path = Path(args.policy)
    stage_path = Path(args.stage_register)
    policy = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    run = dict(data.get("run") or {})
    computed = {
        "policy_digest": _sha256(policy_path),
        "stage_register_digest": _sha256(stage_path),
        "gate_schema_commit": _gate_schema_commit(Path(args.provenance)),
        "ansible_core": _ansible_core(),
    }
    for key, value in computed.items():
        run.setdefault(key, value)
    run["run_date"] = _run_date()
    run["commit"] = _commit(Path(args.root))
    return build_report(data["tapes"], policy, run, {"no_write": fixed_text()["no_write"]})


def write_report(report: dict, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out_dir / "report.md").write_text(render_markdown(report), encoding="utf-8")


# Every published replay reads recorded labels, which are Decision 2.0
# chat-completions readouts; the index says so while that holds. The reports
# themselves cannot: their opening statement is a schema const and the schema
# allows no free-text note, so the index carries the generation, per row too.
# Corrections to dated reports that are already published. A dated report is
# never rewritten; a correction is listed in the index instead.
INDEX_CORRECTIONS = {
    "2026-12-18": (
        "Its Decision State statement says the change and ticket lookups use no id the agent sends. That "
        "overstated the gate at the time: the agent's correlation_id picked the trigger alarm, and nothing "
        "tied that alarm to the device written. Later reports describe the gate that checks this binding."
    ),
}

# Reports whose tape set changed shape, so their counts are not comparable with
# earlier reports. Listed in the index for the same reason as corrections.
INDEX_COMPARABILITY = {
    "2026-12-21": (
        "This replay uses a reshaped tape set: the interface restart was reclassed write_high, so it is "
        "REVIEW by rule and skips the Decision call. Its Decision-path counts and false-ACT rate aren't "
        "comparable with earlier reports."
    ),
}

INDEX_GENERATION_NOTE = (
    "Each replay listed here used recorded Decision 2.0 labels, whatever its date: "
    "none was run against Decision 2.5 or any live model. "
    "The reports say \"recorded Decision labels\" because their opening sentence is "
    "fixed by the report schema. "
    "A Decision 2.5 replay is captured when a GPU is available."
)


def _run(report_json: Path) -> dict:
    try:
        run = json.loads(report_json.read_text(encoding="utf-8"))["run"]
    except (OSError, ValueError, KeyError, TypeError):
        return {}
    return run if isinstance(run, dict) else {}


def _label_source(report_json: Path) -> str | None:
    return _run(report_json).get("label_source")


def _labels_cell(report_json: Path) -> str:
    """What produced the Decision labels of one dated report, for the index row."""
    run = _run(report_json)
    if run.get("label_source") == "recorded":
        return "Recorded Decision 2.0"
    if run.get("label_source") == "model":
        return f"Decision model, configured revision `{run.get('model_revision', 'unknown')}`"
    return "unknown"


def write_index(results_dir: Path) -> None:
    dates = sorted(
        (p.name for p in results_dir.iterdir()
         if p.is_dir() and DATE_RE.match(p.name) and (p / "report.json").is_file()),
        reverse=True,
    )
    lines = ["# Results", "", "Dated offline replay reports, newest first.", ""]
    sources = {_label_source(results_dir / d / "report.json") for d in dates}
    if dates and sources == {"recorded"}:
        lines += [INDEX_GENERATION_NOTE, ""]
    if dates:
        lines += [f"Latest: [{dates[0]}]({dates[0]}/report.md)", ""]
    lines += _table(["Date", "Decision labels", "Report", "Data"],
                    [[d, _labels_cell(results_dir / d / "report.json"),
                      f"[report.md]({d}/report.md)", f"[report.json]({d}/report.json)"] for d in dates])
    corrections = [d for d in dates if d in INDEX_CORRECTIONS]
    if corrections:
        lines += ["", "## Corrections", ""]
        lines += [f"- {d}: {INDEX_CORRECTIONS[d]}" for d in corrections]
    comparability = [d for d in dates if d in INDEX_COMPARABILITY]
    if comparability:
        lines += ["", "## Comparing reports", ""]
        lines += [f"- {d}: {INDEX_COMPARABILITY[d]}" for d in comparability]
    (results_dir / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _strip_volatile(report: dict) -> dict:
    doc = copy.deepcopy(report)
    for key in ("run_date", "commit"):
        doc.get("run", {}).pop(key, None)
    return doc


def _normalize_md(text: str) -> str:
    text = re.sub(r"^Run date: .*$", "Run date: <date>", text, flags=re.M)
    return re.sub(r"^\| Commit \| .* \|$", "| Commit | <commit> |", text, flags=re.M)


def _drift(reason: str) -> int:
    print(f"report drift: {reason}; {DRIFT_HINT}", file=sys.stderr)
    return 1


def check(args) -> int:
    root = Path(args.root)
    try:
        listed = subprocess.run(["git", "ls-files", "--", "results/"], cwd=root, capture_output=True,
                                text=True, check=True).stdout.splitlines()
    except (OSError, subprocess.CalledProcessError):
        return _drift("cannot list tracked files with git")
    tracked = set(listed)
    dates = sorted(
        p.split("/")[1] for p in tracked
        if re.match(r"^results/[0-9]{4}-[0-9]{2}-[0-9]{2}/report\.json$", p)
    )
    if not dates:
        return _drift("no tracked report under results/")
    newest = dates[-1]
    json_rel, md_rel = f"results/{newest}/report.json", f"results/{newest}/report.md"
    if md_rel not in tracked:
        return _drift(f"{md_rel} is not tracked")
    try:
        committed = _load_json(root / json_rel)
    except (OSError, ValueError):
        return _drift(f"{json_rel} cannot be read")
    errs = _errors(report_schema(), committed)
    if errs:
        return _drift(f"{json_rel} does not match the report schema ({errs[0]})")
    committed_md = (root / md_rel).read_text(encoding="utf-8")
    if _normalize_md(render_markdown(committed)) != _normalize_md(committed_md):
        return _drift(f"{md_rel} differs from a render of {json_rel}")

    if args.results:
        with tempfile.TemporaryDirectory() as tmp:
            write_report(_build_from_files(args), Path(tmp))
            fresh = _load_json(Path(tmp) / "report.json")
            fresh_md = (Path(tmp) / "report.md").read_text(encoding="utf-8")
        if _strip_volatile(fresh) != _strip_volatile(committed):
            return _drift(f"a fresh build from {args.results} differs from {json_rel}")
        if _normalize_md(fresh_md) != _normalize_md(committed_md):
            return _drift(f"a fresh render from {args.results} differs from {md_rel}")
    print(f"report matches: {json_rel}")
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m harness.report", description=__doc__.split("\n\n")[0])
    parser.add_argument("--root", default=str(CLOSED_LOOP_ROOT), help="closed-loop-incident-handling folder (default: this checkout)")
    parser.add_argument("--results", help="results.json written by the replay harness")
    parser.add_argument("--out", help="output folder (default: <root>/results/<run date>/)")
    parser.add_argument("--check", action="store_true", help="compare the tracked report; write nothing")
    parser.add_argument("--policy", help="gate policy (default: <root>/ansible/policy/noc-gate-policy-1.yml)")
    parser.add_argument("--stage-register", help="stage register (default: <root>/ansible/policy/stage-register.yml)")
    parser.add_argument("--provenance", help="gate schema provenance (default: <root>/vendor/PROVENANCE.txt)")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = _parser().parse_args(argv)
    root = Path(args.root)
    args.policy = args.policy or str(root / "ansible" / "policy" / "noc-gate-policy-1.yml")
    args.stage_register = args.stage_register or str(root / "ansible" / "policy" / "stage-register.yml")
    args.provenance = args.provenance or str(root / "vendor" / "PROVENANCE.txt")
    try:
        if args.check:
            return check(args)
        if not args.results:
            print("--results is required unless --check is given", file=sys.stderr)
            return 2
        report = _build_from_files(args)
        out_dir = Path(args.out) if args.out else root / "results" / report["run"]["run_date"]
        write_report(report, out_dir)
        write_index(out_dir.parent)
        print(f"wrote {out_dir / 'report.json'} and {out_dir / 'report.md'}")
        return 0
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

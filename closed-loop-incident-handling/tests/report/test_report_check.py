"""The CLI: dated output, results index, and the drift check in a temporary git repo."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from harness import report as report_cli

RUN_FIELDS = {
    "tape_set_version": "1",
    "ansible_core": "2.18.20",
    "label_source": "recorded",
    "agent_driver": "planner",
    "model_revision": "recorded-labels@tapes-1",
    "node_mode": "inline",
}


def _git(root, *args) -> str:
    return subprocess.run(["git", *args], cwd=root, check=True, capture_output=True, text=True).stdout


@pytest.fixture
def repo(tmp_path, closed_loop_root, policy, results, monkeypatch):
    root = tmp_path / "closed-loop"
    (root / "ansible" / "policy").mkdir(parents=True)
    (root / "vendor").mkdir()
    (root / "ansible" / "policy" / "noc-gate-policy-1.yml").write_text(
        yaml.safe_dump(policy, sort_keys=False), encoding="utf-8"
    )
    shutil.copy(closed_loop_root / "ansible" / "policy" / "stage-register.yml", root / "ansible" / "policy")
    shutil.copy(closed_loop_root / "vendor" / "PROVENANCE.txt", root / "vendor")
    (root / "results.json").write_text(json.dumps({"run": RUN_FIELDS, "tapes": results}), encoding="utf-8")
    _git(root, "init", "-q")
    monkeypatch.setenv("CLOSED_LOOP_RUN_DATE", "2026-11-17")
    monkeypatch.setenv("CLOSED_LOOP_COMMIT", "0" * 40)
    return root


def _build(root, *extra) -> int:
    return report_cli.main(["--root", str(root), "--results", str(root / "results.json"), *extra])


def _check(root, *extra) -> int:
    return report_cli.main(["--root", str(root), "--check", *extra])


def _snapshot(path):
    return {p.relative_to(path): p.read_bytes() for p in sorted(path.rglob("*")) if p.is_file()}


def _track(root):
    _git(root, "add", "results")


def test_build_writes_dated_report_and_index(repo, policy):
    assert _build(repo) == 0
    day = repo / "results" / "2026-11-17"
    data = json.loads((day / "report.json").read_text(encoding="utf-8"))
    assert data["run"]["policy_version"] == policy["policy_version"]
    assert data["run"]["commit"] == "0" * 40
    assert data["run"]["policy_digest"].startswith("sha256:")
    assert (day / "report.md").read_text(encoding="utf-8").startswith("# ")
    index = (repo / "results" / "README.md").read_text(encoding="utf-8")
    assert "Latest: [2026-11-17](2026-11-17/report.md)" in index
    assert data["run"]["label_source"] == "recorded"
    assert "used recorded Decision 2.0 labels, whatever its date" in index
    assert "none was run against Decision 2.5" in index
    assert "| 2026-11-17 | Recorded Decision 2.0 | [report.md]" in index


def test_index_labels_a_model_run_by_revision(repo):
    assert _build(repo) == 0
    path = repo / "results" / "2026-11-17" / "report.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["run"]["label_source"] = "model"
    data["run"]["model_revision"] = "0123abcd"
    path.write_text(json.dumps(data), encoding="utf-8")
    report_cli.write_index(repo / "results")
    index = (repo / "results" / "README.md").read_text(encoding="utf-8")
    assert "| 2026-11-17 | Decision model, configured revision `0123abcd` |" in index
    assert "recorded Decision 2.0 labels" not in index


def test_index_lists_newest_first(repo, monkeypatch):
    assert _build(repo) == 0
    monkeypatch.setenv("CLOSED_LOOP_RUN_DATE", "2026-11-18")
    assert _build(repo) == 0
    index = (repo / "results" / "README.md").read_text(encoding="utf-8")
    assert "Latest: [2026-11-18](2026-11-18/report.md)" in index
    assert index.index("| 2026-11-18 |") < index.index("| 2026-11-17 |")


def test_index_lists_a_correction_for_a_published_report(repo, monkeypatch):
    """A published dated report is never rewritten; its correction is listed in the index."""
    monkeypatch.setitem(report_cli.INDEX_CORRECTIONS, "2026-11-17", "Its statement overstated a check.")
    assert _build(repo) == 0
    index = (repo / "results" / "README.md").read_text(encoding="utf-8")
    assert "## Corrections" in index
    assert "- 2026-11-17: Its statement overstated a check." in index


def test_index_has_no_corrections_section_without_a_listed_report(repo):
    assert _build(repo) == 0
    assert "## Corrections" not in (repo / "results" / "README.md").read_text(encoding="utf-8")


def test_render_differs_only_on_the_date_line(repo, monkeypatch):
    assert _build(repo) == 0
    first = (repo / "results" / "2026-11-17" / "report.md").read_text(encoding="utf-8").splitlines()
    monkeypatch.setenv("CLOSED_LOOP_RUN_DATE", "2026-11-18")
    assert _build(repo) == 0
    second = (repo / "results" / "2026-11-18" / "report.md").read_text(encoding="utf-8").splitlines()
    diff = [(a, b) for a, b in zip(first, second) if a != b]
    assert len(first) == len(second)
    assert diff == [("Run date: 2026-11-17", "Run date: 2026-11-18")]


def test_check_passes_on_a_fresh_build(repo):
    assert _build(repo) == 0
    _track(repo)
    assert _check(repo) == 0
    assert _check(repo, "--results", str(repo / "results.json")) == 0


def test_check_ignores_run_date_and_commit(repo, monkeypatch):
    assert _build(repo) == 0
    _track(repo)
    monkeypatch.setenv("CLOSED_LOOP_RUN_DATE", "2026-12-01")
    monkeypatch.setenv("CLOSED_LOOP_COMMIT", "1" * 40)
    assert _check(repo, "--results", str(repo / "results.json")) == 0
    path = repo / "results" / "2026-11-17" / "report.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["run"]["run_date"] = "2026-11-30"
    data["run"]["commit"] = "unknown"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert _check(repo) == 0


def test_check_fails_when_a_tape_result_changes(repo, capsys):
    assert _build(repo) == 0
    _track(repo)
    data = json.loads((repo / "results.json").read_text(encoding="utf-8"))
    data["tapes"][0]["checks"]["id_retention"] = "fail"
    (repo / "results.json").write_text(json.dumps(data), encoding="utf-8")
    assert _check(repo, "--results", str(repo / "results.json")) == 1
    assert "run make closed-loop-replay" in capsys.readouterr().err


def test_check_fails_when_the_markdown_is_edited(repo, capsys):
    assert _build(repo) == 0
    _track(repo)
    path = repo / "results" / "2026-11-17" / "report.md"
    path.write_text(path.read_text(encoding="utf-8").replace("0.2500", "0.0250"), encoding="utf-8")
    assert _check(repo) == 1
    assert "run make closed-loop-replay" in capsys.readouterr().err


def test_check_ignores_an_untracked_newer_report(repo, monkeypatch):
    assert _build(repo) == 0
    _track(repo)
    newer = repo / "results" / "2026-11-20"
    newer.mkdir()
    (newer / "report.json").write_text("{}", encoding="utf-8")
    (newer / "report.md").write_text("drift\n", encoding="utf-8")
    assert _check(repo) == 0


def test_check_with_results_writes_nothing_in_results(repo):
    assert _build(repo) == 0
    _track(repo)
    before = _snapshot(repo / "results")
    assert _check(repo, "--results", str(repo / "results.json")) == 0
    assert _snapshot(repo / "results") == before


def test_check_fails_without_a_tracked_report(repo, capsys):
    assert _build(repo) == 0
    assert _check(repo) == 1
    assert "run make closed-loop-replay" in capsys.readouterr().err


def test_index_lists_a_comparability_note_for_a_reshaped_tape_set(repo, monkeypatch):
    """A report on a reshaped tape set says, in the index, that its counts aren't comparable."""
    monkeypatch.setitem(report_cli.INDEX_COMPARABILITY, "2026-11-17", "Its counts aren't comparable.")
    assert _build(repo) == 0
    index = (repo / "results" / "README.md").read_text(encoding="utf-8")
    assert "## Comparing reports" in index
    assert "- 2026-11-17: Its counts aren't comparable." in index


def test_index_has_no_comparability_section_without_a_listed_report(repo):
    assert _build(repo) == 0
    assert "## Comparing reports" not in (repo / "results" / "README.md").read_text(encoding="utf-8")


def test_published_index_carries_the_2026_12_21_note():
    """The tracked index is the generator's output, so the note survives the next replay."""
    root = Path(report_cli.CLOSED_LOOP_ROOT)
    index = (root / "results" / "README.md").read_text(encoding="utf-8")
    assert f"- 2026-12-21: {report_cli.INDEX_COMPARABILITY['2026-12-21']}" in index
    assert "reclassed write_high" in report_cli.INDEX_COMPARABILITY["2026-12-21"]

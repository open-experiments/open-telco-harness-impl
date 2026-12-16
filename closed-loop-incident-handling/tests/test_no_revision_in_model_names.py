"""No model name in this project carries a checkpoint revision.

One served name per slot (otel-decision); the revision is pinned in its own
variable (CLOSED_LOOP_DECISION_REVISION, decision_revision) and recorded as
model_revision, never parsed from a name. This scans the playbooks, the
services and the tests for the served name followed by "@". The needle is
built at run time, so this file never holds the string it bans.
"""

from __future__ import annotations

from pathlib import Path

CLOSED_LOOP_ROOT = Path(__file__).resolve().parents[1]
SCANNED = ("ansible", "services", "tests")
NEEDLE = "otel-decision" + "@"
SKIP_DIRS = {"__pycache__", ".pytest_cache"}


def _files():
    for top in SCANNED:
        for path in sorted((CLOSED_LOOP_ROOT / top).rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            if SKIP_DIRS & set(path.parts):
                continue
            yield path


def test_scan_covers_the_gate_and_the_runner():
    names = {p.relative_to(CLOSED_LOOP_ROOT).as_posix() for p in _files()}
    assert "ansible/roles/gate/tasks/main.yml" in names
    assert "services/runner/profile.py" in names
    assert "tests/workflow/conftest.py" in names


def test_no_file_carries_a_revision_in_the_decision_model_name():
    hits = []
    for path in _files():
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        if NEEDLE in text:
            hits.append(path.relative_to(CLOSED_LOOP_ROOT).as_posix())
    assert hits == [], hits

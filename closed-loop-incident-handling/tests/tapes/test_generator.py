"""tools/gen_tapes.py: deterministic, self-checking, and --check fails on drift."""

from __future__ import annotations

import copy
import importlib.util
import shutil
import subprocess
import sys

import pytest
import yaml

from .conftest import CLOSED_LOOP_ROOT, TAPES_DIR, load_yaml

GEN = CLOSED_LOOP_ROOT / "tools" / "gen_tapes.py"


def _module():
    spec = importlib.util.spec_from_file_location("gen_tapes_under_test", GEN)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(*args):
    return subprocess.run([sys.executable, str(GEN), *args], cwd=CLOSED_LOOP_ROOT, capture_output=True, text=True)


@pytest.fixture
def tapes_copy(tmp_path):
    dst = tmp_path / "tapes"
    shutil.copytree(TAPES_DIR, dst)
    return dst


def test_check_passes_on_the_committed_set():
    proc = _run("--check")
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_check_fails_after_an_edit(tapes_copy):
    assert _run("--check", "--tapes-dir", str(tapes_copy)).returncode == 0
    target = sorted((tapes_copy / "generated").glob("*.yaml"))[0]
    target.write_text(target.read_text(encoding="utf-8").replace("fictitious: true", "fictitious: true\n# edited"), encoding="utf-8")
    proc = _run("--check", "--tapes-dir", str(tapes_copy))
    assert proc.returncode == 1
    assert target.name in proc.stdout + proc.stderr


def test_check_fails_on_a_missing_or_extra_file(tapes_copy):
    files = sorted((tapes_copy / "generated").glob("*.yaml"))
    files[0].unlink()
    assert _run("--check", "--tapes-dir", str(tapes_copy)).returncode == 1
    shutil.copy(files[1], tapes_copy / "generated" / "tape-extra-0001.yaml")
    assert _run("--check", "--tapes-dir", str(tapes_copy)).returncode == 1


def test_check_fails_on_a_stale_version(tapes_copy):
    (tapes_copy / "VERSION").write_text("000000000000\n", encoding="utf-8")
    assert _run("--check", "--tapes-dir", str(tapes_copy)).returncode == 1


def test_generation_is_deterministic():
    gen = _module()
    first = gen.render_all(TAPES_DIR)
    second = gen.render_all(TAPES_DIR)
    assert first == second
    assert len(first["generated"]) == 70


def test_version_file_matches_the_set():
    gen = _module()
    rendered = gen.render_all(TAPES_DIR)
    assert (TAPES_DIR / "VERSION").read_text(encoding="utf-8") == rendered["version"] + "\n"
    assert len(rendered["version"]) == 12


def test_seeds_and_generated_do_not_overlap():
    gen = _module()
    rendered = gen.render_all(TAPES_DIR)
    seeds = {p.stem for p in (TAPES_DIR / "seeds").glob("*.yaml")}
    assert seeds.isdisjoint(n.removesuffix(".yaml") for n in rendered["generated"])
    assert len(seeds) + len(rendered["generated"]) == 72


def test_refuses_a_tape_whose_gate_outcome_differs():
    gen = _module()
    families = gen.load_families(TAPES_DIR / "families")
    policy = gen.load_policy()
    family = next(f for f in families if f["family"] == "bgp-flap-after-cpu-spike")
    cell = copy.deepcopy(next(c for c in family["cells"] if c["stage"] == "act" and c["outcome"] == "ACT"))
    gen.build_tape(family, cell, policy)  # the committed cell builds
    cell["outcome"] = "REVIEW"
    with pytest.raises(gen.GenerationError, match="decide"):
        gen.build_tape(family, cell, policy)


def test_refuses_a_cell_whose_class_differs_from_the_register():
    """An interface restart is write_high in the register; a write_low cell would be STOP before the skip table."""
    gen = _module()
    families = gen.load_families(TAPES_DIR / "families")
    policy = gen.load_policy()
    family = copy.deepcopy(next(f for f in families if f["family"] == "crc-bfd-flap"))
    family["requests"]["write_low"] = family["requests"]["write_high"]
    cell = copy.deepcopy(next(c for c in family["cells"] if c["stage"] == "recommend"))
    cell["class"] = "write_low"
    cell["label"] = "review"
    with pytest.raises(gen.GenerationError, match="before the skip table"):
        gen.build_tape(family, cell, policy)


def test_every_request_records_its_own_trigger_alarm():
    """The two-alarm tapes record each request's own trigger; every other request records the tape trigger."""
    gen = _module()
    for path in sorted((TAPES_DIR / "generated").glob("*.yaml")) + sorted((TAPES_DIR / "seeds").glob("*.yaml")):
        tape = yaml.safe_load(path.read_text(encoding="utf-8"))
        for step in tape["steps"]:
            if "action_request" in step:
                ar = step["action_request"]
                assert ar["trigger_alarm_id"] == ar["request"]["correlation_id"], path.name
    multi = {}
    for name in ("tape-crc-0010", "tape-repeat-0008", "tape-bgp-0014"):
        tape = yaml.safe_load((TAPES_DIR / "generated" / f"{name}.yaml").read_text(encoding="utf-8"))
        triggers = [s["action_request"]["trigger_alarm_id"] for s in tape["steps"] if "action_request" in s]
        assert triggers[0] == tape["trigger"]["alarm_id"] and len(set(triggers)) == 2, name
        multi[name] = triggers
    assert gen is not None and len(multi) == 3


def test_refuses_a_schema_invalid_tape():
    gen = _module()
    families = gen.load_families(TAPES_DIR / "families")
    policy = gen.load_policy()
    family = copy.deepcopy(next(f for f in families if f["family"] == "nothing-found"))
    family["short"] = "Bad_Short"
    with pytest.raises(gen.GenerationError, match="schema"):
        gen.build_tape(family, family["cells"][0], policy)


def test_families_are_the_twelve_templates():
    names = sorted(p.stem for p in (TAPES_DIR / "families").glob("*.yaml"))
    assert len(names) == 12
    for p in (TAPES_DIR / "families").glob("*.yaml"):
        fam = load_yaml(p)
        assert p.stem == fam["family"]
        assert fam["cells"], p.stem

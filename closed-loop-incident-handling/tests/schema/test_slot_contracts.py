"""The vendored OTel slot contracts, checked against this project.

vendor/slot-contracts/ holds byte copies of the docs repository's slot
contract spec and its schema (see PROVENANCE.txt). These tests consume the
decision@2.0 contract: every recorded Decision response in the closed-loop
tapes must follow its response rules and readout checks, and the gate's
request builder must follow its request rules and prompt template.

The Safety contract is carried but not checked, because this project has no
Safety call yet. These tests check recorded response bodies and the request
builder, not a running model server.

The path walker and template matcher below follow the same rules as the docs
repository's linter: a path crosses every array element with "[]", a required
path that crosses an empty array is missing, fixed values compare by type (0
is not false), and a request's "model" is not a field rule: it must equal the
contract's model_alias and is exempt from the unknown-field check.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

CLOSED_LOOP_ROOT = Path(__file__).resolve().parents[2]
CONTRACTS = CLOSED_LOOP_ROOT / "vendor" / "slot-contracts"
COLLECTIONS = CLOSED_LOOP_ROOT / "ansible" / "collections"
GATE_DEFAULTS = CLOSED_LOOP_ROOT / "ansible" / "roles" / "gate" / "defaults" / "main.yml"
TAPES = sorted((CLOSED_LOOP_ROOT / "tapes" / "generated").glob("*.yaml")) + sorted(
    (CLOSED_LOOP_ROOT / "tapes" / "seeds").glob("*.yaml")
)
SOURCE_PATHS = {
    "slot-contracts.yaml": "data/serving/slot-contracts.yaml",
    "slot-contracts.schema.json": "schemas/slot-contracts.schema.json",
}
# Recorded Decision responses in the tapes. Pinned so a generator change that
# drops recorded labels fails here.
RECORDED_DECISIONS = 31

if str(COLLECTIONS) not in sys.path:
    sys.path.insert(0, str(COLLECTIONS))

from ansible_collections.telco_blueprints.closed_loop_gate.plugins.filter import gate  # noqa: E402


# ---- loading ----------------------------------------------------------------


def _provenance() -> dict:
    """File name -> fields of its File: block."""
    blocks, current = {}, None
    for line in (CONTRACTS / "PROVENANCE.txt").read_text(encoding="utf-8").splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key, value = key.strip(), value.strip()
        if key == "File":
            current = blocks.setdefault(value, {})
        elif current is not None:
            current[key] = value
    return blocks


def _spec() -> dict:
    return yaml.safe_load((CONTRACTS / "slot-contracts.yaml").read_text(encoding="utf-8"))


def _contract(cid: str) -> dict:
    return next(c for c in _spec()["contracts"] if c["id"] == cid)


def _recorded():
    """(tape name, action request, recorded Decision response) for every recorded readout."""
    for path in TAPES:
        tape = yaml.safe_load(path.read_text(encoding="utf-8"))
        for step in tape.get("steps") or []:
            ar = step.get("action_request") if isinstance(step, dict) else None
            if isinstance(ar, dict) and "recorded_decision" in ar:
                yield path.name, ar["request"], ar["recorded_decision"]


# ---- field rules ------------------------------------------------------------


def _segments(path: str) -> list:
    return [(s[:-2], True) if s.endswith("[]") else (s, False) for s in path.split(".")]


def _missing(node, segs) -> bool:
    if not segs:
        return False
    key, is_array = segs[0]
    if not isinstance(node, dict) or key not in node:
        return True
    value = node[key]
    if not is_array:
        return _missing(value, segs[1:])
    if not isinstance(value, list) or not value:
        return True
    return any(_missing(item, segs[1:]) for item in value)


def _values(node, segs):
    if not segs:
        yield node
        return
    key, is_array = segs[0]
    if not isinstance(node, dict) or key not in node:
        return
    value = node[key]
    if not is_array:
        yield from _values(value, segs[1:])
    elif isinstance(value, list):
        for item in value:
            yield from _values(item, segs[1:])


def _same(value, want) -> bool:
    if isinstance(value, bool) or isinstance(want, bool):
        return isinstance(value, bool) and isinstance(want, bool) and value == want
    return value == want


def _unknown(node, named: list, prefix: str, out: list) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            path = f"{prefix}.{key}" if prefix else key
            if any(path == n or path.startswith(n + ".") or path.startswith(n + "[]") for n in named):
                continue
            if any(n.startswith(path + ".") or n.startswith(path + "[]") for n in named):
                _unknown(value, named, path, out)
            else:
                out.append(f"unknown field {path}")
    elif isinstance(node, list):
        for item in node:
            _unknown(item, named, prefix + "[]", out)


def field_problems(body, rules: list, model_alias: str | None = None) -> list:
    if not isinstance(body, dict):
        return ["not a JSON object"]
    out = []
    if model_alias is not None and body.get("model") != model_alias:
        out.append(f"model {body.get('model')!r} must be {model_alias!r}")
    for r in rules:
        segs = _segments(r["path"])
        if r["rule"] in ("required", "fixed") and _missing(body, segs):
            out.append(f"missing {r['path']}")
        if r["rule"] == "forbidden" and any(True for _ in _values(body, segs)):
            out.append(f"forbidden field {r['path']}")
        if r["rule"] == "fixed":
            out += [f"{r['path']} must be {r['value']!r}, not {v!r}" for v in _values(body, segs) if not _same(v, r["value"])]
    rest = {k: v for k, v in body.items() if not (model_alias is not None and k == "model")}
    _unknown(rest, [r["path"] for r in rules], "", out)
    return out


# ---- template lines ---------------------------------------------------------

_VAR_LINE = re.compile(r"(.*)\{(\w+)\}")
_LETTERED = re.compile(r"([A-Z])\. \S")


def _json_object(line: str) -> bool:
    try:
        return isinstance(json.loads(line), dict)
    except ValueError:
        return False


def template_problems(text, lines: list, variables: list) -> list:
    if not isinstance(text, str):
        return ["not a string"]
    kinds = {v["name"]: v["kind"] for v in variables}
    got, i = text.split("\n"), 0
    for want in lines:
        m = _VAR_LINE.fullmatch(want)
        if m and m.group(1):
            prefix = m.group(1)
            if i >= len(got) or not got[i].startswith(prefix) or not got[i][len(prefix):].strip():
                return [f"line {i + 1} must start {prefix!r} and carry text"]
            i += 1
        elif m:
            kind = kinds[m.group(2)]
            if kind == "json-object-line":
                if i >= len(got) or not _json_object(got[i]):
                    return [f"line {i + 1} must parse as a JSON object"]
                i += 1
            elif kind == "lettered-lines":
                n = 0
                while i < len(got) and _LETTERED.match(got[i]):
                    if got[i][0] != chr(ord("A") + n):
                        return [f"line {i + 1}: option letters must run A, B, C, ..."]
                    i, n = i + 1, n + 1
                if n == 0:
                    return [f"line {i + 1}: needs lettered option lines"]
            else:
                if i >= len(got) or not got[i].strip():
                    return [f"line {i + 1} needs text"]
                i += 1
        elif i >= len(got) or got[i] != want:
            return [f"line {i + 1} must be {want!r}"]
        else:
            i += 1
    if i != len(got):
        return [f"extra lines from line {i + 1}"]
    return []


def message_problems(messages: list, template: dict) -> list:
    out = []
    for part in template["parts"]:
        mine = [m for m in messages if m.get("role") == part["role"]]
        if not mine:
            out.append(f"no {part['role']} message")
        for m in mine:
            out += [f"{part['role']}: {p}" for p in template_problems(m.get("content"), part["lines"], template["variables"])]
    return out


# ---- readout ----------------------------------------------------------------


def _is_letter(token) -> bool:
    return isinstance(token, str) and len(token) == 1 and "A" <= token <= "Z"


def readout_problems(body: dict, labels: list) -> list:
    options = {chr(ord("A") + n) for n in range(len(labels))}
    out = []
    for choice in body["choices"]:
        entries = choice["logprobs"]["content"]
        if choice["message"]["content"] != entries[0]["token"]:
            out.append("message.content must equal the first logprobs token")
        for entry in entries:
            for top in entry["top_logprobs"]:
                if _is_letter(top["token"]) and top["token"] not in options:
                    out.append(f"top_logprobs letter {top['token']!r} is not an option letter")
    return out


# ---- tests ------------------------------------------------------------------


def test_provenance_hashes():
    prov = _provenance()
    assert set(prov) == set(SOURCE_PATHS)
    for name, source_path in SOURCE_PATHS.items():
        fields = prov[name]
        assert fields["sha256"] == hashlib.sha256((CONTRACTS / name).read_bytes()).hexdigest(), name
        assert re.fullmatch(r"[0-9a-f]{40}", fields["Source commit"]), name
        assert fields["Source path"] == source_path, name


def test_spec_validates():
    text = (CONTRACTS / "slot-contracts.schema.json").read_text(encoding="utf-8")
    schema = json.loads(text)
    refs = re.findall(r'"\$ref"\s*:\s*"([^"]*)"', text)
    assert refs and all(r.startswith("#/") for r in refs), "the schema must be self-contained"
    Draft202012Validator.check_schema(schema)
    errors = sorted(Draft202012Validator(schema).iter_errors(_spec()), key=str)
    assert errors == []


def test_recorded_readouts_follow_decision_2_0():
    c = _contract("decision@2.0")
    seen = 0
    for name, _request, body in _recorded():
        assert field_problems(body, c["response"]) == [], name
        assert readout_problems(body, c["readout"]["labels"]) == [], name
        seen += 1
    assert seen == RECORDED_DECISIONS


def test_gate_request_follows_decision_2_0():
    c = _contract("decision@2.0")
    question = yaml.safe_load(GATE_DEFAULTS.read_text(encoding="utf-8"))["gate_question"]
    seen = 0
    for name, request, _body in _recorded():
        sent = gate.decision_request(request, question, c["model_alias"])
        assert field_problems(sent, c["request"], c["model_alias"]) == [], name
        assert message_problems(sent["messages"], c["template"]) == [], name
        seen += 1
    assert seen == RECORDED_DECISIONS


def test_gate_constants_match_spec():
    c = _contract("decision@2.0")
    system = next(p for p in c["template"]["parts"] if p["role"] == "system")
    assert gate.SYSTEM_PROMPT == "\n".join(system["lines"])
    options = [f"{chr(ord('A') + n)}. {label}" for n, label in enumerate(c["readout"]["labels"])]
    assert gate.OPTIONS.split("\n") == ["Options:", *options, "Answer with the letter only."]
    assert tuple(c["readout"]["labels"]) == gate.LABELS


# ---- the checks bite --------------------------------------------------------


def _first():
    _name, request, body = next(_recorded())
    return request, json.loads(json.dumps(body))


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b["choices"][0]["logprobs"]["content"][0].update(top_logprobs=[]),
        lambda b: b["choices"][0]["logprobs"]["content"][0]["top_logprobs"][0].pop("logprob"),
        lambda b: b["choices"][0].update(extra=1),
        lambda b: b["choices"][0]["message"].pop("content"),
    ],
    ids=["empty-top-logprobs", "no-logprob", "unknown-field", "no-content"],
)
def test_bad_readout_fails_field_rules(mutate):
    _request, body = _first()
    mutate(body)
    assert field_problems(body, _contract("decision@2.0")["response"])


def test_bad_letters_fail_readout():
    c = _contract("decision@2.0")
    _request, body = _first()
    body["choices"][0]["logprobs"]["content"][0]["top_logprobs"].append({"token": "F", "logprob": -9.0})
    assert readout_problems(body, c["readout"]["labels"])
    _request, body = _first()
    body["choices"][0]["logprobs"]["content"][0]["top_logprobs"].append({"token": "The", "logprob": -9.0})
    assert readout_problems(body, c["readout"]["labels"]) == []
    body["choices"][0]["message"]["content"] = "Z"
    assert readout_problems(body, c["readout"]["labels"])


def test_bad_request_fails():
    c = _contract("decision@2.0")
    request, _body = _first()
    sent = gate.decision_request(request, "Which label?", c["model_alias"])
    for key, value in (("logprobs", 1), ("temperature", False), ("tools", []), ("stream", True)):
        bad = {**sent, key: value}
        assert field_problems(bad, c["request"], c["model_alias"]), key
    assert field_problems({**sent, "model": "otel-llm"}, c["request"], c["model_alias"])
    user = next(m for m in sent["messages"] if m["role"] == "user")
    swapped = user["content"].replace("A. LOOK\nB. NOTIFY", "B. NOTIFY\nA. LOOK")
    assert template_problems(swapped, c["template"]["parts"][1]["lines"], c["template"]["variables"])

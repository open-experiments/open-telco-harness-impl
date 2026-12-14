"""The vendored OTel slot contracts, checked against this project.

vendor/slot-contracts/ holds byte copies of the docs repository's slot
contract spec and its schema (see PROVENANCE.txt). These tests consume the
decision@2.0 contract: every recorded Decision response in the closed-loop
tapes must follow its response rules and readout checks, and the gate's
request builder and its HTTP call must follow its request rules, prompt
template, method and path.

The Safety contract is carried but not checked, because this project has no
Safety call yet. These tests check recorded response bodies and the request
builder, not a running model server.

The rules below mirror the docs repository's linter,
tools/bplint/checks/slot_contracts.py at commit
daececb35562c8f367b29aef454d1aff815cf4c1. Keep the two in step:

- a path crosses every array element with "[]"; a required path that
  crosses an empty array is missing;
- a required leaf that is null, "", [] or {} counts as missing; 0 and false
  do not;
- each chat message is an object with a role from system, user, assistant
  or tool, and with content or tool calls;
- fixed values compare by type (0 is not false), and a `<...>` placeholder
  never satisfies a fixed rule, at the leaf or at any parent;
- a request's "model" is not a field rule: it must be a string equal to the
  contract's model_alias (any other type is a failure, not a crash), and it
  is exempt from the unknown-field check;
- a Decision answer letter (the first logprobs token, or message.content
  when there are no logprobs) must be one of the request's option letters
  after surrounding spaces are stripped; each top_logprobs token is read as
  token.strip().upper(), so " F" and "f" count as the letter F; a letter is
  exactly one uppercase ASCII letter. The option letters come from the
  request's lettered user lines, as in the docs linter.

Differences from the docs linter, and why:

- Placeholders. The docs linter checks page examples, where `<...>` may
  stand in for page text. This project checks recorded and built payloads,
  which never hold page text, so a placeholder is an ordinary value here:
  it never passes a template line or the option check.
- Non-letter answers. The docs linter fails any answer that is not an
  option. Here only an answer letter must be an option: a recorded answer
  such as "The" is real model output, kept in the tapes on purpose to
  exercise the gate's label-mass floor, which turns it into STOP.
- Fence tags and parse errors are not checked: the tapes are YAML files read
  by a YAML parser, not Markdown fences in a page.
- Step lead-ins are not checked, because there is no prose. The endpoint
  they guard in the docs is checked directly instead: the gate role's HTTP
  task must use the contract's method and path.
- Safety abstain phrases are not checked, because this project makes no
  Safety call.
- A placed slot with no request is not checked: the gate is this project's
  only slot caller, and its request is always built.
"""

from __future__ import annotations

import copy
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
GATE_TASKS = CLOSED_LOOP_ROOT / "ansible" / "roles" / "gate" / "tasks" / "main.yml"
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


def _question() -> str:
    return yaml.safe_load(GATE_DEFAULTS.read_text(encoding="utf-8"))["gate_question"]


def _recorded():
    """(tape name, action request, recorded Decision response) for every recorded readout."""
    for path in TAPES:
        tape = yaml.safe_load(path.read_text(encoding="utf-8"))
        for step in tape.get("steps") or []:
            ar = step.get("action_request") if isinstance(step, dict) else None
            if isinstance(ar, dict) and "recorded_decision" in ar:
                yield path.name, ar["request"], ar["recorded_decision"]


# ---- field rules ------------------------------------------------------------


def is_placeholder(value) -> bool:
    """A `<...>` stand-in, or a one-item list holding one."""
    if isinstance(value, str):
        return len(value) >= 2 and value.startswith("<") and value.endswith(">")
    return isinstance(value, list) and len(value) == 1 and is_placeholder(value[0])


def _segments(path: str) -> list:
    return [(s[:-2], True) if s.endswith("[]") else (s, False) for s in path.split(".")]


def _empty(value) -> bool:
    return value is None or (isinstance(value, (str, list, dict)) and not value)


def _missing(node, segs) -> bool:
    """True when the path is absent, or its leaf is null, "", [] or {}."""
    if not segs:
        return _empty(node)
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


def _fixed_problems(node, segs, path: str, want) -> list:
    """Problems with a fixed rule. A placeholder never satisfies it, at the leaf or a parent."""
    stand_in = f"{path} must be {json.dumps(want)}; a placeholder cannot stand in for a fixed value"
    if is_placeholder(node):
        return [stand_in]
    if not segs:
        return [] if _same(node, want) else [f"{path} must be {json.dumps(want)}, not {json.dumps(node)}"]
    key, is_array = segs[0]
    if not isinstance(node, dict) or key not in node:
        return [f"missing {path}"]
    value = node[key]
    if not is_array:
        return _fixed_problems(value, segs[1:], path, want)
    if is_placeholder(value):
        return [stand_in]
    if not isinstance(value, list) or not value:
        return [f"missing {path}"]
    out = []
    for item in value:
        out += [p for p in _fixed_problems(item, segs[1:], path, want) if p not in out]
    return out


MESSAGE_ROLES = ("system", "user", "assistant", "tool")


def _chat_message_problems(messages) -> list:
    """Each chat message is an object with a known role and content or tool calls."""
    if not isinstance(messages, list):
        return ["messages must be a list"]
    out = []
    for i, m in enumerate(messages):
        if not isinstance(m, dict):
            out.append(f"messages[{i}] must be an object with role and content")
            continue
        if m.get("role") not in MESSAGE_ROLES:
            out.append(f"messages[{i}] role {m.get('role')!r} must be one of {', '.join(MESSAGE_ROLES)}")
        calls = m.get("tool_calls")
        if _empty(m.get("content")) and (_empty(calls) or not isinstance(calls, list)):
            out.append(f"messages[{i}] needs content or tool_calls")
    return out


def _covered(path: str, named: list) -> str:
    """"rule" when a rule covers the path's subtree, "parent" when a rule sits below it, else ""."""
    for n in named:
        if path == n or path.startswith(n + ".") or path.startswith(n + "[]"):
            return "rule"
    for n in named:
        if n.startswith(path + ".") or n.startswith(path + "[]"):
            return "parent"
    return ""


def _unknown(node, named: list, prefix: str, out: list) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            cover = _covered(path, named)
            if not cover:
                out.append(f"unknown field {path}")
            elif cover == "parent":
                _unknown(value, named, path, out)
    elif isinstance(node, list):
        for item in node:
            _unknown(item, named, prefix + "[]", out)


def field_problems(body, rules: list, model_alias: str | None = None) -> list:
    """Problems with `body` against a list of field rules.

    With `model_alias` set (a request), "model" must be a string equal to it
    and is exempt from the unknown-field check.
    """
    if not isinstance(body, dict):
        return ["not a JSON object"]
    out = []
    if model_alias is not None:
        got = body.get("model")
        if "model" not in body:
            out.append(f"missing model; expected {model_alias!r}")
        elif not isinstance(got, str):
            out.append(f"model must be a string naming a slot contract, not {json.dumps(got)}")
        elif got != model_alias:
            out.append(f"model {got!r} must be {model_alias!r}")
    for r in rules:
        path, rule = r["path"], r["rule"]
        segs = _segments(path)
        if rule == "required" and _missing(body, segs):
            out.append(f"missing {path}")
        elif rule == "required" and path == "messages":
            out += _chat_message_problems(body.get("messages"))
        elif rule == "forbidden" and any(True for _ in _values(body, segs)):
            out.append(f"forbidden field {path}")
        elif rule == "fixed":
            out += _fixed_problems(body, segs, path, r["value"])
    rest = {k: v for k, v in body.items() if not (model_alias is not None and k == "model")}
    _unknown(rest, [r["path"] for r in rules], "", out)
    return out


# ---- template lines ---------------------------------------------------------

_VAR_LINE = re.compile(r"(.*)\{(\w+)\}")
_LETTERED = re.compile(r"([A-Z])\. \S")


def _json_object(line: str) -> bool:
    try:
        return isinstance(json.loads(line), dict)
    except (ValueError, TypeError):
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


def message_problems(messages, template: dict) -> list:
    if not isinstance(messages, list):
        return ["messages must be a list"]
    out = []
    for part in template["parts"]:
        mine = [m for m in messages if isinstance(m, dict) and m.get("role") == part["role"]]
        if not mine:
            out.append(f"no {part['role']} message")
        for m in mine:
            out += [f"{part['role']}: {p}" for p in template_problems(m.get("content"), part["lines"], template["variables"])]
    return out


# ---- readout ----------------------------------------------------------------


def _items(body, key) -> list:
    value = body.get(key) if isinstance(body, dict) else None
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


def _is_letter(token) -> bool:
    """Exactly one uppercase ASCII letter."""
    return isinstance(token, str) and len(token) == 1 and "A" <= token <= "Z"


def option_letters(request) -> set | None:
    """Option letters from the request's lettered user lines, or None when unknown."""
    messages = request.get("messages") if isinstance(request, dict) else None
    if not isinstance(messages, list):
        return None
    letters = set()
    for m in messages:
        content = m.get("content") if isinstance(m, dict) and m.get("role") == "user" else None
        if isinstance(content, str):
            letters |= {ln[0] for ln in content.split("\n") if _LETTERED.match(ln)}
    return letters or None


def readout_problems(request, body) -> list:
    """Problems with a Decision response against the request that produced it."""
    out = []
    options = option_letters(request)
    for choice in _items(body, "choices"):
        logprobs = choice.get("logprobs")
        entries = _items(logprobs, "content") if isinstance(logprobs, dict) else []
        message = choice.get("message")
        content = message.get("content") if isinstance(message, dict) else None
        if entries and isinstance(content, str) and content != entries[0].get("token"):
            out.append(f"message.content {content!r} must equal the first logprobs token {entries[0].get('token')!r}")
        if options is None:
            continue
        listed = ", ".join(sorted(options))
        answer = entries[0].get("token") if entries else content
        # A letter answer must be an option as sent (" C" passes, "c" and " F" fail).
        # A non-letter answer such as "The" is real model output that the
        # gate's label-mass floor handles, so it is not a contract failure.
        stripped = answer.strip() if isinstance(answer, str) else None
        if stripped is not None and _is_letter(stripped.upper()) and stripped not in options:
            out.append(f"the answer {answer!r} is not one of the options ({listed})")
        for entry in entries:
            for top in _items(entry, "top_logprobs"):
                token = top.get("token")
                # Tokenizers often emit " C" or "c"; read them as the letter C.
                letter = token.strip().upper() if isinstance(token, str) else token
                if _is_letter(letter) and letter not in options:
                    out.append(f"top_logprobs letter {token!r} is not one of the options ({listed})")
    return out


# ---- endpoint ---------------------------------------------------------------


def endpoint_problems(tasks: list, contract: dict) -> list:
    """The gate's HTTP task that sends decision_request must use the contract's method and path."""
    calls = [
        t["ansible.builtin.uri"]
        for t in tasks
        if isinstance(t, dict)
        and isinstance(t.get("ansible.builtin.uri"), dict)
        and "decision_request" in str(t["ansible.builtin.uri"].get("body", ""))
    ]
    if not calls:
        return ["no HTTP task sends the decision_request body"]
    out = []
    for call in calls:
        if str(call.get("method", "GET")).upper() != contract["method"]:
            out.append(f"method {call.get('method')!r} must be {contract['method']!r}")
        url = str(call.get("url", ""))
        path = url.split("}}", 1)[1] if "}}" in url else url
        if path != contract["path"]:
            out.append(f"path {path!r} must be {contract['path']!r}")
    return out


def _gate_tasks() -> list:
    return yaml.safe_load(GATE_TASKS.read_text(encoding="utf-8"))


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
    question = _question()
    seen = 0
    for name, request, body in _recorded():
        sent = gate.decision_request(request, question, c["model_alias"])
        assert option_letters(sent) == {"A", "B", "C", "D", "E"}, name
        assert field_problems(body, c["response"]) == [], name
        assert readout_problems(sent, body) == [], name
        seen += 1
    assert seen == RECORDED_DECISIONS


def test_gate_request_follows_decision_2_0():
    c = _contract("decision@2.0")
    question = _question()
    seen = 0
    for name, request, _body in _recorded():
        sent = gate.decision_request(request, question, c["model_alias"])
        assert field_problems(sent, c["request"], c["model_alias"]) == [], name
        assert message_problems(sent["messages"], c["template"]) == [], name
        seen += 1
    assert seen == RECORDED_DECISIONS


def test_gate_endpoint_follows_decision_2_0():
    assert endpoint_problems(_gate_tasks(), _contract("decision@2.0")) == []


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


def _sent(request=None):
    c = _contract("decision@2.0")
    if request is None:
        request, _body = _first()
    return gate.decision_request(request, "Which label?", c["model_alias"])


def _top(body):
    return body["choices"][0]["logprobs"]["content"][0]["top_logprobs"]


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


# Required leaves that are present but empty or null count as missing.
@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b["choices"][0]["message"].update(content=None),
        lambda b: b["choices"][0]["message"].update(content=""),
        lambda b: b["choices"][0]["logprobs"]["content"][0].update(token=None),
        lambda b: b["choices"][0]["logprobs"]["content"][0].update(logprob=None),
        lambda b: b["choices"][0]["logprobs"]["content"][0]["top_logprobs"][0].update(token=""),
        lambda b: b["choices"][0]["logprobs"].update(content=[]),
        lambda b: b.update(choices=[]),
    ],
    ids=["null-content", "empty-content", "null-token", "null-logprob", "empty-top-token", "empty-entries", "empty-choices"],
)
def test_empty_required_response_leaf_fails(mutate):
    _request, body = _first()
    mutate(body)
    assert field_problems(body, _contract("decision@2.0")["response"])


def test_zero_logprob_is_not_empty():
    _request, body = _first()
    body["choices"][0]["logprobs"]["content"][0]["logprob"] = 0
    _top(body)[0]["logprob"] = 0
    assert field_problems(body, _contract("decision@2.0")["response"]) == []


@pytest.mark.parametrize(
    "messages",
    [[], None, "", [{}], ["text"], [{"role": "robot", "content": "x"}], [{"role": "user", "content": ""}]],
    ids=["empty-list", "null", "empty-string", "empty-entry", "non-object-entry", "unknown-role", "no-content"],
)
def test_empty_or_bad_messages_fail(messages):
    c = _contract("decision@2.0")
    bad = {**_sent(), "messages": messages}
    assert field_problems(bad, c["request"], c["model_alias"])
    # The template check reports bad entries instead of raising.
    assert message_problems(messages, c["template"])


def test_tool_call_turn_without_content_passes_message_rule():
    assert _chat_message_problems([{"role": "assistant", "content": None, "tool_calls": [{"id": "1"}]}]) == []


# A placeholder never satisfies a fixed rule, at the leaf or at a parent.
@pytest.mark.parametrize(
    "key, value",
    [
        ("temperature", "<0>"),
        ("max_tokens", "<1>"),
        ("top_logprobs", ["<n>"]),
        ("logprobs", "<true>"),
        ("chat_template_kwargs", "<kwargs>"),
        ("chat_template_kwargs", {"enable_thinking": "<false>"}),
    ],
    ids=["temperature", "max-tokens", "top-logprobs-list", "logprobs", "kwargs-parent", "enable-thinking"],
)
def test_placeholder_fails_fixed_rule(key, value):
    c = _contract("decision@2.0")
    problems = field_problems({**_sent(), key: value}, c["request"], c["model_alias"])
    assert any("placeholder cannot stand in" in p for p in problems), problems


@pytest.mark.parametrize("model", [["otel-decision"], {"name": "otel-decision"}, 7, None], ids=["list", "object", "int", "null"])
def test_non_string_model_fails_without_crashing(model):
    c = _contract("decision@2.0")
    problems = field_problems({**_sent(), "model": model}, c["request"], c["model_alias"])
    assert len(problems) == 1 and "must be a string" in problems[0], problems


def test_missing_model_fails():
    c = _contract("decision@2.0")
    sent = _sent()
    del sent["model"]
    assert field_problems(sent, c["request"], c["model_alias"]) == [f"missing model; expected {c['model_alias']!r}"]


def test_bad_letters_fail_readout():
    request, body = _first()
    sent = _sent(request)
    _top(body).append({"token": "F", "logprob": -9.0})
    assert readout_problems(sent, body)
    _request, body = _first()
    _top(body).append({"token": "The", "logprob": -9.0})
    assert readout_problems(sent, body) == []
    body["choices"][0]["message"]["content"] = "Z"
    assert readout_problems(sent, body)


@pytest.mark.parametrize("token", [" F", "f", "F ", " f"], ids=["space-upper", "lower", "trailing-space", "space-lower"])
def test_spaced_or_lowercase_off_option_letter_fails(token):
    request, body = _first()
    _top(body).append({"token": token, "logprob": -9.0})
    assert readout_problems(_sent(request), body)


@pytest.mark.parametrize("token", [" C", "c", "Ab", "É"], ids=["space-option", "lower-option", "two-letters", "non-ascii"])
def test_option_or_non_letter_token_passes(token):
    request, body = _first()
    _top(body).append({"token": token, "logprob": -9.0})
    assert readout_problems(_sent(request), body) == []


def test_answer_outside_options_fails():
    request, body = _first()
    sent = _sent(request)
    entry = body["choices"][0]["logprobs"]["content"][0]
    entry["token"] = body["choices"][0]["message"]["content"] = "F"
    problems = readout_problems(sent, body)
    assert any("the answer 'F' is not one of the options" in p for p in problems), problems
    # Without logprobs the answer is message.content.
    _request, body = _first()
    body["choices"][0]["logprobs"]["content"] = []
    body["choices"][0]["message"]["content"] = " F"
    assert readout_problems(sent, body)
    body["choices"][0]["message"]["content"] = " C"
    assert readout_problems(sent, body) == []
    body["choices"][0]["message"]["content"] = "c"
    assert readout_problems(sent, body)


def test_non_letter_answer_is_left_to_the_label_mass_floor():
    request, body = _first()
    entry = body["choices"][0]["logprobs"]["content"][0]
    entry["token"] = body["choices"][0]["message"]["content"] = "The"
    entry["top_logprobs"].insert(0, {"token": "The", "logprob": -0.5})
    assert readout_problems(_sent(request), body) == []


def test_option_letters_come_from_the_request():
    request, body = _first()
    sent = _sent(request)
    user = next(m for m in sent["messages"] if m["role"] == "user")
    user["content"] = user["content"].replace("D. ACT\nE. STOP\n", "")
    assert option_letters(sent) == {"A", "B", "C"}
    _top(body).append({"token": "D", "logprob": -9.0})
    assert readout_problems(sent, body)


def test_bad_request_fails():
    c = _contract("decision@2.0")
    sent = _sent()
    for key, value in (("logprobs", 1), ("temperature", False), ("tools", []), ("stream", True)):
        bad = {**sent, key: value}
        assert field_problems(bad, c["request"], c["model_alias"]), key
    assert field_problems({**sent, "model": "otel-llm"}, c["request"], c["model_alias"])
    user = next(m for m in sent["messages"] if m["role"] == "user")
    swapped = user["content"].replace("A. LOOK\nB. NOTIFY", "B. NOTIFY\nA. LOOK")
    assert template_problems(swapped, c["template"]["parts"][1]["lines"], c["template"]["variables"])


@pytest.mark.parametrize(
    "field, value",
    [
        ("url", "{{ decision_endpoint }}/v1/completions"),
        ("url", "{{ decision_endpoint }}/v1/chat/completions/"),
        ("method", "GET"),
    ],
    ids=["other-path", "trailing-slash", "get"],
)
def test_bad_gate_endpoint_fails(field, value):
    tasks = copy.deepcopy(_gate_tasks())
    call = next(t["ansible.builtin.uri"] for t in tasks if "decision_request" in str(t.get("ansible.builtin.uri", {}).get("body", "")))
    call[field] = value
    assert endpoint_problems(tasks, _contract("decision@2.0"))


def test_gate_without_decision_call_fails():
    tasks = [t for t in _gate_tasks() if "decision_request" not in str(t.get("ansible.builtin.uri", {}))]
    assert endpoint_problems(tasks, _contract("decision@2.0"))

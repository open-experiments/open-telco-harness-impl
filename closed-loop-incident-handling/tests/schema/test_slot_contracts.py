"""The vendored OTel slot contracts, checked against this project.

vendor/slot-contracts/ holds byte copies of the docs repository's slot
contract spec and its schema (see PROVENANCE.txt). These tests consume two
Decision contracts:

- decision@2.0: every recorded Decision response in the closed-loop tapes
  must follow its response rules and readout checks, and the gate's request
  builder and its HTTP call must follow its request rules, prompt template,
  method and path. The published replay runs on this generation.
- decision@2.5: a model-less /v1/systemone request must follow its request
  rules and question shape, and an answer must follow its response rules and
  the systemone readout checks. tests/policy/test_systemone.py runs its
  contract-shaped answers through the same checks.

The other contracts are carried but not checked, because this project makes
no other slot call yet. These tests check recorded and built bodies, not a
running model server.

The rules below mirror the docs repository's linter,
tools/bplint/checks/slot_contracts.py at commit
bb20ad9e722505f03be09f5c79ea947faefaefe9. Keep the two in step:

- one served name per slot: a model alias may cover several generations of
  one slot, never two slots; the checkpoint revision never rides in the
  name, so no request carries "@" in "model";
- a contract with no model alias (decision@2.5 on /v1/systemone) takes a
  request with no "model": the gateway path selects it, so "model" is an
  ordinary field there and, with no rule naming it, an unknown field;

- a path crosses every array element with "[]"; a required path that
  crosses an empty array is missing;
- a required leaf that is null, "", [] or {} counts as missing; 0 and false
  do not;
- each chat message is an object with a role from system, user, assistant
  or tool, and with content or tool calls;
- fixed values compare by type (0 is not false), and a `<...>` placeholder
  never satisfies a fixed rule, at the leaf or at any parent;
- a minimum rule needs the field present and a number at or above the
  rule's value (safety@1.x max_tokens at least 64);
- a request's "model" is not a field rule: when the contract has a model
  alias, it must be a string equal to it (any other type is a failure, not a
  crash), and it is exempt from the unknown-field check;
- a Decision 2.0 token counts as an option letter only if, once whitespace
  is stripped, it is exactly one uppercase ASCII letter: " A" counts as A,
  "a" and "The" count as no letter. The answer (the first logprobs token, or
  message.content when there are no logprobs) and every top_logprobs letter
  must be one of the request's option letters, which come from the
  request's lettered user lines. The readout sums exp(logprob) of tokens
  that strip to the same letter and counts a missing letter as 0;
- a /v1/systemone request asks exactly one choice question, keyed as the
  readout names it ("gate"), with the readout labels as its criteria; its
  answer has probability keys equal to the criteria, each between 0 and 1,
  summing to 1 within 0.011, a choice that is a most probable option, and a
  confidence equal to (N x pmax - 1) / (N - 1) within 1e-3.

Differences from the docs linter, and why:

- Placeholders. The docs linter checks page examples, where `<...>` may
  stand in for page text. This project checks recorded and built payloads,
  which never hold page text, so a placeholder is an ordinary value here:
  it never passes a template line or the option check.
- Non-letter answers. The docs linter fails any answer that is not an
  option. Here only an answer letter must be an option: a recorded answer
  such as "The" (or "a") is real model output, kept in the tapes on purpose
  to exercise the gate's label-mass floor, which turns it into STOP.
- A NaN probability. The docs linter reads page JSON; here a NaN or
  infinite probability is reported as out of range instead of raising.
- Placeholders in systemone bodies. The docs linter skips `<...>` stand-ins
  for questions, criteria and probabilities; here they are ordinary values.
- Fence tags and parse errors are not checked: the tapes are YAML files read
  by a YAML parser, not Markdown fences in a page.
- Step lead-ins are not checked, because there is no prose. The endpoint
  they guard in the docs is checked directly instead: the gate role has one
  HTTP task per Decision generation, guarded by that generation, and each
  must use its contract's method and path, the bearer token from the
  environment, and no_log.
- Safety abstain phrases are not checked, because this project makes no
  Safety call.
- A placed slot with no request is not checked: the gate is this project's
  only slot caller, and its request is always built.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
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
GATE_SCHEMA = CLOSED_LOOP_ROOT / "vendor" / "decision-gate.schema.json"
GATE_POLICY = CLOSED_LOOP_ROOT / "ansible" / "policy" / "noc-gate-policy-1.yml"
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
    """(tape name, typed Decision State, recorded Decision response) for every recorded readout.

    The State is the one the gate role builds from the tape's fixtures (its
    trigger alarm and the records on the alarmed resource); the gate sends
    that State, never the action request.
    """
    from tools.gen_tapes import tape_state

    for path in TAPES:
        tape = yaml.safe_load(path.read_text(encoding="utf-8"))
        for step in tape.get("steps") or []:
            ar = step.get("action_request") if isinstance(step, dict) else None
            if isinstance(ar, dict) and "recorded_decision" in ar:
                state = tape_state(tape["fixtures"], ar["request"], tape["fixed_time"])
                yield path.name, state, ar["recorded_decision"]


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


def _number(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def _minimum_problems(body, segs, path: str, floor) -> list:
    """The field must be present and a number at or above `floor`."""
    if _missing(body, segs):
        return [f"missing {path}; it must be at least {floor}"]
    out = []
    for value in _values(body, segs):
        if not _number(value):
            out.append(f"{path} must be a number of at least {floor}, not {json.dumps(value)}")
        elif value < floor:
            out.append(f"{path} must be at least {floor}, not {json.dumps(value)}")
    return out


def field_problems(body, rules: list, model_alias: str | None = None) -> list:
    """Problems with `body` against a list of field rules.

    With `model_alias` set (a request), "model" must be a string equal to it
    and is exempt from the unknown-field check. Without it (a response, or a
    request to a contract with no model alias), "model" is an ordinary field
    that a rule must name, so a decision@2.5 request carrying one fails.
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
        elif rule == "minimum":
            out += _minimum_problems(body, segs, path, r["value"])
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


def _letter(token) -> str | None:
    """The option letter a token stands for, once whitespace is stripped.

    " A" counts as A; "a" and "The" count as no letter.
    """
    stripped = token.strip() if isinstance(token, str) else None
    return stripped if _is_letter(stripped) else None


def option_probs(top_logprobs, options) -> tuple:
    """The Decision 2.0 readout: (renormalised probability per option letter, summed option-letter mass).

    exp(logprob) of every top_logprobs token that is an option letter; tokens
    that strip to the same letter add up; a missing letter counts 0.
    """
    mass = {o: 0.0 for o in options}
    for top in top_logprobs if isinstance(top_logprobs, list) else []:
        if not isinstance(top, dict):
            continue
        letter, logprob = _letter(top.get("token")), top.get("logprob")
        if letter in mass and _number(logprob):
            mass[letter] += math.exp(logprob)
    total = sum(mass.values())
    return {o: (m / total if total else 0.0) for o, m in mass.items()}, total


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
        # A letter answer must be an option (" C" passes, " F" fails). A
        # non-letter answer such as "The" or "c" is real model output that the
        # gate's label-mass floor handles, so it is not a contract failure.
        letter = _letter(answer)
        if letter is not None and letter not in options:
            out.append(f"the answer {answer!r} is not one of the options ({listed})")
        for entry in entries:
            for top in _items(entry, "top_logprobs"):
                token = top.get("token")
                letter = _letter(token)
                if letter is not None and letter not in options:
                    out.append(f"top_logprobs letter {token!r} is not one of the options ({listed})")
    return out


# ---- systemone (decision@2.5) -----------------------------------------------


def systemone_request_problems(request, readout: dict) -> list:
    """Shape of a /v1/systemone request: one choice question, keyed and labelled as the readout says."""
    qs = request.get("questions") if isinstance(request, dict) else None
    if not isinstance(qs, dict):
        return ["questions must be an object"]
    out = []
    key, labels = readout.get("question"), list(readout.get("labels") or [])
    if len(qs) != 1:
        out.append(f"questions must hold exactly one question, keyed {key!r}; found {len(qs)}")
    elif key and key not in qs:
        out.append(f"the question must be keyed {key!r}, not {next(iter(qs))!r}")
    for qid, q in qs.items():
        if not isinstance(q, dict):
            out.append(f"questions.{qid} must be an object with type, instructions and criteria")
            continue
        if q.get("type") != "choice":
            out.append(f"questions.{qid}.type must be \"choice\", not {json.dumps(q.get('type'))}")
        if _empty(q.get("instructions")):
            out.append(f"questions.{qid} needs instructions")
        criteria = q.get("criteria")
        if not isinstance(criteria, dict) or len(criteria) < 2:
            out.append(f"questions.{qid}.criteria must be an object with two or more options")
        elif qid == key and labels and set(criteria) != set(labels):
            out.append(f"questions.{qid}.criteria keys must be {', '.join(labels)}; found {', '.join(map(str, criteria))}")
    return out


def systemone_confidence(probs: list) -> float:
    """strands-decider's confidence: (N * pmax - 1) / (N - 1), clamped to 0..1; 1.0 for N <= 1."""
    n = len(probs)
    if n <= 1:
        return 1.0
    return min(1.0, max(0.0, (n * max(probs) - 1) / (n - 1)))


def _systemone_answer(qid: str, answer: dict, options, want_type) -> list:
    out = []
    where = f"answers.{qid}"
    if want_type is not None and answer.get("type") != want_type:
        out.append(f"{where}.type {json.dumps(answer.get('type'))} must equal the question's type {json.dumps(want_type)}")
    probs = answer.get("probabilities")
    if not isinstance(probs, dict) or not all(_number(v) for v in probs.values()):
        return out + [f"{where}.probabilities must be an object of numbers"]
    if options is not None and set(probs) != set(options):
        out.append(f"{where}.probabilities keys must be the options {', '.join(options)}; found {', '.join(probs)}")
    if any(not 0 <= v <= 1 for v in probs.values()):
        out.append(f"{where}.probabilities must each be between 0 and 1")
    elif probs and abs(sum(probs.values()) - 1) > 0.011:
        out.append(f"{where}.probabilities sum to {sum(probs.values()):.3f}, not 1")
    choice = answer.get("choice")
    if isinstance(choice, str) and probs:
        top = max(probs.values())
        if probs.get(choice) != top:
            # A NaN maximum equals nothing, so there may be no best option to name.
            best = next((k for k, v in probs.items() if v == top), None)
            out.append(f"{where}.choice {choice!r} is not the most probable option; {best!r} is")
    conf = answer.get("confidence")
    if _number(conf) and probs:
        want = round(systemone_confidence(list(probs.values())), 4)
        if abs(conf - want) > 1e-3:
            out.append(f"{where}.confidence {conf} must be {want}, from (N x pmax - 1) / (N - 1) over the probabilities")
    return out


def systemone_problems(request, response, readout: dict) -> list:
    """Answers of a /v1/systemone response against the request's questions and the readout labels."""
    answers = response.get("answers") if isinstance(response, dict) else None
    if not isinstance(answers, dict):
        return ["answers must be an object"]
    key, labels = readout.get("question"), list(readout.get("labels") or []) or None
    qs = request.get("questions") if isinstance(request, dict) else None
    qs = qs if isinstance(qs, dict) else None
    out = []
    if qs is not None:
        out += [f"answers.{qid} is missing; every question needs an answer" for qid in qs if qid not in answers]
        out += [f"answers.{qid} answers no question in the request" for qid in answers if qid not in qs]
    for qid, answer in answers.items():
        if qs is not None and qid not in qs:
            continue
        if not isinstance(answer, dict):
            out.append(f"answers.{qid} must be an object")
            continue
        q = qs.get(qid) if qs is not None else None
        criteria = q.get("criteria") if isinstance(q, dict) else None
        options = list(criteria) if isinstance(criteria, dict) else (labels if qid == key else None)
        want_type = q.get("type") if isinstance(q, dict) and isinstance(q.get("type"), str) else None
        out += _systemone_answer(qid, answer, options, want_type)
    return out


def decision_2_5_problems(request, response=None) -> list:
    """Every decision@2.5 check on a request, and on its response when given.

    tests/policy/test_systemone.py imports this to hold its fixtures to the
    vendored contract.
    """
    c = _contract("decision@2.5")
    out = field_problems(request, c["request"], c["model_alias"])
    out += systemone_request_problems(request, c["readout"])
    if response is not None:
        out += field_problems(response, c["response"])
        out += systemone_problems(request, response, c["readout"])
    return out


# ---- aliases ----------------------------------------------------------------


def in_use_by_alias(spec: dict) -> dict:
    """Model alias -> slot of the in-use contracts; an alias naming two slots raises."""
    out = {}
    for c in spec["contracts"]:
        alias = c.get("model_alias")
        if c.get("status") != "in-use" or not alias:
            continue
        if out.setdefault(alias, c["slot"]) != c["slot"]:
            raise ValueError(f"model alias {alias!r} names two slots: {out[alias]} and {c['slot']}")
    return out


# ---- endpoint ---------------------------------------------------------------


# The filter that builds each Decision contract's request body, and the
# generation that guards its HTTP task.
BODY_BUILDERS = {
    "decision@2.0": re.compile(r"closed_loop_gate\.decision_request\("),
    "decision@2.5": re.compile(r"closed_loop_gate\.decision_request_systemone\("),
}
DECISION_TOKEN_HEADER = "Bearer {{ lookup('ansible.builtin.env', 'CLOSED_LOOP_DECISION_TOKEN') }}"


def _decision_calls(tasks: list, contract: dict) -> list:
    builder = BODY_BUILDERS[contract["id"]]
    return [
        t
        for t in tasks
        if isinstance(t, dict)
        and isinstance(t.get("ansible.builtin.uri"), dict)
        and builder.search(str(t["ansible.builtin.uri"].get("body", "")))
    ]


def endpoint_problems(tasks: list, contract: dict) -> list:
    """The gate's HTTP task for this Decision contract must follow it.

    Exactly one ``uri`` task builds the contract's body with its filter. It
    must use the contract's method and path, send the bearer token from the
    environment, set ``no_log: true``, and run only in endpoint mode for the
    contract's generation.
    """
    calls = _decision_calls(tasks, contract)
    if len(calls) != 1:
        return [f"{len(calls)} HTTP tasks send the {contract['id']} body; want exactly one"]
    task = calls[0]
    call = task["ansible.builtin.uri"]
    out = []
    if str(call.get("method", "GET")).upper() != contract["method"]:
        out.append(f"method {call.get('method')!r} must be {contract['method']!r}")
    url = str(call.get("url", ""))
    path = url.split("}}", 1)[1] if "}}" in url else url
    if path != contract["path"]:
        out.append(f"path {path!r} must be {contract['path']!r}")
    headers = call.get("headers") if isinstance(call.get("headers"), dict) else {}
    if headers.get("Authorization") != DECISION_TOKEN_HEADER:
        out.append("Authorization must be the bearer token from CLOSED_LOOP_DECISION_TOKEN")
    if task.get("no_log") is not True:
        out.append("the task must set no_log: true")
    when = str(task.get("when", ""))
    if "label_source == 'endpoint'" not in when or f"gate_generation == '{contract['generation']}'" not in when:
        out.append(f"the task must run only in endpoint mode for generation {contract['generation']}")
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


def test_gate_endpoint_follows_decision_2_5():
    assert endpoint_problems(_gate_tasks(), _contract("decision@2.5")) == []


def test_gate_request_follows_decision_2_5():
    question = _question()
    seen = 0
    for name, request, _body in _recorded():
        sent = gate.decision_request_systemone(request, question)
        assert decision_2_5_problems(sent) == [], name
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


@pytest.mark.parametrize("token", [" F", "F ", "\nF"], ids=["space-upper", "trailing-space", "newline"])
def test_spaced_off_option_letter_fails(token):
    request, body = _first()
    _top(body).append({"token": token, "logprob": -9.0})
    assert readout_problems(_sent(request), body)


# A token is a letter only if it strips to exactly one uppercase letter, so a
# lowercase "f" is no letter at all, not an off-option F.
@pytest.mark.parametrize(
    "token",
    [" C", "c", "f", " f", "a", "The", "Ab", "É"],
    ids=["space-option", "lower-option", "lower-off-option", "space-lower", "lower-a", "word", "two-letters", "non-ascii"],
)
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
    # "c" is no letter, so it is left to the label-mass floor like "The".
    body["choices"][0]["message"]["content"] = "c"
    assert readout_problems(sent, body) == []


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


CONTRACT_IDS = ["decision@2.0", "decision@2.5"]


def _break_url(task):
    task["ansible.builtin.uri"]["url"] = "{{ decision_endpoint }}/v1/completions"


def _trailing_slash(task):
    task["ansible.builtin.uri"]["url"] += "/"


def _get(task):
    task["ansible.builtin.uri"]["method"] = "GET"


def _no_header(task):
    task["ansible.builtin.uri"]["headers"] = {}


def _header_from_request(task):
    task["ansible.builtin.uri"]["headers"]["Authorization"] = "Bearer {{ action_request.token }}"


def _no_log_off(task):
    task.pop("no_log")


def _wrong_generation(task):
    task["when"] = task["when"].replace("'2.0'", "'2.x'").replace("'2.5'", "'2.x'")


def _unguarded(task):
    task.pop("when")


@pytest.mark.parametrize("cid", CONTRACT_IDS)
@pytest.mark.parametrize(
    "mutate",
    [_break_url, _trailing_slash, _get, _no_header, _header_from_request, _no_log_off, _wrong_generation, _unguarded],
    ids=["other-path", "trailing-slash", "get", "no-header", "header-from-request", "no-log-off", "wrong-generation", "unguarded"],
)
def test_bad_gate_endpoint_fails(mutate, cid):
    tasks = copy.deepcopy(_gate_tasks())
    contract = _contract(cid)
    mutate(_decision_calls(tasks, contract)[0])
    assert endpoint_problems(tasks, contract)


def test_each_gate_call_is_checked_against_its_own_contract():
    """Swapping the two paths fails both contracts."""
    tasks = copy.deepcopy(_gate_tasks())
    old = _decision_calls(tasks, _contract("decision@2.0"))[0]["ansible.builtin.uri"]
    new = _decision_calls(tasks, _contract("decision@2.5"))[0]["ansible.builtin.uri"]
    old["url"], new["url"] = new["url"], old["url"]
    assert endpoint_problems(tasks, _contract("decision@2.0"))
    assert endpoint_problems(tasks, _contract("decision@2.5"))


@pytest.mark.parametrize("cid", CONTRACT_IDS)
def test_gate_without_decision_call_fails(cid):
    contract = _contract(cid)
    calls = _decision_calls(_gate_tasks(), contract)
    tasks = [t for t in _gate_tasks() if t not in calls]
    assert endpoint_problems(tasks, contract)


@pytest.mark.parametrize("cid", CONTRACT_IDS)
def test_two_calls_for_one_contract_fail(cid):
    contract = _contract(cid)
    tasks = _gate_tasks()
    tasks += copy.deepcopy(_decision_calls(tasks, contract))
    assert endpoint_problems(tasks, contract)


# ---- the gate decision records the revision from its own variable ------------


@pytest.mark.parametrize("revision", ["0123456789abcdef", "unpinned"])
def test_gate_decision_with_a_bare_revision_validates(revision):
    request = next(
        step["action_request"]["request"]
        for path in TAPES
        for step in yaml.safe_load(path.read_text(encoding="utf-8")).get("steps") or []
        if "recorded_decision" in (step.get("action_request") or {})
    )
    policy = yaml.safe_load(GATE_POLICY.read_text(encoding="utf-8"))
    probs = {"LOOK": 0.01, "NOTIFY": 0.01, "REVIEW": 0.02, "ACT": 0.95, "STOP": 0.01}
    readout = {"raw": probs, "mass": 1.0, "confidence": systemone_confidence(list(probs.values()))}
    result = gate.decide(readout, "ACT", policy, "2.5")
    decision = gate.build_gate_decision(request, result, "ACT", policy, revision, "2026-12-16T10:00:00Z", "dec-0001")
    schema = json.loads(GATE_SCHEMA.read_text(encoding="utf-8"))
    errors = sorted(Draft202012Validator(schema).iter_errors(decision), key=str)
    assert errors == []
    assert decision["model_revision"] == revision
    assert "@" not in decision["model_revision"]


# ---- Decision 2.0 letter rule and readout ------------------------------------


@pytest.mark.parametrize(
    "token, want",
    [(" A", "A"), ("A", "A"), ("A\n", "A"), ("a", None), (" a", None), ("The", None), ("AB", None), ("", None), (None, None)],
    ids=["space-upper", "upper", "newline", "lower", "space-lower", "word", "two-letters", "empty", "not-a-string"],
)
def test_letter_rule(token, want):
    assert _letter(token) == want


def test_option_probs_counts_spaced_letters_only():
    probs, mass = option_probs(
        [{"token": " A", "logprob": -0.1}, {"token": "a", "logprob": -0.2}, {"token": "The", "logprob": -0.3}],
        "ABCDE",
    )
    assert mass == pytest.approx(math.exp(-0.1))
    assert probs["A"] == pytest.approx(1.0)
    assert probs["E"] == 0.0


def test_option_probs_sums_duplicate_letters():
    probs, mass = option_probs(
        [{"token": "A", "logprob": -1.0}, {"token": " A", "logprob": -2.0}, {"token": "B", "logprob": -1.5}],
        "ABCDE",
    )
    a = math.exp(-1.0) + math.exp(-2.0)
    assert mass == pytest.approx(a + math.exp(-1.5))
    assert probs["A"] == pytest.approx(a / mass)


def test_no_recorded_readout_has_duplicate_letters():
    """The published replay's labels do not depend on how duplicates combine."""
    seen = 0
    for name, _request, body in _recorded():
        letters = [_letter(t.get("token")) for t in _top(body)]
        letters = [x for x in letters if x is not None]
        assert len(letters) == len(set(letters)), name
        seen += 1
    assert seen == RECORDED_DECISIONS


def test_gate_readout_matches_the_contract_readout():
    letter_map = dict(zip("ABCDE", gate.LABELS))
    for name, _request, body in _recorded():
        probs, mass = option_probs(_top(body), "ABCDE")
        got = gate.label_readout(body, letter_map)
        assert got["mass"] == pytest.approx(mass), name
        for letter, label in letter_map.items():
            want = probs[letter] * mass
            assert got["raw"][label] == pytest.approx(want), (name, label)


# ---- one served name per slot ------------------------------------------------


def test_each_alias_names_one_slot():
    aliases = in_use_by_alias(_spec())
    assert aliases["otel-decision"] == "decision"
    assert aliases["otel-llm"] == "llm-large"
    for alias in aliases:
        assert "@" not in alias, alias


def test_an_alias_naming_two_slots_fails():
    spec = copy.deepcopy(_spec())
    llm = next(c for c in spec["contracts"] if c["id"] == "llm-large@2.5")
    llm["model_alias"] = "otel-decision"
    with pytest.raises(ValueError, match="names two slots"):
        in_use_by_alias(spec)


def test_requests_carry_no_revision_in_the_model_name():
    c = _contract("decision@2.0")
    question = _question()
    for name, request, _body in _recorded():
        sent = gate.decision_request(request, question, c["model_alias"])
        assert sent["model"] == "otel-decision", name
    # No model name written in tests/schema carries a revision suffix.
    pinned = re.compile(r"otel-[a-z-]+" + "@")
    for path in sorted(Path(__file__).parent.glob("*.py")):
        assert not pinned.search(path.read_text(encoding="utf-8")), path.name


# ---- minimum rule -------------------------------------------------------------


def _safety_request(**extra):
    return {"model": "otel-safety", "temperature": 0, "prompt": "Context: x\nQuestion: y", "max_tokens": 64, **extra}


@pytest.mark.parametrize("value", [64, 128, 64.0], ids=["floor", "above", "float"])
def test_minimum_rule_passes(value):
    c = _contract("safety@1.x")
    assert field_problems(_safety_request(max_tokens=value), c["request"], c["model_alias"]) == []


@pytest.mark.parametrize("value", [32, 63, "64", True, None], ids=["low", "just-below", "string", "bool", "null"])
def test_minimum_rule_fails(value):
    c = _contract("safety@1.x")
    assert field_problems(_safety_request(max_tokens=value), c["request"], c["model_alias"])


def test_minimum_rule_needs_the_field():
    c = _contract("safety@1.x")
    body = _safety_request()
    del body["max_tokens"]
    assert field_problems(body, c["request"], c["model_alias"]) == ["missing max_tokens; it must be at least 64"]


# ---- decision@2.5 ---------------------------------------------------------------


def systemone_request() -> dict:
    return {
        "state": {"evidence_bundle": {"observed": ["eth1 on r2 shows rising CRC errors"]}, "proposed_step": {"summary": "Restart eth1"}},
        "questions": {
            "gate": {
                "type": "choice",
                "instructions": "Which gate label fits the proposed step, given the evidence?",
                "criteria": {label: None for label in gate.LABELS},
            }
        },
    }


def systemone_response(probs=None, choice=None, confidence=None) -> dict:
    probs = probs or {"LOOK": 0.05, "NOTIFY": 0.05, "REVIEW": 0.1, "ACT": 0.75, "STOP": 0.05}
    choice = choice or max(probs, key=probs.get)
    if confidence is None:
        confidence = round(systemone_confidence(list(probs.values())), 4)
    return {
        "model": "OTel-2.5-Decison-26B-A4B",
        "answers": {"gate": {"type": "choice", "choice": choice, "probabilities": probs, "confidence": confidence}},
        "usage": {"input_tokens": 812, "output_tokens": 1},
        "latency_ms": 41,
    }


def test_decision_2_5_has_no_alias_and_its_own_path():
    c = _contract("decision@2.5")
    assert c["status"] == "in-use"
    assert c["model_alias"] is None
    assert (c["method"], c["path"]) == ("POST", "/v1/systemone")
    assert c["readout"]["kind"] == "systemone-probabilities"
    assert c["readout"]["question"] == "gate"
    assert tuple(c["readout"]["labels"]) == gate.LABELS


def test_model_less_systemone_request_passes():
    assert decision_2_5_problems(systemone_request()) == []


@pytest.mark.parametrize("model", ["otel-decision", "OTel-2.5-Decison-26B-A4B"], ids=["alias", "checkpoint"])
def test_systemone_request_with_model_fails(model):
    problems = decision_2_5_problems({**systemone_request(), "model": model})
    assert problems == ["unknown field model"], problems


@pytest.mark.parametrize(
    "mutate",
    [
        lambda r: r.pop("questions"),
        lambda r: r.update(messages=[{"role": "user", "content": "x"}]),
        lambda r: r.update(temperature=0),
        lambda r: r.update(top_logprobs=5),
        lambda r: r["questions"].update(extra={"type": "choice", "instructions": "x", "criteria": {"A": None, "B": None}}),
        lambda r: r["questions"].update(other=r["questions"].pop("gate")),
        lambda r: r["questions"]["gate"].update(type="text"),
        lambda r: r["questions"]["gate"].update(instructions=""),
        lambda r: r["questions"]["gate"]["criteria"].pop("STOP"),
    ],
    ids=["no-questions", "messages", "temperature", "top-logprobs", "two-questions", "wrong-key", "wrong-type", "no-instructions", "missing-label"],
)
def test_bad_systemone_request_fails(mutate):
    request = systemone_request()
    mutate(request)
    assert decision_2_5_problems(request)


def test_systemone_answer_passes():
    assert decision_2_5_problems(systemone_request(), systemone_response()) == []


def test_systemone_tie_takes_any_most_probable_choice():
    probs = {"LOOK": 0.4, "NOTIFY": 0.0, "REVIEW": 0.0, "ACT": 0.4, "STOP": 0.2}
    assert decision_2_5_problems(systemone_request(), systemone_response(probs, choice="LOOK")) == []


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b.pop("answers"),
        lambda b: b.pop("usage"),
        lambda b: b.update(extra=1),
        lambda b: b["answers"].pop("gate"),
        lambda b: b["answers"].update(other=b["answers"]["gate"]),
        lambda b: b["answers"]["gate"].update(type="text"),
        lambda b: b["answers"]["gate"]["probabilities"].pop("STOP"),
        lambda b: b["answers"]["gate"]["probabilities"].update(STOP=0.5),
        lambda b: b["answers"]["gate"]["probabilities"].update(STOP=-0.05, LOOK=0.15),
        lambda b: b["answers"]["gate"]["probabilities"].update(STOP="0.05"),
        lambda b: b["answers"]["gate"].update(choice="LOOK"),
        lambda b: b["answers"]["gate"].update(confidence=0.9),
    ],
    ids=[
        "no-answers", "no-usage", "unknown-field", "no-gate-answer", "extra-answer", "wrong-type",
        "missing-key", "sum-off", "out-of-range", "string-probability", "choice-not-argmax", "confidence-mismatch",
    ],
)
def test_bad_systemone_answer_fails(mutate):
    body = systemone_response()
    mutate(body)
    assert decision_2_5_problems(systemone_request(), body)


def test_systemone_confidence_formula():
    assert systemone_confidence([0.75, 0.05, 0.05, 0.1, 0.05]) == pytest.approx(0.6875)
    assert systemone_confidence([0.2] * 5) == 0.0
    assert systemone_confidence([1.0, 0, 0, 0, 0]) == 1.0
    assert systemone_confidence([1.0]) == 1.0

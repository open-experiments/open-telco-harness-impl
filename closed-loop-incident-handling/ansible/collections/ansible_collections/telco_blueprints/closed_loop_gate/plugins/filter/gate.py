# Copyright The Open Telco (OTel) Production Harness contributors
# SPDX-License-Identifier: Apache-2.0
"""Gate decision filters.

The agent recommends; the gate decides. These filters turn a Decision-slot
response into a gate outcome. Decision 2.0 answers on chat completions;
Decision 2.5 answers on ``/v1/systemone``:

1. ``label_readout`` (Decision 2.0) reads ``exp(logprob)`` per label from the
   first token's ``top_logprobs``. The same code path runs for recorded
   labels and for a live endpoint, because both arrive in the
   chat-completions shape. ``systemone_readout`` (Decision 2.5) reads the
   gate question's probabilities and confidence from a ``/v1/systemone``
   answer, raising on anything that breaks the slot contract.
2. ``effective_ceiling`` takes the lower of the class ceiling and the stage
   ceiling. ``write_high`` never goes above REVIEW.
3. ``skip_rule`` applies the decision gate skip table: ``read``, ``notify``,
   and ``write_high`` requests, ``write_low`` requests under a LOOK or NOTIFY
   ceiling, and an unknown class or register entry are decided by rule, with
   no Decision call. ``skipped_decision`` gives that rule's outcome.
4. ``decide`` fails closed to STOP on low label mass (Decision 2.0) or low
   confidence (Decision 2.5) or a bad sum, treats STOP as absorbing, takes
   the lower of the label and the ceiling, then applies the REVIEW band. No
   outcome is ever above the label or ceiling.
5. ``build_gate_decision`` shapes the result as a ``gate_decision`` message,
   with ``decision_call: ran`` and the model fields, or ``decision_call:
   skipped`` and the skip rule.

Pure functions only: no HTTP, no file IO. The action request is untrusted;
``decide`` never reads its ``advisory_label``.
"""

from __future__ import annotations

import json
import math

from ansible.errors import AnsibleFilterError

LABELS = ("LOOK", "NOTIFY", "REVIEW", "ACT", "STOP")
# Autonomy order. STOP is absorbing and sits outside it.
ORDER = {"LOOK": 0, "NOTIFY": 1, "REVIEW": 2, "ACT": 3}
# Argmax tie-break: STOP first, then the lower autonomy label.
TIE_PRIORITY = ("STOP", "LOOK", "NOTIFY", "REVIEW", "ACT")
STAGES = ("shadow", "assist", "recommend", "act")
RISK_CLASSES = ("read", "notify", "write_low", "write_high")
# Hard cap, whatever the policy file says.
WRITE_HIGH_CAP = "REVIEW"

SYSTEM_PROMPT = (
    "You are a typed decision engine. Reply with exactly one answer label "
    "(a single letter or number) and nothing else. Do not explain."
)
OPTIONS = "Options:\nA. LOOK\nB. NOTIFY\nC. REVIEW\nD. ACT\nE. STOP\nAnswer with the letter only."

MASS_REASON = "Label mass below the Label-mass floor"
CONFIDENCE_REASON = "Confidence below the confidence floor"
# The question key of the gate's /v1/systemone request (the slot contract's readout question).
SYSTEMONE_QUESTION = "gate"
# Allowed gap between a reported confidence and (N * pmax - 1) / (N - 1).
CONFIDENCE_TOLERANCE = 1e-3


def _param(policy, name):
    """A policy threshold as a float: a finite number in 0..1, else AnsibleFilterError.

    A NaN, infinite, negative or above-1 value would silently disable the
    comparison it feeds, so it is refused here and the gate fails closed.
    """
    try:
        value = policy["parameters"][name]["value"]
    except (KeyError, TypeError) as exc:
        raise AnsibleFilterError(f"policy parameter {name} is missing") from exc
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or not 0.0 <= value <= 1.0
    ):
        raise AnsibleFilterError(f"policy parameter {name} must be a finite number in 0..1")
    return float(value)


def policy_parameters(policy):
    """Every named policy parameter as a float, each checked by ``_param``.

    The gate role runs this right after the schema check, because jsonschema
    passes NaN through ``minimum`` and ``maximum``. ``decide`` runs it too, so
    any bad parameter fails closed, even one the readout's generation never
    reads.
    """
    try:
        names = list(policy["parameters"])
    except (KeyError, TypeError) as exc:
        raise AnsibleFilterError("policy has no parameters") from exc
    if not isinstance(policy["parameters"], dict) or not names:
        raise AnsibleFilterError("policy has no parameters")
    return {name: _param(policy, name) for name in names}


def lower_label(a, b):
    """Lower of two labels in autonomy order; STOP wins over everything."""
    if a == "STOP" or b == "STOP":
        return "STOP"
    return a if ORDER[a] <= ORDER[b] else b


def label_readout(chat_response, letter_map):
    """Raw label probabilities and their mass from a chat-completions body.

    Reads ``choices[0].logprobs.content[0].top_logprobs``. A token counts
    for a label only if, stripped of whitespace, it is a letter in the
    letter map (" A" counts as A; "a" and "The" do not). Tokens that strip to
    the same letter add up, as in the slot contract's readout; a label
    missing from the list counts as 0. Raises AnsibleFilterError on
    malformed input, which the playbook maps to a fail-closed STOP.
    """
    if not isinstance(letter_map, dict) or not letter_map:
        raise AnsibleFilterError("letter map is missing")
    for letter, label in letter_map.items():
        if not isinstance(letter, str) or label not in LABELS:
            raise AnsibleFilterError("letter map has an unknown label")
    try:
        choice = chat_response["choices"][0]
        first = choice["logprobs"]["content"][0]
        top = first["top_logprobs"]
    except (KeyError, IndexError, TypeError) as exc:
        raise AnsibleFilterError("response has no first-token top_logprobs") from exc
    if not isinstance(top, list):
        raise AnsibleFilterError("top_logprobs is not a list")

    raw = {label: 0.0 for label in LABELS}
    for entry in top:
        if not isinstance(entry, dict):
            raise AnsibleFilterError("top_logprobs entry is not an object")
        token = entry.get("token")
        logprob = entry.get("logprob")
        if not isinstance(token, str):
            raise AnsibleFilterError("top_logprobs entry has no token")
        if isinstance(logprob, bool) or not isinstance(logprob, (int, float)):
            raise AnsibleFilterError("top_logprobs entry has no numeric logprob")
        if not math.isfinite(logprob) and logprob != -math.inf:
            raise AnsibleFilterError("top_logprobs entry has a non-finite logprob")
        if logprob > 0:
            raise AnsibleFilterError("top_logprobs entry has a positive logprob")
        label = letter_map.get(token.strip())
        if label is not None:
            raw[label] += math.exp(logprob)
    return {"raw": raw, "mass": sum(raw.values())}


def _probability(value):
    """True for a finite number in 0..1; a bool is not a number here."""
    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and math.isfinite(value)
        and 0.0 <= value <= 1.0
    )


def systemone_confidence(probs):
    """strands-decider's confidence: (N * pmax - 1) / (N - 1), clamped to 0..1; 1.0 for N <= 1."""
    n = len(probs)
    if n <= 1:
        return 1.0
    return min(1.0, max(0.0, (n * max(probs) - 1) / (n - 1)))


def _served_model(body, expected_model):
    """The served ``model`` of a systemone body, checked against the expected name.

    A ``model`` key, when present, must be a str. With a non-empty
    ``expected_model`` the key is required and must equal it. A missing key is
    allowed only when no name is expected, and reads as None.
    """
    if expected_model is None:
        expected_model = ""
    if not isinstance(expected_model, str):
        raise AnsibleFilterError("expected served model name must be a string")
    expected_model = expected_model.strip()
    if "model" not in body:
        if expected_model:
            raise AnsibleFilterError(f"systemone response has no model; expected {expected_model!r}")
        return None
    served = body["model"]
    if not isinstance(served, str):
        raise AnsibleFilterError("systemone response model is not a string")
    if expected_model and served != expected_model:
        raise AnsibleFilterError(f"systemone response model {served!r} is not the expected {expected_model!r}")
    return served


def systemone_readout(body, policy, expected_model=""):
    """Gate probabilities and confidence from a Decision 2.5 ``/v1/systemone`` body.

    Returns ``{"raw": probabilities, "mass": their sum, "confidence": c,
    "served_model": the body's model or None}``.
    Raises AnsibleFilterError, which the playbook maps to a fail-closed STOP,
    unless the body answers exactly the gate question with type ``choice``,
    probabilities keyed by the five gate labels, each a finite number in 0..1
    (a bool is rejected), summing to 1 within the policy's
    ``probability_sum_tolerance``, a ``choice`` that is a most probable
    label, and a confidence equal to (N * pmax - 1) / (N - 1) within 1e-3.
    It also raises when ``model`` is present but not a string, or when
    ``expected_model`` is set and ``model`` is missing or differs from it, so
    a misrouted gateway does not go unnoticed.
    """
    tolerance = _param(policy, "probability_sum_tolerance")
    if not isinstance(body, dict):
        raise AnsibleFilterError("systemone response is not an object")
    served_model = _served_model(body, expected_model)
    answers = body.get("answers")
    if not isinstance(answers, dict) or set(answers) != {SYSTEMONE_QUESTION}:
        raise AnsibleFilterError("systemone response must answer exactly the gate question")
    answer = answers[SYSTEMONE_QUESTION]
    if not isinstance(answer, dict) or answer.get("type") != "choice":
        raise AnsibleFilterError("systemone gate answer is not a choice answer")
    probs = answer.get("probabilities")
    if not isinstance(probs, dict) or set(probs) != set(LABELS):
        raise AnsibleFilterError("systemone probabilities must be keyed by the gate labels")
    if not all(_probability(probs[label]) for label in LABELS):
        raise AnsibleFilterError("systemone probabilities must be finite numbers between 0 and 1")
    raw = {label: float(probs[label]) for label in LABELS}
    mass = sum(raw.values())
    if not abs(mass - 1.0) <= tolerance:
        raise AnsibleFilterError("systemone probabilities fail the sum tolerance")
    choice = answer.get("choice")
    if choice not in raw or raw[choice] != max(raw.values()):
        raise AnsibleFilterError("systemone choice is not a most probable label")
    confidence = answer.get("confidence")
    if not _probability(confidence):
        raise AnsibleFilterError("systemone confidence is not a number between 0 and 1")
    if not abs(confidence - systemone_confidence(list(raw.values()))) <= CONFIDENCE_TOLERANCE:
        raise AnsibleFilterError("systemone confidence does not match its probabilities")
    return {"raw": raw, "mass": mass, "confidence": float(confidence), "served_model": served_model}


def effective_ceiling(risk_class, use_case, stage_register, policy):
    """Lower of the class ceiling and the stage ceiling.

    Fails closed to STOP when the class, the register entry, or the stage is
    unknown. ``write_high`` is capped at REVIEW whatever the stage or policy.
    """
    if risk_class not in RISK_CLASSES:
        return "STOP"
    try:
        entry = stage_register[f"{use_case}/{risk_class}"]
        stage = entry["stage"]
        class_ceiling = policy["class_ceilings"][risk_class]
        stage_ceiling = policy["stage_ceilings"][stage]
    except (KeyError, TypeError):
        return "STOP"
    if stage not in STAGES or class_ceiling not in LABELS or stage_ceiling not in LABELS:
        return "STOP"
    ceiling = lower_label(class_ceiling, stage_ceiling)
    if risk_class == "write_high":
        ceiling = lower_label(ceiling, WRITE_HIGH_CAP)
    return ceiling


# Skip-table rules, worded for the gate decision's skip_rule field.
SKIP_HARD_RULE = "Hard rule: unknown risk class, stage register entry, or stage"
SKIP_READ = "read class: no Decision call, outcome LOOK"
SKIP_WRITE_HIGH = "write_high capped at the lower of the stage ceiling and REVIEW"


def skip_rule(risk_class, ceiling):
    """The skip-table rule that decides this request without a Decision call.

    Returns None when the Decision call runs: only a ``write_low`` request
    whose effective ceiling is REVIEW or ACT. A STOP or unknown ceiling is
    the hard rule (outcome STOP). ``read`` ends LOOK, ``notify`` ends at its
    ceiling (LOOK or NOTIFY), ``write_low`` under a LOOK or NOTIFY ceiling
    ends at that ceiling, and ``write_high`` ends at its ceiling, which is
    never above REVIEW.
    """
    if risk_class not in RISK_CLASSES or ceiling not in LABELS or ceiling == "STOP":
        return SKIP_HARD_RULE
    if risk_class == "read":
        return SKIP_READ
    if risk_class == "notify":
        return f"notify class: outcome is the policy ceiling {ceiling}"
    if risk_class == "write_high":
        return SKIP_WRITE_HIGH
    if ceiling in ("LOOK", "NOTIFY"):
        return f"write_low class under policy ceiling {ceiling}"
    return None


def skip_rule_text(risk_class, ceiling):
    """``skip_rule`` for templates: the rule, or an empty string when Decision runs."""
    return skip_rule(risk_class, ceiling) or ""


def skipped_decision(rule, ceiling):
    """Outcome of a skip-table rule: the ceiling, or STOP for the hard rule.

    Never ACT: an ACT outcome needs a Decision run.
    """
    if not isinstance(rule, str) or not rule.strip():
        raise AnsibleFilterError("skip rule is missing")
    outcome = ceiling if ceiling in ("LOOK", "NOTIFY", "REVIEW") else "STOP"
    if rule == SKIP_HARD_RULE:
        outcome = "STOP"
    return {
        "decision_call": "skipped",
        "skip_rule": rule,
        "outcome": outcome,
        "reasons": [f"Decision call skipped: {rule}"],
    }


def _argmax(probs):
    best = max(probs.values())
    for label in TIE_PRIORITY:
        if probs[label] == best:
            return label
    return "STOP"  # unreachable


def _stop(probs, mass, model_label, reasons):
    return {
        "outcome": "STOP",
        "model_label": model_label,
        "probabilities": probs,
        "mass": mass,
        "reasons": reasons,
    }


def decide(readout, ceiling, policy, generation="2.0"):
    """Gate outcome from a label readout, the effective ceiling, and the policy.

    ``generation`` names the Decision generation that produced the readout:
    "2.0" (``label_readout``: label-mass floor, then renormalise) or "2.5"
    (``systemone_readout``: confidence floor; the label-mass floor does not
    apply). Both then share the same steps: STOP-first argmax, STOP
    absorbing, the lower of the label and the ceiling, and the REVIEW band.

    Fails closed: a policy parameter that is not a finite number in 0..1, or
    a readout value that is not, raises AnsibleFilterError (the role maps it
    to STOP). Every threshold test is written "if not (value >= floor)", so a
    NaN never passes a floor.
    """
    policy_parameters(policy)
    if generation == "2.0":
        return _decide_2_0(readout, ceiling, policy)
    if generation == "2.5":
        return _decide_2_5(readout, ceiling, policy)
    raise AnsibleFilterError(f"unknown Decision generation {generation!r}")


def _decide_2_0(readout, ceiling, policy):
    try:
        raw_in = readout["raw"]
        values = [raw_in.get(label, 0.0) for label in LABELS]
        mass = readout["mass"]
        if any(isinstance(v, bool) for v in values) or isinstance(mass, bool):
            raise TypeError("bool")
        raw = {label: float(v) for label, v in zip(LABELS, values)}
        mass = float(mass)
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        raise AnsibleFilterError("readout is malformed") from exc
    # Each raw probability must be a finite number in 0..1 before any sum (ME-01).
    if not all(math.isfinite(p) and 0.0 <= p <= 1.0 for p in raw.values()):
        raise AnsibleFilterError("readout probabilities must be finite numbers between 0 and 1")

    floor = _param(policy, "label_mass_floor")
    min_act = _param(policy, "min_act_probability")
    band_low = _param(policy, "review_band_low")
    tolerance = _param(policy, "probability_sum_tolerance")

    # 1. Label mass floor (fail closed).
    if not (math.isfinite(mass) and mass >= floor):
        if math.isfinite(mass) and mass > 0:
            probs = {label: raw[label] / mass for label in LABELS}
        else:
            probs = {label: 0 for label in LABELS}
            probs["STOP"] = 1
        return _stop(probs, mass if math.isfinite(mass) else 0.0, _argmax(probs), [MASS_REASON])

    # 2. Renormalise; check the sum. Raw mass above 1 is also an invalid readout.
    probs = {label: raw[label] / mass for label in LABELS}
    if not (abs(sum(probs.values()) - 1.0) <= tolerance and mass <= 1.0 + tolerance):
        return _stop(probs, mass, _argmax(probs), ["Label probabilities fail the sum tolerance"])

    return _decide_label(probs, mass, ceiling, policy, min_act, band_low)


def _decide_2_5(readout, ceiling, policy):
    try:
        raw = readout["raw"]
        confidence = readout["confidence"]
        if not isinstance(raw, dict) or set(raw) != set(LABELS):
            raise TypeError("labels")
        if any(isinstance(raw[label], bool) for label in LABELS) or isinstance(confidence, bool):
            raise TypeError("bool")
        probs = {label: float(raw[label]) for label in LABELS}
        confidence = float(confidence)
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        raise AnsibleFilterError("readout is malformed") from exc
    if not all(math.isfinite(p) and 0.0 <= p <= 1.0 for p in probs.values()):
        raise AnsibleFilterError("readout is malformed")

    conf_floor = _param(policy, "confidence_floor")
    min_act = _param(policy, "min_act_probability")
    band_low = _param(policy, "review_band_low")
    tolerance = _param(policy, "probability_sum_tolerance")
    mass = sum(probs.values())

    # 1. Confidence floor (fail closed).
    if not (math.isfinite(confidence) and confidence >= conf_floor):
        return _with_confidence(_stop(probs, mass, _argmax(probs), [CONFIDENCE_REASON]), confidence)

    # 2. Check the sum; the probabilities are used as the server reports them.
    if not abs(mass - 1.0) <= tolerance:
        return _with_confidence(
            _stop(probs, mass, _argmax(probs), ["Label probabilities fail the sum tolerance"]), confidence
        )

    return _with_confidence(_decide_label(probs, mass, ceiling, policy, min_act, band_low), confidence)


def _with_confidence(decision, confidence):
    decision["confidence"] = confidence if math.isfinite(confidence) else 0.0
    return decision


def _decide_label(probs, mass, ceiling, policy, min_act, band_low):
    """Steps 3-7, shared by both generations."""
    # 3. Model label (STOP-first ties, whatever label the server chose).
    model_label = _argmax(probs)
    reasons = []

    # 4. STOP is absorbing; an unknown ceiling fails closed.
    if ceiling not in LABELS:
        return _stop(probs, mass, model_label, ["Unknown policy ceiling"])
    if model_label == "STOP":
        return _stop(probs, mass, model_label, ["Model label is STOP"])
    if ceiling == "STOP":
        return _stop(probs, mass, model_label, ["Policy ceiling is STOP"])

    # 5. Lower of the label and the ceiling.
    outcome = lower_label(model_label, ceiling)
    if ORDER[ceiling] < ORDER[model_label]:
        reasons.append(f"Policy ceiling is {ceiling}")

    # 6. REVIEW band (only ever lowers).
    if outcome == "ACT":
        semantics = policy.get("review_band_semantics")
        p_act = probs["ACT"]
        if semantics == "lower-to-review":
            if not p_act >= min_act:
                outcome = "REVIEW"
                reasons.append(f"ACT probability {p_act:.6f} is below the minimum ACT probability {min_act}")
        elif semantics == "two-sided":
            if not p_act >= band_low:
                return _stop(probs, mass, model_label,
                             [f"ACT probability {p_act:.6f} is below the REVIEW band low edge {band_low}"])
            if not p_act >= min_act:
                outcome = "REVIEW"
                reasons.append(f"ACT probability {p_act:.6f} is below the minimum ACT probability {min_act}")
        else:
            return _stop(probs, mass, model_label, ["Unknown REVIEW band semantics"])

    # 7. Never above the label or the ceiling.
    if ORDER[outcome] > ORDER[model_label] or ORDER[outcome] > ORDER[ceiling]:
        return _stop(probs, mass, model_label, ["Internal check: outcome above the label or the ceiling"])

    return {
        "outcome": outcome,
        "model_label": model_label,
        "probabilities": probs,
        "mass": mass,
        "reasons": reasons,
    }


def build_gate_decision(request, decision, ceiling, policy, model_revision, decided_at, decision_id):
    """A ``gate_decision`` message matching the vendored decision-gate schema.

    ``decision`` comes from ``decide`` (the Decision call ran) or from
    ``skipped_decision`` (a skip-table rule decided). A ran decision carries
    the model label, label probabilities, and model revision, and its reasons
    end with the raw label mass. A skipped decision carries the skip rule and
    no model fields; ``model_revision`` is then ignored.

    ``required_approver`` is the policy approver role for the risk class when
    the outcome is REVIEW, else null. A REVIEW with no approver role fails
    closed to STOP.
    """
    try:
        request_id = request["request_id"]
        correlation_id = request["correlation_id"]
        risk_class = request["risk_class"]
        policy_version = policy["policy_version"]
        outcome = decision["outcome"]
        reasons = list(decision.get("reasons", []))
        skipped = decision.get("decision_call") == "skipped"
        if skipped:
            rule = decision["skip_rule"]
        else:
            mass = float(decision["mass"])
            probs = dict(decision["probabilities"])
            model_label = decision["model_label"]
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise AnsibleFilterError("request, decision, or policy is malformed") from exc

    approver = None
    if outcome == "REVIEW":
        approver = (policy.get("approvers") or {}).get(risk_class)
        if not isinstance(approver, str) or not approver.strip():
            outcome = "STOP"
            approver = None
            reasons.append("No approver role for this risk class")

    message = {
        "kind": "gate_decision",
        "schema_version": "1",
        "decision_id": decision_id,
        "request_id": request_id,
        "correlation_id": correlation_id,
        "decided_at": decided_at,
    }
    if skipped:
        message.update({"decision_call": "skipped", "skip_rule": rule})
    else:
        reasons.append(f"label mass {mass:.6f}")
        message.update({
            "decision_call": "ran",
            "model_label": model_label,
            "label_probabilities": probs,
        })
    message.update({
        "policy_ceiling": ceiling,
        "outcome": outcome,
        "policy_version": policy_version,
    })
    if not skipped:
        message["model_revision"] = model_revision
    message.update({"required_approver": approver, "reasons": reasons})
    return message


def state_text(request):
    """Deterministic State text: the evidence bundle and the proposed step only."""
    try:
        state = {
            "evidence_bundle": request["evidence_bundle"],
            "proposed_step": request["proposed_step"],
        }
    except (KeyError, TypeError) as exc:
        raise AnsibleFilterError("request has no evidence_bundle or proposed_step") from exc
    return json.dumps(state, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def gate_messages(request, question):
    """Chat messages for the Decision slot, per its model card."""
    user = f"State:\n{state_text(request)}\nQuestion: {question}\n{OPTIONS}"
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user},
    ]


def decision_request(request, question, model):
    """The Decision slot request body, per its card's readout requirements.

    One output token at temperature 0, with the first token's top log
    probabilities, thinking turned off in the chat template, and lettered
    options in the user message.
    """
    return {
        "model": model,
        "temperature": 0,
        "max_tokens": 1,
        "logprobs": True,
        "top_logprobs": 64,
        "chat_template_kwargs": {"enable_thinking": False},
        "messages": gate_messages(request, question),
    }


def decision_request_systemone(request, question):
    """The Decision 2.5 ``/v1/systemone`` request body, per its slot contract.

    One choice question keyed "gate", with the five gate labels as its
    criteria in autonomy order and STOP last, and the evidence bundle and
    proposed step as State. It carries no ``model``: the gateway path selects
    the Decision 2.5 server, and its revision is pinned in serving data and
    evidence records, never in a name.
    """
    if not isinstance(question, str) or not question.strip():
        raise AnsibleFilterError("gate question is missing")
    try:
        state = {
            "evidence_bundle": request["evidence_bundle"],
            "proposed_step": request["proposed_step"],
        }
    except (KeyError, TypeError) as exc:
        raise AnsibleFilterError("request has no evidence_bundle or proposed_step") from exc
    return {
        "state": state,
        "questions": {
            SYSTEMONE_QUESTION: {
                "type": "choice",
                "instructions": question,
                "criteria": {label: None for label in LABELS},
            }
        },
    }


def reject_decision(reason):
    """Fail-closed result for a request the gate cannot read."""
    return {"outcome": "STOP", "reasons": [reason]}


class FilterModule:
    """Gate decision filters."""

    def filters(self):
        return {
            "label_readout": label_readout,
            "effective_ceiling": effective_ceiling,
            "decide": decide,
            "policy_parameters": policy_parameters,
            "build_gate_decision": build_gate_decision,
            "gate_messages": gate_messages,
            "decision_request": decision_request,
            "decision_request_systemone": decision_request_systemone,
            "systemone_readout": systemone_readout,
            "skip_rule": skip_rule_text,
            "skipped_decision": skipped_decision,
            "reject_decision": reject_decision,
        }

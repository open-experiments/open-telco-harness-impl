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
6. ``typed_state`` builds the typed Decision State (the vendored
   decision-state.schema.json) from the gate role's own reads: the trigger
   alarm and the change and ticket records looked up by the alarm's
   ``alarmedObject.id``. The trigger alarm is the one the runner recorded
   for the request (``gate_alarm_id``); the request's ``correlation_id`` is
   only a cross-check, and an empty recorded trigger is refused in every
   mode. Its alarmed resource must be the device the step writes, or the
   State is refused. ``register_class`` and ``checked_parameters`` run the
   register lookup, device binding and parameter typing before the skip
   table, on every path; interface and neighbor are checked against the
   gate's own device read (``device_facts``). ``capability`` and
   ``risk_class`` come from the policy register entry for the request's
   playbook, and the request's ``parameters`` must have exactly that entry's
   keys, each value typed. The agent's prose, its advisory label, and its
   ``recent_change`` and ``existing_ticket`` never reach the State;
   ``state_mismatches`` compares the last two with the gate's reads for the
   decision record. ``state_text``, ``gate_messages``, ``decision_request``
   and ``decision_request_systemone`` take that State, never the request.

Pure functions only: no HTTP, no file IO. The action request is untrusted;
``decide`` never reads its ``advisory_label``.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
from datetime import datetime, timezone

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


# ---------------------------------------------------------------- typed Decision State
#
# The State the gate sends to Decision (vendor/decision-state.schema.json). It
# is built from the gate role's own reads and the policy register; the tables
# below are the offline operator tables, versioned with this collection. Every
# check failure is "State check failed: ..." so the role can record it.

STATE_FIELDS = (
    "capability", "risk_class", "parameters", "probable_cause", "perceived_severity", "alarm_type",
    "specific_problem_code", "counter_deltas", "cause_class", "recent_change", "existing_ticket",
)
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}")
# At most 64 characters in all (lookahead), as decision-state.schema.json caps it.
CAPABILITY_RE = re.compile(r"(?=.{1,64}\Z)[a-z][a-z0-9_]{0,63}(\.[a-z][a-z0-9_]{0,63})+")
PARAM_KEY_RE = re.compile(r"[a-z][a-z0-9_]{0,63}")
PARAM_VALUE_RE = re.compile(r"[A-Za-z0-9._:/-]{1,64}")
# A device name, as the dispatcher's approved_playbook check spells it.
DEVICE_RE = re.compile(r"[a-z][a-z0-9-]{0,31}")
# Parameter value types a policy register entry may name (param_types).
PARAM_TYPE_NAMES = ("alarmed_resource", "ip_address")
CODE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
CAUSE_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
DURATION_RE = re.compile(r"P(?:([0-9]+)D)?(?:T(?:([0-9]+)H)?(?:([0-9]+)M)?(?:([0-9]+)S)?)?")
MAX_PARAMETERS = 16
MAX_COUNTERS = 16
# X.733 / TMF642 perceived severities. No "other": an unknown value is STOP.
SEVERITIES = ("critical", "major", "minor", "warning", "indeterminate", "cleared")
# TMF642 AlarmType values; mechanismViolation is typed as securityService.
ALARM_TYPES = (
    "communicationsAlarm", "processingErrorAlarm", "environmentalAlarm", "qualityOfServiceAlarm",
    "equipmentAlarm", "integrityViolation", "operationalViolation", "physicalViolation",
    "securityService", "timeDomainViolation",
)
ALARM_TYPE_ALIASES = {"mechanismViolation": "securityService"}
# Probable-cause allow-list (offline subset, seeded from 3GPP TS 32.111-2
# Annex B identifiers as the tapes spell them). Anything else becomes "other".
PROBABLE_CAUSES = (
    "communicationProtocolError", "configurationOrCustomizationError", "degradedSignal",
    "equipmentMalfunction", "lossOfFrame", "lossOfSignal", "receiverFailure", "thresholdCrossed",
    "transmissionError", "transmitterFailure",
)
# cause_class rule table on (probable_cause, alarm_type); a pair no rule
# covers is "other". The Classification slot is dropped, so no model sets it.
CAUSE_RULES = {
    **{(cause, "communicationsAlarm"): "physical-layer"
       for cause in ("transmissionError", "degradedSignal", "lossOfSignal", "lossOfFrame")},
    ("receiverFailure", "equipmentAlarm"): "optical-or-port-hardware",
    ("transmitterFailure", "equipmentAlarm"): "optical-or-port-hardware",
    ("equipmentMalfunction", "equipmentAlarm"): "equipment-fault",
    ("communicationProtocolError", "communicationsAlarm"): "protocol-session-fault",
    ("configurationOrCustomizationError", "processingErrorAlarm"): "configuration-fault",
    ("thresholdCrossed", "qualityOfServiceAlarm"): "performance-threshold",
}
# Offline change records are TMF621 tickets with ticketType "change". Their
# status maps to change_state; None means "never a match". An unknown status
# is STOP, never "no change".
CHANGE_TICKET_TYPE = "change"
CHANGE_STATES = {
    "inProgress": "in-progress",
    "acknowledged": "planned",
    "pending": "planned",
    "held": "planned",
    "resolved": "completed",
    "closed": "completed",
    "rejected": None,
    "cancelled": None,
}
# A completed change matches only when it ended inside the lookback window
# (a record with no readable end time still matches).
COMPLETED_STATUSES = ("resolved", "closed")
# Offline change_class table, keyed by the change record's requestType.
CHANGE_CLASSES = {
    "routing-policy": "routing-policy",
    "interface-config": "interface-config",
    "software-upgrade": "software-upgrade",
    "hardware-work": "hardware-work",
}
DEFAULT_CHANGE_LOOKBACK_S = 86400
# TMF621 ticket statuses: open ones count as an existing ticket.
OPEN_TICKET_STATUSES = ("acknowledged", "pending", "held", "inProgress")
TICKET_STATUSES = OPEN_TICKET_STATUSES + ("rejected", "cancelled", "resolved", "closed")
# Offline ticketType table. Any other value (including "Change") is STOP, so a
# change record is never read as "no change" because of its spelling.
TICKET_TYPES = (CHANGE_TICKET_TYPE, "incident")
STATE_FAIL_PREFIX = "State check failed: "


def _fail(message):
    raise AnsibleFilterError(STATE_FAIL_PREFIX + message)


def _record_id(value, what):
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        _fail(f"{what} id is missing or malformed")
    return value


def alarmed_resource(alarm, alarm_id=None):
    """The alarmed resource id of the trigger alarm the gate read itself.

    The gate reads changes and tickets by this id. Offline, the alarm's
    ``alarmedObject.id`` is the inventory resource id (there is no inventory
    resolution step). Raises when the alarm is not the one asked for, has no
    usable resource id, or is cleared (a hold rule).
    """
    if not isinstance(alarm, dict):
        _fail("trigger alarm is not an object")
    if alarm_id is not None and alarm.get("id") != alarm_id:
        _fail("trigger alarm read returned another alarm")
    if alarm.get("state") == "cleared" or alarm.get("perceivedSeverity") == "cleared":
        _fail("trigger alarm is cleared")
    obj = alarm.get("alarmedObject")
    if not isinstance(obj, dict):
        _fail("trigger alarm has no alarmedObject")
    return _record_id(obj.get("id"), "alarmedObject")


def gate_alarm_id(correlation_id, recorded=None):
    """The trigger alarm id the gate reads: the one the runner recorded for this request.

    ``recorded`` comes from the runner's intake or tape trigger, never from
    the agent. The request's ``correlation_id`` is only a cross-check: a
    different value is refused. An empty or missing recorded trigger is
    refused in every mode, offline replay included; ``correlation_id`` is
    never the lookup key.
    """
    if recorded is None or (isinstance(recorded, str) and not recorded.strip()):
        _fail("no recorded trigger alarm for this request")
    trigger = _record_id(recorded, "recorded trigger alarm")
    if correlation_id != trigger:
        _fail("request correlation_id is not the trigger alarm the runner recorded")
    return trigger


def complete_list(body, total):
    """A list read proved complete: a JSON list whose length equals X-Total-Count.

    A missing or unreadable header, or a count mismatch (for example a page
    cap), is a failed read, so the gate stops rather than see a clean-looking
    partial page.
    """
    if not isinstance(body, list):
        _fail("list read did not return a JSON list")
    try:
        count = int(str(total).strip())
    except (TypeError, ValueError) as exc:
        raise AnsibleFilterError("list read has no readable X-Total-Count") from exc
    if count != len(body):
        _fail("list read is incomplete: X-Total-Count differs from the rows read")
    return body


def _register_entry(request, policy):
    """The policy register entry for the request's playbook, checked against the request.

    capability and risk_class in the State come from this entry. A request
    whose playbook is not in the register, or whose capability or risk_class
    differs from the entry, is refused.
    """
    register = policy.get("approved_playbooks") if isinstance(policy, dict) else None
    if not isinstance(register, dict) or not register:
        _fail("no policy register (approved_playbooks) to check the request against")
    playbook = request.get("playbook_id")
    if not isinstance(playbook, str) or playbook not in register:
        _fail("request playbook_id is not in the policy register")
    entry = register[playbook]
    if not isinstance(entry, dict):
        _fail(f"policy register entry {playbook} is not an object")
    capability = entry.get("capability")
    if not isinstance(capability, str) or not CAPABILITY_RE.fullmatch(capability):
        _fail(f"policy register entry {playbook} has no capability of at most 64 characters")
    if entry.get("risk_class") not in RISK_CLASSES:
        _fail(f"policy register entry {playbook} has no known risk_class")
    if request.get("capability") != capability:
        _fail(f"request capability differs from the register entry for {playbook}")
    if request.get("risk_class") != entry["risk_class"]:
        _fail(f"request risk_class differs from the register entry for {playbook}")
    return playbook, entry


NON_WRITE_CLASSES = ("read", "notify")


def register_class(request, policy):
    """The risk class the skip table and the ceiling use, taken from the policy register.

    A request that names a playbook must match its register entry
    (``_register_entry``: capability and risk_class), and the entry's class
    is returned. A request that names no playbook may only be a read or
    notify request that changes no state; anything else is refused. Runs
    before the skip table, so a declared class never picks the rule.
    """
    if not isinstance(request, dict):
        _fail("request is not an object")
    if request.get("playbook_id") is not None:
        _, entry = _register_entry(request, policy)
        return entry["risk_class"]
    if request.get("risk_class") not in NON_WRITE_CLASSES or request.get("state_changing") is not False:
        _fail("a request that names no approved playbook may only be a read or notify that changes nothing")
    return request["risk_class"]


def needs_device_read(request, policy):
    """True when the register entry types a parameter against the device (interface or neighbor)."""
    if not isinstance(request, dict) or request.get("playbook_id") is None:
        return False
    _, entry = _register_entry(request, policy)
    types = entry.get("param_types") if isinstance(entry.get("param_types"), dict) else {}
    return any(kind == "ip_address" or (isinstance(kind, dict) and "pattern" in kind) for kind in types.values())


def device_facts(body, device):
    """The device's interface names and BGP session peers from the gate's own device read.

    ``body`` is the device inventory read ({device, interfaces, bgp_peers}).
    Anything malformed is refused, so a bad read never widens what a
    parameter may name.
    """
    if not isinstance(body, dict) or body.get("device") != device:
        _fail("device read returned another device or no object")
    interfaces, peers = body.get("interfaces"), body.get("bgp_peers")
    if not isinstance(interfaces, list) or not isinstance(peers, list):
        _fail("device read has no interface list or BGP peer list")
    if len(interfaces) > 256 or len(peers) > 256:
        _fail("device read lists too many interfaces or peers")
    for name in interfaces:
        if not isinstance(name, str) or not ID_RE.fullmatch(name):
            _fail("device read lists a malformed interface name")
    for peer in peers:
        try:
            canonical = str(ipaddress.ip_address(peer)) == peer
        except (TypeError, ValueError):
            canonical = False
        if not canonical:
            _fail("device read lists a BGP peer that is not a canonical IP address")
    return {"device": device, "interfaces": sorted(interfaces), "bgp_peers": sorted(peers)}


def checked_parameters(request, policy, alarm, device=None):
    """The request's parameters, checked before the skip table.

    For a request that names a playbook: the register entry (capability and
    risk_class), device bound to the trigger alarm's alarmed resource, and
    every value typed (interface and neighbor against ``device``, the gate's
    own device read). For a read or notify request with no playbook: the
    only parameter allowed is device, equal to the alarmed resource.
    """
    if not isinstance(request, dict):
        _fail("request is not an object")
    resource = alarmed_resource(alarm)
    if request.get("playbook_id") is None:
        register_class(request, policy)
        params = (request.get("proposed_step") or {}).get("parameters") or {}
        if not isinstance(params, dict) or set(params) - {"device"}:
            _fail("a read or notify request may carry only the device parameter")
        if "device" in params and params["device"] != resource:
            _fail("proposed_step.parameters.device is not the alarmed resource of the trigger alarm")
        return dict(params)
    _, entry = _register_entry(request, policy)
    return _parameters(request, entry, resource, _alarm_interfaces(_counter_items(alarm)), device)


# Address classes a neighbor may never be (ipaddress properties).
BAD_ADDRESS_CLASSES = ("is_unspecified", "is_multicast", "is_loopback", "is_link_local", "is_reserved")


def _typed_value(key, value, kind, resource, alarm_interfaces, device=None):
    if not isinstance(value, str) or not PARAM_VALUE_RE.fullmatch(value):
        _fail(f"request parameter {key} is not a short id, address or enum value")
    if kind == "alarmed_resource":
        if key != "device":
            _fail(f"parameter {key} cannot be typed alarmed_resource (device only)")
        if not DEVICE_RE.fullmatch(value) or value != resource:
            _fail("proposed_step.parameters.device is not the alarmed resource of the trigger alarm")
        return value
    if key == "device":
        _fail("the register must type device as alarmed_resource")
    if kind == "ip_address":
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            _fail(f"request parameter {key} is not an IP address")
        if str(address) != value:
            _fail(f"request parameter {key} is not a canonical IP address")
        if any(getattr(address, prop) for prop in BAD_ADDRESS_CLASSES):
            _fail(f"request parameter {key} is an unspecified, multicast, loopback, link-local or reserved address")
        if not isinstance(device, dict) or device.get("device") != resource:
            _fail(f"no device read to check parameter {key} against")
        if value not in device.get("bgp_peers", []):
            _fail(f"request parameter {key} is not a BGP session peer of the device")
        return value
    if isinstance(kind, dict) and set(kind) == {"enum"}:
        allowed = kind["enum"]
        if not isinstance(allowed, list) or not allowed or not all(isinstance(a, str) for a in allowed):
            _fail(f"policy enum for parameter {key} is not a list of strings")
        if value not in allowed:
            _fail(f"request parameter {key} is not an allowed value")
        return value
    if isinstance(kind, dict) and set(kind) == {"pattern"}:
        pattern = kind["pattern"]
        if not isinstance(pattern, str) or not (pattern.startswith("^") and pattern.endswith("$")):
            _fail(f"policy pattern for parameter {key} is not anchored")
        try:
            matched = re.fullmatch(pattern, value)
        except re.error:
            _fail(f"policy pattern for parameter {key} does not compile")
        if not matched:
            _fail(f"request parameter {key} does not match its pattern")
        if key == "interface":
            if alarm_interfaces:
                if value not in alarm_interfaces:
                    _fail("proposed_step.parameters.interface is not the alarmed interface")
            else:
                if not isinstance(device, dict) or device.get("device") != resource:
                    _fail("no device read to check the interface against")
                if value not in device.get("interfaces", []):
                    _fail("proposed_step.parameters.interface is not in the interface list of the device")
        return value
    _fail(f"policy register has no usable type for parameter {key}")


def _parameters(request, entry, resource, alarm_interfaces, device=None):
    """The request parameters, checked against the register entry.

    The keys must equal the entry's ``params``; each value must pass its
    ``param_types`` entry (device equals the alarmed resource).
    """
    try:
        params = request["proposed_step"]["parameters"]
    except (KeyError, TypeError) as exc:
        raise AnsibleFilterError(STATE_FAIL_PREFIX + "request has no proposed_step.parameters") from exc
    if not isinstance(params, dict) or len(params) > MAX_PARAMETERS:
        _fail("request parameters are not a small object")
    for key in params:
        if not isinstance(key, str) or not PARAM_KEY_RE.fullmatch(key):
            _fail("request parameter name is not allowed")
    allowed, types = entry.get("params"), entry.get("param_types")
    if not isinstance(allowed, list) or not isinstance(types, dict) or set(types) != set(allowed):
        _fail("policy register entry does not type every parameter")
    if "device" not in allowed:
        _fail("policy register entry has no device parameter")
    if set(params) != set(allowed):
        _fail("request parameter keys differ from the params of the approved playbook")
    return {key: _typed_value(key, params[key], types[key], resource, alarm_interfaces, device) for key in params}


def _seconds(window):
    """Seconds in an ISO 8601 duration such as PT1M, or None when it does not parse."""
    if not isinstance(window, str):
        return None
    m = DURATION_RE.fullmatch(window)
    if not m or not any(m.groups()) or (window.endswith("T")):
        return None
    d, h, mi, sec = (int(g) if g else 0 for g in m.groups())
    return d * 86400 + h * 3600 + mi * 60 + sec


def _counter_items(alarm):
    """The alarm's counterDeltas items, every one checked; a malformed item is refused, never dropped."""
    items = alarm.get("counterDeltas")
    if not isinstance(items, list):
        _fail("trigger alarm has no counterDeltas list")
    out = []
    for item in items:
        if not isinstance(item, dict):
            _fail("a counterDeltas item is not an object")
        interface = item.get("interface")
        if interface is not None and (not isinstance(interface, str) or not ID_RE.fullmatch(interface)):
            _fail("a counterDeltas item has a malformed interface")
        name = item.get("name")
        if not isinstance(name, str) or not CODE_RE.fullmatch(name):
            _fail("a counterDeltas item has a malformed name")
        seconds = _seconds(item.get("window"))
        if seconds is None or not 1 <= seconds <= 86400:
            _fail(f"counter {name} has a malformed window")
        delta = item.get("delta")
        if isinstance(delta, bool) or not isinstance(delta, (int, float)) or not math.isfinite(delta):
            _fail(f"counter {name} has no finite delta")
        out.append((interface, name, delta, seconds))
    return out


def _alarm_interfaces(items):
    return sorted({interface for interface, _, _, _ in items if interface is not None})


def _counter_deltas(items, params):
    """counter_deltas from the checked counterDeltas items.

    ``counter`` from ``name``, ``delta`` unchanged, ``window_s`` from the ISO
    8601 ``window``; the ``interface`` key is dropped. Only items with no
    interface, or for the interface the parameters name, are kept. When the
    parameters name no interface, the alarm's own interface filters (its
    counters must then name at most one). Two kept items with the same
    counter name are refused, because Decision could not tell them apart.
    """
    wanted = params.get("interface")
    if wanted is None:
        named = _alarm_interfaces(items)
        if len(named) > 1:
            _fail("the alarm counters name more than one interface and the parameters name none")
        wanted = named[0] if named else None
    out = []
    for interface, name, delta, seconds in items:
        if interface is not None and interface != wanted:
            continue
        out.append({"counter": name, "delta": delta, "window_s": seconds})
    names = [c["counter"] for c in out]
    if len(set(names)) != len(names):
        _fail("the kept counter deltas repeat a counter name")
    if len(out) > MAX_COUNTERS:
        _fail("trigger alarm has more than 16 counter deltas")
    return out


def _related(record, resource):
    """True when the record's relatedEntity list names the resource.

    Both shapes count: ``relatedEntity[].entity.id`` and the TMF621 v4
    ``relatedEntity[].id``. A relatedEntity that is not a list is refused.
    """
    rels = record.get("relatedEntity")
    if not isinstance(rels, list):
        _fail(f"record {_safe_id(record)} relatedEntity is not a list")
    for rel in rels:
        if not isinstance(rel, dict):
            continue
        entity = rel.get("entity")
        if isinstance(entity, dict) and entity.get("id") == resource:
            return True
        if rel.get("id") == resource:
            return True
    return False


def _safe_id(record):
    rid = record.get("id") if isinstance(record, dict) else None
    return rid if isinstance(rid, str) and ID_RE.fullmatch(rid) else "with an unreadable id"


def _parse_time(value):
    """An aware datetime (a naive time is UTC), or None when it does not parse."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


def _rows(records, what, resource):
    """The records of a read filtered by the alarmed resource, every row checked.

    Each row must be an object, name the resource in its relatedEntity list,
    and carry a known ticketType. Anything else is refused: a row the gate
    cannot tie to the resource is never dropped silently.
    """
    if not isinstance(records, list):
        _fail(f"{what} read is not a list")
    for row in records:
        if not isinstance(row, dict):
            _fail(f"a {what} record is not an object")
        if not _related(row, resource):
            _fail(f"record {_safe_id(row)} returned for the alarmed resource does not name it")
        ticket_type = row.get("ticketType")
        if not isinstance(ticket_type, str) or ticket_type not in TICKET_TYPES:
            _fail(f"record {_safe_id(row)} has a ticketType the gate does not recognise")
    return records


def _recent_change(changes, resource, now, lookback_s):
    """The one change on the resource that the status table matches, or None.

    The gate checks every record's target and status itself. More than one
    match, or a status it does not recognise, is STOP.
    """
    current = _parse_time(now)
    if now is not None and current is None:
        _fail("the gate clock (now) does not parse")
    matches = []
    for row in _rows(changes, "change", resource):
        if row.get("ticketType") != CHANGE_TICKET_TYPE:
            continue
        status = row.get("status")
        if status not in CHANGE_STATES:
            _fail("a change on the alarmed resource has a status the gate does not recognise")
        state = CHANGE_STATES[status]
        if state is None:
            continue
        if status in COMPLETED_STATUSES and current is not None:
            ended = _parse_time(row.get("resolutionDate") or row.get("statusChangeDate"))
            if ended is not None and (current - ended).total_seconds() > lookback_s:
                continue
        matches.append({
            "id": _record_id(row.get("id"), "change"),
            "change_class": CHANGE_CLASSES.get(row.get("requestType"), "other"),
            "change_state": state,
        })
    if len(matches) > 1:
        _fail("more than one change matches the alarmed resource")
    return matches[0] if matches else None


def _existing_ticket(tickets, resource):
    """The oldest open ticket on the resource (change records excluded), or None."""
    found = []
    for row in _rows(tickets, "ticket", resource):
        if row.get("ticketType") == CHANGE_TICKET_TYPE:
            continue
        status = row.get("status")
        if status not in TICKET_STATUSES:
            _fail("a ticket on the alarmed resource has a status the gate does not recognise")
        if status in OPEN_TICKET_STATUSES:
            created = row.get("creationDate")
            found.append((created if isinstance(created, str) else "", _record_id(row.get("id"), "ticket")))
    return min(found)[1] if found else None


def _finite(node):
    if isinstance(node, dict):
        return all(_finite(v) for v in node.values())
    if isinstance(node, list):
        return all(_finite(v) for v in node)
    if isinstance(node, float):
        return math.isfinite(node)
    return True


def typed_state(request, alarm, changes, tickets, now=None, lookback_s=DEFAULT_CHANGE_LOOKBACK_S, policy=None,
                device=None):
    """The typed Decision State, from the gate's own reads and the policy register.

    ``alarm`` is the trigger alarm the gate read from TMF642; ``changes`` and
    ``tickets`` are the records it read by that alarm's ``alarmedObject.id``
    (offline both are TMF621 reads; change records have ticketType
    "change"). ``policy`` is the gate policy; its ``approved_playbooks``
    entry for the request's playbook is the register. ``device`` is the
    gate's own device read (``device_facts``): the interface list and BGP
    session peers that interface and neighbor are checked against.

    - The alarm's resource must be the device the step writes.
    - ``capability`` and ``risk_class`` are the register entry's; a request
      that differs is refused.
    - Parameter keys must equal the entry's ``params`` and each value must
      pass its type.
    - Every returned record must name the resource and carry a known
      ticketType.

    The request's evidence bundle, summary and advisory label are never
    read. Unknown values in allowed alarm fields become "other"; any failed
    check or hold rule raises AnsibleFilterError, which the role turns into a
    recorded STOP.
    """
    if not isinstance(request, dict):
        _fail("request is not an object")
    _, entry = _register_entry(request, policy)
    resource = alarmed_resource(alarm)
    counters = _counter_items(alarm)
    params = _parameters(request, entry, resource, _alarm_interfaces(counters), device)
    if isinstance(lookback_s, bool) or not isinstance(lookback_s, (int, float)) or not lookback_s > 0:
        _fail("change lookback window must be a positive number of seconds")

    severity = alarm.get("perceivedSeverity")
    if severity not in SEVERITIES:
        _fail("trigger alarm perceivedSeverity is missing or unknown")
    raw_type = alarm.get("alarmType")
    if not isinstance(raw_type, str):
        _fail("trigger alarm has no alarmType")
    alarm_type = ALARM_TYPE_ALIASES.get(raw_type, raw_type)
    if alarm_type not in ALARM_TYPES:
        alarm_type = "other"
    cause = alarm.get("probableCause")
    if not isinstance(cause, str):
        _fail("trigger alarm has no probableCause")
    probable_cause = cause if (cause in PROBABLE_CAUSES and CAUSE_RE.fullmatch(cause)) else "other"
    code = alarm.get("specificProblemCode")
    if not isinstance(code, str):
        _fail("trigger alarm has no specificProblemCode")
    code = code if CODE_RE.fullmatch(code) else "other"

    state = {
        "capability": entry["capability"],
        "risk_class": entry["risk_class"],
        "parameters": params,
        "probable_cause": probable_cause,
        "perceived_severity": severity,
        "alarm_type": alarm_type,
        "specific_problem_code": code,
        "counter_deltas": _counter_deltas(counters, params),
        "cause_class": CAUSE_RULES.get((probable_cause, alarm_type), "other"),
        "recent_change": _recent_change(changes, resource, now, lookback_s),
        "existing_ticket": _existing_ticket(tickets, resource),
    }
    if not _finite(state):
        _fail("State holds a number that is not finite")
    return state


def _agent_id(value):
    """An id from an agent field for the decision record; never its free text."""
    if isinstance(value, dict):
        value = value.get("id")
    if value is None:
        return None
    return value if isinstance(value, str) and ID_RE.fullmatch(value) else "an unreadable value"


def state_mismatches(request, state):
    """Reason lines where the agent's recent_change or existing_ticket differ from the gate's reads.

    Written to the gate decision record for the approver; never sent to
    Decision. Only ids are written, never the agent's text.
    """
    bundle = request.get("evidence_bundle") if isinstance(request, dict) else None
    bundle = bundle if isinstance(bundle, dict) else {}
    out = []
    gate_change = (state.get("recent_change") or {}).get("id")
    agent_change = _agent_id(bundle.get("recent_change"))
    if agent_change != gate_change:
        out.append(
            f"Agent recent_change ({agent_change or 'none'}) differs from the gate's change lookup "
            f"by alarmed resource ({gate_change or 'none'})"
        )
    gate_ticket = state.get("existing_ticket")
    agent_ticket = _agent_id(bundle.get("existing_ticket"))
    if agent_ticket != gate_ticket:
        out.append(
            f"Agent existing_ticket ({agent_ticket or 'none'}) differs from the gate's ticket lookup "
            f"by alarmed resource ({gate_ticket or 'none'})"
        )
    return out


def _checked_state(state):
    if not isinstance(state, dict) or set(state) != set(STATE_FIELDS):
        _fail("Decision input is not a typed State")
    if not _finite(state):
        _fail("State holds a number that is not finite")
    return state


def state_text(state):
    """Deterministic State text: the typed State as canonical JSON (sorted keys)."""
    return json.dumps(_checked_state(state), sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False)


def gate_messages(state, question):
    """Chat messages for the Decision slot, per its model card."""
    user = f"State:\n{state_text(state)}\nQuestion: {question}\n{OPTIONS}"
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user},
    ]


def decision_request(state, question, model):
    """The Decision slot request body, per its card's readout requirements.

    One output token at temperature 0, with the first token's top log
    probabilities, thinking turned off in the chat template, and lettered
    options in the user message. The State is the typed State, never the
    action request.
    """
    return {
        "model": model,
        "temperature": 0,
        "max_tokens": 1,
        "logprobs": True,
        "top_logprobs": 64,
        "chat_template_kwargs": {"enable_thinking": False},
        "messages": gate_messages(state, question),
    }


def decision_request_systemone(state, question):
    """The Decision 2.5 ``/v1/systemone`` request body, per its slot contract.

    One choice question keyed "gate", with the five gate labels as its
    criteria in autonomy order and STOP last, and the typed State as
    ``state``. It carries no ``model``: the gateway path selects the
    Decision 2.5 server, and its revision is pinned in serving data and
    evidence records, never in a name.
    """
    if not isinstance(question, str) or not question.strip():
        raise AnsibleFilterError("gate question is missing")
    return {
        "state": json.loads(state_text(state)),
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
            "typed_state": typed_state,
            "alarmed_resource": alarmed_resource,
            "gate_alarm_id": gate_alarm_id,
            "register_class": register_class,
            "needs_device_read": needs_device_read,
            "device_facts": device_facts,
            "checked_parameters": checked_parameters,
            "complete_list": complete_list,
            "state_mismatches": state_mismatches,
            "systemone_readout": systemone_readout,
            "skip_rule": skip_rule_text,
            "skipped_decision": skipped_decision,
            "reject_decision": reject_decision,
        }

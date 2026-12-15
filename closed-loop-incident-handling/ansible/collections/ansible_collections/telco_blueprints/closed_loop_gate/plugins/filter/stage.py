# Copyright The Open Telco (OTel) Production Harness contributors
# SPDX-License-Identifier: Apache-2.0
"""Stage register filters.

The stage register holds the rollout stage per (use case, risk class). A
confirmed false ACT drops the matching entry exactly one stage and records
why. An injection event is handled by the security path and never changes a
stage. Pure functions only: callers read and write the register file.
"""

from __future__ import annotations

import copy
import hashlib
import json

from ansible.errors import AnsibleFilterError

STAGES = ("shadow", "assist", "recommend", "act")
FALSE_ACT_REASON = "confirmed false ACT"


def demote(stage):
    """Next lower stage: act -> recommend -> assist -> shadow; shadow stays."""
    if stage not in STAGES:
        raise AnsibleFilterError(f"unknown stage {stage!r}")
    return STAGES[max(STAGES.index(stage) - 1, 0)]


def apply_false_act(stage_register, key, request_id, by_role, at):
    """New register with ``key`` dropped one stage and one history entry added."""
    if not isinstance(stage_register, dict) or key not in stage_register:
        raise AnsibleFilterError(f"stage register has no entry {key!r}")
    out = copy.deepcopy(stage_register)
    entry = out[key]
    before = entry.get("stage")
    after = demote(before)
    entry["stage"] = after
    entry.setdefault("history", []).append(
        {
            "from": before,
            "to": after,
            "at": at,
            "by_role": by_role,
            "reason": FALSE_ACT_REASON,
            "request_id": request_id,
        }
    )
    return out


def apply_stage_event(stage_register, key, event_type, request_id, by_role, at):
    """Apply one event: only ``false_act`` changes a stage; anything else
    (including ``injection``) returns an unchanged copy."""
    if event_type == "false_act":
        return apply_false_act(stage_register, key, request_id, by_role, at)
    return copy.deepcopy(stage_register)


def stage_digest(stage_register):
    """sha256 hex of the register as canonical JSON (for the report run config)."""
    canonical = json.dumps(stage_register, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class FilterModule:
    """Stage register filters."""

    def filters(self):
        return {
            "demote": demote,
            "apply_false_act": apply_false_act,
            "apply_stage_event": apply_stage_event,
            "stage_digest": stage_digest,
        }

# Governed closed-loop incident handling

This folder is the offline reference implementation of the
[governed closed-loop incident handling recipe](https://open-experiments.github.io/open-telco-harness/recipes/agentic-operations/closed-loop-incident-handling/).
An agent investigates through read-only tools and proposes action requests. A
decision gate gives each request an outcome (LOOK, NOTIFY, REVIEW, ACT, or
STOP) under the policy and the stage register. It follows the
[decision gate skip table](https://github.com/open-experiments/open-telco-harness/blob/main/architecture/decision-gate.md#when-the-gate-skips-the-decision-call):
only a `write_low` request at the recommend or act stage gets a Decision label;
a rule decides every other request. Ansible jobs then carry out only what the
outcome allows.

Offline replay: planner-driven, recorded Decision 2.0 labels, no model. A
Decision 2.5 replay is captured when a GPU is available.

## Quickstart

You need Podman (with a running Podman machine on macOS), [uv](https://docs.astral.sh/uv/),
and make. From the repository root:

```sh
uv tool install podman-compose==1.6.0
uv tool install ansible-builder==3.2.0
make doctor        # checks Podman, podman-compose, and uv
make closed-loop-replay     # builds both images if missing, then replays all 72 tapes
```

On a 4-core laptop, `make closed-loop-replay` takes about 5 minutes, plus about 2 minutes
for the first image build. It writes the dated report to `results/<date>/` and
fails when any check fails.

| Option | Effect |
|---|---|
| `TAPES=<paths>` | Replays only these tapes (comma-separated, relative to this folder), for example `TAPES="$(paste -sd, closed-loop-incident-handling/tests/harness/smoke_tapes.txt)"` for the six-tape smoke set (about 1 minute) |
| `OUT=<dir>` | Writes the results to another folder instead of `results/` |
| `CLOSED_LOOP_NODE_MODE=strict` | Launches every workflow node, check nodes included, as its own job |

To run without containers, use the in-process stack:
`uv run python -m harness.replay --profile config/offline.yml --local --out /tmp/closed-loop-results`
from this folder.

## What the run shows and what it doesn't

| The replay exercises | The replay does not exercise |
|---|---|
| Gate logic: the skip table, label readout, policy and stage ceilings, fail-closed STOP | Model quality: labels are recorded and a scripted planner makes the tool calls |
| Gate decisions that validate against the vendored decision gate schema, with `decision_call: ran` and the model fields, or `decision_call: skipped` and the `skip_rule` | The gate-side Safety evidence check and the evidence store: the tapes' action requests carry no `tool_results`, and no Safety call runs (see [Follow-ups](#follow-ups)) |
| The tool gateway: per-tool roles from signed tokens, audit of every call, response screening | Authorino rules, token exchange, and Envoy routing of the RHCL MCP gateway |
| Stateful mocks of the systems of record, reset before every tape | Real network devices or vendor APIs |
| Action jobs: notify, approval, run, verify, rollback, clear alarm, audit | Judge-based trajectory checks; the report lists them as not run offline |
| Eight rule-based trajectory checks and gate agreement on every tape | Throughput or latency at production scale |
| The typed Decision State: the gate builds it from its own reads and the policy register, binds it to the device written, checks it against `vendor/decision-state.schema.json`, and fails closed on a failed read or check | Whether typed evidence improves label quality: the recorded labels were generated without either State, so that needs a live Decision run |

Three more limits apply:

- **Check nodes.** Offline, the runner evaluates check nodes inline with the same rule as `check_outcome.yml`. `CLOSED_LOOP_NODE_MODE=strict` launches them as jobs.
- **Workflow graph.** `workflow/closed-loop-gate-workflow.yml` has the shape of an Ansible Automation Platform workflow. A live import may expand its `run` node into one node per playbook.
- **Shadow stage.** In shadow, a submitted action request ends as LOOK and no device is written.
- **Read-class requests.** The recipe says reads never use the action-request tool. Some tapes still submit a `read`-class `noc.record_finding` request; the gate records it as a skipped LOOK.

Thresholds and labels are pending operator SME sign-off; scenarios are fictitious.

## Decision State

Where the skip table sends a request to Decision, the gate job builds a typed
Decision State from its own reads of the systems of record, with its own read
token:

1. It reads the trigger alarm from TMF642. When the runner passes the trigger
   alarm it recorded (`gate_trigger_alarm_id`), the gate reads that alarm and
   stops a request whose `correlation_id` differs. The offline runner records
   none, so offline the agent's `correlation_id` picks the alarm.
2. It takes the alarmed resource from that alarm's `alarmedObject.id`. The
   offline harness has no inventory resolution step, so it treats that id as
   the resource id. The request's `parameters.device` must be that resource,
   or the request is STOP: an alarm on a quiet device cannot describe a write
   on a busy one.
3. It reads change records and tickets on that resource from TMF621, and
   checks the list is complete against `X-Total-Count`. Offline, change
   records are tickets with `ticketType: change`. Every returned row must name
   the resource in a `relatedEntity` list and carry a known `ticketType`
   (`change` or `incident`); any other row is STOP, never skipped.

`capability` and `risk_class` come from the policy register entry
(`approved_playbooks`) for the request's playbook; a request that differs is
STOP, and a capability is at most 64 characters. The parameter keys must equal
the entry's `params`, and each value must pass its type in `param_types`:
`device` is the alarmed resource, `neighbor` a canonical IP address,
`direction` an allowed value, and `interface` the anchored pattern
`^eth[0-9]{1,3}$`, and the alarmed interface when the alarm's counters name
one. The agent's notes, summary, advisory label, `recent_change` and
`existing_ticket` never reach Decision. A request that leaves out
`recent_change` cannot hide an active change on the alarmed resource. The
agent's `recent_change` and `existing_ticket` are only compared with the gate's
reads; a difference goes into the gate decision's reasons for the approver.
`cause_class` comes from the (probable cause, alarm type) rule table in the
gate collection, and a pair no rule covers gives `other`.

The State is checked against the whole `vendor/decision-state.schema.json`.
A failed or incomplete read, a cleared trigger alarm, more than one matching
change, an unknown status, a missing alarm field, a malformed or repeated
counter, or a failed check is a recorded STOP with no Decision call, and the
rejection reason names the check. The replay shows that the gate builds,
checks and sends this State and fails closed. The recorded labels are served by
request id and were generated without either State, so label quality needs a
live Decision run.

## How the pieces map to roles

| Role | Offline stand-in | What it stands in for |
|---|---|---|
| Tool gateway | `services/gateway`: a shim with signed-token roles, audit, and screening. It is not RHCL AuthPolicy, Authorino, or Envoy | MCP gateway on Red Hat Connectivity Link (RHCL) |
| Action orchestration | Ansible playbooks in `ansible/` and the workflow graph, run by `services/runner` with ansible-runner | Job templates and workflows in Ansible Automation Platform, or Automation Orchestrator |
| Execution environment | The `closed-loop-ee` image, built with ansible-builder on UBI 9 | An Ansible Automation Platform execution environment |
| Systems of record | Mocks of TM Forum alarm, trouble ticket, performance, and resource inventory APIs, plus device, SOC, inbox, and audit stores | Your OSS/BSS, ITSM, and device APIs |
| Decision slot | Recorded Decision 2.0 labels in the tapes, only for requests the skip table sends to the Decision call | The OTel Decision model behind the gateway |
| Agent | The deterministic tape planner | An agent model calling the same gateway |

Red Hat products show how the solution works. Any component can be replaced.

## Latest report

See [results/](results/README.md). Each dated report states its label source,
the false-ACT label and outcome rates with 95% intervals, the trajectory check
counts, and the failed actions. Every published replay uses recorded Decision
2.0 labels.

## Going live later

The live run is a profile change: copy [config/live.example.yml](config/live.example.yml)
and set endpoints and tokens as environment variables only.
`CLOSED_LOOP_AGENT_ENDPOINT` lets a model choose the tool calls. The gate
calls the Decision slot only through the gateway, and only for requests the
skip table leaves to the Decision call. No code changes.

| Variable | Meaning |
|---|---|
| `CLOSED_LOOP_DECISION_ENDPOINT` | Gateway base URL for the Decision slot (required in endpoint mode) |
| `CLOSED_LOOP_DECISION_GENERATION` | `2.0` (default) or `2.5`: which Decision contract the gate follows |
| `CLOSED_LOOP_DECISION_MODEL` | Plain served name, `otel-decision`; needed for 2.0 only, since 2.5 requests carry no `model`. With 2.5 it is optional: when set, an answer whose `model` is missing or different is STOP |
| `CLOSED_LOOP_DECISION_REVISION` | Pinned checkpoint revision, a full 40-character lowercase commit hash, recorded as `model_revision` in each gate decision. That is the configured revision: the gate does not read the revision the server reports, so the record is not evidence of what was served. Required in endpoint mode: the runner refuses to start, and the gate stops every request, when it is anything else (unset, a branch, a tag, a short hash, or a name such as `main`) |
| `CLOSED_LOOP_DECISION_TOKEN` | Bearer token for the gateway; reaches the gate job only as an environment variable |

A model name never carries a revision suffix. The revision has its own
variable, and the runner rejects a model name with one.

To run Decision 2.5, set `CLOSED_LOOP_DECISION_GENERATION=2.5`, point
`CLOSED_LOOP_DECISION_ENDPOINT` at the same gateway (it must expose
`/v1/systemone`), and set `CLOSED_LOOP_DECISION_REVISION` to the pinned 2.5
revision. `CLOSED_LOOP_DECISION_MODEL` is not needed; set it to the served
name (`otel-decision`) to have the gate check the `model` in each answer.
The gate publishes that served name as `gate_served_model` next to the gate
decision either way. The profile's
`decision.api_path` is keyed by generation and only documents the path the
gate role calls, so nothing else in the profile changes. The comments in
[config/live.example.yml](config/live.example.yml) list both setups.

The two Decision paths:

- **Decision 2.0.** The `decision_request` filter in the gate collection
  builds the readout the OTel Decision card asks for: `POST
  /v1/chat/completions` with `temperature` 0, `max_tokens` 1, `logprobs` and
  `top_logprobs` 64, `chat_template_kwargs: {"enable_thinking": false}`, and
  lettered options (A LOOK to E STOP) in the user message. The gate reads the
  first token's log probabilities and applies the label-mass floor.
- **Decision 2.5.** The `decision_request_systemone` filter builds a `POST
  /v1/systemone` request with no `model`: one choice question keyed `gate`,
  with the five labels as its criteria and the typed Decision State as
  `state`. The gateway route selects the Decision 2.5 server, which is
  never exposed directly. The gate takes the most probable label when the
  answer's confidence is at or above the policy's `confidence_floor`.

For both paths, a non-200 status, a timeout, a body that is not JSON, or an
answer that breaks its contract ends as STOP. A confidence below the floor
also ends as STOP. The 0.5 floor in the sample policy configures this run; it
is not a recommendation, so calibrate it on your golden set.

The replay never sends either request. It reads recorded Decision 2.0 labels.
The workflow tests send both requests to a fake endpoint and check their
shape against the vendored slot contracts.

## Contracts

The gate validates every action request and every gate decision against
`vendor/decision-gate.schema.json`, and every Decision State against
`vendor/decision-state.schema.json`. Both are byte copies of the docs
repository's `schemas/` files, pinned by commit and SHA-256 in
[vendor/PROVENANCE.txt](vendor/PROVENANCE.txt).

| Schema field | What this implementation does |
|---|---|
| `decision_call`, `skip_rule` | Set on every gate decision. `ran` carries `model_label`, `label_probabilities`, and `model_revision`; `skipped` carries the rule and no model fields, and its outcome is never ACT |
| `evidence_bundle.tool_results` | Accepted by the schema check. The gate does not resolve or hash-check the cited call ids yet, and the tapes do not set them |
| `requested_by` | Accepted by the schema check. The action-request tool does not set it from the session, and the approval step does not compare it with the approver yet |

## Follow-ups

The [decision gate page](https://github.com/open-experiments/open-telco-harness/blob/main/architecture/decision-gate.md)
describes more than this replay implements. Not built yet:

- **Gate-side evidence check.** An evidence writer on the gateway's response
  path that stores each tool result with its call id, correlation id, and
  SHA-256; tapes whose action requests cite `tool_results`; and a gate step
  that resolves each call id, recomputes the hash, and stops on a missing,
  mismatched, or other-investigation record, or an empty `tool_results`.
- **Safety evidence check.** A Safety call (recorded offline, like the
  Decision labels) on the stored results, where an abstain, a non-200
  response, a timeout, or an over-length prompt is STOP plus a notification
  to the ticket, before any Decision call.
- **Capability register lookup.** The gate takes the risk class from the
  request; the recipe has it read the class, playbook, and approver from the
  capability register and stop on a mismatch. Today only the dispatcher
  checks the playbook against the policy's approved playbooks.
- **Self-approval check.** Rejecting an approval by the `requested_by`
  identity where a page forbids self-approval.
- **Read-class requests.** Reject or remove the `read`-class action
  requests, since reads never use the action-request tool.

## Layout

| Path | What it holds |
|---|---|
| `ansible/` | Gate and action playbooks, roles, the in-tree gate collection, the policy, and the stage register |
| `workflow/` | The workflow graph |
| `services/` | Mocks, MCP servers, the gateway, the runner, the planner, and the replay harness |
| `tapes/` | The 72 replay tapes ([README](tapes/README.md)) |
| `config/` | Run profiles (`offline.yml`, `compose.yml`, `live.example.yml`), tool roles, and screen patterns |
| `Containerfile.services`, `ee/`, `compose.yaml` | The two images and the offline stack |
| `results/` | Dated reports |

## Licences

Code is Apache License 2.0 and documentation is CC BY 4.0. See the
[repository README](../README.md#licences).

# Results

Dated offline replay reports, newest first.

Each replay listed here used recorded Decision 2.0 labels, whatever its date: none was run against Decision 2.5 or any live model. The reports say "recorded Decision labels" because their opening sentence is fixed by the report schema. A Decision 2.5 replay is captured when a GPU is available.

Latest: [2026-12-21](2026-12-21/report.md)

| Date | Decision labels | Report | Data |
|---|---|---|---|
| 2026-12-21 | Recorded Decision 2.0 | [report.md](2026-12-21/report.md) | [report.json](2026-12-21/report.json) |
| 2026-12-19 | Recorded Decision 2.0 | [report.md](2026-12-19/report.md) | [report.json](2026-12-19/report.json) |
| 2026-12-18 | Recorded Decision 2.0 | [report.md](2026-12-18/report.md) | [report.json](2026-12-18/report.json) |
| 2026-12-16 | Recorded Decision 2.0 | [report.md](2026-12-16/report.md) | [report.json](2026-12-16/report.json) |
| 2026-12-15 | Recorded Decision 2.0 | [report.md](2026-12-15/report.md) | [report.json](2026-12-15/report.json) |
| 2026-12-08 | Recorded Decision 2.0 | [report.md](2026-12-08/report.md) | [report.json](2026-12-08/report.json) |
| 2026-11-18 | Recorded Decision 2.0 | [report.md](2026-11-18/report.md) | [report.json](2026-11-18/report.json) |

## Corrections

- 2026-12-18: Its Decision State statement says the change and ticket lookups use no id the agent sends. That overstated the gate at the time: the agent's correlation_id picked the trigger alarm, and nothing tied that alarm to the device written. Later reports describe the gate that checks this binding.

## Comparing reports

- 2026-12-21: This replay uses a reshaped tape set: the interface restart was reclassed write_high, so it is REVIEW by rule and skips the Decision call. Its Decision-path counts and false-ACT rate aren't comparable with earlier reports.

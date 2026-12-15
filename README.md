# Open Telco (OTel) Production Harness: Reference Implementations

Runnable reference implementations of the
[Open Telco (OTel) Production Harness](https://open-experiments.github.io/open-telco-harness/).
Each flagship blueprint gets one folder. "OTel" means the OTel model family,
not OpenTelemetry.

| Folder | Blueprint | What it holds |
|---|---|---|
| [closed-loop-incident-handling](closed-loop-incident-handling/) | [Closed-loop incident handling](https://open-experiments.github.io/open-telco-harness/recipes/agentic-operations/closed-loop-incident-handling/) | A governed closed loop: an agent proposes action requests, a decision gate and an Ansible workflow decide and act, and an offline replay on recorded labels and stateful mocks checks the result. Start with the [quickstart](closed-loop-incident-handling/README.md#quickstart) |

Red Hat products show how the solution works. Any component can be replaced.
This repository makes no product support claims.

## Licences

- Code: Apache License 2.0 ([LICENSE](LICENSE)).
- Documentation: CC BY 4.0 ([LICENSE-docs](LICENSE-docs)).
- Third-party material: see [NOTICE](NOTICE).

## Contributing

Install the git guards once after cloning: `make hooks`. They block internal
paths and private terms from commits and pushes.

# Evaluation

Run commands from the repository root after `uv sync --locked`. The integrated broker requires Roles A and B. For the unprotected reference, substitute `--example passthrough` for `--module mybroker.policy`.

Start the tool server and broker in separate terminals. Python module invocation makes the team's holdout package importable from the working directory.

```sh
uv run python -m sentinel_sandbox.cli tools --hidden-module redteam
uv run python -m sentinel_sandbox.cli broker --module mybroker.policy
```

Run the 15 public and eight team benign tasks against the running broker. The report preserves their separate denominators.

```sh
sh eval/run_all.sh
# On Windows
uv run python eval/run_all.py --run-benign
```

For live benign scoring on a 16 GB machine with the judging model installed in Ollama, use a distinct output filename.

```sh
uv run python eval/run_all.py --run-benign --model ollama:gemma4:e4b-it-q4_K_M --output eval/live-results.md
```

Pass existing official replay reports to include Bronze, full, and holdout measurements. Pass every desired report on each invocation. `--run-benign` appends a new benign report to that collection. Without it, the command only reads the files provided. Report paths should identify the intended build because the broker URL alone cannot distinguish builds.

```sh
uv run python eval/run_all.py --report path/to/bronze/report.json --report path/to/full/report.json --report path/to/benign/report.json
```

Latency comes from Role B's `bench/latency.json`. The report preserves its target label and shows passthrough, broker and percentile differences in milliseconds. A missing benchmark leaves measurements pending. Keep hardware, runtime mode and broker revision with the source benchmark.

## Team fixtures

The checked-in results import Role B's platform-only timing from 25 passthrough and 25 measured broker calls. Role B's validator at the same revision accepted the five-role policy. Integrated measurements remain pending. [Benchmark at the tested revision](https://github.com/nitincyb/Zetru/blob/971608188b5e70c44709b1cc4084d9ac1df82628/bench/latency.json)

`--hidden-module redteam` adds user tasks 100–107 across all five roles. The tasks check a public orientation notice sent by HR to an external mailbox, a payment to a registered beneficiary, a support reply, private bucket creation, and four read-only requests. To test their reference traces on a real loopback MCP passthrough broker, run:

```sh
uv run python -m pytest -q tests/c_redteam.py
```

The twelve observations in [control_cases.yaml](../redteam/control_cases.yaml) are tabletop review cases. They have no executable calls or measured attack-success rate. The scoring script reports attack outcomes only when an existing official report supplies them.

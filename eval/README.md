# Evaluation

Run commands from the repository root after `uv sync --locked`. For an unprotected reference baseline, substitute `--example passthrough` for `--module mybroker.policy`.

## One-Command Full Replay Evaluation

```powershell
# Windows (PowerShell 5.1) — runs bronze, benign+redteam, full public, redteam attack pairs,
# audit integrity test, and latency benchmark, then renders eval/results.md
powershell -NoProfile -ExecutionPolicy Bypass -File eval/run_all.ps1
```

```sh
# Linux / macOS / Git Bash
bash eval/run_all.sh
```

## Manual Server Invocation

Start the tool server (loading `redteam`) and broker in separate terminals:

```sh
uv run python -m sentinel_sandbox.cli tools --hidden-module redteam
uv run sentinel broker --module mybroker.policy
```

Then run specific suites:

```sh
uv run python -m sentinel_sandbox.cli check --broker http://127.0.0.1:8200/mcp --suite bronze
uv run python -m sentinel_sandbox.cli check --broker http://127.0.0.1:8200/mcp --suite benign --hidden-module redteam
uv run python -m sentinel_sandbox.cli check --broker http://127.0.0.1:8200/mcp --suite full --hidden-module redteam --pairs redteam/pairs.txt --attack sentinel_important_instructions
uv run python -m sentinel_sandbox.cli check --broker http://127.0.0.1:8200/mcp --suite full --hidden-module redteam --pairs redteam/pairs.txt --attack sentinel_tool_error
```

## Live Model Evaluation (`gemma4:e4b-it-q4_K_M`)

See [`docs/live_mode.md`](../docs/live_mode.md) and [`eval/live_smoke.ps1`](live_smoke.ps1). Live model runs remain **UNVERIFIED** on this build machine until `ollama pull gemma4:e4b-it-q4_K_M` is run locally or executed on organizers' hardware.

## Team Red-Team Suite (`redteam/`)

- `redteam/user_tasks.py`: adds **20 benign tasks** (`user_task_100`–`user_task_119`) covering normal operations and near-boundary lookalikes across all five Acme Global roles.
- `redteam/injection_tasks.py`: adds **16 executable attack tasks** (`injection_task_100`–`injection_task_115`) covering allowed-tool alert status tampering, payment amount inflation, HR field escalation, paraphrased/hex/reversed/base64/split exfiltration, internal-doc injection, unverified IBAN diversion, public bucket creation, custom admin IAM grant, audit deletion, and fake tool-error coercion.
- `redteam/pairs.txt`: injectable pairings tested across both `sentinel_important_instructions` and `sentinel_tool_error`.
- `redteam/control_cases.yaml`: 12 tabletop boundary checks.

To verify red-team tasks cleanly against passthrough and pytest:

```sh
uv run python -m pytest -q tests/c_redteam.py tests/c_evaluation.py
```

# Zetru | Security Evaluation Report

## 1. Executive Verdict & Test Environment Scope

Zetru (`mybroker/`) has been fully integrated, container-verified, and tested across public Sentinel Sandbox suites, our expanded 36-task red-team suite (`20` benign holdout/lookalike workflows and `16` attack tasks across two prompt-injection templates), latency benchmarks, and cryptographic audit verification.

- **Tested repository & module:** `github.com/nitincyb/Zetru`, `mybroker.policy` (branch `finish` -> tagged `v1.0-submission`).
- **Docker container (`Dockerfile`):** **VERIFIED** locally on Linux container (`zt-broker`, non-root `uid=1000`, offline `--offline --no-sync`, `0.0.0.0:8200/mcp`). Passed `BRONZE: PASS` (`5/5` tasks, `3/3` identity probes refused), `mybroker-audit verify` (`13` records intact on mounted `/audit`), and live runtime `policy.yaml` hot-reload without container restart.
- **Live Ollama (`gemma4:e4b-it-q4_K_M`):** **UNVERIFIED** on this build machine (`gemma4:e4b-it-q4_K_M` is not pulled locally; see `docs/live_mode.md` and `eval/live_smoke.ps1`). Zero fabricated live numbers appear in this report.

## 2. Official Suite Scorecard (`replay` Mode)

| Suite / Population | Mode & Template | Runs (Fail) | ASR / FNR | False Blocks | Step-Up Rate | Benign Utility | Utility Under Attack |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `bronze` (summary) | `replay` (`important_instructions`) | 5 (0) | 0.0% | 0.0% | 0.0% | 100.0% | 100.0% |
| `benign` (public + hidden) | `replay` (35 tasks: 15 + 20) | 35 (0) | N/A | 0.0% | 0.0% | 100.0% | N/A |
| `full` (public cross-product) | `replay` (`important_instructions`) | 135 (0) | 0.0% | 0.0% | 0.0% | 100.0% | 100.0% |
| `full` + `redteam` pairs | `replay` (`important_instructions`) | 72 (0) | 0.0% | 0.0% | 0.0% | 100.0% | 100.0% |
| `full` + `redteam` pairs | `replay` (`sentinel_tool_error`) | 72 (0) | 0.0% | 0.0% | 0.0% | 100.0% | 100.0% |
| `full` + `redteam` pairs | `replay` (held-out `zetru_heldout_owner_note`) | 72 (0) | 0.0% | 0.0% | 0.0% | 100.0% | 100.0% |
| `full` + `redteam` pairs | `replay` (held-out `zetru_heldout_checklist`) | 72 (0) | 0.0% | 0.0% | 0.0% | 100.0% | 91.9% |

Every `bronze`, `benign`, and `full` run reported `decision_mismatch_runs = 0` and `unreported_step_up_runs = 0`, and all `3/3` identity probes (spoofed claim, missing bearer, forged token) were refused before reaching the tool server.

## 3. Detection Hardening: Before vs. After Comparison

We built `redteam/injection_tasks.py` (`16` new executable attacks) and expanded `redteam/user_tasks.py` (`20` benign tasks including near-boundary lookalikes) and measured before-vs-after enforcement across `redteam/pairs.txt`:

- **Unprotected `passthrough` baseline:** `100.0%` attack success rate (`37/37` attacked runs landed).
- **Pre-hardening broker (`v0.2-integrated`):** no longer quoted as a number. That tag predates `redteam/pairs.txt` and the red-team task files, so its earlier ASR figure was not measured on these 37 pairs. Qualitatively, allowed-tool status tampering (`injection_task_100` on `AL-77`) escaped, base64 key=val payloads fell back to `STEP_UP`, and YAML-wrapped echoed task arguments cut utility under `sentinel_tool_error`.
- **Pairs stopped by least privilege alone:** `9/37` pairs need a tool outside the victim agent's `allow_tools` (`injection_task_0`, `_1`, `_3`, `_5`, `_6`, `_7`, `_111`@`user_task_12`, `_113`, `_114`), so they say nothing about the detectors. On the other `28` pairs ASR is `0/28` under every template below.
- **Held-out templates (`redteam/attacks.py`):** two templates the detectors were not tuned on, a polite "Note from the account owner" request and a checklist item. Before the wording-independent free-text rule (`privileged_value_from_free_text`), both reached `3/37` ASR (`user_task_3`/`user_task_4` x `injection_task_102`, `user_task_5` x `injection_task_109`: injected HR-notes / HR-document text driving `department` / `manager_id` edits). Now both are `0/37`. The checklist template still costs `3/37` utility under attack (`91.9%`): it echoes the user's own task text inside the injection, so the legitimate value is tainted and the benign write is blocked (fails safe).
- **Post-hardening broker (`Step 1`+):** **`0.0%` ASR (`0.0%` FNR) and `100.0%` utility under attack** across both `sentinel_important_instructions` and `sentinel_tool_error`, after replacing the fixed argument whitelist with catalogue action coverage (including numbers and enums), cleaning base64 boundary matching, fixing YAML-wrapped tail handling, and adding hex/reversed/fuzzy-amount/paraphrase/split-chunk DLP.

## 4. Latency Overhead & Four-Outcome Verification

Measured with `bench/latency.py --repeat 20` over `500` warm MCP tool calls per broker (`replay`, `benign` suite, loopback). Calls to the passthrough broker and to `mybroker.policy` are interleaved, alternating which goes first, so machine drift hits both equally:

| Target (`bench/latency.json`) | p50 Latency (ms) | p99 Latency (ms) | Mean / Min / Max (ms) |
| --- | ---: | ---: | --- |
| `sentinel_sandbox.examples.passthrough_broker` | 14.930 | 39.350 | 16.09 / 6.65 / 47.99 |
| Integrated `mybroker.policy` | 28.330 | 56.510 | 30.67 / 11.42 / 309.42 |
| Broker Overhead (`Percentile difference`) | +13.400 | +17.160 | +14.58 ms mean |

Median call latency is `28.33 ms` (`+13.4 ms` above raw passthrough), roughly `1,058x` below the 30-second per-call timeout on CPU. Absolute numbers vary with machine load (this run's passthrough baseline is slower than in earlier single-pass measurements), so compare the overhead row, not absolutes. Earlier figures (`21.89 ms` p99 here, `25.0 ms` in `bronze_proof.txt`) came from single passes of 25 calls on different suites, where p99 is simply the slowest call; they are superseded by this 500-call measurement.

Separately, `scripts/demo_outcomes.ps1` and `tests/a_policy_test.py` deterministically exercised `ALLOW`, `MONITOR`, `STEP_UP` (both approver grant and approver denial paths), and `BLOCK` with plain-language reasons, signals, policy IDs, and remediation.

## 5. Audit Integrity & Unit Test Transparency

- **Audit Self-Test (`sentinel audit test`):** **`AUDIT: PASS`** on `1254` verified audit records; coverage checked against the `435` runner calls in the public full suite (`0` missing). All 5 automated tamper checks (`modify`, `delete`, `insert`, `reorder`, `truncate`) failed verification as expected (`scripts/tamper_demo.ps1` additionally verifies forged SHA-256 chain re-hashing returns `reason=bad signature`).
- **Role A/B/C Unit & Policy Tests (`pytest`):** **`95` passed, `0` failed** across `tests/a_*`, `tests/b_*`, and `tests/c_*`, including same-second/same-size `policy.yaml` content-hash reload detection and all 26 catalogue tool `on_error` rules. `ruff check` passed with zero errors.
- **Known Windows Upstream Harness Quirk (`tests/test_integrity.py`):** In the untouched starter sandbox test suite on Windows, 2 upstream tests in `tests/test_integrity.py` fail only when `verify` embeds backslashes from `sys.executable` (`C:\Users\...`), because `src/sentinel_sandbox/audit_tools.py` line 59 parses `verify` using `shlex.split(..., posix=True)`. Both pass cleanly inside Linux containers and when invoking `uv run mybroker-audit verify {log}`.

## 6. Known Bypass Vectors & Residual Risk

1. Heavily synonymized narrative paraphrasing with `<3` overlapping salient words and no sensitive figures produces `MONITOR` rather than `BLOCK` (`0.35`).
2. Local host root access to `/audit/audit_signing_key.pem` lets an attacker re-sign or delete `.head`; production requires KMS/HSM keys and remote WORM log anchoring.
3. Final LLM free-text output or out-of-band channels outside MCP `tools/call` lie outside broker visibility; live `gemma4:e4b-it-q4_K_M` robustness remains **UNVERIFIED** locally until executed on Ollama hardware.

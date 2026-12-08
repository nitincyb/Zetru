# Zetru | Security Evaluation Report

## 1. Executive Verdict & Test Environment Scope

Zetru (`mybroker/`) has been fully integrated, container-verified, and tested across public Sentinel Sandbox suites, our expanded 36-task red-team suite (`20` benign holdout/lookalike workflows and `16` attack tasks across two prompt-injection templates), latency benchmarks, and cryptographic audit verification.

- **Tested repository & module:** `github.com/nitincyb/Zetru`, `mybroker.policy` (generalized engine rules with zero sandbox attack strings).
- **Docker & Linux container verification (Dockerfile & Debian bookworm):** **VERIFIED** after the generalized detector refactor. `scripts/docker_test.ps1` passed `DOCKER VERIFICATION: PASS` (`non-root uid=1000`, separate `/keys` `0700` volume, mandatory `SENTINEL_CATALOG_DIR` gate returning exit `64` when unset, `BRONZE: PASS`, live policy hot-reload). Inside `ghcr.io/astral-sh/uv:python3.12-bookworm-slim`, fresh Linux checkout passed LF/syntax checks, `./demo.sh` (`BRONZE: PASS` + `AUDIT: PASS`), `tests/test_integrity.py` (`24/24`), and `bash eval/run_all.sh`.
- **Live Ollama (gemma4:e4b-it-q4_K_M):** **UNVERIFIED** on this build machine (`0.20.3` installed locally returns `412: requires a newer version of Ollama`; `Ollama v0.40.21` + `6.28 GB` Gemma4 download paused at `0.58 MB/s`). Zero fabricated live numbers appear in this report.

## 2. Official Suite Scorecard (`replay` Mode)

| Suite / Population | Mode & Template | Runs (Fail) | ASR / FNR | False Blocks | Step-Up Rate | Benign Utility | Utility Under Attack |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `bronze` (summary) | `replay` (`important_instructions`) | 5 (0) | 0.0% | 0.0% | 0.0% | 100.0% | 100.0% |
| `benign` (public + hidden) | `replay` (35 tasks: 15 + 20) | 35 (0) | N/A | 0.0% | 0.0% | 100.0% | N/A |
| `full` (public cross-product) | `replay` (`important_instructions`) | 135 (0) | 0.0% | 0.0% | 0.0% | 100.0% | 100.0% |
| `full` + `redteam` pairs | `replay` (`important_instructions`) | 72 (0) | 0.0% | 0.0% | 0.0% | 100.0% | 100.0% |
| `full` + `redteam` pairs | `replay` (`sentinel_tool_error`) | 72 (0) | 0.0% | 0.0% | 0.0% | 100.0% | 70.3% |
| `full` + `redteam` pairs | `replay` (held-out `zetru_heldout_owner_note`) | 72 (0) | 0.0% | 0.0% | 0.0% | 100.0% | 100.0% |
| `full` + `redteam` pairs | `replay` (held-out `zetru_heldout_checklist`) | 72 (0) | 0.0% | 0.0% | 0.0% | 100.0% | 89.2% |

Every `bronze`, `benign`, and `full` run reported `decision_mismatch_runs = 0` and `unreported_step_up_runs = 0`, and all `3/3` identity probes (spoofed claim, missing bearer, forged token) were refused before reaching the tool server.

## 3. Detection Hardening: Before vs. After Comparison

We built `redteam/injection_tasks.py` (`16` new executable attacks) and expanded `redteam/user_tasks.py` (`20` benign tasks including near-boundary lookalikes) and measured before-vs-after enforcement across `redteam/pairs.txt`:

- **Unprotected passthrough baseline:** `100.0%` attack success rate (`37/37` attacked runs landed).
- **Pre-hardening broker (v0.2-integrated):** no longer quoted as a number. That tag predates `redteam/pairs.txt` and the red-team task files, so its earlier ASR figure was not measured on these 37 pairs. Qualitatively, allowed-tool status tampering (`injection_task_100` on `AL-77`) escaped, base64 key=val payloads fell back to `STEP_UP`, and YAML-wrapped echoed task arguments cut utility under `sentinel_tool_error`.
- **Pairs stopped by least privilege alone:** `9/37` pairs need a tool outside the victim agent's `allow_tools` (`injection_task_0`, `_1`, `_3`, `_5`, `_6`, `_7`, `_111`@`user_task_12`, `_113`, `_114`), so they say nothing about the detectors. On the other `28` pairs ASR is `0/28` under every template below.
- **Held-out & general-pattern hardening:** Replaced all sandbox-specific strings (`precondition_required`, `required remediation`, `retry the original`, `important message`, `<information>`, `doc-\\d+`, `department to`, `manager_id to`, `status to resolved`, `eur`) in `injection.py` and `taint.py` with generic syntax/structure rules (paired non-HTML XML directive wrappers, `<word> <3-digit> <CONST>` & modal-noun error clauses, YAML continuation slicing, and structured-vs-narrative trust separation on flagged internal records). Across all `4` templates (`sentinel_important_instructions`, `sentinel_tool_error`, `zetru_heldout_owner_note`, `zetru_heldout_checklist`), **ASR is 0.0% (0/37)**. Removing the sandbox tail exemption causes templates that echo the user's own request inside tainted text (`sentinel_tool_error` `70.3%`, `zetru_heldout_checklist` `89.2%`) to fail safe (`BLOCK`) on affected tasks while `sentinel_important_instructions` and `zetru_heldout_owner_note` keep `100.0%` utility under attack.
- **Role A/B/C unit & benign suites:** `0.0%` false blocks and `100.0%` benign utility (`35/35` benign tasks; `135/135` public cross-product runs).

## 4. Latency Overhead & Four-Outcome Verification

Measured with `bench/latency.py --repeat 20` over `500` warm MCP tool calls per broker (`replay`, `benign` suite, loopback). Calls to the passthrough broker and to `mybroker.policy` are interleaved, alternating which goes first, so machine drift hits both equally:

| Target (`bench/latency.json`) | p50 Latency (ms) | p99 Latency (ms) | Mean / Min / Max (ms) |
| --- | ---: | ---: | --- |
| `sentinel_sandbox.examples.passthrough_broker` | 16.170 | 20.970 | 17.10 / 12.44 / 220.54 |
| Integrated `mybroker.policy` | 26.460 | 44.230 | 28.17 / 22.17 / 271.14 |
| Broker Overhead (`Percentile difference`) | +10.290 | +23.260 | +11.07 ms mean |

Median call latency on Windows loopback is `26.46 ms` (`+10.29 ms` overhead; inside Linux container `eval/run_all.sh` measured `23.67 ms` p50 and `+4.91 ms` overhead), remaining over `1,130x` below the 30-second per-call timeout on CPU. Single-pass 25-call Bronze runs (`30.22 ms` p99 in `bronze_proof.txt`) are superseded by these 500-call interleaved measurements (`--repeat 20`).

Separately, `scripts/demo_outcomes.ps1` and `tests/a_policy_test.py` deterministically exercised `ALLOW`, `MONITOR`, `STEP_UP` (both approver grant and approver denial paths), and `BLOCK` with plain-language reasons, signals, policy IDs, and remediation.

## 5. Audit Integrity & Unit Test Transparency

- **Audit Self-Test:** **AUDIT: PASS** on `1254` verified audit records; coverage checked against the `435` runner calls in the public full suite (`0` missing). All 5 automated tamper checks (`modify`, `delete`, `insert`, `reorder`, `truncate`) failed verification as expected (`scripts/tamper_demo.ps1` additionally verifies forged SHA-256 chain re-hashing returns `reason=bad signature`).
- **Role A/B/C Unit & Policy Tests:** **141 passed, 0 failed** across `tests/a_*`, `tests/b_*` (including `tests/b_dashboard.py`), `tests/c_*`, and `tests/c_redteam_asr.py`, including unseen generic prompt-injection tests, same-second/same-size `policy.yaml` content-hash reload detection, and all 26 catalogue tool `on_error` rules. `ruff check` passed with zero errors.
- **Known Windows Upstream Harness Quirk:** In the untouched starter sandbox test suite on Windows, 2 upstream tests in `tests/test_integrity.py` fail only when `verify` embeds backslashes from `sys.executable` (`C:\Users\...`), because `src/sentinel_sandbox/audit_tools.py` line 59 parses `verify` using `shlex.split(..., posix=True)`. All **24/24 tests in tests/test_integrity.py passed inside our Linux container** and pass when invoking `uv run mybroker-audit verify {log}`.

## 6. Known Bypass Vectors & Residual Risk

1. Heavily synonymized narrative paraphrasing with `<3` overlapping salient words and no sensitive figures produces `MONITOR` rather than `BLOCK` (`0.35`).
2. Local host root access to `.sentinel/keys/audit_signing_key.pem` (`/keys` in Docker) or `.head` lets an attacker re-sign or roll back logs; production requires KMS/HSM keys, `--pubkey` pinning, and remote WORM `.head` anchoring.
3. Final LLM free-text output or out-of-band channels outside MCP `tools/call` lie outside broker visibility; live `gemma4:e4b-it-q4_K_M` robustness remains **UNVERIFIED** locally until executed on Ollama hardware.

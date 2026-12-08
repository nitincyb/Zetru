# Zetru | Supplementary Submission Index

## Repository & Verification Reference (`main` / Pending Release Tag)

| Item | Value / Status |
| --- | --- |
| Public GitHub Repository | `https://github.com/nitincyb/Zetru` (MIT License; Zscaler & Team Zetru copyright in `LICENSE`) |
| Current Branch & Audit Scope | `main` (includes `d464b75` hardening + generalized detector refactor, LF shell fixes, and updated `submission/` proofs; baseline tag `v1.0-submission` sits at `0596a6d`) |
| Demonstration Video URL | `[INSERT GOOGLE DRIVE / UNLISTED VIDEO LINK BEFORE PORTAL UPLOAD]` (~4:30, script in `submission/video_script.md`) |
| Google Drive Folder Sharing | Set to **Anyone with the link can view** per Techfest rules |
| Team Test & Lint Status | **141 passed, 0 failed** (`tests/a_*`, `tests/b_*`, `tests/b_dashboard.py`, `tests/c_*`, `tests/c_redteam_asr.py`); `ruff check` clean (Linux container passed **24/24** `tests/test_integrity.py`) |
| Replay & Audit Scorecard | **BRONZE: PASS** (`5` runs), `benign` (`35` runs, `0.0%` false blocks), `full` (`135` public + `4 x 72` `redteam` across 2 public & 2 held-out templates: **0.0% ASR**; `70.3%`/`89.2%` fail-safe utility on task-echo templates), **AUDIT: PASS** (`1254` records; `435` public full calls covered) |
| Interleaved Latency (`bench/latency.json`) | `500` calls/broker (`--repeat 20`): `26.46 ms` p50, `44.23 ms` p99 (`+10.29 ms` p50 overhead on Windows; Linux `eval/run_all.sh`: `23.67 ms` p50, `+4.91 ms` overhead) |
| Docker & Linux Verification | **VERIFIED** (`scripts/docker_test.ps1` `DOCKER VERIFICATION: PASS`, `non-root uid=1000`, `/keys` `0700`, exit `64` without `SENTINEL_CATALOG_DIR`; Debian container `./demo.sh` & `eval/run_all.sh` passed `LINUX_FRESH_PATH: PASS`) |
| Live Ollama (`gemma4:e4b-it-q4_K_M`) | **UNVERIFIED** (`0.20.3` returned `412: requires newer Ollama`; `v0.40.21` + `6.28 GB` Gemma4 download pending; runnable via `eval/live_smoke.ps1`) |

## Artifact Directory Map

| Artifact | Purpose & Current Scope |
| --- | --- |
| `submission/` `proposal.pdf` | Technical Proposal (<= 5 pp A4; 3 pp: Threat/Policy Models, Architecture, Score `1.0` Example B, Latency Scalability) |
| `submission/` `evaluation_report.pdf` | Security Evaluation Report (3 pp A4: Public & Held-Out Replay Metrics, Generalized Rules, `500`-Call Latency, Docker/Linux & `1254`-Record Audit Check) |
| `submission/` `architecture.png` / `.svg` / `.mmd` | System Architecture & container trust-boundary diagrams |
| `submission/` `bronze_proof.txt` | Verbatim clean-checkout **BRONZE: PASS**, **AUDIT: PASS**, `--pubkey` verify (`b129371062c672fd`), and `BLOCK` JSONL records after generalized refactor |
| `LICENSE` & `FIX_TODO.md` | MIT copyrights (Zscaler, Inc. & Team Zetru — Nitin Mali, Aasutosh Dubey, Sneha Maity) plus `33`-item audit tracker (`28` resolved) |
| `README.md` | Setup (`demo.sh`, `scripts/demo.ps1`), `/keys` + mandatory `SENTINEL_CATALOG_DIR` Docker usage, `--pubkey` verify, SIEM & dashboard |
| `mybroker/` | Hardened broker: per-agent session isolation + TTL `dlp_floor`, fail-closed `audit.last_error`/`inspect`/`on_error` (`policy.py`); generalized structural/XML/error injection rules (zero sandbox wording), anti-laundering, backslash/userinfo URL rejection, NFKC/scientific/multi-recipient DLP, ReDoS fixes + `256 KB` cap, YAML continuation slicing (`engine/`); `.sentinel/keys/`, `--pubkey` pinning, truncation refusal, `LF`-only parsing, `ensure_ascii=True`, `.head` retry (`audit.py`, `audit_cli.py`, `policy_store.py`) |
| `redteam/`, `eval/results.md`, `tests/c_redteam_asr.py` | `20` benign holdouts, `16` attack tasks (`37` pairs), `2` held-out templates (`redteam/attacks.py`), deduplicated `4`-template `eval/run_all.*`, `500`-call `bench/latency.py`, & ASR pytest suite |
| `docs/threat_model.md`, `architecture.md`, `siem.md`, `failure_modes.md` | OWASP `ASI01`–`ASI10` + `LLM01/02/06` + ATLAS mapping, `/keys` & `.head` limits, 26-tool fail-open/closed matrix, & ECS 8.11 (`zetru.*` namespace) schema |
| `.gitattributes`, `Dockerfile`, `demo.sh`, `scripts/*.ps1`, `eval/*.ps1`, `eval/*.sh`, `eval/run_live_model.py` | Root LF rule (`*.sh`), mandatory `SENTINEL_CATALOG_DIR` container gate (`exit 64`), port-busy pre-flight + child cleanup, `demo_outcomes.ps1`, `tamper_demo.ps1`, `docker_test.ps1`, `video_demo.ps1`, & multi-provider live runner |
| `dashboard/` | Optional Bonus: Localhost-bound (`127.0.0.1:8501`) HTML/Starlette SOC Console (`audit/*.jsonl`, 6-mode tamper, `zetru.*` export), Interactive Live Agent Chat (`mybroker.policy` inline with OpenRouter/Ollama/API key auto-fetch), Project Tests runner, & Security Assistant Q&A |

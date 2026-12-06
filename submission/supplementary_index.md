# Zetru | Supplementary Submission Index

## Repository & Judging Reference

| Item | Value / Status |
| --- | --- |
| Public GitHub Repository | `https://github.com/nitincyb/Zetru` (MIT License) |
| Release Tag to Judge | `v1.0-submission` (see `submission/bronze_proof.txt` for tested commit SHA) |
| Demonstration Video URL | `[INSERT GOOGLE DRIVE / UNLISTED VIDEO LINK BEFORE PORTAL UPLOAD]` (~4:30, script in `submission/video_script.md`) |
| Google Drive Folder Sharing | Set to **Anyone with the link can view** per Techfest rules |
| Docker Verification | **VERIFIED** (`Dockerfile`, non-root `uid=1000`, `BRONZE: PASS`, runtime policy reload in container) |
| Live Ollama Verification (`gemma4:e4b-it-q4_K_M`) | **UNVERIFIED** on build machine (no local model download; runnable via `eval/live_smoke.ps1`) |

## Artifact Directory Map

| Artifact | Purpose & Verification Scope |
| --- | --- |
| `submission/proposal.pdf` | 5-page A4 Technical Proposal (Threat Model, Policy Model, Architecture, Worked Scoring, Scalability) |
| `submission/evaluation_report.pdf` | Security Evaluation Report (Real replay metrics, FNR/ASR, Latency overhead, Audit & Bypass review) |
| `submission/architecture.png` / `.svg` / `.mmd` | System & container trust-boundary diagrams |
| `submission/bronze_proof.txt` | Verbatim fresh-clone `BRONZE: PASS` run output, final commit SHA, and blocked audit excerpts |
| `README.md` | Single-command setup, demo (`scripts/demo.ps1` & `demo.sh`), Docker, SIEM, and audit verification instructions |
| `mybroker/` | Core broker hooks (`policy.py`), detection engine (`engine/`), SHA-256 content-hashed `policy_store.py`, signed `audit.py` + CLI |
| `redteam/` & `eval/results.md` | 20 benign tasks, 16 executable attack tasks (`pairs.txt`), full replay evaluation across both attack templates |
| `docs/threat_model.md` & `docs/architecture.md` | OWASP `ASI01`–`ASI10` + `LLM01/02/06` + ATLAS mapping, container boundaries, and per-tool layers |
| `docs/failure_modes.md` & `docs/siem.md` | 26-tool fail-open/fail-closed matrix and ECS 8.11 SIEM NDJSON export schema |
| `scripts/demo_outcomes.ps1`, `tamper_demo.ps1`, `docker_test.ps1`, `video_demo.ps1` | Automated demos for all 4 decisions, 6 tamper modes, container judging workflow, and one-take video capture |
| `dashboard/app.py` | Optional Bonus: Out-of-band read-only Streamlit SOC dashboard tailing `/audit/audit.jsonl` (0 ms latency impact) |

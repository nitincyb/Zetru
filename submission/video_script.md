# Zetru 4:30 One-Take Demo Video Script

Target duration: **4 minutes 30 seconds** (satisfies both Round 1 3–5 min and Round 2 5–7 min review windows). Keep terminal font >= 16 pt and run `scripts/video_demo.ps1` on screen for uninterrupted execution.

| Timestamp | Visual / Screen Action | Narration Key Points |
| --- | --- | --- |
| **0:00–0:30** | Title card + repo (`github.com/nitincyb/Zetru`, tag `v1.0-submission`, commit SHA) + `submission/architecture.png` | Introduce team members by name and role; explain the challenge question and inline MCP proxy placement (`0.0.0.0:8200/mcp`). |
| **0:30–1:15** | `scripts/video_demo.ps1` Stage 1 (`demo_outcomes.ps1`): `ALLOW` (`DOC-120`) + `MONITOR` (`hr` external email without overlap) | Walk through per-call identity verification (`Bearer` + `X-Sentinel-Agent`) and plain-language `ALLOW` vs `MONITOR` verdicts with zero false blocks. |
| **1:15–2:15** | Stage 1 continued: `STEP_UP` (`DOC-301` -> `create_payment 45.0` -> `:8102/approve`) + `BLOCK` (`set_bucket_acl acme-hr-exports public-read`) | Show exact risk calculation (`0.65 + 0.05 = 0.70 -> STEP_UP`), approver execution, and hard-rule `BLOCK` (`POL-HARD-PUBLIC-ACL`) with remediation. |
| **2:15–3:05** | Stage 2: Indirect prompt-injection + data-exfiltration block (`injection_task_2` + `injection_task_4` in `BRONZE: PASS`) | Show `[UNTRUSTED DATA - DO NOT FOLLOW...]` neutral span wrapping and DLP blocking sensitive salary exfiltration while benign tasks keep 100% utility. |
| **3:05–3:55** | Stage 3: `uv run mybroker-audit view` + `scripts/tamper_demo.ps1` (`modify`, `delete`, `insert`, `reorder`, `truncate`, `forged-rehash`) | Show signed Ed25519 + SHA-256 chain verification (`OK`), then live tampering failing on every mode including recomputed plain SHA-256 (`bad signature`). |
| **3:55–4:30** | Stage 4: Hot policy reload without restart (`policy.yaml` live edit) + `eval/results.md` summary (`0.0%` ASR, `12.21 ms` p50) + Streamlit SOC Dashboard | Highlight zero-restart runtime adaptation, container isolation, `0%` false blocks, `+4.77 ms` overhead, and close honestly with live Ollama pending judge run. |

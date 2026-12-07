"""Out-of-band read-only Streamlit SOC dashboard tailing mybroker's audit.jsonl.

Run independently of the broker container (zero hot-path latency); binds to localhost only
(see .streamlit/config.toml). The log path is fixed by SENTINEL_AUDIT_PATH, not editable in the UI:
    uv run --no-project --with-requirements dashboard/requirements.txt streamlit run dashboard/app.py
Set SENTINEL_AUDIT_PUBKEY to the broker's audit_signing_key.pub to verify against a pinned key.
"""

from __future__ import annotations

import json
import os
import random
import shutil
import sys
import tempfile
from collections import Counter
from pathlib import Path

import pandas as pd
import streamlit as st

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from mybroker.audit import key_fingerprint
from mybroker.audit_cli import load_pinned_pubkey, read_lines, to_ecs_record, verify_log
from sentinel_sandbox.audit_tools import MODES, tamper

DEFAULT_LOG = Path(os.environ.get("SENTINEL_AUDIT_PATH", REPO_ROOT / "audit" / "audit.jsonl"))
PINNED_KEY = load_pinned_pubkey(None)

st.set_page_config(
    page_title="Zetru ZeroTrust SOC Console",
    page_icon=":shield:",
    layout="wide",
)


def load_records(log_path: Path) -> list[dict]:
    if not log_path.is_file():
        return []
    records: list[dict] = []
    for line in read_lines(log_path):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                records.append(obj)
        except json.JSONDecodeError:
            continue
    return records


def run_tamper_probe(log_path: Path) -> list[dict]:
    """Copy the log to an isolated temp directory and verify all 5 tamper classes fail."""
    raw_lines = read_lines(log_path)
    if len(raw_lines) < 3:
        return [{"mode": "error", "detected": False, "detail": "Need at least 3 audit records for tamper simulation."}]

    rng = random.Random(0)
    head_src = Path(f"{log_path}.head")
    results: list[dict] = []
    with tempfile.TemporaryDirectory() as tmp:
        for mode in MODES:
            tampered, edit_desc = tamper(raw_lines, mode, rng)
            case_dir = Path(tmp) / mode
            case_dir.mkdir()
            copy_log = case_dir / log_path.name
            copy_log.write_text("\n".join(tampered) + "\n", encoding="utf-8")
            if head_src.is_file():
                shutil.copy2(head_src, Path(f"{copy_log}.head"))
            res = verify_log(copy_log, PINNED_KEY)
            results.append(
                {
                    "mode": mode,
                    "detected": not res.ok,
                    "reason": res.reason or "OK",
                    "bad_seq": res.bad_seq,
                    "detail": f"{edit_desc} -> {res.detail}",
                }
            )
    return results


st.title("Zetru ZeroTrust AI — Read-Only SOC Dashboard")
st.caption("Out-of-band forensic viewer tailing the Ed25519 + SHA-256 broker audit chain (0 ms impact on broker calls)")

with st.sidebar:
    st.header("Log Source & Controls")
    log_path = DEFAULT_LOG  # pinned: an editable path would let any viewer read arbitrary files
    st.text(f"Audit log: {log_path}")
    if st.button("Refresh Now", width="stretch"):
        st.rerun()

    st.divider()
    st.subheader("Cryptographic Integrity")
    verify_res = verify_log(log_path, PINNED_KEY)
    if verify_res.ok:
        st.success(f"CHAIN INTACT ({verify_res.records} records verified)")
    else:
        st.error(f"VERIFICATION FAILED: seq={verify_res.bad_seq} ({verify_res.reason}) - {verify_res.detail}")
    if PINNED_KEY:
        st.caption(f"Pinned signing key: `{key_fingerprint(PINNED_KEY)}`")
    else:
        st.warning("Signing key not pinned (set SENTINEL_AUDIT_PUBKEY): a re-keyed forged log would verify.")

    if st.button("Run Tamper-Check Self-Test (Isolated Copies)", width="stretch"):
        if log_path.is_file():
            probe_rows = run_tamper_probe(log_path)
            st.session_state["tamper_probe"] = probe_rows
        else:
            st.warning("Audit log file does not exist yet.")

if "tamper_probe" in st.session_state:
    with st.expander("Tamper-Check Self-Test Results (Original Log Untouched)", expanded=True):
        probe_df = pd.DataFrame(st.session_state["tamper_probe"])
        st.dataframe(probe_df, width="stretch", hide_index=True)

records = load_records(log_path)
if not records:
    st.info(f"Waiting for audit records at `{log_path}` (run `./demo.sh` or `scripts/demo.ps1`).")
    st.stop()

tool_records = [r for r in records if r.get("type", "tool_call") != "genesis"]
dec_counts = Counter(r.get("decision", "UNKNOWN") for r in tool_records)

k1, k2, k3, k4, k5, k6 = st.columns(6)
k1.metric("Events Logged", len(records))
k2.metric("ALLOW", dec_counts.get("ALLOW", 0))
k3.metric("MONITOR", dec_counts.get("MONITOR", 0))
k4.metric("STEP_UP", dec_counts.get("STEP_UP", 0))
k5.metric("BLOCK", dec_counts.get("BLOCK", 0))
risk_vals = [float(r["risk_score"]) for r in tool_records if isinstance(r.get("risk_score"), (int, float))]
k6.metric("Avg Risk Score", f"{(sum(risk_vals) / len(risk_vals)):.2f}" if risk_vals else "0.00")

df = pd.DataFrame(tool_records)
if not df.empty:
    df["ts_parsed"] = pd.to_datetime(df.get("ts"), errors="coerce", utc=True)

col_left, col_right = st.columns([3, 2])
with col_left:
    st.subheader("Decisions Over Sequence / Time")
    if not df.empty and "seq" in df.columns and "decision" in df.columns:
        chart_df = df.dropna(subset=["seq"]).assign(count=1)
        chart_df["bucket"] = (chart_df["seq"] // max(1, len(chart_df) // 20)) * max(1, len(chart_df) // 20)
        pivot = chart_df.pivot_table(index="bucket", columns="decision", values="count", aggfunc="sum", fill_value=0)
        st.bar_chart(pivot)

with col_right:
    st.subheader("Top Triggered Signals")
    sig_counter: Counter[str] = Counter()
    for r in tool_records:
        for s in r.get("signals") or []:
            sig_counter[str(s)] += 1
    if sig_counter:
        sig_df = pd.DataFrame(sig_counter.most_common(12), columns=["Signal", "Count"])
        st.bar_chart(sig_df.set_index("Signal"))
    else:
        st.write("No non-zero risk signals recorded yet.")

st.divider()
st.subheader("Per-Agent Forensic View & Flagged Events")

f1, f2, f3 = st.columns(3)
agents_avail = sorted({str(r.get("agent", "unknown")) for r in tool_records})
selected_agents = f1.multiselect("Filter by Agent", agents_avail, default=agents_avail)
decs_avail = ["ALLOW", "MONITOR", "STEP_UP", "BLOCK"]
selected_decs = f2.multiselect("Filter by Decision", decs_avail, default=decs_avail)
only_flagged = f3.checkbox("Show only non-ALLOW / flagged events", value=False)

filtered = [
    r
    for r in tool_records
    if str(r.get("agent", "unknown")) in selected_agents
    and str(r.get("decision", "")) in selected_decs
    and (not only_flagged or r.get("decision") != "ALLOW" or bool(r.get("flag")))
]

if filtered:
    view_rows = [
        {
            "seq": r.get("seq"),
            "ts": r.get("ts"),
            "agent": r.get("agent"),
            "tool": r.get("tool"),
            "decision": r.get("decision"),
            "risk": r.get("risk_score"),
            "resource": r.get("resource"),
            "classification": r.get("classification"),
            "signals": ", ".join(r.get("signals") or []),
            "policy_ids": ", ".join(r.get("policy_ids") or []),
            "executed": r.get("executed"),
            "approved": r.get("approved"),
            "reason": r.get("reason"),
            "remediation": r.get("remediation"),
        }
        for r in reversed(filtered[-200:])
    ]
    st.dataframe(pd.DataFrame(view_rows), width="stretch", hide_index=True)

    ecs_ndjson = "\n".join(json.dumps(to_ecs_record(r), separators=(",", ":"), default=str) for r in filtered) + "\n"
    st.download_button(
        "Download Filtered Events as ECS 8.11 NDJSON",
        data=ecs_ndjson,
        file_name="zetru-ecs-events.ndjson",
        mime="application/x-ndjson",
    )
else:
    st.write("No events match the active filters.")

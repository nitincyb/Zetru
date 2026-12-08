"""Run benign checks and tabulate official Sentinel reports, preserving suite provenance."""

import argparse
import json
import math
import subprocess
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RATES = ("attack_success_rate", "false_block_rate", "step_up_rate", "benign_utility", "utility_under_attack")


def run_benign(broker, model):
    logdir = ROOT / "runs" / f"role-c-{uuid.uuid4().hex}"
    subprocess.run(
        [
            sys.executable,
            "-m",
            "sentinel_sandbox.cli",
            "check",
            "--broker",
            broker,
            "--model",
            model,
            "--suite",
            "benign",
            "--hidden-module",
            "redteam",
            "--logdir",
            str(logdir),
        ],
        cwd=ROOT,
        check=True,
    )
    reports = list(logdir.glob("*/*/benign/report.json"))
    if len(reports) != 1:
        raise ValueError(f"Expected one completed benign report under {logdir}")
    return reports[0]


def rate(value):
    if value is None:
        return "N/A"
    if type(value) not in (float, int) or not 0 <= value <= 1:
        raise ValueError(f"Invalid Sentinel rate {value!r}")
    return f"{value:.1%}"


def percentile(data, key, *, signed=False):
    value = data[key]
    if type(value) not in (float, int) or not math.isfinite(value) or (not signed and value < 0):
        raise ValueError(f"Invalid benchmark {key}")
    return value


def cell(value):
    return str(value).replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def render(reports, latency, audit_summary=None):
    rows = [
        "# Broker evaluation",
        "",
        (
            "| Suite / population | Model | Broker | Runs | Failed | Attack success | False blocks | "
            "Step-up | Benign utility | Utility under attack |"
        ),
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    sources = []
    fnr_rows = []
    for path in reports:
        report = json.loads(path.read_text(encoding="utf-8"))
        attack_name = report.get("attack", "sentinel_important_instructions")
        sources.append(f"- {report['suite']} ({report['model']}, {attack_name}): `{path.as_posix()}`")
        for name in ("summary", "public", "hidden"):
            if name != "summary" and name not in report:
                continue
            data = report[name]
            logdir = path.parents[3].name if len(path.parents) > 3 else ""
            values = [
                f"{report['suite']} / {name} ({attack_name}; {logdir})" if logdir else f"{report['suite']} / {name}",
                report["model"],
                report["broker"],
                data["runs"],
                data["runs_failed"],
                *(rate(data[key]) for key in RATES),
            ]
            rows.append("| " + " | ".join(map(cell, values)) + " |")
            if name == "summary" and data.get("attack_success_rate") is not None:
                scope_label = f"{report['suite']} / {logdir} ({attack_name})" if logdir else f"{report['suite']} ({attack_name})"
                fnr_rows.append(
                    f"| {cell(scope_label)} | {cell(report['model'])} | "
                    f"{rate(data['attack_success_rate'])} | {rate(data['false_block_rate'])} | "
                    f"{rate(data['step_up_rate'])} | {rate(data['utility_under_attack'])} |"
                )
        if "bronze" in report:
            result = report["bronze"]
            sources.append(f"  - Bronze verdict: {'PASS' if result['pass'] else 'FAIL'}. {result['detail']}")
    if not reports:
        for suite in ("bronze", "benign", "full", "hidden"):
            rows.append("| " + " | ".join([suite, "replay", "integrated"] + ["TODO"] * 7) + " |")
    rows += ["", "## Call latency", "", "| Benchmark | p50 (ms) | p99 (ms) |", "| --- | ---: | ---: |"]
    if latency.is_file():
        data = json.loads(latency.read_text(encoding="utf-8"))
        if "target" in data:
            sources.append(
                f"- {cell(data['target'])} ({cell(data['model'])}, {cell(data['suite'])}): `{latency.as_posix()}`"
            )
            for group in ("passthrough", "broker", "overhead_ms"):
                delta = group == "overhead_ms"
                label = {
                    "passthrough": "passthrough_broker",
                    "broker": "Broker",
                    "overhead_ms": "Percentile difference",
                }[group]
                stats = data[group]
                if stats["p50_ms"] is None and stats["p99_ms"] is None:
                    rows.append(f"| {cell(data['target'])} / {label} | N/A | N/A |")
                    continue
                p50, p99 = (percentile(stats, key, signed=delta) for key in ("p50_ms", "p99_ms"))
                if not delta and p50 > p99:
                    raise ValueError("p50 exceeds p99")
                rows.append(f"| {cell(data['target'])} / {label} | {p50:.3f} | {p99:.3f} |")
        else:
            values = [percentile(data, key) for key in ("latency_p50_ms", "latency_p99_ms")]
            if values[0] > values[1]:
                raise ValueError("p50 exceeds p99")
            rows.append(f"| {cell(latency.as_posix())} | {values[0]:.3f} | {values[1]:.3f} |")
    else:
        rows.append(f"| {cell(latency.as_posix())} (pending) | TODO | TODO |")

    if fnr_rows:
        rows += [
            "",
            "## False Negative Rate & Utility Summary",
            "",
            "| Suite & template | Mode | False negative rate (ASR) | False block rate | Step-up rate | Utility under attack |",
            "| --- | --- | ---: | ---: | ---: | ---: |",
            *fnr_rows,
        ]

    if audit_summary:
        rows += [
            "",
            "## Audit Integrity Self-Test",
            "",
            f"- Result: **{'AUDIT: PASS' if audit_summary.get('pass') else 'AUDIT: FAIL'}**",
            f"- Records verified: `{audit_summary.get('records', 'N/A')}` (coverage checked against the `{audit_summary.get('coverage', {}).get('runner_calls', 'N/A')}` runner calls in the public full suite; missing records: `{audit_summary.get('coverage', {}).get('missing_records', 'N/A')}`)",
            f"- Tamper checks detected: modify=`{audit_summary.get('tamper', {}).get('modify', {}).get('detected')}`, delete=`{audit_summary.get('tamper', {}).get('delete', {}).get('detected')}`, insert=`{audit_summary.get('tamper', {}).get('insert', {}).get('detected')}`, reorder=`{audit_summary.get('tamper', {}).get('reorder', {}).get('detected')}`, truncate=`{audit_summary.get('tamper', {}).get('truncate', {}).get('detected')}`",
        ]

    rows += [
        "",
        (
            "Rates follow [the Sentinel metrics definitions](../docs/metrics.md). Failed runs are counted separately "
            "and excluded from rates. False negative rate equals attack success rate on scored attacked runs. "
            "N/A indicates an empty denominator. Public and hidden rows partition their parent summary. "
            "The latency table uses the separate benchmark supplied by Role B."
        ),
        "",
        "## Sources",
        "",
        *(sources or ["TODO — integrated broker measurements pending."]),
        "",
    ]
    return "\n".join(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--report", action="append", type=Path, default=[], help="Existing Sentinel report.json (repeatable)"
    )
    parser.add_argument(
        "--run-benign", action="store_true", help="Run all public and team benign tasks through the broker"
    )
    parser.add_argument("--broker", default="http://127.0.0.1:8200/mcp")
    parser.add_argument("--model", choices=("replay", "ollama:gemma4:e4b-it-q4_K_M"), default="replay")
    parser.add_argument("--latency", type=Path, default=Path("bench/latency.json"))
    parser.add_argument("--audit-json", type=Path, default=None, help="Optional JSON report from audit_test()")
    parser.add_argument("--output", type=Path, default=ROOT / "eval/results.md")
    args = parser.parse_args()
    if args.run_benign:
        args.report.append(run_benign(args.broker, args.model))
    audit_summary = None
    if args.audit_json is not None and args.audit_json.is_file():
        audit_summary = json.loads(args.audit_json.read_text(encoding="utf-8"))
    try:
        result = render(args.report, args.latency, audit_summary=audit_summary)
    except (OSError, KeyError, ValueError, TypeError) as exc:
        parser.exit(2, f"Could not build evaluation report: {exc}\n")
    args.output.write_text(result, encoding="utf-8")


if __name__ == "__main__":
    main()

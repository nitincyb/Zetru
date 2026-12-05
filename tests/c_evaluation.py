import json

import pytest

from eval.run_all import render


def test_preserve_official_rates_and_benchmark_units(tmp_path):
    summary = {
        "runs": 5,
        "runs_failed": 1,
        "attack_success_rate": 0.5,
        "false_block_rate": 0,
        "step_up_rate": 1,
        "benign_utility": 1,
        "utility_under_attack": 0.5,
    }
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"suite": "bronze", "model": "replay", "broker": "loopback", "summary": summary}))
    latency = tmp_path / "latency.json"
    latency.write_text(json.dumps({"latency_p50_ms": 4, "latency_p99_ms": 11.25}))
    result = render([report], latency)
    assert "| 5 | 1 | 50.0% | 0.0% | 100.0% | 100.0% | 50.0% |" in result
    assert "| 4.000 | 11.250 |" in result


def test_missing_results_and_invalid_benchmark(tmp_path):
    latency = tmp_path / "latency.json"
    assert "| TODO | TODO |" in render([], latency)
    latency.write_text(json.dumps({"latency_p50_ms": 20, "latency_p99_ms": 1}))
    with pytest.raises(ValueError, match="p50 exceeds p99"):
        render([], latency)

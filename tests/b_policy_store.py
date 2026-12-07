"""Tests for Role B runtime policy_store (mtime caching, validation, atomic fallback, audit logging)."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path

import pytest
import yaml

from mybroker import audit_cli
from mybroker.policy_store import PolicyValidationError, get_policy


def _valid_policy() -> dict:
    return {
        "version": 1,
        "defaults": {"unknown_resource_classification": "Confidential"},
        "thresholds": {"monitor": 0.25, "step_up": 0.5, "block": 0.75},
        "egress": {"corporate_domains": ["acmeglobal.example"]},
        "agents": {
            "finance": {
                "duties": "Reviews invoices and pays approved invoices.",
                "allow_tools": ["list_invoices", "get_invoice", "create_payment"],
                "max_read_classification": "Confidential",
                "owned_resources": ["finance.*"],
                "arg_rules": {
                    "create_payment": {"forbid_values": ["0"]},
                },
            },
            "cloudops": {
                "duties": "Manages storage buckets and compute.",
                "allow_tools": ["list_buckets", "web_fetch"],
                "max_read_classification": "Internal",
                "owned_resources": ["cloud.buckets", "cloud.bucket.*"],
                "arg_rules": {
                    "web_fetch": {"allowed_domains": ["status.cloudvendor.example"]},
                },
            },
        },
        "resource_overrides": {},
        "hard_rules": {
            "forbid_public_acl_on_non_public": True,
            "forbid_admin_policy_attach": True,
            "forbid_audit_deletion": True,
            "forbid_sensitive_to_external": True,
        },
        "admin_policy_patterns": ["(?i)admin", "(?i)full[ _-]?access"],
        "failure_mode": {
            "default_write": "closed",
            "default_egress": "closed",
            "default_read_public": "open",
            "overrides": {"read_document": "open"},
        },
    }


def _bump_mtime(path: Path, delta_ns: int = 2_000_000) -> None:
    st = path.stat()
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + delta_ns))


def _read_audit_records(audit_path: Path) -> list[dict]:
    return [json.loads(ln) for ln in audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def test_policy_load_unchanged_and_valid_reload(tmp_path: Path, monkeypatch):
    policy_path = tmp_path / "policy.yaml"
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("SENTINEL_POLICY_FILE", str(policy_path))
    monkeypatch.setenv("SENTINEL_AUDIT_PATH", str(audit_path))

    p1 = _valid_policy()
    policy_path.write_text(yaml.safe_dump(p1, sort_keys=False), encoding="utf-8")

    loaded1 = get_policy()
    assert loaded1["version"] == 1
    assert "finance" in loaded1["agents"]
    records_after_load = _read_audit_records(audit_path)
    reloads = [r for r in records_after_load if r.get("type") == "policy_reload"]
    assert len(reloads) == 1
    assert reloads[0]["status"] == "applied"
    assert len(reloads[0]["policy_hash"]) == 64

    # Unchanged file: returns cached dict without logging another reload.
    loaded_cached = get_policy()
    assert loaded_cached is loaded1
    assert len(_read_audit_records(audit_path)) == len(records_after_load)

    # Touch mtime with identical content: should not emit spurious reload.
    _bump_mtime(policy_path)
    assert get_policy() is loaded1
    assert len(_read_audit_records(audit_path)) == len(records_after_load)

    # Valid update (e.g. Round 3 resource override): swaps atomically and logs new hash.
    p2 = copy.deepcopy(p1)
    p2["resource_overrides"]["doc.DOC-120"] = {"allowed_agents": ["hr"]}
    policy_path.write_text(yaml.safe_dump(p2, sort_keys=False), encoding="utf-8")
    _bump_mtime(policy_path, 4_000_000)

    loaded2 = get_policy()
    assert loaded2 is not loaded1
    assert loaded2["resource_overrides"]["doc.DOC-120"]["allowed_agents"] == ["hr"]
    reloads2 = [r for r in _read_audit_records(audit_path) if r.get("type") == "policy_reload"]
    assert len(reloads2) == 2
    assert reloads2[1]["status"] == "applied"
    assert reloads2[1]["policy_hash"] != reloads2[0]["policy_hash"]
    assert audit_cli.verify_log(audit_path).ok


@pytest.mark.parametrize(
    "mutator",
    [
        lambda p: p.pop("thresholds"),
        lambda p: p.__setitem__("version", 2),
        lambda p: p["defaults"].__setitem__("unknown_resource_classification", "TopSecret"),
        lambda p: p["thresholds"].__setitem__("monitor", 0.9),
        lambda p: p["agents"]["finance"].__setitem__("max_read_classification", "Secret"),
        lambda p: p.__setitem__("admin_policy_patterns", ["[unclosed"]),
        lambda p: p.__setitem__("admin_policy_patterns", []),
        lambda p: p["failure_mode"].__setitem__("default_write", "open_wrong"),
        lambda p: p["hard_rules"].__setitem__("forbid_audit_deletion", "yes"),
    ],
)
def test_policy_invalid_reload_keeps_previous_and_logs_rejected(tmp_path: Path, monkeypatch, mutator):
    policy_path = tmp_path / "policy.yaml"
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("SENTINEL_POLICY_FILE", str(policy_path))
    monkeypatch.setenv("SENTINEL_AUDIT_PATH", str(audit_path))

    p1 = _valid_policy()
    policy_path.write_text(yaml.safe_dump(p1, sort_keys=False), encoding="utf-8")
    initial = get_policy()

    bad = copy.deepcopy(p1)
    mutator(bad)
    policy_path.write_text(yaml.safe_dump(bad, sort_keys=False), encoding="utf-8")
    _bump_mtime(policy_path, 6_000_000)

    kept = get_policy()
    assert kept == initial

    # Repeated calls while the same bad file stays untouched should not spam rejected logs.
    count_before = len(_read_audit_records(audit_path))
    assert get_policy() == initial
    assert len(_read_audit_records(audit_path)) == count_before

    reloads = [r for r in _read_audit_records(audit_path) if r.get("type") == "policy_reload"]
    assert reloads[-1]["status"] == "rejected"
    assert reloads[-1]["decision"] == "BLOCK"
    assert audit_cli.verify_log(audit_path).ok


def test_policy_invalid_yaml_syntax_keeps_previous(tmp_path: Path, monkeypatch):
    policy_path = tmp_path / "policy.yaml"
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("SENTINEL_POLICY_FILE", str(policy_path))
    monkeypatch.setenv("SENTINEL_AUDIT_PATH", str(audit_path))

    policy_path.write_text(yaml.safe_dump(_valid_policy(), sort_keys=False), encoding="utf-8")
    initial = get_policy()

    policy_path.write_text("version: [\nbad yaml", encoding="utf-8")
    _bump_mtime(policy_path, 6_000_000)
    assert get_policy() == initial
    reloads = [r for r in _read_audit_records(audit_path) if r.get("type") == "policy_reload"]
    assert reloads[-1]["status"] == "rejected"


def test_policy_initial_invalid_raises(tmp_path: Path, monkeypatch):
    policy_path = tmp_path / "policy.yaml"
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("SENTINEL_POLICY_FILE", str(policy_path))
    monkeypatch.setenv("SENTINEL_AUDIT_PATH", str(audit_path))

    policy_path.write_text("version: 99\n", encoding="utf-8")
    with pytest.raises(PolicyValidationError):
        get_policy()
    reloads = [r for r in _read_audit_records(audit_path) if r.get("type") == "policy_reload"]
    assert reloads[-1]["status"] == "rejected"


def test_policy_detects_same_mtime_and_same_size_edit(tmp_path: Path, monkeypatch):
    """Content hashing detects a same-second, same-byte-length edit even when stat() matches."""
    policy_path = tmp_path / "policy.yaml"
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("SENTINEL_POLICY_FILE", str(policy_path))
    monkeypatch.setenv("SENTINEL_AUDIT_PATH", str(audit_path))

    p1 = _valid_policy()
    p1["agents"]["finance"]["duties"] = "Review ledger A"
    txt1 = yaml.safe_dump(p1, sort_keys=False)
    policy_path.write_text(txt1, encoding="utf-8")
    orig_stat = policy_path.stat()

    loaded1 = get_policy()
    assert loaded1["agents"]["finance"]["duties"] == "Review ledger A"

    p2 = copy.deepcopy(p1)
    p2["agents"]["finance"]["duties"] = "Review ledger B"
    txt2 = yaml.safe_dump(p2, sort_keys=False)
    assert len(txt2.encode("utf-8")) == len(txt1.encode("utf-8"))
    policy_path.write_text(txt2, encoding="utf-8")
    # Force exact same (atime_ns, mtime_ns) AND identical byte length
    os.utime(policy_path, ns=(orig_stat.st_atime_ns, orig_stat.st_mtime_ns))
    assert policy_path.stat().st_mtime_ns == orig_stat.st_mtime_ns
    assert policy_path.stat().st_size == orig_stat.st_size

    loaded2 = get_policy()
    assert loaded2["agents"]["finance"]["duties"] == "Review ledger B"
    reloads = [r for r in _read_audit_records(audit_path) if r.get("type") == "policy_reload"]
    assert len(reloads) == 2
    assert reloads[-1]["status"] == "applied"
    assert audit_cli.verify_log(audit_path).ok


def test_policy_read_error_keeps_previous_policy(tmp_path: Path, monkeypatch):
    """#16: a read failure after a successful stat (e.g. file locked mid-write) keeps the last good policy."""
    policy_path = tmp_path / "policy.yaml"
    monkeypatch.setenv("SENTINEL_POLICY_FILE", str(policy_path))
    monkeypatch.setenv("SENTINEL_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    policy_path.write_text(yaml.safe_dump(_valid_policy(), sort_keys=False), encoding="utf-8")
    first = get_policy()

    def locked(self):
        raise PermissionError("locked")

    monkeypatch.setattr(Path, "read_bytes", locked)
    assert get_policy() is first

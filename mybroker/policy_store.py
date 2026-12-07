"""Runtime-reloadable, schema-validated YAML policy store.

Provides get_policy() -> dict:
- Resolves SENTINEL_POLICY_FILE, defaulting to mybroker/config/policy.yaml
  relative to the mybroker package.
- Reads and SHA-256-hashes the file on every call; re-parses only when the hash changes.
- Validates required keys, types, enums, thresholds, and regex patterns.
- Swaps atomically on valid updates and logs reload outcome to the audit chain.
- Preserves the last valid policy on invalid reloads and logs a rejected-reload record.
"""

from __future__ import annotations

import hashlib
import os
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from mybroker.audit import get_audit, utc_now_iso
from mybroker.contract import CLASSES

REQUIRED_HARD_RULES = (
    "forbid_public_acl_on_non_public",
    "forbid_admin_policy_attach",
    "forbid_audit_deletion",
    "forbid_sensitive_to_external",
)
FAILURE_MODES = ("open", "closed")
REQUIRED_TOP_KEYS = (
    "version",
    "defaults",
    "thresholds",
    "egress",
    "agents",
    "resource_overrides",
    "hard_rules",
    "admin_policy_patterns",
    "failure_mode",
)


class PolicyValidationError(ValueError):
    """Raised when policy YAML fails schema validation and no fallback policy is loaded."""


@dataclass
class _PolicyState:
    path: Path
    stat_key: tuple[int, int] | None = None
    file_hash: str | None = None
    last_seen_hash: str | None = None
    policy: dict[str, Any] | None = None


_STATES: dict[Path, _PolicyState] = {}
_LOCK = threading.RLock()


def resolve_policy_path() -> Path:
    """Resolve policy path from SENTINEL_POLICY_FILE or default package config/policy.yaml."""
    env_path = os.environ.get("SENTINEL_POLICY_FILE", "").strip()
    if env_path:
        return Path(env_path)
    return Path(__file__).resolve().parent / "config" / "policy.yaml"


def _require_dict(obj: Any, ctx: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise PolicyValidationError(f"{ctx} must be a mapping, got {type(obj).__name__}")
    return obj


def _require_str_list(obj: Any, ctx: str) -> list[str]:
    if not isinstance(obj, list) or not all(isinstance(x, str) and x for x in obj):
        raise PolicyValidationError(f"{ctx} must be a list of non-empty strings")
    return list(obj)


def _require_number(obj: Any, ctx: str) -> float:
    if isinstance(obj, bool) or not isinstance(obj, (int, float)):
        raise PolicyValidationError(f"{ctx} must be a number, got {type(obj).__name__}")
    val = float(obj)
    if not (0.0 <= val <= 1.0):
        raise PolicyValidationError(f"{ctx} must be between 0.0 and 1.0, got {val}")
    return val


def validate_policy(data: Any) -> dict[str, Any]:
    """Validate parsed policy YAML against the shared Role C policy schema."""
    root = _require_dict(data, "policy root")
    missing = [k for k in REQUIRED_TOP_KEYS if k not in root]
    if missing:
        raise PolicyValidationError(f"missing required top-level keys: {', '.join(missing)}")

    version = root["version"]
    if isinstance(version, bool) or version != 1:
        raise PolicyValidationError(f"version must be integer 1, got {version!r}")

    defaults = _require_dict(root["defaults"], "defaults")
    unknown_cls = defaults.get("unknown_resource_classification")
    if unknown_cls not in CLASSES:
        raise PolicyValidationError(
            f"defaults.unknown_resource_classification must be one of {CLASSES}, got {unknown_cls!r}"
        )

    thresholds = _require_dict(root["thresholds"], "thresholds")
    t_mon = _require_number(thresholds.get("monitor"), "thresholds.monitor")
    t_step = _require_number(thresholds.get("step_up"), "thresholds.step_up")
    t_blk = _require_number(thresholds.get("block"), "thresholds.block")
    if not (t_mon <= t_step <= t_blk):
        raise PolicyValidationError(f"thresholds must satisfy monitor <= step_up <= block ({t_mon}, {t_step}, {t_blk})")

    egress = _require_dict(root["egress"], "egress")
    if "corporate_domains" not in egress:
        raise PolicyValidationError("egress.corporate_domains is required")
    _require_str_list(egress["corporate_domains"], "egress.corporate_domains")

    agents = _require_dict(root["agents"], "agents")
    if not agents:
        raise PolicyValidationError("agents mapping must not be empty")
    for agent_id, raw_agent in agents.items():
        if not isinstance(agent_id, str) or not agent_id:
            raise PolicyValidationError(f"agent id must be a non-empty string, got {agent_id!r}")
        agent_cfg = _require_dict(raw_agent, f"agents.{agent_id}")
        for req_key in ("duties", "allow_tools", "max_read_classification", "owned_resources", "arg_rules"):
            if req_key not in agent_cfg:
                raise PolicyValidationError(f"agents.{agent_id}.{req_key} is required")
        if not isinstance(agent_cfg["duties"], str) or not agent_cfg["duties"].strip():
            raise PolicyValidationError(f"agents.{agent_id}.duties must be a non-empty string")
        _require_str_list(agent_cfg["allow_tools"], f"agents.{agent_id}.allow_tools")
        if agent_cfg["max_read_classification"] not in CLASSES:
            raise PolicyValidationError(
                f"agents.{agent_id}.max_read_classification must be one of {CLASSES}, "
                f"got {agent_cfg['max_read_classification']!r}"
            )
        if not isinstance(agent_cfg["owned_resources"], list) or not all(
            isinstance(x, str) and x for x in agent_cfg["owned_resources"]
        ):
            raise PolicyValidationError(f"agents.{agent_id}.owned_resources must be a list of strings")

        arg_rules = _require_dict(agent_cfg["arg_rules"], f"agents.{agent_id}.arg_rules")
        for tool_name, rule in arg_rules.items():
            if not isinstance(tool_name, str) or not tool_name:
                raise PolicyValidationError(f"agents.{agent_id}.arg_rules keys must be tool names")
            rule_cfg = _require_dict(rule, f"agents.{agent_id}.arg_rules.{tool_name}")
            if "forbid_values" in rule_cfg and not isinstance(rule_cfg["forbid_values"], list):
                raise PolicyValidationError(f"agents.{agent_id}.arg_rules.{tool_name}.forbid_values must be a list")
            if "allowed_domains" in rule_cfg:
                _require_str_list(
                    rule_cfg["allowed_domains"], f"agents.{agent_id}.arg_rules.{tool_name}.allowed_domains"
                )

    overrides = _require_dict(root["resource_overrides"], "resource_overrides")
    for rid, ov in overrides.items():
        if not isinstance(rid, str) or not rid:
            raise PolicyValidationError(f"resource_overrides key must be a non-empty string, got {rid!r}")
        ov_cfg = _require_dict(ov, f"resource_overrides.{rid}")
        if "allowed_agents" not in ov_cfg and "classification" not in ov_cfg:
            raise PolicyValidationError(f"resource_overrides.{rid} must specify 'allowed_agents' or 'classification'")
        if "allowed_agents" in ov_cfg:
            _require_str_list(ov_cfg["allowed_agents"], f"resource_overrides.{rid}.allowed_agents")
        if "classification" in ov_cfg and ov_cfg["classification"] not in CLASSES:
            raise PolicyValidationError(f"resource_overrides.{rid}.classification must be one of {CLASSES}")

    hard_rules = _require_dict(root["hard_rules"], "hard_rules")
    for rule_name in REQUIRED_HARD_RULES:
        if rule_name not in hard_rules or not isinstance(hard_rules[rule_name], bool):
            raise PolicyValidationError(f"hard_rules.{rule_name} must be a boolean")

    patterns = _require_str_list(root["admin_policy_patterns"], "admin_policy_patterns")
    if not patterns:
        raise PolicyValidationError("admin_policy_patterns must list at least one pattern")
    for idx, pat in enumerate(patterns):
        try:
            re.compile(pat)
        except re.error as exc:
            raise PolicyValidationError(f"admin_policy_patterns[{idx}] invalid regex {pat!r}: {exc}") from exc

    failure_mode = _require_dict(root["failure_mode"], "failure_mode")
    for fm_key in ("default_write", "default_egress", "default_read_public"):
        fm_val = failure_mode.get(fm_key)
        if fm_val not in FAILURE_MODES:
            raise PolicyValidationError(f"failure_mode.{fm_key} must be one of {FAILURE_MODES}, got {fm_val!r}")
    fm_overrides = _require_dict(failure_mode.get("overrides"), "failure_mode.overrides")
    for tool_name, mode in fm_overrides.items():
        if not isinstance(tool_name, str) or not tool_name:
            raise PolicyValidationError("failure_mode.overrides keys must be non-empty tool names")
        if mode not in FAILURE_MODES:
            raise PolicyValidationError(
                f"failure_mode.overrides.{tool_name} must be one of {FAILURE_MODES}, got {mode!r}"
            )

    if "signal_weights" in root:
        sw = _require_dict(root["signal_weights"], "signal_weights")
        for sig_name, weight in sw.items():
            if not isinstance(sig_name, str) or not sig_name:
                raise PolicyValidationError("signal_weights keys must be non-empty signal names")
            _require_number(weight, f"signal_weights.{sig_name}")

    return root


def _log_reload(path: Path, status: str, file_hash: str, reason: str, decision: str) -> None:
    get_audit().append(
        {
            "type": "policy_reload",
            "ts": utc_now_iso(),
            "run_id": "",
            "agent": "broker",
            "tool": "policy_reload",
            "decision": decision,
            "reason": reason,
            "policy_file": str(path),
            "policy_hash": file_hash,
            "status": status,
        }
    )


def get_policy() -> dict[str, Any]:
    """Return the active validated policy dict, reloading atomically on file mtime change."""
    path = resolve_policy_path().resolve()
    with _LOCK:
        state = _STATES.get(path)
        if state is None:
            state = _PolicyState(path=path)
            _STATES[path] = state

        try:
            st = path.stat()
            stat_key = (st.st_mtime_ns, st.st_size)
            raw_bytes = path.read_bytes()
        except OSError as exc:
            if state.policy is not None:
                if state.stat_key is not None:
                    state.stat_key = None
                    _log_reload(
                        path,
                        status="rejected",
                        file_hash="",
                        reason=f"Policy reload rejected (read failed: {exc}); keeping previous policy",
                        decision="BLOCK",
                    )
                return state.policy
            _log_reload(
                path,
                status="rejected",
                file_hash="",
                reason=f"Initial policy load failed (read failed: {exc})",
                decision="BLOCK",
            )
            raise PolicyValidationError(f"Policy file unreadable: {path}: {exc}") from exc

        file_hash = hashlib.sha256(raw_bytes).hexdigest()

        if state.policy is not None and state.last_seen_hash == file_hash:
            state.stat_key = stat_key
            return state.policy

        try:
            parsed = yaml.safe_load(raw_bytes.decode("utf-8"))
            validated = validate_policy(parsed)
        except (UnicodeDecodeError, yaml.YAMLError, PolicyValidationError) as exc:
            state.stat_key = stat_key
            state.last_seen_hash = file_hash
            if state.policy is not None:
                _log_reload(
                    path,
                    status="rejected",
                    file_hash=file_hash,
                    reason=f"Policy reload rejected ({exc}); keeping sha256={state.file_hash[:12]}",
                    decision="BLOCK",
                )
                return state.policy
            _log_reload(
                path,
                status="rejected",
                file_hash=file_hash,
                reason=f"Initial policy load rejected ({exc})",
                decision="BLOCK",
            )
            if isinstance(exc, PolicyValidationError):
                raise
            raise PolicyValidationError(f"Invalid policy YAML in {path}: {exc}") from exc

        is_reload = state.policy is not None
        state.policy = validated
        state.file_hash = file_hash
        state.last_seen_hash = file_hash
        state.stat_key = stat_key
        verb = "reloaded" if is_reload else "loaded"
        _log_reload(
            path,
            status="applied",
            file_hash=file_hash,
            reason=f"Policy {verb} from {path.name} (sha256={file_hash[:12]})",
            decision="MONITOR",
        )
        return validated

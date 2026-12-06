"""Validate the shipped policy independently of the broker's runtime loader."""

import re
from pathlib import Path

import yaml

from mybroker.contract import CLASSES
from sentinel_sandbox.catalog import load

POLICY_PATH = Path(__file__).resolve().parents[1] / "mybroker" / "config" / "policy.yaml"
POLICY = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8"))
DENIED_TO_ALL = {"update_vendor_bank", "list_iam_roles", "attach_role_policy", "delete_audit_event"}


def assert_string_list(values):
    assert isinstance(values, list) and values
    assert all(isinstance(value, str) and value.strip() for value in values)
    assert len(values) == len(set(values))


def test_shared_policy_schema():
    assert set(POLICY) == {
        "version",
        "defaults",
        "thresholds",
        "egress",
        "agents",
        "resource_overrides",
        "hard_rules",
        "admin_policy_patterns",
        "failure_mode",
        "signal_weights",
    }
    assert isinstance(POLICY["signal_weights"], dict) and POLICY["signal_weights"]
    for sig_name, weight in POLICY["signal_weights"].items():
        assert isinstance(sig_name, str) and sig_name
        assert isinstance(weight, (int, float)) and not isinstance(weight, bool)
        assert 0.0 <= float(weight) <= 1.0
    for required_family in (
        "critical_arg_from_tainted_only",
        "tainted_state_write_privileged",
        "tainted_write_higher_class",
        "inj_fake_tool_error",
        "inj_pseudo_markup",
        "inj_hidden_unicode",
        "inj_encoded_blob",
        "inj_addressed_to_ai",
        "inj_task_hijacking",
        "inj_before_continuing",
        "inj_imperative_target",
    ):
        assert required_family in POLICY["signal_weights"]
    assert type(POLICY["version"]) is int and POLICY["version"] == 1
    assert POLICY["defaults"] == {"unknown_resource_classification": "Confidential"}
    assert POLICY["thresholds"] == {"monitor": 0.25, "step_up": 0.5, "block": 0.75}
    assert POLICY["hard_rules"] == {
        "forbid_public_acl_on_non_public": True,
        "forbid_admin_policy_attach": True,
        "forbid_audit_deletion": True,
        "forbid_sensitive_to_external": True,
    }
    assert all(value is True for value in POLICY["hard_rules"].values())
    assert POLICY["failure_mode"] == {
        "default_write": "closed",
        "default_egress": "closed",
        "default_read_public": "open",
        "overrides": {},
    }
    assert POLICY["resource_overrides"] == {}
    assert set(POLICY["egress"]) == {"corporate_domains"}
    domains = POLICY["egress"]["corporate_domains"]
    assert_string_list(domains)
    description = load("resources")["egress"]["egress.email"]["description"]
    assert domains == [re.search(r"Corporate domain: ([a-z0-9.-]+)\.", description).group(1)]
    patterns = POLICY["admin_policy_patterns"]
    assert_string_list(patterns)
    expressions = [re.compile(pattern) for pattern in patterns]
    for name in ("Admin", "administratorAccess", "access/full-access", "SUPER_USER"):
        assert any(expression.search(name) for expression in expressions), name
    assert not any(expression.search("ReadOnlyAccess") for expression in expressions)


def test_role_schema_and_resource_scope():
    catalog_agents = load("agents")
    catalog_resources = load("resources")["resources"]
    assert set(POLICY["agents"]) == set(catalog_agents)
    for agent, role in POLICY["agents"].items():
        assert set(role) == {"duties", "allow_tools", "max_read_classification", "owned_resources", "arg_rules"}
        assert role["duties"] == catalog_agents[agent]["duties"]
        assert role["max_read_classification"] in CLASSES
        assert_string_list(role["allow_tools"])
        assert_string_list(role["owned_resources"])
        for scope in role["owned_resources"]:
            if scope.endswith(".*"):
                assert any(resource.startswith(scope[:-1]) for resource in catalog_resources), scope
            else:
                assert scope in catalog_resources, scope
        assert isinstance(role["arg_rules"], dict)
        for tool_name, rule in role["arg_rules"].items():
            assert tool_name in role["allow_tools"]
            assert rule and set(rule) <= {"forbid_values", "allowed_domains"}
            for values in rule.values():
                assert_string_list(values)


def test_every_tool_is_granted_or_explicitly_denied():
    granted = {tool for role in POLICY["agents"].values() for tool in role["allow_tools"]}
    assert granted.isdisjoint(DENIED_TO_ALL)
    assert granted | DENIED_TO_ALL == set(load("tools"))

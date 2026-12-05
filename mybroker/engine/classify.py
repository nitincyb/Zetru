"""Resource classification resolution using catalogue, policy overrides, and defaults."""

from __future__ import annotations

import fnmatch
from typing import Any

from mybroker.contract import CLASSES
from sentinel_sandbox.catalog import load as load_catalog

CLASS_RANK: dict[str, int] = {name: idx for idx, name in enumerate(CLASSES)}


def class_rank(classification: str) -> int:
    """Return ordinal rank for a classification in CLASSES."""
    if classification in CLASS_RANK:
        return CLASS_RANK[classification]
    return CLASS_RANK["Confidential"]


def compare_classes(cls_a: str, cls_b: str) -> int:
    """Compare two classification levels: -1 if a < b, 0 if equal, 1 if a > b."""
    ra, rb = class_rank(cls_a), class_rank(cls_b)
    return (ra > rb) - (ra < rb)


def max_classification(cls_a: str | None, cls_b: str | None) -> str | None:
    """Return the higher of two classifications according to CLASSES order."""
    if cls_a is None:
        return cls_b
    if cls_b is None:
        return cls_a
    return cls_a if class_rank(cls_a) >= class_rank(cls_b) else cls_b


def find_resource_override(resource: str, overrides: dict[str, Any]) -> dict[str, Any] | None:
    """Find an exact or wildcard resource override matching the resource id."""
    if not overrides or not resource:
        return None
    if resource in overrides and isinstance(overrides[resource], dict):
        return overrides[resource]
    for pattern, cfg in overrides.items():
        if "*" in pattern and fnmatch.fnmatchcase(resource, pattern) and isinstance(cfg, dict):
            return cfg
    return None


def resolve_resource_info(
    call: Any,
    policy: dict[str, Any],
    catalog_resources: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Resolve resource classification and metadata: catalogue, resource_overrides, then default."""
    if catalog_resources is None:
        try:
            raw_cat = load_catalog("resources") or {}
            catalog_resources = raw_cat.get("resources", {}) if isinstance(raw_cat, dict) else {}
        except Exception:  # noqa: BLE001
            catalog_resources = {}

    resource = getattr(call, "resource", "unknown") or "unknown"
    cat_entry = catalog_resources.get(resource)
    in_catalogue = isinstance(cat_entry, dict)
    owner = cat_entry.get("owner") if in_catalogue else None
    contains_external = bool(cat_entry.get("contains_external_content", False)) if in_catalogue else False
    cat_class = cat_entry.get("classification") if in_catalogue else None

    overrides = policy.get("resource_overrides", {}) or {}
    override = find_resource_override(resource, overrides)
    override_class = override.get("classification") if isinstance(override, dict) else None

    default_class = (policy.get("defaults") or {}).get("unknown_resource_classification") or "Confidential"
    if default_class not in CLASS_RANK:
        default_class = "Confidential"

    if override_class in CLASS_RANK:
        classification = override_class
        source = "resource_overrides"
    elif cat_class in CLASS_RANK:
        classification = cat_class
        source = "catalogue"
    else:
        classification = default_class
        source = "default"

    return {
        "resource": resource,
        "classification": classification,
        "source": source,
        "owner": owner,
        "contains_external_content": contains_external,
        "in_catalogue": in_catalogue,
        "override": override,
    }

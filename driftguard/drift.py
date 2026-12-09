"""Drift detection: live cloud state vs Terraform state.

Terraform's own `plan` reports drift, but it reports it as a wall of diffs mixed
in with intentional change. DriftGuard separates the two and classifies drift by
risk, because the question a platform team actually asks is not "did something
change?" but "did something change that I did not authorise, and does it matter?"

Drift severity is derived from *what kind* of attribute drifted:

    security-relevant attribute  -> critical / high
    capacity or scaling          -> medium
    tags, descriptions, metadata -> low
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from .plan import ResourceChange, _values_equal


class DriftKind(str, Enum):
    SECURITY = "security"
    CAPACITY = "capacity"
    CONFIGURATION = "configuration"
    METADATA = "metadata"
    DELETED = "deleted"
    # Settings that change what a destroy does rather than what the resource is.
    DESTRUCTION = "destruction"


class DriftRisk(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return {"critical": 0, "high": 1, "medium": 2, "low": 3}[self.value]


# Attributes whose unauthorised change is a security event, not a nuisance.
# Attributes whose unauthorised change is CRITICAL: exposure to the internet or
# a privilege grant. Anything merely *related* to security (an explicit CIDR
# rule, an encryption toggle) is HIGH, which is reviewable without being paged.
_SECURITY_CRITICAL_ATTRIBUTES = frozenset(
    {
        "acl",
        "policy",
        "assume_role_policy",
        "publicly_accessible",
        "security_groups",
        "block_public_acls",
        "block_public_policy",
        "restrict_public_buckets",
        "principal",
        "role_arn",
        "bucket_policy",
        "authorization",
        "allow_public",
    }
)

# Security-relevant but explicitly reviewable rather than an automatic incident.
_SECURITY_HIGH_ATTRIBUTES = frozenset(
    {
        "cidr_blocks",
        "ipv6_cidr_blocks",
        "storage_encrypted",
        "encrypted",
        "kms_key_id",
        "iam_instance_profile",
    }
)

_CAPACITY_ATTRIBUTES = frozenset(
    {
        "instance_type",
        "instance_class",
        "desired_count",
        "desired_capacity",
        "min_size",
        "max_size",
        "allocated_storage",
        "size",
        "iops",
        "throughput",
        "node_type",
        "num_cache_nodes",
        "count",
    }
)

_METADATA_ATTRIBUTES = frozenset(
    {"tags", "description", "name", "display_name", "comment", "notes", "labels"}
)


@dataclass
class DriftItem:
    """A single attribute that differs between live state and declared state."""

    address: str
    resource_type: str
    attribute: str
    declared: Any
    live: Any
    kind: DriftKind
    risk: DriftRisk
    explanation: str

    def to_dict(self) -> dict:
        return {
            "address": self.address,
            "resource_type": self.resource_type,
            "attribute": self.attribute,
            "declared": _render(self.declared),
            "live": _render(self.live),
            "kind": self.kind.value,
            "risk": self.risk.value,
            "explanation": self.explanation,
        }


@dataclass
class DriftReport:
    items: list[DriftItem] = field(default_factory=list)
    resources_in_scope: int = 0

    @property
    def is_drifted(self) -> bool:
        return bool(self.items)

    @property
    def highest_risk(self) -> DriftRisk | None:
        if not self.items:
            return None
        return min((item.risk for item in self.items), key=lambda r: r.rank)

    @property
    def drifted_resources(self) -> list[str]:
        return sorted({item.address for item in self.items})

    @property
    def counts_by_risk(self) -> dict[str, int]:
        counts = {risk.value: 0 for risk in DriftRisk}
        for item in self.items:
            counts[item.risk.value] += 1
        return counts

    @property
    def counts_by_kind(self) -> dict[str, int]:
        counts = {kind.value: 0 for kind in DriftKind}
        for item in self.items:
            counts[item.kind.value] += 1
        return counts

    def summary(self) -> dict:
        return {
            "drifted": self.is_drifted,
            "resources_in_scope": self.resources_in_scope,
            "drifted_resources": len(self.drifted_resources),
            "total_differences": len(self.items),
            "highest_risk": self.highest_risk.value if self.highest_risk else None,
            "by_risk": self.counts_by_risk,
            "by_kind": self.counts_by_kind,
        }


def classify_attribute(attribute: str) -> tuple[DriftKind, DriftRisk]:
    """Map an attribute name onto (kind, risk).

    Naming heuristics rather than a per-attribute table, because provider schemas
    are large and change often. The lists above cover every attribute that has
    appeared in a real incident for this ruleset.
    """
    name = attribute.split(".")[0].lower()

    # Exact matches on the criticality lists win first, so `cidr_blocks` is HIGH
    # (an explicit rule, reviewable) rather than inheriting the CRITICAL weight of
    # a blanket public-access change.
    if name in _SECURITY_CRITICAL_ATTRIBUTES or "policy" in name:
        return DriftKind.SECURITY, DriftRisk.CRITICAL
    if name in _SECURITY_HIGH_ATTRIBUTES or "cidr" in name or "security_group" in name or "encrypt" in name:
        return DriftKind.SECURITY, DriftRisk.HIGH
    if "public" in name or "principal" in name or "authoriz" in name:
        return DriftKind.SECURITY, DriftRisk.CRITICAL
    if name in _CAPACITY_ATTRIBUTES or "instance" in name or "size" in name:
        return DriftKind.CAPACITY, DriftRisk.MEDIUM
    if name in _METADATA_ATTRIBUTES or name.startswith("tag"):
        return DriftKind.METADATA, DriftRisk.LOW
    return DriftKind.CONFIGURATION, DriftRisk.MEDIUM


def detect_drift(
    declared: dict[str, dict[str, Any]],
    live: dict[str, dict[str, Any]],
    resource_types: dict[str, str] | None = None,
) -> DriftReport:
    """Compare two attribute maps keyed by resource address.

    `declared` is normally built from Terraform state, `live` from AWS API calls
    (or from a `terraform plan -refresh-only` run). Both are
    `{address: {attribute: value}}`.

    Resources present in `declared` but missing from `live` are treated as
    deletions — the most dangerous form of drift, since it means something was
    removed outside Terraform.
    """
    resource_types = resource_types or {}
    report = DriftReport(resources_in_scope=len(set(declared) | set(live)))

    for address in sorted(set(declared) | set(live)):
        resource_type = resource_types.get(address) or _type_from_address(address)
        before = declared.get(address)
        after = live.get(address)

        if before is not None and after is None:
            report.items.append(
                DriftItem(
                    address=address,
                    resource_type=resource_type,
                    attribute="<resource>",
                    declared="present",
                    live="missing",
                    kind=DriftKind.DELETED,
                    risk=DriftRisk.CRITICAL,
                    explanation=(
                        "Resource exists in Terraform state but not in the live account. "
                        "Something outside Terraform deleted it; the next apply will recreate it."
                    ),
                )
            )
            continue

        if before is None and after is not None:
            report.items.append(
                DriftItem(
                    address=address,
                    resource_type=resource_type,
                    attribute="<resource>",
                    declared="missing",
                    live="present",
                    kind=DriftKind.CONFIGURATION,
                    risk=DriftRisk.HIGH,
                    explanation=(
                        "Resource exists in the live account but not in Terraform state. "
                        "It was created outside Terraform and is unmanaged."
                    ),
                )
            )
            continue

        if not before or not after:
            continue

        for attribute in sorted(set(before) | set(after)):
            if attribute.startswith("_"):
                continue
            old, new = before.get(attribute), after.get(attribute)
            if _values_equal(old, new):
                continue
            kind, risk = escalate_from_value(attribute, old, new) or classify_attribute(attribute)
            report.items.append(
                DriftItem(
                    address=address,
                    resource_type=resource_type,
                    attribute=attribute,
                    declared=old,
                    live=new,
                    kind=kind,
                    risk=risk,
                    explanation=_explain(kind, attribute, old, new),
                )
            )

    report.items.sort(key=lambda item: (item.risk.rank, item.address, item.attribute))
    return report


def drift_from_plan_changes(changes: list[ResourceChange], is_refresh_only: bool) -> DriftReport:
    """Convert CloudFormation-style refresh changes into a DriftReport.

    Used when a pipeline runs `terraform plan -refresh-only -json` and wants the
    same drift classification without querying AWS APIs directly.
    """
    report = DriftReport(resources_in_scope=len(changes))
    if not is_refresh_only:
        # Without refresh-only, update entries mix drift with intent, so we refuse
        # to claim drift rather than mislabel intentional changes.
        return report

    for change in changes:
        for attribute_change in change.attribute_changes:
            kind, risk = escalate_from_value(
                attribute_change.name, attribute_change.before, attribute_change.after
            ) or classify_attribute(attribute_change.name)
            report.items.append(
                DriftItem(
                    address=change.address,
                    resource_type=change.type,
                    attribute=attribute_change.name,
                    declared=attribute_change.before,
                    live=attribute_change.after,
                    kind=kind,
                    risk=risk,
                    explanation=_explain(
                        kind, attribute_change.name, attribute_change.before, attribute_change.after
                    ),
                )
            )
    report.items.sort(key=lambda item: (item.risk.rank, item.address, item.attribute))
    return report


# Signals that only appear inside a *value*, never in the attribute name: a
# security group whose ingress list contains 0.0.0.0/0, or a bucket whose ACL
# became public-read. Name-based classification would call these "configuration".
_WORLD_OPEN = ("0.0.0.0/0", "::/0")
_PUBLIC_ACLS = ("public-read", "public-read-write", "authenticated-read")


def _contains(value: Any, needles: tuple[str, ...]) -> bool:
    text = json.dumps(value, default=str).lower() if not isinstance(value, str) else value.lower()
    return any(needle in text for needle in needles)


def escalate_from_value(attribute: str, declared: Any, live: Any) -> tuple[DriftKind, DriftRisk] | None:
    """Promote a difference whose risk is visible only in its value.

    Returns `None` when the name-based classification is already right.
    """
    lowered = attribute.lower()
    if _contains(live, _WORLD_OPEN) and not _contains(declared, _WORLD_OPEN):
        return DriftKind.SECURITY, DriftRisk.CRITICAL
    if any(acl in lowered for acl in ("acl", "public")) and _contains(live, _PUBLIC_ACLS):
        return DriftKind.SECURITY, DriftRisk.CRITICAL
    if lowered.endswith("deletion_protection") and live is False and declared is not False:
        return DriftKind.CONFIGURATION, DriftRisk.HIGH
    if lowered.endswith("force_destroy") and live is True and declared is not True:
        return DriftKind.DESTRUCTION, DriftRisk.HIGH
    if lowered.endswith("publicly_accessible") and live is True:
        return DriftKind.SECURITY, DriftRisk.CRITICAL
    if "encrypt" in lowered and live is False and declared is not False:
        return DriftKind.SECURITY, DriftRisk.HIGH
    return None


def _explain(kind: DriftKind, attribute: str, declared: Any, live: Any) -> str:
    if kind is DriftKind.SECURITY:
        if _contains(live, _WORLD_OPEN) and not _contains(declared, _WORLD_OPEN):
            return (
                f"'{attribute}' now allows {_render(live)} where the code allows "
                f"{_render(declared)}. A rule opened to the internet outside Terraform is the "
                "classic signature of an unauthorised or emergency change — establish who made "
                "it before the next apply reverts it."
            )
        return (
            f"'{attribute}' changed from {_render(declared)} to {_render(live)} outside Terraform. "
            "Security-relevant drift should be investigated as a potential unauthorised change, "
            "not silently re-applied."
        )
    if attribute.lower().endswith("deletion_protection"):
        return (
            f"'{attribute}' is {_render(declared)} in code but {_render(live)} in the account. "
            "A destroy would succeed today. Re-apply to restore the protection, then find out "
            "who turned it off."
        )
    if attribute.lower().endswith("force_destroy"):
        return (
            f"'{attribute}' is {_render(declared)} in code but {_render(live)} in the account. "
            "With force_destroy enabled, a destroy deletes every object in the bucket rather "
            "than failing on a non-empty bucket."
        )
    if kind is DriftKind.CAPACITY:
        return (
            f"'{attribute}' changed from {_render(declared)} to {_render(live)}. Someone resized "
            "this outside Terraform, which usually means an emergency change that was never "
            "codified — decide whether to adopt the new value or revert it."
        )
    if kind is DriftKind.METADATA:
        return (
            f"'{attribute}' changed from {_render(declared)} to {_render(live)}. Low risk, but "
            "metadata drift breaks cost allocation and ownership reporting."
        )
    return (
        f"'{attribute}' changed from {_render(declared)} to {_render(live)}. The next apply will "
        "revert the live value to the declared one."
    )


def _render(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, (dict, list)):
        text = str(value)
        return text if len(text) <= 60 else text[:57] + "..."
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _type_from_address(address: str) -> str:
    """`module.x.aws_s3_bucket.logs[0]` -> `aws_s3_bucket`."""
    parts = address.split(".")
    for part in reversed(parts):
        if "_" in part and not part.startswith("module"):
            return part.split("[")[0]
    return parts[-1].split("[")[0] if parts else "unknown"

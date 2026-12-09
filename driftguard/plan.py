"""Terraform plan model.

A Terraform plan JSON is ~10,000 lines of nested, version-dependent structure.
This module reduces it to exactly what a reviewer needs: a flat, ordered list of
resource changes with their attribute-level diffs, so both the policy engine and
the human-facing summary work from one stable shape.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Terraform's action vocabulary, normalised. `no-op` entries are dropped entirely.
_ACTION_MAP = {
    "create": "create",
    "read": "read",
    "update": "update",
    "delete": "delete",
    "replace": "replace",
    "no-op": "noop",
}

# Attribute names that hold secrets. Values are never carried forward.
SENSITIVE_KEY_HINTS = (
    "password",
    "secret",
    "token",
    "private_key",
    "access_key",
    "api_key",
    "connection_string",
)

# Argument names that are pure plumbing and would flood a diff view.
NOISY_ATTRIBUTES = frozenset(
    {
        "id",
        "arn",
        "tags_all",
        "etag",
        "version_id",
        "last_modified",
        "owner_id",
        "unique_id",
    }
)


class PlanFormatError(ValueError):
    """Raised when input is not a recognisable Terraform plan JSON."""


@dataclass(frozen=True)
class AttributeChange:
    """One changed attribute inside a resource."""

    name: str
    before: Any
    after: Any
    sensitive: bool = False

    @property
    def is_secret(self) -> bool:
        if self.sensitive:
            return True
        lowered = self.name.lower()
        return any(hint in lowered for hint in SENSITIVE_KEY_HINTS)

    @property
    def renders_before(self) -> Any:
        return "<sensitive>" if self.is_secret else self.before

    @property
    def renders_after(self) -> Any:
        return "<sensitive>" if self.is_secret else self.after


@dataclass
class ResourceChange:
    """A single resource entry from the plan."""

    address: str
    type: str
    name: str
    provider: str
    action: str
    module: str | None = None
    attribute_changes: list[AttributeChange] = field(default_factory=list)
    before: dict[str, Any] = field(default_factory=dict)
    after: dict[str, Any] = field(default_factory=dict)
    # Set by the cost estimator after analysis.
    monthly_delta: float = 0.0

    @property
    def is_destructive(self) -> bool:
        return self.action in {"delete", "replace"}

    @property
    def is_creation(self) -> bool:
        return self.action in {"create", "replace"}

    @property
    def changes_by_name(self) -> dict[str, AttributeChange]:
        return {change.name: change for change in self.attribute_changes}

    def get_after(self, key: str, default: Any = None) -> Any:
        return self.after.get(key, default)

    def get_before(self, key: str, default: Any = None) -> Any:
        return self.before.get(key, default)

    def changed(self, key: str) -> bool:
        return key in self.changes_by_name

    def summary(self) -> str:
        if self.action == "replace":
            return f"replace {self.type}.{self.name}"
        return f"{self.action} {self.type}.{self.name}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "type": self.type,
            "name": self.name,
            "provider": self.provider,
            "action": self.action,
            "module": self.module,
            "monthly_delta": round(self.monthly_delta, 2),
            "attributes": [
                {
                    "name": c.name,
                    "before": c.renders_before,
                    "after": c.renders_after,
                    "sensitive": c.is_secret,
                }
                for c in self.attribute_changes
            ],
        }


@dataclass
class PlanSummary:
    """A parsed plan plus its headline counts."""

    changes: list[ResourceChange]
    terraform_version: str = ""
    format_version: str = ""

    def by_action(self, action: str) -> list[ResourceChange]:
        return [c for c in self.changes if c.action == action]

    @property
    def counts(self) -> dict[str, int]:
        counts = {"create": 0, "update": 0, "delete": 0, "replace": 0}
        for change in self.changes:
            counts[change.action] = counts.get(change.action, 0) + 1
        return counts

    @property
    def destructive(self) -> list[ResourceChange]:
        return [c for c in self.changes if c.is_destructive]

    def of_type(self, *types: str) -> list[ResourceChange]:
        wanted = set(types)
        return [c for c in self.changes if c.type in wanted]

    def __len__(self) -> int:
        return len(self.changes)

    def __iter__(self) -> Iterator[ResourceChange]:
        return iter(self.changes)

    def __getitem__(self, index):
        """Index or slice into the change list: ``plan[0]``, ``plan[:5]``."""
        return self.changes[index]


def load_plan(path: str | Path) -> PlanSummary:
    """Read and parse a plan file from disk."""
    return parse_plan(json.loads(Path(path).read_text()))


def parse_plan(document: Any) -> PlanSummary:
    """Parse the dict produced by `terraform show -json plan.bin`.

    Tolerant of both the modern `resource_changes` shape and the older
    `planned_values`/`prior_state` pairing, because CI pipelines in the wild
    produce both.
    """
    if not isinstance(document, dict):
        raise PlanFormatError("Plan document must be a JSON object.")

    changes_raw = document.get("resource_changes")
    if changes_raw is None:
        changes_raw = _synthesise_from_values(document)
    if changes_raw is None:
        raise PlanFormatError(
            "No 'resource_changes' found. Run `terraform show -json <planfile>` and pass the output."
        )
    if not isinstance(changes_raw, list):
        raise PlanFormatError("'resource_changes' must be a list.")

    changes: list[ResourceChange] = []
    for entry in changes_raw:
        parsed = _parse_resource_change(entry)
        if parsed is not None:
            changes.append(parsed)

    return PlanSummary(
        changes=changes,
        terraform_version=str(document.get("terraform_version", "")),
        format_version=str(document.get("format_version", "")),
    )


def _synthesise_from_values(document: dict) -> list | None:
    """Support plans that only carry planned_values + prior_state."""
    planned = document.get("planned_values", {}).get("root_module", {}).get("resources")
    if planned is None:
        return None
    prior: dict[str, dict] = {}
    for resource in (
        document.get("prior_state", {}).get("values", {}).get("root_module", {}).get("resources", [])
    ):
        prior[resource.get("address", "")] = resource.get("values", {})

    synthesised = []
    for resource in planned:
        address = resource.get("address", "")
        before = prior.get(address, {})
        after = resource.get("values", {})
        action = "create" if not before else ("update" if before != after else "no-op")
        synthesised.append(
            {
                "address": address,
                "mode": resource.get("mode", "managed"),
                "type": resource.get("type", ""),
                "name": resource.get("name", ""),
                "provider_name": resource.get("provider_name", ""),
                "change": {
                    "actions": [action],
                    "before": before,
                    "after": after,
                },
            }
        )
    return synthesised


def _parse_resource_change(entry: dict) -> ResourceChange | None:
    change = entry.get("change") or {}
    actions = change.get("actions") or []
    action = _ACTION_MAP.get(_normalise_action(actions))
    if action is None or action == "noop":
        return None

    before = change.get("before") or {}
    after = change.get("after") or {}
    if not isinstance(before, dict):
        before = {}
    if not isinstance(after, dict):
        after = {}
    after_unknown = change.get("after_unknown") or {}
    sensitive = set(change.get("after_sensitive") or {})

    address = str(entry.get("address", ""))
    module = entry.get("module_address")
    provider = str(entry.get("provider_name", "")).split("/")[-1] or _provider_from_type(
        str(entry.get("type", ""))
    )

    return ResourceChange(
        address=address,
        type=str(entry.get("type", "")),
        name=str(entry.get("name", "")),
        provider=provider,
        action=action,
        module=module,
        attribute_changes=_diff_attributes(before, after, after_unknown, sensitive),
        before=before,
        after=after,
    )


def _normalise_action(actions: list) -> str:
    """Terraform encodes replace as ["delete", "create"] in either order."""
    joined = [str(a) for a in actions]
    if set(joined) == {"delete", "create"}:
        return "replace"
    if not joined:
        return "no-op"
    return joined[0]


def _provider_from_type(resource_type: str) -> str:
    """`aws_s3_bucket` -> `aws`."""
    return resource_type.split("_", 1)[0] if "_" in resource_type else "unknown"


def _diff_attributes(
    before: dict[str, Any],
    after: dict[str, Any],
    after_unknown: dict[str, Any],
    sensitive: set[str],
) -> list[AttributeChange]:
    """Attribute-level diff, filtered for signal.

    Unknown-but-computed attributes (Terraform's `after_unknown`) are reported as
    `<computed>` rather than as a change from a value to nothing, which would
    otherwise make every create look like it is nulling everything out.
    """
    names = set(before) | set(after) | set(after_unknown)
    changes: list[AttributeChange] = []

    for name in sorted(names):
        if name in NOISY_ATTRIBUTES:
            continue
        is_unknown = isinstance(after_unknown, dict) and bool(after_unknown.get(name))
        old = before.get(name)
        new = after.get(name)

        if is_unknown:
            changes.append(AttributeChange(name, old, "<computed>", name in sensitive))
            continue
        if name in before or name in after:
            if _values_equal(old, new):
                continue
            changes.append(AttributeChange(name, old, new, name in sensitive))

    return changes


def _values_equal(left: Any, right: Any) -> bool:
    """Structural equality that tolerates dict/list nesting and numeric drift."""
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return float(left) == float(right)
    if isinstance(left, dict) and isinstance(right, dict):
        if set(left) != set(right):
            return False
        return all(_values_equal(left[k], right[k]) for k in left)
    if isinstance(left, list) and isinstance(right, list):
        if len(left) != len(right):
            return False
        return all(_values_equal(a, b) for a, b in zip(left, right, strict=False))
    return left == right

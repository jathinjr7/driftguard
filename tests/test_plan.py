"""Tests for plan parsing and normalisation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from driftguard.plan import (
    PlanFormatError,
    PlanSummary,
    _values_equal,
    load_plan,
    parse_plan,
)

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


def _entry(
    address="aws_s3_bucket.x",
    rtype="aws_s3_bucket",
    name="x",
    actions=("create",),
    before=None,
    after=None,
    after_unknown=None,
    sensitive=None,
):
    change = {"actions": list(actions), "before": before or {}, "after": after or {}}
    if after_unknown:
        change["after_unknown"] = after_unknown
    if sensitive:
        change["after_sensitive"] = sensitive
    return {
        "address": address,
        "type": rtype,
        "name": name,
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "change": change,
    }


class TestParsing:
    def test_parses_a_real_fixture(self):
        plan = load_plan(FIXTURES / "plan-risky.json")
        assert isinstance(plan, PlanSummary)
        assert len(plan) == 12
        assert plan.terraform_version == "1.9.8"

    def test_counts_match_actions(self):
        plan = load_plan(FIXTURES / "plan-risky.json")
        counts = plan.counts
        assert counts["create"] + counts["update"] + counts["delete"] + counts["replace"] == len(plan)

    def test_noop_entries_are_dropped(self):
        plan = parse_plan({"resource_changes": [_entry(actions=("no-op",))]})
        assert len(plan) == 0

    def test_delete_then_create_is_treated_as_replace(self):
        plan = parse_plan({"resource_changes": [_entry(actions=("delete", "create"))]})
        assert plan[0].action == "replace"
        assert plan[0].is_destructive is True

    def test_create_then_delete_is_also_replace(self):
        plan = parse_plan({"resource_changes": [_entry(actions=("create", "delete"))]})
        assert plan[0].action == "replace"

    def test_provider_is_derived_when_absent(self):
        entry = _entry(rtype="aws_db_instance", name="db")
        del entry["provider_name"]
        plan = parse_plan({"resource_changes": [entry]})
        assert plan[0].provider == "aws"

    def test_module_address_is_preserved(self):
        entry = _entry(address="module.vpc.aws_nat_gateway.a")
        entry["module_address"] = "module.vpc"
        plan = parse_plan({"resource_changes": [entry]})
        assert plan[0].module == "module.vpc"

    def test_planned_values_fallback(self):
        document = {
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_s3_bucket.a",
                            "type": "aws_s3_bucket",
                            "name": "a",
                            "values": {"bucket": "a"},
                        },
                    ]
                }
            }
        }
        plan = parse_plan(document)
        assert len(plan) == 1
        assert plan[0].action == "create"


class TestValidation:
    def test_non_dict_is_rejected(self):
        with pytest.raises(PlanFormatError):
            parse_plan([1, 2, 3])

    def test_missing_resource_changes_is_rejected(self):
        with pytest.raises(PlanFormatError, match="resource_changes"):
            parse_plan({"something": "else"})

    def test_non_list_resource_changes_is_rejected(self):
        with pytest.raises(PlanFormatError):
            parse_plan({"resource_changes": {"not": "a list"}})

    def test_empty_plan_is_valid(self):
        plan = parse_plan({"resource_changes": []})
        assert len(plan) == 0
        assert plan.counts == {"create": 0, "update": 0, "delete": 0, "replace": 0}


class TestAttributeDiff:
    def test_only_changed_attributes_are_reported(self):
        plan = parse_plan(
            {
                "resource_changes": [
                    _entry(
                        actions=("update",),
                        before={"bucket": "a", "acl": "private"},
                        after={"bucket": "a", "acl": "public-read"},
                    )
                ]
            }
        )
        names = [c.name for c in plan[0].attribute_changes]
        assert names == ["acl"]

    def test_noisy_attributes_are_filtered(self):
        plan = parse_plan(
            {
                "resource_changes": [
                    _entry(
                        actions=("update",),
                        before={"bucket": "a", "arn": "old", "id": "x", "tags_all": {"a": "1"}},
                        after={"bucket": "a", "arn": "new", "id": "y", "tags_all": {"a": "2"}},
                    )
                ]
            }
        )
        assert plan[0].attribute_changes == []

    def test_unknown_values_render_as_computed(self):
        # `id` and `arn` are filtered as plumbing; a meaningful computed
        # attribute must still surface with a clear marker.
        plan = parse_plan(
            {"resource_changes": [_entry(after={"bucket": "a"}, after_unknown={"bucket_domain_name": True})]}
        )
        by_name = {c.name: c for c in plan[0].attribute_changes}
        assert by_name["bucket_domain_name"].after == "<computed>"

    def test_plumbing_attributes_are_never_reported(self):
        plan = parse_plan(
            {"resource_changes": [_entry(after={"bucket": "a"}, after_unknown={"id": True, "arn": True})]}
        )
        names = [c.name for c in plan[0].attribute_changes]
        assert "id" not in names and "arn" not in names

    def test_sensitive_values_are_masked(self):
        plan = parse_plan(
            {
                "resource_changes": [
                    _entry(actions=("create",), after={"password": "hunter2"}, sensitive={"password": True})
                ]
            }
        )
        change = plan[0].changes_by_name["password"]
        assert change.renders_after == "<sensitive>"
        assert change.is_secret is True

    def test_secret_like_names_are_masked_even_without_the_flag(self):
        plan = parse_plan(
            {
                "resource_changes": [
                    _entry(actions=("update",), before={"api_token": "abc"}, after={"api_token": "xyz"})
                ]
            }
        )
        change = plan[0].changes_by_name["api_token"]
        assert change.renders_before == "<sensitive>"
        assert change.renders_after == "<sensitive>"

    def test_nested_dicts_are_diffed(self):
        plan = parse_plan(
            {
                "resource_changes": [
                    _entry(
                        actions=("update",),
                        before={"tags": {"a": "1", "b": "2"}},
                        after={"tags": {"a": "1", "b": "3"}},
                    )
                ]
            }
        )
        assert [c.name for c in plan[0].attribute_changes] == ["tags"]


class TestValueEquality:
    @pytest.mark.parametrize(
        "left,right,equal",
        [
            (1, 1.0, True),
            ({"a": [1, 2]}, {"a": [1, 2]}, True),
            ({"a": 1}, {"a": 1, "b": 2}, False),
            ([1, 2], [1, 3], False),
            ([1, 2], [1, 2, 3], False),
            ("x", "x", True),
            (None, None, True),
            (None, 0, False),
        ],
    )
    def test_equality(self, left, right, equal):
        assert _values_equal(left, right) is equal


class TestAccessors:
    def test_of_type_filters(self):
        plan = load_plan(FIXTURES / "plan-risky.json")
        assert all(c.type == "aws_s3_bucket" for c in plan.of_type("aws_s3_bucket"))
        assert len(plan.of_type("aws_s3_bucket", "aws_db_instance")) > len(plan.of_type("aws_s3_bucket"))

    def test_destructive_list_is_correct(self):
        plan = load_plan(FIXTURES / "plan-risky.json")
        assert len(plan.destructive) == 1
        assert plan.destructive[0].address == "aws_db_instance.orders"

    def test_to_dict_is_json_serialisable(self):
        plan = load_plan(FIXTURES / "plan-risky.json")
        json.dumps([c.to_dict() for c in plan])

    def test_get_after_and_changed(self):
        plan = load_plan(FIXTURES / "plan-risky.json")
        bucket = next(c for c in plan if c.address == "aws_s3_bucket.customer_exports")
        assert bucket.get_after("acl") == "public-read"
        assert bucket.changed("acl") is True
        assert bucket.changed("nonexistent") is False

"""Tests for drift detection and risk classification."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from driftguard.drift import DriftKind, DriftRisk, classify_attribute, detect_drift

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


class TestClassification:
    @pytest.mark.parametrize(
        "attribute,kind,risk",
        [
            ("acl", DriftKind.SECURITY, DriftRisk.CRITICAL),
            ("publicly_accessible", DriftKind.SECURITY, DriftRisk.CRITICAL),
            ("policy", DriftKind.SECURITY, DriftRisk.CRITICAL),
            ("cidr_blocks", DriftKind.SECURITY, DriftRisk.HIGH),
            ("storage_encrypted", DriftKind.SECURITY, DriftRisk.HIGH),
            ("instance_class", DriftKind.CAPACITY, DriftRisk.MEDIUM),
            ("allocated_storage", DriftKind.CAPACITY, DriftRisk.MEDIUM),
            ("tags", DriftKind.METADATA, DriftRisk.LOW),
            ("description", DriftKind.METADATA, DriftRisk.LOW),
            ("something_unusual", DriftKind.CONFIGURATION, DriftRisk.MEDIUM),
        ],
    )
    def test_expected_classification(self, attribute, kind, risk):
        assert classify_attribute(attribute) == (kind, risk)

    def test_attribute_names_containing_public_are_security(self):
        kind, risk = classify_attribute("restrict_public_buckets")
        assert kind is DriftKind.SECURITY


class TestDetection:
    def test_identical_state_has_no_drift(self):
        report = detect_drift({"a": {"x": 1}}, {"a": {"x": 1}})
        assert report.is_drifted is False
        assert report.highest_risk is None

    def test_changed_attribute_is_reported(self):
        report = detect_drift({"a": {"acl": "private"}}, {"a": {"acl": "public-read"}})
        assert len(report.items) == 1
        assert report.items[0].risk is DriftRisk.CRITICAL
        assert report.items[0].declared == "private"
        assert report.items[0].live == "public-read"

    def test_deleted_resource_is_critical(self):
        report = detect_drift({"a": {"x": 1}}, {})
        assert report.items[0].kind is DriftKind.DELETED
        assert report.items[0].risk is DriftRisk.CRITICAL
        assert "deleted it" in report.items[0].explanation

    def test_unmanaged_resource_is_high(self):
        report = detect_drift({}, {"a": {"x": 1}})
        assert report.items[0].risk is DriftRisk.HIGH
        assert "outside Terraform" in report.items[0].explanation

    def test_new_attribute_appearing_is_drift(self):
        report = detect_drift({"a": {"x": 1}}, {"a": {"x": 1, "y": 2}})
        assert len(report.items) == 1
        assert report.items[0].attribute == "y"

    def test_private_keys_are_ignored(self):
        report = detect_drift({"a": {"_internal": 1}}, {"a": {"_internal": 2}})
        assert report.items == []

    def test_highest_risk_is_the_worst_one(self):
        report = detect_drift(
            {"a": {"tags": {"x": "1"}}, "b": {"acl": "private"}},
            {"a": {"tags": {"x": "2"}}, "b": {"acl": "public-read"}},
        )
        assert report.highest_risk is DriftRisk.CRITICAL

    def test_results_are_sorted_by_risk(self):
        report = detect_drift(
            {"a": {"tags": {"x": "1"}, "acl": "private", "instance_class": "small"}, "b": {"size": 1}},
            {"a": {"tags": {"x": "2"}, "acl": "public-read", "instance_class": "large"}, "b": {"size": 2}},
        )
        ranks = [item.risk.rank for item in report.items]
        assert ranks == sorted(ranks)

    def test_resource_type_is_inferred_from_address(self):
        report = detect_drift(
            {"module.net.aws_security_group.bastion": {"acl": "x"}},
            {"module.net.aws_security_group.bastion": {"acl": "y"}},
        )
        assert report.items[0].resource_type == "aws_security_group"

    def test_explicit_resource_types_win(self):
        report = detect_drift(
            {"my.resource": {"acl": "x"}},
            {"my.resource": {"acl": "y"}},
            {"my.resource": "aws_s3_bucket"},
        )
        assert report.items[0].resource_type == "aws_s3_bucket"

    def test_summary_counts_are_consistent(self):
        report = detect_drift(
            {"a": {"acl": "private", "tags": {"x": "1"}}, "b": {"size": 1}},
            {"a": {"acl": "public-read", "tags": {"x": "2"}}},
        )
        summary = report.summary()
        assert summary["total_differences"] == len(report.items)
        assert sum(summary["by_risk"].values()) == len(report.items)
        assert summary["drifted_resources"] == 2

    def test_empty_inputs_are_safe(self):
        report = detect_drift({}, {})
        assert report.items == []
        assert report.summary()["drifted"] is False


class TestFixture:
    def test_sample_fixture_detects_all_planted_drift(self):
        payload = json.loads((FIXTURES / "drift-sample.json").read_text())
        report = detect_drift(payload["declared"], payload["live"], payload["resource_types"])
        drifted = {item.address for item in report.items}
        assert "aws_s3_bucket.customer_exports" in drifted
        assert "aws_db_instance.orders" in drifted
        assert "aws_cloudwatch_log_group.app" in drifted
        assert report.highest_risk is DriftRisk.CRITICAL

    def test_fixture_explains_each_item(self):
        payload = json.loads((FIXTURES / "drift-sample.json").read_text())
        report = detect_drift(payload["declared"], payload["live"], payload["resource_types"])
        for item in report.items:
            assert len(item.explanation) > 40

    def test_capacity_drift_is_explained_as_emergency_change(self):
        payload = json.loads((FIXTURES / "drift-sample.json").read_text())
        report = detect_drift(payload["declared"], payload["live"], payload["resource_types"])
        capacity = [i for i in report.items if i.kind is DriftKind.CAPACITY]
        assert capacity
        assert "codified" in capacity[0].explanation


class TestValueEscalation:
    """Risk that lives in a value, not in the attribute name."""

    def test_world_open_cidr_in_a_nested_block_is_critical(self):
        report = detect_drift(
            {"aws_security_group.b": {"ingress": [{"from_port": 22, "cidr_blocks": ["10.0.0.0/8"]}]}},
            {"aws_security_group.b": {"ingress": [{"from_port": 22, "cidr_blocks": ["0.0.0.0/0"]}]}},
        )
        assert report.items[0].kind is DriftKind.SECURITY
        assert report.items[0].risk is DriftRisk.CRITICAL
        assert "unauthorised" in report.items[0].explanation

    def test_public_acl_string_in_live_state_is_critical(self):
        report = detect_drift(
            {"aws_s3_bucket.b": {"acl": "private"}},
            {"aws_s3_bucket.b": {"acl": "public-read-write"}},
        )
        assert report.items[0].risk is DriftRisk.CRITICAL

    def test_narrowing_a_cidr_is_not_escalated(self):
        report = detect_drift(
            {"aws_security_group.b": {"ingress": [{"cidr_blocks": ["0.0.0.0/0"]}]}},
            {"aws_security_group.b": {"ingress": [{"cidr_blocks": ["10.0.0.0/8"]}]}},
        )
        assert report.items[0].risk is not DriftRisk.CRITICAL

    def test_deletion_protection_turned_off_is_high(self):
        report = detect_drift(
            {"aws_db_instance.o": {"deletion_protection": True}},
            {"aws_db_instance.o": {"deletion_protection": False}},
        )
        assert report.items[0].risk is DriftRisk.HIGH
        assert "destroy would succeed" in report.items[0].explanation

    def test_force_destroy_turned_on_is_high_destruction(self):
        report = detect_drift(
            {"aws_s3_bucket.b": {"force_destroy": False}}, {"aws_s3_bucket.b": {"force_destroy": True}}
        )
        assert report.items[0].kind is DriftKind.DESTRUCTION
        assert report.items[0].risk is DriftRisk.HIGH
        assert "every object" in report.items[0].explanation

    def test_publicly_accessible_database_is_critical(self):
        report = detect_drift(
            {"aws_db_instance.o": {"publicly_accessible": False}},
            {"aws_db_instance.o": {"publicly_accessible": True}},
        )
        assert report.items[0].risk is DriftRisk.CRITICAL

    def test_encryption_removed_is_high(self):
        report = detect_drift(
            {"aws_ebs_volume.v": {"encrypted": True}}, {"aws_ebs_volume.v": {"encrypted": False}}
        )
        assert report.items[0].kind is DriftKind.SECURITY
        assert report.items[0].risk is DriftRisk.HIGH

    def test_ordinary_configuration_drift_stays_medium(self):
        report = detect_drift(
            {"aws_instance.i": {"monitoring": True}}, {"aws_instance.i": {"monitoring": False}}
        )
        assert report.items[0].risk is DriftRisk.MEDIUM

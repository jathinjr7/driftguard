"""Rule-by-rule coverage: every rule must fire on a crafted offender and stay
silent on an equivalent compliant resource.

A ruleset that silently never fires is worse than no ruleset, so each rule is
exercised from both directions here rather than only through the fixtures.
"""

from __future__ import annotations

import re

import pytest

from driftguard.plan import AttributeChange, ResourceChange
from driftguard.policy import RULES, RULES_BY_ID, RuleCategory, Severity
from driftguard.policy.engine import evaluate


def resource(rtype, after=None, before=None, action="create", changes=None, address=None):
    changes = (
        changes
        if changes is not None
        else [AttributeChange(name=k, before=None, after=v) for k, v in (after or {}).items()]
    )
    return ResourceChange(
        address=address or f"{rtype}.sample",
        type=rtype,
        name="sample",
        provider="registry.terraform.io/hashicorp/aws",
        action=action,
        before=before or {},
        after=after or {},
        attribute_changes=changes,
    )


def fired(rule_id, change):
    rule = RULES_BY_ID[rule_id]
    assert rule.applies_to(change), f"{rule_id} does not apply to {change.type}"
    return list(rule.check(change, rule))


def ids(findings):
    return [f.rule_id for f in findings]


# (rule id, offending resource, compliant resource)
CASES = [
    (
        "SEC001",
        resource("aws_s3_bucket", {"acl": "public-read"}),
        resource("aws_s3_bucket", {"acl": "private"}),
    ),
    (
        "SEC002",
        resource("aws_s3_bucket", {"bucket": "a"}),
        resource("aws_s3_bucket", {"server_side_encryption_configuration": [{"sse_algorithm": "aws:kms"}]}),
    ),
    (
        "SEC003",
        resource("aws_s3_bucket_public_access_block", {"block_public_acls": False}),
        resource(
            "aws_s3_bucket_public_access_block",
            {
                "block_public_acls": True,
                "block_public_policy": True,
                "ignore_public_acls": True,
                "restrict_public_buckets": True,
            },
        ),
    ),
    (
        "SEC004",
        resource(
            "aws_security_group",
            {"ingress": [{"from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}]},
        ),
        resource(
            "aws_security_group",
            {"ingress": [{"from_port": 443, "to_port": 443, "cidr_blocks": ["0.0.0.0/0"]}]},
        ),
    ),
    (
        "SEC005",
        resource("aws_db_instance", {"publicly_accessible": True}),
        resource("aws_db_instance", {"publicly_accessible": False}),
    ),
    (
        "SEC006",
        resource("aws_db_instance", {"storage_encrypted": False}),
        resource("aws_db_instance", {"storage_encrypted": True}),
    ),
    (
        "SEC007",
        resource(
            "aws_iam_policy", {"policy": '{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'}
        ),
        resource(
            "aws_iam_policy",
            {"policy": '{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}'},
        ),
    ),
    (
        "SEC008",
        resource("aws_iam_access_key", {"user": "ci-bot"}),
        resource("aws_iam_access_key", {"user": "ci-bot"}, action="delete"),
    ),
    (
        "SEC009",
        resource("aws_cloudtrail", {"enable_logging": False}),
        resource("aws_cloudtrail", {"enable_logging": True}),
    ),
    (
        "SEC010",
        resource("aws_kms_key", {"enable_key_rotation": False}),
        resource("aws_kms_key", {"enable_key_rotation": True}),
    ),
    (
        "SEC011",
        resource("aws_ecr_repository", {"image_scanning_configuration": {"scan_on_push": False}}),
        resource("aws_ecr_repository", {"image_scanning_configuration": {"scan_on_push": True}}),
    ),
    (
        "SEC012",
        resource("aws_ebs_volume", {"encrypted": False}),
        resource("aws_ebs_volume", {"encrypted": True}),
    ),
    (
        "SEC013",
        resource(
            "aws_security_group", {"egress": [{"from_port": 0, "to_port": 0, "cidr_blocks": ["0.0.0.0/0"]}]}
        ),
        resource(
            "aws_security_group",
            {"egress": [{"from_port": 443, "to_port": 443, "cidr_blocks": ["10.0.0.0/8"]}]},
        ),
    ),
    (
        "REL001",
        resource("aws_db_instance", {"deletion_protection": False}),
        resource("aws_db_instance", {"deletion_protection": True}),
    ),
    (
        "REL002",
        resource("aws_db_instance", {"multi_az": False}),
        resource("aws_db_instance", {"multi_az": True}),
    ),
    (
        "REL003",
        resource("aws_db_instance", {"backup_retention_period": 1}),
        resource("aws_db_instance", {"backup_retention_period": 30}),
    ),
    (
        "REL004",
        resource("aws_autoscaling_group", {"vpc_zone_identifier": ["subnet-a"]}),
        resource("aws_autoscaling_group", {"vpc_zone_identifier": ["subnet-a", "subnet-b"]}),
    ),
    (
        "DST001",
        resource("aws_db_instance", {"engine": "postgres"}, action="delete"),
        resource("aws_db_instance", {"engine": "postgres"}, action="update"),
    ),
    (
        "DST002",
        resource("aws_s3_bucket", {"force_destroy": True}),
        resource("aws_s3_bucket", {"force_destroy": False}),
    ),
    (
        "COST001",
        resource("aws_instance", {"instance_type": "m5.8xlarge"}),
        resource("aws_instance", {"instance_type": "m5.large"}),
    ),
    (
        "COST002",
        resource("aws_nat_gateway", {"subnet_id": "subnet-a"}),
        resource("aws_nat_gateway", {"subnet_id": "subnet-a"}, action="delete"),
    ),
    (
        "COST003",
        resource("aws_ebs_volume", {"type": "gp2", "size": 500}),
        resource("aws_ebs_volume", {"type": "gp3", "size": 500}),
    ),
    (
        "COST004",
        resource("aws_cloudwatch_log_group", {"name": "/aws/app"}),
        resource("aws_cloudwatch_log_group", {"name": "/aws/app", "retention_in_days": 30}),
    ),
]


class TestEveryRuleFires:
    """Table-driven: each rule fires on its offender and not on its fix."""

    @pytest.mark.parametrize(("rule_id", "bad", "good"), CASES, ids=[c[0] for c in CASES])
    def test_positive_and_negative(self, rule_id, bad, good):
        assert ids(fired(rule_id, bad)) == [rule_id]
        assert fired(rule_id, good) == []

    def test_hygiene_rule_fires_on_missing_tags(self):
        assert ids(fired("HYG001", resource("aws_instance", {"instance_type": "m5.large"}))) == ["HYG001"]

    def test_hygiene_rule_passes_with_all_tags(self):
        change = resource(
            "aws_instance",
            {
                "instance_type": "m5.large",
                "tags": {"Environment": "prod", "Owner": "platform", "CostCenter": "CC-12"},
            },
        )
        assert fired("HYG001", change) == []

    def test_every_rule_is_covered_by_a_case(self):
        covered = {case[0] for case in CASES} | {"HYG001"}
        assert covered == {rule.id for rule in RULES}


class TestRuleScope:
    def test_rule_ignores_unrelated_resource_types(self):
        rule = RULES_BY_ID["SEC001"]
        assert rule.applies_to(resource("aws_instance", {"acl": "public-read"})) is False

    def test_change_only_rules_skip_unchanged_resources(self):
        rule = RULES_BY_ID["SEC002"]
        assert rule.applies_to(resource("aws_s3_bucket", action="update")) is False

    def test_change_only_false_rules_always_apply(self):
        rule = RULES_BY_ID["SEC004"]
        assert rule.applies_to(resource("aws_security_group")) is True

    def test_findings_carry_framework_and_control(self):
        finding = fired("SEC001", resource("aws_s3_bucket", {"acl": "public-read"}))[0]
        assert finding.framework == "CIS AWS Foundations"
        assert finding.control == "2.1.5"
        assert finding.severity is Severity.CRITICAL
        assert finding.category is RuleCategory.SECURITY

    def test_remediation_is_never_empty(self):
        assert all(rule.remediation for rule in RULES)


class TestRulesetIntegrity:
    def test_ids_are_unique_and_prefixed_by_category(self):
        ids = [rule.id for rule in RULES]
        assert len(ids) == len(set(ids))
        for rule in RULES:
            assert re.fullmatch(r"(SEC|REL|DST|COST|HYG)\d{3}", rule.id), rule.id

    def test_severity_rank_ordering(self):
        assert Severity.CRITICAL.rank < Severity.HIGH.rank < Severity.MEDIUM.rank
        assert Severity.CRITICAL.blocks_merge and Severity.HIGH.blocks_merge
        assert not Severity.MEDIUM.blocks_merge

    def test_blocking_severity_matches_the_engine_threshold(self):
        result = evaluate([resource("aws_s3_bucket", {"acl": "public-read"})], fail_on=Severity.HIGH)
        assert result.blocking
        assert result.verdict == "fail"

    def test_no_rule_raises_on_an_empty_resource(self):
        """An empty resource is degenerate but must not crash a rule."""
        empty = resource("aws_instance")
        for rule in RULES:
            if rule.applies_to(empty):
                assert isinstance(rule.check(empty, rule), list)

    def test_rules_by_category_covers_every_rule(self):
        grouped = {}
        for rule in RULES:
            grouped.setdefault(rule.category, []).append(rule)
        assert sum(len(group) for group in grouped.values()) == len(RULES)
        assert set(grouped) == set(RuleCategory)

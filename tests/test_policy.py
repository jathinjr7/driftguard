"""Tests for the policy ruleset and evaluation engine."""

from __future__ import annotations

import json
from pathlib import Path

from driftguard.plan import parse_plan
from driftguard.policy import RULES, RULES_BY_ID, RuleCategory, Severity, evaluate, summarize

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


def plan_of(*entries):
    return parse_plan({"resource_changes": list(entries)})


def entry(address, rtype, actions=("create",), before=None, after=None, sensitive=None):
    change = {"actions": list(actions), "before": before or {}, "after": after or {}}
    if sensitive:
        change["after_sensitive"] = sensitive
    return {
        "address": address,
        "type": rtype,
        "name": address.split(".")[-1],
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "change": change,
    }


def rule_ids(result):
    return {f.rule_id for f in result.findings}


class TestRulesetIntegrity:
    def test_rule_ids_are_unique(self):
        ids = [rule.id for rule in RULES]
        assert len(ids) == len(set(ids))

    def test_every_rule_is_fully_described(self):
        for rule in RULES:
            assert rule.title and rule.description
            assert rule.remediation, f"{rule.id} has no remediation"
            assert rule.resource_types, f"{rule.id} matches nothing"
            assert callable(rule.check)

    def test_severity_counts_are_sane(self):
        critical = [r for r in RULES if r.severity is Severity.CRITICAL]
        assert len(critical) >= 4

    def test_registry_lookup_matches(self):
        assert RULES_BY_ID["SEC001"].title == "S3 bucket with public ACL"

    def test_every_category_has_rules(self):
        categories = {rule.category for rule in RULES}
        assert categories == set(RuleCategory)

    def test_no_rule_raises_on_an_empty_resource(self):
        """A rule must never explode on a sparse plan entry."""
        plan = plan_of(entry("aws_thing.empty", "aws_nothing_here"))
        result = evaluate(plan)
        assert result.rule_errors == []


class TestS3Rules:
    def test_public_acl_is_critical(self):
        result = evaluate(plan_of(entry("aws_s3_bucket.b", "aws_s3_bucket", after={"acl": "public-read"})))
        assert "SEC001" in rule_ids(result)
        finding = next(f for f in result.findings if f.rule_id == "SEC001")
        assert finding.severity is Severity.CRITICAL

    def test_private_acl_passes(self):
        result = evaluate(
            plan_of(
                entry(
                    "aws_s3_bucket.b",
                    "aws_s3_bucket",
                    after={
                        "acl": "private",
                        "server_side_encryption_configuration": [{"rule": [{}]}],
                        "tags": {"Environment": "p", "Owner": "o", "CostCenter": "c"},
                    },
                )
            )
        )
        assert "SEC001" not in rule_ids(result)

    def test_missing_encryption_is_high(self):
        result = evaluate(plan_of(entry("aws_s3_bucket.b", "aws_s3_bucket", after={"acl": "private"})))
        assert "SEC002" in rule_ids(result)

    def test_disabling_public_access_block_is_critical(self):
        result = evaluate(
            plan_of(
                entry(
                    "aws_s3_bucket_public_access_block.b",
                    "aws_s3_bucket_public_access_block",
                    actions=("update",),
                    before={"block_public_acls": True},
                    after={"block_public_acls": False},
                )
            )
        )
        assert "SEC003" in rule_ids(result)

    def test_force_destroy_is_flagged(self):
        result = evaluate(plan_of(entry("aws_s3_bucket.b", "aws_s3_bucket", after={"force_destroy": True})))
        assert "DST002" in rule_ids(result)


class TestSecurityGroupRules:
    def test_world_open_ssh_is_high(self):
        result = evaluate(
            plan_of(
                entry(
                    "aws_security_group.sg",
                    "aws_security_group",
                    after={
                        "ingress": [
                            {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}
                        ]
                    },
                )
            )
        )
        finding = next(f for f in result.findings if f.rule_id == "SEC004")
        assert finding.severity is Severity.HIGH
        assert finding.details["sensitive_port"] is True

    def test_world_open_ipv6_is_caught(self):
        # HTTPS from the internet is normal for a public listener, so the IPv6
        # path is exercised with an admin port instead.
        result = evaluate(
            plan_of(
                entry(
                    "aws_security_group.sg",
                    "aws_security_group",
                    after={"ingress": [{"from_port": 22, "to_port": 22, "ipv6_cidr_blocks": ["::/0"]}]},
                )
            )
        )
        assert "SEC004" in rule_ids(result)

    def test_public_https_listener_is_not_a_finding(self):
        result = evaluate(
            plan_of(
                entry(
                    "aws_security_group.alb",
                    "aws_security_group",
                    after={"ingress": [{"from_port": 443, "to_port": 443, "cidr_blocks": ["0.0.0.0/0"]}]},
                ),
            )
        )
        assert "SEC004" not in rule_ids(result)

    def test_restricted_ingress_is_clean(self):
        result = evaluate(
            plan_of(
                entry(
                    "aws_security_group.sg",
                    "aws_security_group",
                    after={
                        "ingress": [{"from_port": 443, "to_port": 443, "cidr_blocks": ["10.42.0.0/16"]}],
                        "egress": [{"from_port": 443, "to_port": 443, "cidr_blocks": ["10.42.0.0/16"]}],
                        "tags": {"Environment": "p", "Owner": "o", "CostCenter": "c"},
                    },
                )
            )
        )
        assert "SEC004" not in rule_ids(result)
        assert "SEC013" not in rule_ids(result)

    def test_all_ports_rule_is_treated_as_sensitive(self):
        result = evaluate(
            plan_of(
                entry(
                    "aws_security_group.sg",
                    "aws_security_group",
                    after={"ingress": [{"from_port": -1, "to_port": -1, "cidr_blocks": ["0.0.0.0/0"]}]},
                )
            )
        )
        finding = next(f for f in result.findings if f.rule_id == "SEC004")
        assert finding.details["sensitive_port"] is True


class TestIamRules:
    def test_wildcard_policy_is_critical(self):
        policy = json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
        result = evaluate(plan_of(entry("aws_iam_policy.p", "aws_iam_policy", after={"policy": policy})))
        assert "SEC007" in rule_ids(result)

    def test_scoped_policy_passes(self):
        policy = json.dumps(
            {"Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::b/*"}]}
        )
        result = evaluate(plan_of(entry("aws_iam_policy.p", "aws_iam_policy", after={"policy": policy})))
        assert "SEC007" not in rule_ids(result)

    def test_deny_statement_is_not_flagged(self):
        policy = json.dumps({"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]})
        result = evaluate(plan_of(entry("aws_iam_policy.p", "aws_iam_policy", after={"policy": policy})))
        assert "SEC007" not in rule_ids(result)

    def test_malformed_policy_does_not_crash(self):
        result = evaluate(plan_of(entry("aws_iam_policy.p", "aws_iam_policy", after={"policy": "{not json"})))
        assert result.rule_errors == []

    def test_access_key_is_flagged(self):
        result = evaluate(plan_of(entry("aws_iam_access_key.k", "aws_iam_access_key")))
        assert "SEC008" in rule_ids(result)


class TestDatabaseRules:
    def test_public_rds_is_critical(self):
        result = evaluate(
            plan_of(
                entry(
                    "aws_db_instance.db",
                    "aws_db_instance",
                    actions=("update",),
                    before={"publicly_accessible": False},
                    after={"publicly_accessible": True},
                )
            )
        )
        assert next(f for f in result.findings if f.rule_id == "SEC005").severity is Severity.CRITICAL

    def test_unencrypted_rds_is_high(self):
        result = evaluate(
            plan_of(entry("aws_db_instance.db", "aws_db_instance", after={"storage_encrypted": False}))
        )
        assert "SEC006" in rule_ids(result)

    def test_zero_backup_retention_is_high(self):
        result = evaluate(
            plan_of(entry("aws_db_instance.db", "aws_db_instance", after={"backup_retention_period": 0}))
        )
        assert "REL003" in rule_ids(result)

    def test_short_backup_retention_is_flagged(self):
        result = evaluate(
            plan_of(entry("aws_db_instance.db", "aws_db_instance", after={"backup_retention_period": 3}))
        )
        assert "REL003" in rule_ids(result)

    def test_good_backup_retention_passes(self):
        result = evaluate(
            plan_of(entry("aws_db_instance.db", "aws_db_instance", after={"backup_retention_period": 30}))
        )
        assert "REL003" not in rule_ids(result)

    def test_disabling_deletion_protection_is_high(self):
        result = evaluate(
            plan_of(
                entry(
                    "aws_db_instance.db",
                    "aws_db_instance",
                    actions=("update",),
                    before={"deletion_protection": True},
                    after={"deletion_protection": False},
                )
            )
        )
        assert "REL001" in rule_ids(result)

    def test_replace_is_critical_destruction(self):
        result = evaluate(
            plan_of(
                entry(
                    "aws_db_instance.db",
                    "aws_db_instance",
                    actions=("delete", "create"),
                    before={"instance_class": "db.r5.large"},
                    after={"instance_class": "db.r5.xlarge"},
                )
            )
        )
        finding = next(f for f in result.findings if f.rule_id == "DST001")
        assert finding.severity is Severity.CRITICAL
        assert finding.details["replacement"] is True

    def test_single_az_asg_is_flagged(self):
        result = evaluate(
            plan_of(
                entry(
                    "aws_autoscaling_group.asg",
                    "aws_autoscaling_group",
                    after={"vpc_zone_identifier": ["subnet-a"]},
                )
            )
        )
        assert "REL004" in rule_ids(result)

    def test_multi_az_asg_passes(self):
        result = evaluate(
            plan_of(
                entry(
                    "aws_autoscaling_group.asg",
                    "aws_autoscaling_group",
                    after={"vpc_zone_identifier": ["subnet-a", "subnet-b"]},
                )
            )
        )
        assert "REL004" not in rule_ids(result)


class TestCostRules:
    def test_gp2_is_flagged(self):
        result = evaluate(
            plan_of(entry("aws_ebs_volume.v", "aws_ebs_volume", after={"type": "gp2", "encrypted": True}))
        )
        assert "COST003" in rule_ids(result)

    def test_nat_gateway_is_informational(self):
        result = evaluate(plan_of(entry("aws_nat_gateway.n", "aws_nat_gateway")))
        finding = next(f for f in result.findings if f.rule_id == "COST002")
        assert finding.severity is Severity.INFO

    def test_large_instance_is_flagged(self):
        result = evaluate(
            plan_of(entry("aws_instance.i", "aws_instance", after={"instance_type": "m5.12xlarge"}))
        )
        assert "COST001" in rule_ids(result)

    def test_small_instance_is_not_flagged(self):
        result = evaluate(
            plan_of(entry("aws_instance.i", "aws_instance", after={"instance_type": "t3.micro"}))
        )
        assert "COST001" not in rule_ids(result)

    def test_log_group_without_retention_is_flagged(self):
        result = evaluate(
            plan_of(
                entry(
                    "aws_cloudwatch_log_group.l", "aws_cloudwatch_log_group", after={"retention_in_days": 0}
                )
            )
        )
        assert "COST004" in rule_ids(result)


class TestHygieneRules:
    def test_missing_tags_are_reported(self):
        result = evaluate(plan_of(entry("aws_sqs_queue.q", "aws_sqs_queue", after={"name": "q"})))
        finding = next(f for f in result.findings if f.rule_id == "HYG001")
        assert set(finding.details["missing"]) == {"Environment", "Owner", "CostCenter"}

    def test_complete_tags_pass(self):
        result = evaluate(
            plan_of(
                entry(
                    "aws_sqs_queue.q",
                    "aws_sqs_queue",
                    after={"tags": {"Environment": "p", "Owner": "o", "CostCenter": "c"}},
                )
            )
        )
        assert "HYG001" not in rule_ids(result)

    def test_partial_tags_report_only_the_gap(self):
        result = evaluate(
            plan_of(entry("aws_sqs_queue.q", "aws_sqs_queue", after={"tags": {"Environment": "p"}}))
        )
        finding = next(f for f in result.findings if f.rule_id == "HYG001")
        assert finding.details["missing"] == ["Owner", "CostCenter"]


class TestEngine:
    def test_findings_are_sorted_by_severity(self):
        result = evaluate(
            plan_of(
                entry("aws_sqs_queue.q", "aws_sqs_queue", after={}),
                entry("aws_s3_bucket.b", "aws_s3_bucket", after={"acl": "public-read"}),
            )
        )
        ranks = [f.severity.rank for f in result.findings]
        assert ranks == sorted(ranks)

    def test_suppression_by_rule_id(self):
        plan = plan_of(entry("aws_s3_bucket.b", "aws_s3_bucket", after={"acl": "public-read"}))
        result = evaluate(plan, suppress=["SEC001"])
        assert "SEC001" not in rule_ids(result)
        assert result.suppressed

    def test_suppression_by_scoped_id(self):
        plan = plan_of(entry("aws_s3_bucket.b", "aws_s3_bucket", after={"acl": "public-read"}))
        result = evaluate(plan, suppress=["SEC001:aws_s3_bucket.b"])
        assert "SEC001" not in rule_ids(result)

    def test_scoped_suppression_does_not_affect_other_resources(self):
        plan = plan_of(
            entry("aws_s3_bucket.a", "aws_s3_bucket", after={"acl": "public-read"}),
            entry("aws_s3_bucket.b", "aws_s3_bucket", after={"acl": "public-read"}),
        )
        result = evaluate(plan, suppress=["SEC001:aws_s3_bucket.a"])
        assert [f.resource for f in result.findings if f.rule_id == "SEC001"] == ["aws_s3_bucket.b"]

    def test_verdict_fail_on_critical(self):
        plan = plan_of(entry("aws_s3_bucket.b", "aws_s3_bucket", after={"acl": "public-read"}))
        assert evaluate(plan).verdict == "fail"

    def test_verdict_warn_on_medium_only(self):
        plan = plan_of(entry("aws_kms_key.k", "aws_kms_key", after={"enable_key_rotation": False}))
        assert evaluate(plan).verdict == "warn"

    def test_verdict_pass_when_clean(self):
        plan = plan_of(
            entry(
                "aws_s3_bucket.b",
                "aws_s3_bucket",
                after={
                    "acl": "private",
                    "server_side_encryption_configuration": [{"rule": [{}]}],
                    "tags": {"Environment": "p", "Owner": "o", "CostCenter": "c"},
                },
            )
        )
        assert evaluate(plan).verdict == "pass"

    def test_posture_score_drops_with_findings(self):
        clean = plan_of(
            entry(
                "aws_sqs_queue.q",
                "aws_sqs_queue",
                after={"tags": {"Environment": "p", "Owner": "o", "CostCenter": "c"}},
            )
        )
        dirty = plan_of(entry("aws_s3_bucket.b", "aws_s3_bucket", after={"acl": "public-read"}))
        assert evaluate(clean).posture_score > evaluate(dirty).posture_score

    def test_posture_score_is_bounded(self):
        plan = load_plan_risky()
        result = evaluate(plan)
        assert 0 <= result.posture_score <= 100

    def test_rule_errors_are_surfaced_not_swallowed(self):
        result = evaluate(load_plan_risky())
        assert result.rule_errors == []

    def test_summary_is_json_serialisable(self):
        result = evaluate(load_plan_risky())
        payload = json.dumps(summarize(result))
        assert len(payload) > 100

    def test_counts_add_up(self):
        result = evaluate(load_plan_risky())
        by_severity = result.counts_by_severity
        assert sum(by_severity.values()) == len(result.findings)
        by_category = result.counts_by_category
        assert sum(by_category.values()) == len(result.findings)

    def test_evaluation_is_deterministic(self):
        first = evaluate(load_plan_risky())
        second = evaluate(load_plan_risky())
        assert [f.rule_id for f in first.findings] == [f.rule_id for f in second.findings]


def load_plan_risky():
    from driftguard.plan import load_plan

    return load_plan(FIXTURES / "plan-risky.json")


class TestFixtureOutcomes:
    def test_risky_plan_blocks(self):
        result = evaluate(load_plan_risky())
        assert result.verdict == "fail"
        assert len(result.blocking) >= 6
        assert result.posture_score < 20

    def test_risky_plan_catches_every_planted_issue(self):
        found = rule_ids(evaluate(load_plan_risky()))
        planted = {
            "SEC001",
            "SEC002",
            "SEC004",
            "SEC007",
            "SEC012",
            "DST001",
            "DST002",
            "REL001",
            "COST001",
            "COST003",
            "COST004",
            "HYG001",
            "SEC010",
        }
        assert planted <= found, planted - found

    def test_clean_plan_passes(self):
        from driftguard.plan import load_plan

        result = evaluate(load_plan(FIXTURES / "plan-clean.json"))
        assert result.verdict == "pass"
        assert result.findings == []
        assert result.posture_score == 100

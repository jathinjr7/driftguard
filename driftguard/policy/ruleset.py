"""Policy rule definitions.

Rules are plain Python objects with a stable id, a severity, and a `check`
callable that receives one `ResourceChange` and returns zero or more findings.
Plain Python (rather than Rego/HCL) is a deliberate choice for this project: it
keeps the rules readable to any engineer, unit-testable without a policy engine
binary, and capable of expressing cross-attribute logic that would be clumsy in
a declarative language. See docs/adr for the trade-off discussion.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum

from ..plan import ResourceChange


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}[self.value]

    @property
    def blocks_merge(self) -> bool:
        return self.rank <= 1  # critical or high


class RuleCategory(str, Enum):
    SECURITY = "security"
    COST = "cost"
    RELIABILITY = "reliability"
    COMPLIANCE = "compliance"
    HYGIENE = "hygiene"
    DESTRUCTION = "destruction"


@dataclass
class Finding:
    """One rule violation, tied to a specific resource and attribute."""

    rule_id: str
    title: str
    severity: Severity
    category: RuleCategory
    resource: str
    resource_type: str
    message: str
    remediation: str
    framework: str = ""
    control: str = ""
    attribute: str | None = None
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category.value,
            "resource": self.resource,
            "resource_type": self.resource_type,
            "message": self.message,
            "remediation": self.remediation,
            "framework": self.framework,
            "control": self.control,
            "attribute": self.attribute,
            "details": self.details,
        }


@dataclass(frozen=True)
class Rule:
    """A single policy check."""

    id: str
    title: str
    description: str
    severity: Severity
    category: RuleCategory
    resource_types: tuple[str, ...]
    check: Callable[[ResourceChange, Rule], list[Finding]]
    remediation: str = ""
    framework: str = ""
    control: str = ""
    # Only fire when the attribute is actually being changed in this plan.
    change_only: bool = True

    def applies_to(self, resource: ResourceChange) -> bool:
        """Whether this rule should run against `resource`.

        `resource_types == ("*",)` means every type. Kept on the rule (rather
        than in the engine) so there is exactly one definition of applicability.
        """
        if self.resource_types and self.resource_types != ("*",) and resource.type not in self.resource_types:
            return False
        if not self.change_only:
            return True
        return bool(resource.attribute_changes) or resource.is_creation


# ---------------------------------------------------------------------------
# Helpers shared by rule implementations
# ---------------------------------------------------------------------------


def _finding(rule: Rule, resource: ResourceChange, message: str, **details) -> Finding:
    return Finding(
        rule_id=rule.id,
        title=rule.title,
        severity=rule.severity,
        category=rule.category,
        resource=resource.address,
        resource_type=resource.type,
        message=message,
        remediation=rule.remediation,
        framework=rule.framework,
        control=rule.control,
        attribute=details.pop("attribute", None),
        details=details,
    )


def _bool_after(resource: ResourceChange, key: str) -> bool | None:
    value = resource.get_after(key)
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes"}
    return bool(value)


def _cidr_is_world_open(cidrs) -> bool:
    if cidrs is None:
        return False
    if isinstance(cidrs, str):
        cidrs = [cidrs]
    if not isinstance(cidrs, list):
        return False
    return any(str(c).strip() in {"0.0.0.0/0", "::/0"} for c in cidrs)


# ---------------------------------------------------------------------------
# Security rules - CIS AWS Foundations / AWS Well-Architected aligned
# ---------------------------------------------------------------------------


def _check_s3_public_acl(rule: Rule, resource: ResourceChange) -> list[Finding]:
    acl = resource.get_after("acl")
    if acl is None:
        return []
    if str(acl).lower() in {"public-read", "public-read-write", "website"}:
        return [
            _finding(
                rule,
                resource,
                f"S3 bucket {resource.name} is created with a public ACL '{acl}'. "
                "Anyone on the internet can enumerate or read this bucket.",
                attribute="acl",
                acl=acl,
            )
        ]
    return []


def _check_s3_encryption(rule: Rule, resource: ResourceChange) -> list[Finding]:
    if not resource.is_creation:
        return []
    rules = resource.get_after("server_side_encryption_configuration") or resource.get_after(
        "apply_server_side_encryption_by_default"
    )
    if not rules:
        return [
            _finding(
                rule,
                resource,
                f"S3 bucket {resource.name} is created without default server-side encryption at rest.",
                attribute="server_side_encryption_configuration",
            )
        ]
    return []


def _check_s3_public_access_block(rule: Rule, resource: ResourceChange) -> list[Finding]:
    if resource.action not in {"create", "update"}:
        return []
    findings = []
    for key in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"):
        if resource.changed(key) and _bool_after(resource, key) is False:
            findings.append(
                _finding(
                    rule,
                    resource,
                    f"Public access block flag '{key}' is being disabled on {resource.name}. "
                    "This re-opens the bucket to public access.",
                    attribute=key,
                )
            )
    return findings


def _check_sg_ingress_world(rule: Rule, resource: ResourceChange) -> list[Finding]:
    findings: list[Finding] = []

    # Inline ingress blocks
    for block in resource.get_after("ingress") or []:
        if not isinstance(block, dict):
            continue
        if _cidr_is_world_open(block.get("cidr_blocks")) or _cidr_is_world_open(
            block.get("ipv6_cidr_blocks")
        ):
            from_port = block.get("from_port")
            to_port = block.get("to_port")
            # 80/443 from the internet is what a public load balancer looks like;
            # flagging it would make the rule useless from noise.
            if _is_public_http_port(from_port, to_port):
                continue
            sensitive = _sensitive_port_range(from_port, to_port)
            findings.append(
                _finding(
                    rule,
                    resource,
                    f"Security group {resource.name} allows ingress from 0.0.0.0/0 on "
                    f"port(s) {from_port}-{to_port}"
                    + (
                        " — this includes SSH/RDP and is internet-exposed admin access." if sensitive else "."
                    ),
                    attribute="ingress",
                    from_port=from_port,
                    to_port=to_port,
                    sensitive_port=sensitive,
                )
            )

    # Terraform 4+/5 standalone rule resources are matched by type in the ruleset.
    if resource.type == "aws_security_group_rule" and resource.get_after("type") == "ingress":
        cidrs = resource.get_after("cidr_blocks") or resource.get_after("ipv6_cidr_blocks")
        if _cidr_is_world_open(cidrs):
            from_port = resource.get_after("from_port")
            to_port = resource.get_after("to_port")
            findings.append(
                _finding(
                    rule,
                    resource,
                    f"Ingress rule {resource.name} opens port(s) {from_port}-{to_port} to 0.0.0.0/0.",
                    attribute="cidr_blocks",
                    from_port=from_port,
                    to_port=to_port,
                )
            )
    return findings


_SENSITIVE_PORTS = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
    9200: "Elasticsearch",
    23: "Telnet",
}


_PUBLIC_HTTP_PORTS = {80, 443}


def _is_public_http_port(from_port, to_port) -> bool:
    """True when the whole port range is HTTP or HTTPS."""
    try:
        low = int(from_port) if from_port is not None else -1
        high = int(to_port) if to_port is not None else low
    except (TypeError, ValueError):
        return False
    if low == -1:
        return False
    return all(port in _PUBLIC_HTTP_PORTS for port in range(low, high + 1))


def _sensitive_port_range(from_port, to_port) -> bool:
    try:
        low = int(from_port) if from_port is not None else -1
        high = int(to_port) if to_port is not None else low
    except (TypeError, ValueError):
        return False
    if low == -1:  # -1 means "all ports" in AWS
        return True
    return any(low <= port <= high for port in _SENSITIVE_PORTS)


def _check_rds_public(rule: Rule, resource: ResourceChange) -> list[Finding]:
    if resource.changed("publicly_accessible") and _bool_after(resource, "publicly_accessible"):
        return [
            _finding(
                rule,
                resource,
                f"RDS instance {resource.name} is being made publicly accessible. "
                "This places the database on the public internet.",
                attribute="publicly_accessible",
            )
        ]
    return []


def _check_rds_encryption(rule: Rule, resource: ResourceChange) -> list[Finding]:
    if not resource.is_creation:
        return []
    if _bool_after(resource, "storage_encrypted") is not True:
        return [
            _finding(
                rule,
                resource,
                f"RDS instance {resource.name} is created without storage encryption.",
                attribute="storage_encrypted",
            )
        ]
    return []


def _check_rds_backup(rule: Rule, resource: ResourceChange) -> list[Finding]:
    if not resource.is_creation:
        return []
    retention = resource.get_after("backup_retention_period")
    try:
        days = int(retention) if retention is not None else 0
    except (TypeError, ValueError):
        days = 0
    if days == 0:
        return [
            _finding(
                rule,
                resource,
                f"RDS instance {resource.name} is created with backups disabled "
                "(backup_retention_period = 0), so there is no point-in-time recovery.",
                attribute="backup_retention_period",
            )
        ]
    if days < 7:
        return [
            _finding(
                rule,
                resource,
                f"RDS instance {resource.name} retains backups for only {days} day(s); the baseline is 7.",
                attribute="backup_retention_period",
            )
        ]
    return []


def _check_iam_wildcard(rule: Rule, resource: ResourceChange) -> list[Finding]:
    findings: list[Finding] = []
    for key in ("policy", "assume_role_policy"):
        raw = resource.get_after(key)
        if not raw:
            continue
        statements = _extract_statements(raw)
        for statement in statements:
            action = statement.get("Action") or statement.get("action")
            effect = statement.get("Effect") or statement.get("effect")
            if str(effect).lower() != "allow":
                continue
            if _is_wildcard_action(action):
                findings.append(
                    _finding(
                        rule,
                        resource,
                        f"IAM policy on {resource.name} grants 'Action: *' with Allow. "
                        "This is full administrative privilege.",
                        attribute=key,
                        statement_action=str(action),
                    )
                )
    return findings


def _check_iam_user_access_key(rule: Rule, resource: ResourceChange) -> list[Finding]:
    # Long-lived IAM user keys are a known audit finding; prefer roles anywhere
    # possible. Deleting one is the fix, so only creation is reported.
    if not resource.is_creation:
        return []
    return [
        _finding(
            rule,
            resource,
            f"A long-lived access key is being created for {resource.name}. Prefer IAM roles, "
            "IRSA or OIDC federation so no static credential exists.",
        )
    ]


def _extract_statements(raw) -> list[dict]:
    """Policies arrive as JSON strings, dicts, or list-of-dicts depending on HCL style."""
    import json

    document = raw
    if isinstance(raw, str):
        try:
            document = json.loads(raw)
        except json.JSONDecodeError:
            return []
    if isinstance(document, dict):
        statement = document.get("Statement", document.get("statement", []))
        if isinstance(statement, list):
            return [item for item in statement if isinstance(item, dict)]
        return [statement] if isinstance(statement, dict) else []
    if isinstance(document, list):
        return [s for s in document if isinstance(s, dict)]
    return []


def _is_wildcard_action(action) -> bool:
    if action == "*":
        return True
    if isinstance(action, list):
        return any(str(a).strip() == "*" for a in action)
    return False


def _check_cloudtrail_disabled(rule: Rule, resource: ResourceChange) -> list[Finding]:
    if _bool_after(resource, "enable_logging") is False:
        return [
            _finding(
                rule,
                resource,
                f"CloudTrail {resource.name} is being configured with logging disabled, "
                "which removes the audit trail.",
                attribute="enable_logging",
            )
        ]
    return []


def _check_cloudwatch_log_retention(rule: Rule, resource: ResourceChange) -> list[Finding]:
    if not resource.is_creation:
        return []
    retention = resource.get_after("retention_in_days")
    if retention is None or int(retention) == 0:
        return [
            _finding(
                rule,
                resource,
                f"Log group {resource.name} has no retention policy, so logs are retained "
                "and billed forever.",
                attribute="retention_in_days",
            )
        ]
    return []


def _check_kms_rotation(rule: Rule, resource: ResourceChange) -> list[Finding]:
    if not resource.is_creation:
        return []
    if _bool_after(resource, "enable_key_rotation") is not True:
        return [
            _finding(
                rule,
                resource,
                f"KMS key {resource.name} is created without automatic key rotation.",
                attribute="enable_key_rotation",
            )
        ]
    return []


def _check_ecr_scan(rule: Rule, resource: ResourceChange) -> list[Finding]:
    if not resource.is_creation:
        return []
    config = resource.get_after("image_scanning_configuration")
    enabled = None
    if isinstance(config, list) and config:
        enabled = config[0].get("scan_on_push")
    elif isinstance(config, dict):
        enabled = config.get("scan_on_push")
    if not enabled:
        return [
            _finding(
                rule,
                resource,
                f"ECR repository {resource.name} does not scan images on push, so vulnerable "
                "base images reach the registry unnoticed.",
                attribute="image_scanning_configuration",
            )
        ]
    return []


def _check_ebs_unencrypted(rule: Rule, resource: ResourceChange) -> list[Finding]:
    if not resource.is_creation:
        return []
    if _bool_after(resource, "encrypted") is False:
        return [
            _finding(
                rule,
                resource,
                f"EBS volume {resource.name} is created unencrypted.",
                attribute="encrypted",
            )
        ]
    return []


# ---------------------------------------------------------------------------
# Reliability rules
# ---------------------------------------------------------------------------


def _check_deletion_protection_off(rule: Rule, resource: ResourceChange) -> list[Finding]:
    if resource.changed("deletion_protection") and _bool_after(resource, "deletion_protection") is False:
        return [
            _finding(
                rule,
                resource,
                f"Deletion protection is being turned off on {resource.name}, so a single "
                "careless command or a bad plan can destroy this stateful resource.",
                attribute="deletion_protection",
            )
        ]
    return []


def _check_multi_az_off(rule: Rule, resource: ResourceChange) -> list[Finding]:
    if not resource.is_creation:
        return []
    if _bool_after(resource, "multi_az") is False:
        return [
            _finding(
                rule,
                resource,
                f"RDS instance {resource.name} is created without Multi-AZ, so an AZ failure "
                "takes the database down.",
                attribute="multi_az",
            )
        ]
    return []


def _check_no_az_spread(rule: Rule, resource: ResourceChange) -> list[Finding]:
    # Informational: single-AZ autoscaling groups are a common, deliberate choice in dev.
    subtypes = resource.get_after("vpc_zone_identifier")
    if isinstance(subtypes, str):
        count = len([s for s in subtypes.split(",") if s.strip()])
    elif isinstance(subtypes, list):
        count = len(subtypes)
    else:
        return []
    if count == 1:
        return [
            _finding(
                rule,
                resource,
                f"Auto Scaling group {resource.name} spans a single subnet/AZ; a zone "
                "outage takes the whole group down.",
                attribute="vpc_zone_identifier",
                subnet_count=count,
            )
        ]
    return []


# ---------------------------------------------------------------------------
# Destruction rules - the ones that matter most in a plan review
# ---------------------------------------------------------------------------


def _check_stateful_deletion(rule: Rule, resource: ResourceChange) -> list[Finding]:
    if not resource.is_destructive:
        return []
    return [
        _finding(
            rule,
            resource,
            f"{resource.type} {resource.name} will be "
            + ("replaced (destroy then recreate)" if resource.action == "replace" else "destroyed")
            + ". Stateful services lose their data on delete; confirm a backup exists and "
            "that the replacement is intentional.",
            replacement=resource.action == "replace",
        )
    ]


def _check_force_destroy(rule: Rule, resource: ResourceChange) -> list[Finding]:
    if resource.changed("force_destroy") and _bool_after(resource, "force_destroy"):
        return [
            _finding(
                rule,
                resource,
                f"force_destroy is enabled on {resource.name}: a future destroy will delete "
                "the bucket contents without warning.",
                attribute="force_destroy",
            )
        ]
    return []


# ---------------------------------------------------------------------------
# Cost rules
# ---------------------------------------------------------------------------


def _check_oversized_instance(rule: Rule, resource: ResourceChange) -> list[Finding]:
    instance_type = resource.get_after("instance_type")
    if not instance_type:
        return []
    family = _instance_family(str(instance_type))
    if family in {"m5", "m6i", "m6a", "m7i", "c5", "c6i", "r5", "r6i"} and str(instance_type).endswith(
        ("8xlarge", "12xlarge", "16xlarge", "24xlarge")
    ):
        return [
            _finding(
                rule,
                resource,
                f"{resource.name} is provisioned as {instance_type}, a very large instance class. "
                "Confirm the workload needs it; rightsizing is the single largest lever on EC2 spend.",
                attribute="instance_type",
                instance_type=str(instance_type),
            )
        ]
    return []


def _check_nat_gateway_count(rule: Rule, resource: ResourceChange) -> list[Finding]:
    # NAT gateways cost ~$32/month each plus data processing; flag in non-prod paths.
    if resource.is_creation:
        return [
            _finding(
                rule,
                resource,
                f"NAT gateway {resource.name} adds a fixed hourly charge plus per-GB processing. "
                "Consider a single shared NAT or VPC endpoints for ECR/S3/CloudWatch traffic.",
            )
        ]
    return []


def _check_gp2_volume(rule: Rule, resource: ResourceChange) -> list[Finding]:
    volume_type = resource.get_after("type")
    if volume_type and str(volume_type) == "gp2":
        return [
            _finding(
                rule,
                resource,
                f"Volume {resource.name} uses gp2; gp3 is ~20% cheaper per GB at the same or "
                "better baseline performance.",
                attribute="type",
            )
        ]
    return []


def _instance_family(instance_type: str) -> str:
    return instance_type.split(".")[0] if "." in instance_type else instance_type


# ---------------------------------------------------------------------------
# Hygiene
# ---------------------------------------------------------------------------


def _check_missing_tags(rule: Rule, resource: ResourceChange) -> list[Finding]:
    if not resource.is_creation:
        return []
    tags = resource.get_after("tags") or {}
    if not isinstance(tags, dict):
        return []
    required = ("Environment", "Owner", "CostCenter")
    missing = [key for key in required if key not in tags]
    if missing:
        return [
            _finding(
                rule,
                resource,
                f"{resource.name} is created without required tag(s): {', '.join(missing)}. "
                "Untagged resources cannot be cost-attributed or reliably owned.",
                attribute="tags",
                missing=missing,
            )
        ]
    return []


def _check_open_sg_egress(rule: Rule, resource: ResourceChange) -> list[Finding]:
    for block in resource.get_after("egress") or []:
        if not isinstance(block, dict):
            continue
        if _cidr_is_world_open(block.get("cidr_blocks")):
            return [
                _finding(
                    rule,
                    resource,
                    f"Security group {resource.name} allows unrestricted egress to 0.0.0.0/0. "
                    "This is common but enables data exfiltration paths; scope egress to known "
                    "destinations where practical.",
                    attribute="egress",
                )
            ]
    return []


# ---------------------------------------------------------------------------
# Rule registry
# ---------------------------------------------------------------------------

RULES: tuple[Rule, ...] = (
    Rule(
        id="SEC001",
        title="S3 bucket with public ACL",
        description="S3 buckets must not be created with public-read or public-read-write ACLs.",
        severity=Severity.CRITICAL,
        category=RuleCategory.SECURITY,
        resource_types=("aws_s3_bucket",),
        check=lambda r, rule: _check_s3_public_acl(rule, r),
        remediation="Remove the ACL and keep public access blocks enabled. Serve public assets "
        "through CloudFront with an Origin Access Control.",
        framework="CIS AWS Foundations",
        control="2.1.5",
    ),
    Rule(
        id="SEC002",
        title="S3 bucket without default encryption",
        description="New S3 buckets must enable default server-side encryption.",
        severity=Severity.HIGH,
        category=RuleCategory.SECURITY,
        resource_types=("aws_s3_bucket",),
        check=lambda r, rule: _check_s3_encryption(rule, r),
        remediation="Add a server_side_encryption_configuration block using aws:kms or AES256.",
        framework="CIS AWS Foundations",
        control="2.1.1",
    ),
    Rule(
        id="SEC003",
        title="S3 public access block disabled",
        description="Account and bucket public access blocks must stay enabled.",
        severity=Severity.CRITICAL,
        category=RuleCategory.SECURITY,
        resource_types=("aws_s3_bucket_public_access_block", "aws_s3_bucket"),
        check=lambda r, rule: _check_s3_public_access_block(rule, r),
        remediation="Set all four block_public_* flags to true.",
        framework="CIS AWS Foundations",
        control="2.1.4",
    ),
    Rule(
        id="SEC004",
        title="Security group open to the internet",
        description="Ingress from 0.0.0.0/0 must be limited to intended public ports.",
        severity=Severity.HIGH,
        category=RuleCategory.SECURITY,
        resource_types=("aws_security_group", "aws_security_group_rule"),
        check=lambda r, rule: _check_sg_ingress_world(rule, r),
        remediation="Restrict cidr_blocks to the load balancer's security group or a known CIDR "
        "range. For admin ports, use SSM Session Manager instead of open ingress.",
        framework="CIS AWS Foundations",
        control="5.2",
        change_only=False,
    ),
    Rule(
        id="SEC005",
        title="Publicly accessible RDS instance",
        description="Databases must not be reachable from the public internet.",
        severity=Severity.CRITICAL,
        category=RuleCategory.SECURITY,
        resource_types=("aws_db_instance", "aws_rds_cluster"),
        check=lambda r, rule: _check_rds_public(rule, r),
        remediation="Set publicly_accessible = false and reach the database over the VPC or a "
        "bastion/SSM tunnel.",
        framework="CIS AWS Foundations",
        control="2.3.2",
    ),
    Rule(
        id="SEC006",
        title="Unencrypted RDS storage",
        description="RDS storage must be encrypted at rest.",
        severity=Severity.HIGH,
        category=RuleCategory.SECURITY,
        resource_types=("aws_db_instance",),
        check=lambda r, rule: _check_rds_encryption(rule, r),
        remediation="Set storage_encrypted = true and kms_key_id to your CMK. Note that "
        "encryption cannot be toggled on an existing instance without a snapshot restore.",
        framework="CIS AWS Foundations",
        control="2.3.1",
    ),
    Rule(
        id="SEC007",
        title="IAM policy with wildcard action",
        description="Allow statements must not grant Action: *.",
        severity=Severity.CRITICAL,
        category=RuleCategory.SECURITY,
        resource_types=(
            "aws_iam_policy",
            "aws_iam_role_policy",
            "aws_iam_user_policy",
            "aws_iam_group_policy",
            "aws_iam_role",
        ),
        check=lambda r, rule: _check_iam_wildcard(rule, r),
        remediation="Replace '*' with the specific actions the workload calls. Use IAM Access "
        "Analyzer to generate a least-privilege policy from observed activity.",
        framework="CIS AWS Foundations",
        control="1.16",
    ),
    Rule(
        id="SEC008",
        title="Static IAM access key created",
        description="Prefer roles, IRSA or OIDC federation over long-lived user keys.",
        severity=Severity.HIGH,
        category=RuleCategory.SECURITY,
        resource_types=("aws_iam_access_key",),
        check=lambda r, rule: _check_iam_user_access_key(rule, r),
        remediation="Use an IAM role with GitHub OIDC federation for CI, and IRSA for "
        "Kubernetes workloads, so no static credential is ever stored.",
        framework="CIS AWS Foundations",
        control="1.4",
    ),
    Rule(
        id="SEC009",
        title="CloudTrail logging disabled",
        description="CloudTrail must remain enabled for the audit trail.",
        severity=Severity.CRITICAL,
        category=RuleCategory.COMPLIANCE,
        resource_types=("aws_cloudtrail",),
        check=lambda r, rule: _check_cloudtrail_disabled(rule, r),
        remediation="Set enable_logging = true. Disabling CloudTrail removes the ability to "
        "investigate who changed what.",
        framework="CIS AWS Foundations",
        control="3.1",
    ),
    Rule(
        id="SEC010",
        title="KMS key without rotation",
        description="Customer-managed KMS keys should rotate automatically.",
        severity=Severity.MEDIUM,
        category=RuleCategory.SECURITY,
        resource_types=("aws_kms_key",),
        check=lambda r, rule: _check_kms_rotation(rule, r),
        remediation="Set enable_key_rotation = true.",
        framework="CIS AWS Foundations",
        control="3.7",
    ),
    Rule(
        id="SEC011",
        title="ECR repository without image scanning",
        description="ECR must scan images on push.",
        severity=Severity.MEDIUM,
        category=RuleCategory.SECURITY,
        resource_types=("aws_ecr_repository",),
        check=lambda r, rule: _check_ecr_scan(rule, r),
        remediation="Add image_scanning_configuration { scan_on_push = true }.",
        framework="AWS Well-Architected",
        control="SEC05-BP01",
    ),
    Rule(
        id="SEC012",
        title="Unencrypted EBS volume",
        description="EBS volumes must be encrypted at rest.",
        severity=Severity.HIGH,
        category=RuleCategory.SECURITY,
        resource_types=("aws_ebs_volume",),
        check=lambda r, rule: _check_ebs_unencrypted(rule, r),
        remediation="Set encrypted = true, or enable account-level EBS encryption by default.",
        framework="CIS AWS Foundations",
        control="2.2.1",
    ),
    Rule(
        id="SEC013",
        title="Unrestricted security group egress",
        description="Egress to 0.0.0.0/0 on all ports widens the exfiltration path.",
        severity=Severity.LOW,
        category=RuleCategory.SECURITY,
        resource_types=("aws_security_group",),
        check=lambda r, rule: _check_open_sg_egress(rule, r),
        remediation="Scope egress to the destination security groups or CIDRs the workload "
        "actually calls; use VPC endpoints for AWS APIs.",
        framework="AWS Well-Architected",
        control="SEC05-BP02",
        change_only=False,
    ),
    Rule(
        id="REL001",
        title="Deletion protection disabled",
        description="Stateful resources should keep deletion protection enabled.",
        severity=Severity.HIGH,
        category=RuleCategory.RELIABILITY,
        resource_types=("aws_db_instance", "aws_rds_cluster", "aws_dynamodb_table", "aws_redshift_cluster"),
        check=lambda r, rule: _check_deletion_protection_off(rule, r),
        remediation="Set deletion_protection = true. If this is an intentional teardown, do it "
        "in a separate, reviewed change.",
        framework="AWS Well-Architected",
        control="REL09-BP02",
    ),
    Rule(
        id="REL002",
        title="RDS without Multi-AZ",
        description="Production databases should be Multi-AZ.",
        severity=Severity.MEDIUM,
        category=RuleCategory.RELIABILITY,
        resource_types=("aws_db_instance",),
        check=lambda r, rule: _check_multi_az_off(rule, r),
        remediation="Set multi_az = true in production; keep single-AZ for dev/test only.",
        framework="AWS Well-Architected",
        control="REL10-BP01",
    ),
    Rule(
        id="REL003",
        title="Insufficient backup retention",
        description="RDS backup retention must be at least 7 days.",
        severity=Severity.HIGH,
        category=RuleCategory.RELIABILITY,
        resource_types=("aws_db_instance", "aws_rds_cluster"),
        check=lambda r, rule: _check_rds_backup(rule, r),
        remediation="Set backup_retention_period to at least 7 (30 for production).",
        framework="AWS Well-Architected",
        control="REL13-BP01",
    ),
    Rule(
        id="REL004",
        title="Auto Scaling group in a single AZ",
        description="ASGs should spread across at least two subnets.",
        severity=Severity.MEDIUM,
        category=RuleCategory.RELIABILITY,
        resource_types=("aws_autoscaling_group",),
        check=lambda r, rule: _check_no_az_spread(rule, r),
        remediation="Pass at least two private subnet ids to vpc_zone_identifier.",
        framework="AWS Well-Architected",
        control="REL10-BP02",
        change_only=False,
    ),
    Rule(
        id="DST001",
        title="Stateful resource destroyed or replaced",
        description="Plans that destroy databases, volumes or buckets need explicit review.",
        severity=Severity.CRITICAL,
        category=RuleCategory.DESTRUCTION,
        resource_types=(
            "aws_db_instance",
            "aws_rds_cluster",
            "aws_dynamodb_table",
            "aws_s3_bucket",
            "aws_ebs_volume",
            "aws_efs_file_system",
            "aws_elasticache_cluster",
            "aws_redshift_cluster",
            "aws_secretsmanager_secret",
        ),
        check=lambda r, rule: _check_stateful_deletion(rule, r),
        remediation="Take a final snapshot, or use create_before_destroy / deletion protection. "
        "If the replacement is intended, get a second reviewer to sign off explicitly.",
        framework="AWS Well-Architected",
        control="REL09-BP03",
        change_only=False,
    ),
    Rule(
        id="DST002",
        title="S3 force_destroy enabled",
        description="force_destroy silently deletes bucket contents on destroy.",
        severity=Severity.HIGH,
        category=RuleCategory.DESTRUCTION,
        resource_types=("aws_s3_bucket",),
        check=lambda r, rule: _check_force_destroy(rule, r),
        remediation="Leave force_destroy = false outside of ephemeral test environments.",
        framework="AWS Well-Architected",
        control="REL09-BP03",
    ),
    Rule(
        id="COST001",
        title="Very large instance class",
        description="Flags instance types that are commonly over-provisioned.",
        severity=Severity.MEDIUM,
        category=RuleCategory.COST,
        resource_types=("aws_instance", "aws_db_instance", "aws_rds_cluster_instance"),
        check=lambda r, rule: _check_oversized_instance(rule, r),
        remediation="Check Compute Optimizer or RDS Performance Insights for actual utilisation "
        "before provisioning; rightsizing typically saves 30-40%.",
        framework="FinOps",
        control="Rightsizing",
        change_only=False,
    ),
    Rule(
        id="COST002",
        title="Additional NAT gateway",
        description="NAT gateways have a fixed hourly cost plus data processing charges.",
        severity=Severity.INFO,
        category=RuleCategory.COST,
        resource_types=("aws_nat_gateway",),
        check=lambda r, rule: _check_nat_gateway_count(rule, r),
        remediation="Use one shared NAT for non-production, or VPC endpoints for ECR/S3 to avoid "
        "per-GB NAT processing on image pulls.",
        framework="FinOps",
        control="Network egress",
    ),
    Rule(
        id="COST003",
        title="gp2 volume instead of gp3",
        description="gp3 is cheaper per GB with independent IOPS provisioning.",
        severity=Severity.LOW,
        category=RuleCategory.COST,
        resource_types=("aws_ebs_volume",),
        check=lambda r, rule: _check_gp2_volume(rule, r),
        remediation="Set type = 'gp3'; the migration is online and reversible.",
        framework="FinOps",
        control="Storage class",
    ),
    Rule(
        id="COST004",
        title="Log group without retention",
        description="Unbounded log retention is a silent, growing line item.",
        severity=Severity.LOW,
        category=RuleCategory.COST,
        resource_types=("aws_cloudwatch_log_group",),
        check=lambda r, rule: _check_cloudwatch_log_retention(rule, r),
        remediation="Set retention_in_days to a deliberate value (30 in prod, 7 in dev).",
        framework="FinOps",
        control="Observability spend",
    ),
    Rule(
        id="HYG001",
        title="Missing required tags",
        description="Resources must carry Environment, Owner and CostCenter tags.",
        severity=Severity.LOW,
        category=RuleCategory.HYGIENE,
        resource_types=("*",),
        check=lambda r, rule: _check_missing_tags(rule, r),
        remediation="Add the tags block, or rely on provider default_tags and exclude the "
        "resource from this rule explicitly.",
        framework="FinOps",
        control="Cost allocation",
    ),
)


RULES_BY_ID: dict[str, Rule] = {rule.id: rule for rule in RULES}


def rules_by_category() -> dict[RuleCategory, list[Rule]]:
    grouped: dict[RuleCategory, list[Rule]] = {category: [] for category in RuleCategory}
    for rule in RULES:
        grouped[rule.category].append(rule)
    return grouped

# Policy reference

Every rule DriftGuard applies to a Terraform plan. This file is generated
from `driftguard/policy/ruleset.py` by `python scripts/generate_rules_doc.py`,
so the table below cannot drift from the code that enforces it.

| ID | Severity | Title | Resource types | Framework | Control |
| --- | --- | --- | --- | --- | --- |
| `SEC001` | critical | S3 bucket with public ACL | `aws_s3_bucket` | CIS AWS Foundations | 2.1.5 |
| `SEC002` | high | S3 bucket without default encryption | `aws_s3_bucket` | CIS AWS Foundations | 2.1.1 |
| `SEC003` | critical | S3 public access block disabled | `aws_s3_bucket_public_access_block`, `aws_s3_bucket` | CIS AWS Foundations | 2.1.4 |
| `SEC004` | high | Security group open to the internet | `aws_security_group`, `aws_security_group_rule` | CIS AWS Foundations | 5.2 |
| `SEC005` | critical | Publicly accessible RDS instance | `aws_db_instance`, `aws_rds_cluster` | CIS AWS Foundations | 2.3.2 |
| `SEC006` | high | Unencrypted RDS storage | `aws_db_instance` | CIS AWS Foundations | 2.3.1 |
| `SEC007` | critical | IAM policy with wildcard action | `aws_iam_policy`, `aws_iam_role_policy`, `aws_iam_user_policy`, `aws_iam_group_policy`, `aws_iam_role` | CIS AWS Foundations | 1.16 |
| `SEC008` | high | Static IAM access key created | `aws_iam_access_key` | CIS AWS Foundations | 1.4 |
| `SEC010` | medium | KMS key without rotation | `aws_kms_key` | CIS AWS Foundations | 3.7 |
| `SEC011` | medium | ECR repository without image scanning | `aws_ecr_repository` | AWS Well-Architected | SEC05-BP01 |
| `SEC012` | high | Unencrypted EBS volume | `aws_ebs_volume` | CIS AWS Foundations | 2.2.1 |
| `SEC013` | low | Unrestricted security group egress | `aws_security_group` | AWS Well-Architected | SEC05-BP02 |
| `SEC009` | critical | CloudTrail logging disabled | `aws_cloudtrail` | CIS AWS Foundations | 3.1 |
| `REL001` | high | Deletion protection disabled | `aws_db_instance`, `aws_rds_cluster`, `aws_dynamodb_table`, `aws_redshift_cluster` | AWS Well-Architected | REL09-BP02 |
| `REL002` | medium | RDS without Multi-AZ | `aws_db_instance` | AWS Well-Architected | REL10-BP01 |
| `REL003` | high | Insufficient backup retention | `aws_db_instance`, `aws_rds_cluster` | AWS Well-Architected | REL13-BP01 |
| `REL004` | medium | Auto Scaling group in a single AZ | `aws_autoscaling_group` | AWS Well-Architected | REL10-BP02 |
| `DST001` | critical | Stateful resource destroyed or replaced | `aws_db_instance`, `aws_rds_cluster`, `aws_dynamodb_table`, `aws_s3_bucket`, `aws_ebs_volume`, `aws_efs_file_system`, `aws_elasticache_cluster`, `aws_redshift_cluster`, `aws_secretsmanager_secret` | AWS Well-Architected | REL09-BP03 |
| `DST002` | high | S3 force_destroy enabled | `aws_s3_bucket` | AWS Well-Architected | REL09-BP03 |
| `COST001` | medium | Very large instance class | `aws_instance`, `aws_db_instance`, `aws_rds_cluster_instance` | FinOps | Rightsizing |
| `COST002` | info | Additional NAT gateway | `aws_nat_gateway` | FinOps | Network egress |
| `COST003` | low | gp2 volume instead of gp3 | `aws_ebs_volume` | FinOps | Storage class |
| `COST004` | low | Log group without retention | `aws_cloudwatch_log_group` | FinOps | Observability spend |
| `HYG001` | low | Missing required tags | _all resource types_ | FinOps | Cost allocation |

## Severity and merge blocking

| Severity | Blocks merge by default | Meaning |
| --- | --- | --- |
| `critical` | yes | Internet-exposed data or unbounded privilege. Merge must stop. |
| `high` | yes | A control gap that is cheap to fix now and expensive later. |
| `medium` | no | Worth a comment; a reviewer decides. |
| `low` | no | Hygiene and cost-efficiency nits. |
| `info` | no | Context only (for example, a new NAT gateway). |

`--fail-on` raises or lowers the threshold. `--fail-on medium` fails the build
on any `medium` finding or above; `--fail-on info` fails on anything at all.

## Suppression

`--suppress SEC001` acknowledges a rule everywhere, and
`--suppress SEC001:aws_s3_bucket.customer_exports` acknowledges it for one
resource only. Suppressed findings still appear in the report under
`policy.suppressed`, so an exception is visible in the audit trail rather than
silently disappearing.

## Rule errors

A rule that raises an exception is a bug in DriftGuard, not a finding against
the plan. The engine records it in `policy.rule_errors` and prints a warning to
stderr; it never converts an internal error into a clean pass.

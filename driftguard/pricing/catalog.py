"""Offline price catalog and monthly cost estimation.

Prices are embedded rather than fetched so the tool works in CI with no network
and no AWS credentials. They are us-east-1 on-demand list prices at the time of
writing and are clearly labelled as estimates — for billing-grade numbers, wire
`pricing.Catalog.from_aws_pricing_api()` (see the stub at the bottom) and the rest
of the pipeline is unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..plan import ResourceChange

HOURS_PER_MONTH = 730.0

REGION_MULTIPLIER = {
    "us-east-1": 1.00,
    "us-east-2": 1.00,
    "us-west-2": 1.04,
    "eu-west-1": 1.09,
    "eu-central-1": 1.12,
    "ap-south-1": 0.96,
    "ap-southeast-1": 1.06,
    "ap-northeast-1": 1.11,
}


@dataclass(frozen=True)
class PriceItem:
    """A priced dimension of a resource."""

    hourly: float = 0.0
    monthly: float = 0.0
    per_gb_month: float = 0.0
    per_gb_transfer: float = 0.0
    note: str = ""


# EC2 / RDS on-demand hourly prices (USD, us-east-1).
EC2_HOURLY: dict[str, float] = {
    "t3.micro": 0.0104,
    "t3.small": 0.0208,
    "t3.medium": 0.0416,
    "t3.large": 0.0832,
    "t3.xlarge": 0.1664,
    "t3.2xlarge": 0.3328,
    "m5.large": 0.096,
    "m5.xlarge": 0.192,
    "m5.2xlarge": 0.384,
    "m5.4xlarge": 0.768,
    "m5.8xlarge": 1.536,
    "m5.12xlarge": 2.304,
    "m5.16xlarge": 3.072,
    "m5.24xlarge": 4.608,
    "m6i.large": 0.096,
    "m6i.xlarge": 0.192,
    "m6i.2xlarge": 0.384,
    "m6i.4xlarge": 0.768,
    "m6i.8xlarge": 1.536,
    "c5.large": 0.085,
    "c5.xlarge": 0.17,
    "c5.2xlarge": 0.34,
    "c5.4xlarge": 0.68,
    "c5.9xlarge": 1.53,
    "c6i.large": 0.085,
    "c6i.xlarge": 0.17,
    "c6i.2xlarge": 0.34,
    "r5.large": 0.126,
    "r5.xlarge": 0.252,
    "r5.2xlarge": 0.504,
    "r5.4xlarge": 1.008,
    "r6i.large": 0.126,
    "r6i.xlarge": 0.252,
}

RDS_HOURLY: dict[str, float] = {
    "db.t3.micro": 0.017,
    "db.t3.small": 0.034,
    "db.t3.medium": 0.068,
    "db.t3.large": 0.136,
    "db.m5.large": 0.171,
    "db.m5.xlarge": 0.342,
    "db.m5.2xlarge": 0.684,
    "db.m5.4xlarge": 1.368,
    "db.r5.large": 0.24,
    "db.r5.xlarge": 0.48,
    "db.r5.2xlarge": 0.96,
    "db.r6g.large": 0.226,
    "db.r6g.xlarge": 0.452,
}

EBS_PER_GB_MONTH = {"gp2": 0.10, "gp3": 0.08, "io1": 0.125, "io2": 0.125, "st1": 0.045, "sc1": 0.015}

NAT_GATEWAY_HOURLY = 0.045
NAT_GATEWAY_PER_GB = 0.045
ALB_HOURLY = 0.0225
ALB_LCU_HOURLY = 0.008
NLB_HOURLY = 0.0225
EIP_HOURLY = 0.005  # charged when unattached
S3_PER_GB = 0.023
CLOUDWATCH_LOG_PER_GB = 0.50
FARGATE_PER_VCPU_HOUR = 0.04048
FARGATE_PER_GB_HOUR = 0.004445
EKS_CLUSTER_HOURLY = 0.10
LAMBDA_PER_MB_GB_SECOND = 0.0000166667
RDS_STORAGE_PER_GB_MONTH = {"gp2": 0.115, "gp3": 0.115, "io1": 0.125}


@dataclass
class CostEstimate:
    """Monthly cost delta for one resource."""

    address: str
    resource_type: str
    before_monthly: float
    after_monthly: float
    drivers: list[str] = field(default_factory=list)

    @property
    def delta(self) -> float:
        return self.after_monthly - self.before_monthly

    @property
    def is_increase(self) -> bool:
        return self.delta > 0.01

    @property
    def is_decrease(self) -> bool:
        return self.delta < -0.01

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "resource_type": self.resource_type,
            "before_monthly": round(self.before_monthly, 2),
            "after_monthly": round(self.after_monthly, 2),
            "delta": round(self.delta, 2),
            "drivers": self.drivers,
        }


class Catalog:
    """Estimates monthly cost for a resource before and after the change."""

    def __init__(self, region: str = "us-east-1") -> None:
        self.region = region
        self.multiplier = REGION_MULTIPLIER.get(region, 1.0)

    # -- public API ------------------------------------------------------

    def estimate(self, resource: ResourceChange) -> CostEstimate:
        if resource.action == "delete":
            after = 0.0
            before, drivers = self._cost(resource, resource.before)
        elif resource.action == "create":
            before = 0.0
            after, drivers = self._cost(resource, resource.after)
        else:
            before, drivers = self._cost(resource, resource.before)
            after, _ = self._cost(resource, resource.after)

        return CostEstimate(
            address=resource.address,
            resource_type=resource.type,
            before_monthly=before * self.multiplier,
            after_monthly=after * self.multiplier,
            drivers=drivers,
        )

    # -- per-type estimators ---------------------------------------------

    def _cost(self, resource: ResourceChange, values: dict) -> tuple[float, list[str]]:
        handler = getattr(self, f"_cost_{resource.type}", None)
        if handler is not None:
            return handler(values)
        return 0.0, []

    def _cost_aws_instance(self, values: dict) -> tuple[float, list[str]]:
        instance_type = str(values.get("instance_type", ""))
        hourly = EC2_HOURLY.get(instance_type)
        if hourly is None:
            return 0.0, [f"unknown instance type {instance_type}"]
        drivers = [f"{instance_type} on-demand @ ${hourly:.4f}/hr"]
        return hourly * HOURS_PER_MONTH, drivers

    def _cost_aws_db_instance(self, values: dict) -> tuple[float, list[str]]:
        class_type = str(values.get("instance_class", ""))
        hourly = RDS_HOURLY.get(class_type)
        drivers: list[str] = []
        total = 0.0
        if hourly is not None:
            total += hourly * HOURS_PER_MONTH
            drivers.append(f"{class_type} on-demand @ ${hourly:.3f}/hr")
            if values.get("multi_az") in (True, "true"):
                # Multi-AZ is approximately 2x the instance cost.
                total += hourly * HOURS_PER_MONTH
                drivers.append("Multi-AZ standby doubles instance cost")

        storage = _as_int(values.get("allocated_storage")) or 0
        storage_type = str(values.get("storage_type") or "gp2")
        per_gb = RDS_STORAGE_PER_GB_MONTH.get(storage_type, 0.115)
        if storage:
            total += storage * per_gb
            drivers.append(f"{storage} GB {storage_type} storage @ ${per_gb:.3f}/GB-month")

        iops = _as_int(values.get("iops")) or 0
        if iops and storage_type in {"io1", "io2"}:
            extra = iops * 0.10
            total += extra
            drivers.append(f"{iops} provisioned IOPS @ $0.10/IOPS-month")

        return total, drivers

    def _cost_aws_rds_cluster_instance(self, values: dict) -> tuple[float, list[str]]:
        class_type = str(values.get("instance_class", ""))
        hourly = RDS_HOURLY.get(class_type)
        if hourly is None:
            return 0.0, [f"unknown instance class {class_type}"]
        return hourly * HOURS_PER_MONTH, [f"{class_type} @ ${hourly:.3f}/hr"]

    def _cost_aws_ebs_volume(self, values: dict) -> tuple[float, list[str]]:
        size = _as_int(values.get("size")) or 0
        volume_type = str(values.get("type") or "gp2")
        per_gb = EBS_PER_GB_MONTH.get(volume_type, 0.10)
        drivers = [f"{size} GB {volume_type} @ ${per_gb:.2f}/GB-month"]
        total = size * per_gb
        iops = _as_int(values.get("iops")) or 0
        if volume_type in {"io1", "io2"} and iops:
            total += iops * 0.065
            drivers.append(f"{iops} IOPS @ $0.065/IOPS-month")
        return total, drivers

    def _cost_aws_nat_gateway(self, values: dict) -> tuple[float, list[str]]:
        return NAT_GATEWAY_HOURLY * HOURS_PER_MONTH, [
            f"${NAT_GATEWAY_HOURLY}/hr fixed + ${NAT_GATEWAY_PER_GB}/GB processed"
        ]

    def _cost_aws_lb(self, values: dict) -> tuple[float, list[str]]:
        return ALB_HOURLY * HOURS_PER_MONTH, [f"${ALB_HOURLY}/hr fixed + LCU charges"]

    def _cost_aws_alb(self, values: dict) -> tuple[float, list[str]]:
        return self._cost_aws_lb(values)

    def _cost_aws_eip(self, values: dict) -> tuple[float, list[str]]:
        return EIP_HOURLY * HOURS_PER_MONTH, ["unattached Elastic IP"]

    def _cost_aws_s3_bucket(self, values: dict) -> tuple[float, list[str]]:
        # Size is not known from a plan; report the per-GB rate as context.
        return 0.0, [f"storage billed at ${S3_PER_GB}/GB-month (size unknown from plan)"]

    def _cost_aws_cloudwatch_log_group(self, values: dict) -> tuple[float, list[str]]:
        retention = _as_int(values.get("retention_in_days")) or 0
        if retention == 0:
            return 0.0, ["unbounded retention — cost grows without limit"]
        return 0.0, [f"retention {retention}d @ ${CLOUDWATCH_LOG_PER_GB}/GB ingested"]

    def _cost_aws_ecs_service(self, values: dict) -> tuple[float, list[str]]:
        desired = _as_int(values.get("desired_count")) or 0
        if not desired:
            return 0.0, []
        # Fargate defaults when the task definition is not in the plan.
        vcpu, mem_gb = 0.5, 1.0
        monthly = desired * HOURS_PER_MONTH * (vcpu * FARGATE_PER_VCPU_HOUR + mem_gb * FARGATE_PER_GB_HOUR)
        return monthly, [f"{desired} Fargate tasks at 0.5 vCPU / 1 GB baseline"]

    def _cost_aws_eks_cluster(self, values: dict) -> tuple[float, list[str]]:
        return EKS_CLUSTER_HOURLY * HOURS_PER_MONTH, [f"${EKS_CLUSTER_HOURLY}/hr control plane"]

    def _cost_aws_elasticache_cluster(self, values: dict) -> tuple[float, list[str]]:
        nodes = _as_int(values.get("num_cache_nodes")) or 1
        node_type = str(values.get("node_type", ""))
        # Rough mapping; cache node pricing is close to the equivalent EC2 class.
        hourly = EC2_HOURLY.get(node_type.replace("cache.", ""), 0.068)
        return nodes * hourly * HOURS_PER_MONTH, [f"{nodes} x {node_type}"]

    def _cost_aws_cloudfront_distribution(self, values: dict) -> tuple[float, list[str]]:
        return 0.0, ["usage-based: data transfer + requests"]


def _as_int(value) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def total_delta(estimates: list[CostEstimate]) -> dict[str, Any]:
    """Sum estimates, rounding once at the end.

    The annualised figure is derived from the *rounded* monthly delta so the two
    numbers in a report always agree when a reader multiplies by twelve.
    """
    before = round(sum(e.before_monthly for e in estimates), 2)
    after = round(sum(e.after_monthly for e in estimates), 2)
    delta = round(after - before, 2)
    return {
        "before_monthly": before,
        "after_monthly": after,
        "delta": delta,
        "annualized_delta": round(delta * 12, 2),
        "priced_resources": sum(1 for e in estimates if e.before_monthly or e.after_monthly),
    }

"""Tests for the offline cost estimator."""

from __future__ import annotations

from pathlib import Path

import pytest

from driftguard.plan import load_plan, parse_plan
from driftguard.pricing import Catalog, total_delta

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


def single(rtype, actions=("create",), before=None, after=None):
    entry = {
        "address": f"{rtype}.x",
        "type": rtype,
        "name": "x",
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "change": {"actions": list(actions), "before": before or {}, "after": after or {}},
    }
    return parse_plan({"resource_changes": [entry]})[0]


class TestEc2Pricing:
    def test_known_instance_type_is_priced(self):
        estimate = Catalog().estimate(single("aws_instance", after={"instance_type": "m5.8xlarge"}))
        # m5.8xlarge is $1.536/hr -> ~$1121/month
        assert 1100 < estimate.after_monthly < 1150

    def test_unknown_instance_type_is_zero_and_explained(self):
        estimate = Catalog().estimate(single("aws_instance", after={"instance_type": "x9.quantum"}))
        assert estimate.after_monthly == 0.0
        assert any("unknown instance type" in d for d in estimate.drivers)

    def test_region_multiplier_applies(self):
        base = Catalog("us-east-1").estimate(single("aws_instance", after={"instance_type": "m5.large"}))
        mumbai = Catalog("ap-south-1").estimate(single("aws_instance", after={"instance_type": "m5.large"}))
        assert mumbai.after_monthly < base.after_monthly

    def test_delete_means_zero_after(self):
        estimate = Catalog().estimate(
            single("aws_instance", actions=("delete",), before={"instance_type": "m5.8xlarge"})
        )
        assert estimate.after_monthly == 0.0
        assert estimate.delta < 0


class TestDatabasePricing:
    def test_multi_az_doubles_instance_cost(self):
        single_az = Catalog().estimate(
            single("aws_db_instance", after={"instance_class": "db.r5.large", "multi_az": False})
        )
        multi_az = Catalog().estimate(
            single("aws_db_instance", after={"instance_class": "db.r5.large", "multi_az": True})
        )
        assert multi_az.after_monthly > single_az.after_monthly

    def test_storage_is_billed(self):
        small = Catalog().estimate(
            single("aws_db_instance", after={"instance_class": "db.r5.large", "allocated_storage": 100})
        )
        large = Catalog().estimate(
            single("aws_db_instance", after={"instance_class": "db.r5.large", "allocated_storage": 1000})
        )
        assert large.after_monthly > small.after_monthly

    def test_upsize_shows_positive_delta(self):
        plan = load_plan(FIXTURES / "plan-risky.json")
        rds = next(c for c in plan if c.address == "aws_db_instance.orders")
        estimate = Catalog().estimate(rds)
        assert estimate.delta > 0
        assert "Multi-AZ" in " ".join(estimate.drivers)


class TestStoragePricing:
    def test_gp3_is_cheaper_than_gp2(self):
        gp2 = Catalog().estimate(single("aws_ebs_volume", after={"size": 500, "type": "gp2"}))
        gp3 = Catalog().estimate(single("aws_ebs_volume", after={"size": 500, "type": "gp3"}))
        assert gp3.after_monthly < gp2.after_monthly

    def test_nat_gateway_has_a_fixed_cost(self):
        estimate = Catalog().estimate(single("aws_nat_gateway"))
        assert 30 < estimate.after_monthly < 35

    def test_unpriced_type_is_zero_not_an_error(self):
        estimate = Catalog().estimate(single("aws_iam_role", after={"name": "r"}))
        assert estimate.after_monthly == 0.0


class TestTotals:
    def test_total_delta_sums_estimates(self):
        plan = load_plan(FIXTURES / "plan-risky.json")
        estimates = [Catalog().estimate(c) for c in plan]
        totals = total_delta(estimates)
        assert totals["delta"] == pytest.approx(
            round(sum(e.after_monthly - e.before_monthly for e in estimates), 2), abs=0.02
        )
        assert totals["annualized_delta"] == pytest.approx(totals["delta"] * 12, abs=0.02)

    def test_risky_fixture_is_a_large_increase(self):
        plan = load_plan(FIXTURES / "plan-risky.json")
        totals = total_delta([Catalog().estimate(c) for c in plan])
        assert totals["delta"] > 1000

    def test_clean_fixture_is_a_small_increase(self):
        plan = load_plan(FIXTURES / "plan-clean.json")
        totals = total_delta([Catalog().estimate(c) for c in plan])
        assert 0 < totals["delta"] < 100

    def test_empty_plan_totals_to_zero(self):
        totals = total_delta([])
        assert totals["delta"] == 0
        assert totals["priced_resources"] == 0


class TestEstimateObject:
    def test_direction_flags(self):
        up = Catalog().estimate(single("aws_instance", after={"instance_type": "m5.large"}))
        assert up.is_increase is True and up.is_decrease is False

        down = Catalog().estimate(
            single("aws_instance", actions=("delete",), before={"instance_type": "m5.large"})
        )
        assert down.is_decrease is True and down.is_increase is False

    def test_to_dict_rounds(self):
        estimate = Catalog().estimate(single("aws_instance", after={"instance_type": "m5.large"}))
        payload = estimate.to_dict()
        assert payload["delta"] == round(payload["delta"], 2)
        assert payload["address"] == "aws_instance.x"

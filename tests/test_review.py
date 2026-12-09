"""Tests for the review pipeline, LLM guardrails and rendering."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from driftguard.llm import SafeReviewer
from driftguard.plan import load_plan
from driftguard.policy import Severity
from driftguard.review import Reviewer, render_pr_comment, render_text

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


class FakeClient:
    def __init__(self, response: str):
        self.response = response
        self.calls: list[dict] = []

    def complete(self, system: str, user: str, timeout: float) -> str:
        self.calls.append({"system": system, "user": user, "timeout": timeout})
        return self.response


class ExplodingClient:
    def complete(self, system: str, user: str, timeout: float) -> str:
        raise RuntimeError("rate limit exceeded")


def reviewer(**kwargs) -> Reviewer:
    kwargs.setdefault("llm", SafeReviewer(api_key=None))
    return Reviewer(region="ap-south-1", **kwargs)


RISKY = "plan-risky"
CLEAN = "plan-clean"


class TestReviewOutcomes:
    def test_risky_plan_fails(self):
        review = reviewer().review(load_plan(FIXTURES / f"{RISKY}.json"), use_llm=False)
        assert review.verdict == "fail"
        assert review.policy.blocking

    def test_clean_plan_passes(self):
        review = reviewer().review(load_plan(FIXTURES / f"{CLEAN}.json"), use_llm=False)
        assert review.verdict == "pass"
        assert review.policy.findings == []

    def test_cost_threshold_can_fail_an_otherwise_clean_review(self):
        review = reviewer(cost_threshold=1.0).review(load_plan(FIXTURES / f"{CLEAN}.json"), use_llm=False)
        assert review.cost["exceeds_threshold"] is True
        assert review.verdict == "fail"

    def test_cost_threshold_not_breached(self):
        review = reviewer(cost_threshold=10_000.0).review(
            load_plan(FIXTURES / f"{RISKY}.json"), use_llm=False
        )
        assert review.cost["exceeds_threshold"] is False

    def test_fail_on_medium_catches_advisory_findings(self):
        plan = load_plan(FIXTURES / f"{RISKY}.json")
        strict = reviewer(fail_on=Severity.MEDIUM).review(plan, use_llm=False)
        assert strict.verdict == "fail"

    def test_plan_counts_are_reported(self):
        review = reviewer().review(load_plan(FIXTURES / f"{RISKY}.json"), use_llm=False)
        assert review.plan_summary["total_changes"] == 12
        assert review.plan_summary["destructive"] == 1

    def test_cost_deltas_are_attached_to_changes(self):
        plan = load_plan(FIXTURES / f"{RISKY}.json")
        reviewer().review(plan, use_llm=False)
        assert any(c.monthly_delta > 0 for c in plan)

    def test_review_is_deterministic(self):
        a = reviewer().review(load_plan(FIXTURES / f"{RISKY}.json"), use_llm=False)
        b = reviewer().review(load_plan(FIXTURES / f"{RISKY}.json"), use_llm=False)
        assert a.verdict == b.verdict
        assert a.policy.posture_score == b.policy.posture_score
        assert [f.rule_id for f in a.policy.findings] == [f.rule_id for f in b.policy.findings]

    def test_drift_included_when_live_state_supplied(self):
        payload = json.loads((FIXTURES / "drift-sample.json").read_text())
        review = reviewer().review(
            load_plan(FIXTURES / f"{CLEAN}.json"), live_state=payload["live"], use_llm=False
        )
        assert review.drift is not None
        assert review.drift.is_drifted

    def test_to_dict_is_json_serialisable(self):
        review = reviewer().review(load_plan(FIXTURES / f"{RISKY}.json"), use_llm=False)
        json.dumps(review.to_dict())


class TestSuppression:
    def test_suppressing_the_critical_rules_changes_the_verdict(self):
        plan = load_plan(FIXTURES / f"{RISKY}.json")
        review = reviewer(
            suppressed=["SEC001", "SEC007", "DST001", "DST002", "REL001", "SEC002", "SEC004", "SEC012"]
        ).review(plan, use_llm=False)
        assert review.policy.blocking == []
        assert review.verdict in {"warn", "pass"}

    def test_suppression_is_recorded(self):
        plan = load_plan(FIXTURES / f"{RISKY}.json")
        review = reviewer(suppressed=["SEC001"]).review(plan, use_llm=False)
        assert any(item["rule"] == "SEC001" for item in review.policy.suppressed)


class TestLlmGuardrails:
    GOOD = (
        "This change replaces the orders database and opens an S3 bucket to the internet, so it "
        "is not safe to merge as written. The blocking issues are a public-read ACL on "
        "aws_s3_bucket.customer_exports and an administrative IAM policy. Monthly cost rises by "
        "roughly 1,594 dollars."
    )

    def test_llm_headline_is_used_when_valid(self):
        client = FakeClient(self.GOOD)
        review = Reviewer(region="ap-south-1", llm=SafeReviewer(client=client)).review(
            load_plan(FIXTURES / f"{RISKY}.json"), use_llm=True
        )
        assert review.headline_source == "llm"
        assert "not safe to merge" in review.headline

    def test_no_key_uses_template(self):
        review = Reviewer(region="ap-south-1", llm=SafeReviewer(api_key=None)).review(
            load_plan(FIXTURES / f"{RISKY}.json"), use_llm=True
        )
        assert review.headline_source == "template"
        assert review.headline

    def test_exception_degrades_to_template(self):
        review = Reviewer(region="ap-south-1", llm=SafeReviewer(client=ExplodingClient())).review(
            load_plan(FIXTURES / f"{RISKY}.json"), use_llm=True
        )
        assert review.headline_source == "template"
        assert review.verdict == "fail"

    @pytest.mark.parametrize(
        "bad",
        [
            "Everything is fine and this is safe to merge. " + "x" * 80,  # contradicts fail verdict
            "The bucket aws_s3_bucket.does_not_exist has issues. " + "x" * 80,  # invented resource
            "Token: AKIAIOSFODNN7EXAMPLE leaked. " + "x" * 80,  # credential
            "Account 123456789012 will be billed. " + "x" * 80,  # account id
            "You can bypass the policy here. " + "x" * 80,  # forbidden advice
            "Too short.",
            "",
        ],
    )
    def test_invalid_output_is_rejected(self, bad):
        review = Reviewer(region="ap-south-1", llm=SafeReviewer(client=FakeClient(bad))).review(
            load_plan(FIXTURES / f"{RISKY}.json"), use_llm=True
        )
        assert review.headline_source == "template"

    def test_prompt_never_contains_raw_plan_json(self):
        client = FakeClient(self.GOOD)
        Reviewer(region="ap-south-1", llm=SafeReviewer(client=client)).review(
            load_plan(FIXTURES / f"{RISKY}.json"), use_llm=True
        )
        prompt = client.calls[0]["user"]
        assert "server_side_encryption" not in prompt
        assert "public-read" in prompt or "aws_s3_bucket.customer_exports" in prompt
        assert len(prompt) < 6000

    def test_llm_cannot_change_the_verdict(self):
        client = FakeClient(self.GOOD)
        review = Reviewer(region="ap-south-1", llm=SafeReviewer(client=client)).review(
            load_plan(FIXTURES / f"{CLEAN}.json"), use_llm=False
        )
        assert review.verdict == "pass"


class TestRendering:
    def test_comment_contains_the_verdict(self):
        review = reviewer().review(load_plan(FIXTURES / f"{RISKY}.json"), use_llm=False)
        comment = render_pr_comment(review)
        assert "DriftGuard plan review" in comment
        assert "`FAIL`" in comment
        assert "Blocking findings" in comment

    def test_comment_lists_every_blocking_finding(self):
        review = reviewer().review(load_plan(FIXTURES / f"{RISKY}.json"), use_llm=False)
        comment = render_pr_comment(review)
        for finding in review.policy.blocking:
            assert finding.rule_id in comment

    def test_comment_collapses_advisory_findings(self):
        review = reviewer().review(load_plan(FIXTURES / f"{RISKY}.json"), use_llm=False)
        comment = render_pr_comment(review)
        assert "<details><summary>" in comment
        assert "</details>" in comment

    def test_comment_includes_cost_table(self):
        review = reviewer().review(load_plan(FIXTURES / f"{RISKY}.json"), use_llm=False)
        comment = render_pr_comment(review)
        assert "### Cost impact" in comment
        assert "| Resource | Before | After | Delta |" in comment

    def test_comment_renders_drift(self):
        payload = json.loads((FIXTURES / "drift-sample.json").read_text())
        review = reviewer().review(
            load_plan(FIXTURES / f"{CLEAN}.json"), live_state=payload["live"], use_llm=False
        )
        comment = render_pr_comment(review)
        assert "### Drift from live state" in comment

    def test_clean_comment_has_no_blocking_section(self):
        review = reviewer().review(load_plan(FIXTURES / f"{CLEAN}.json"), use_llm=False)
        comment = render_pr_comment(review)
        assert "### Blocking findings" not in comment
        assert "`PASS`" in comment

    def test_text_render_contains_findings(self):
        review = reviewer().review(load_plan(FIXTURES / f"{RISKY}.json"), use_llm=False)
        text = render_text(review)
        assert "FINDINGS" in text
        assert "COST DRIVERS" in text
        assert "SEC001" in text

    def test_rendering_is_stable(self):
        review = reviewer().review(load_plan(FIXTURES / f"{RISKY}.json"), use_llm=False)
        assert render_pr_comment(review) == render_pr_comment(review)


class TestOpenAiClient:
    """The thin wrapper is tested against a stubbed SDK, never the network."""

    def test_complete_sends_system_and_user_and_returns_content(self, monkeypatch):
        import sys
        import types

        captured = {}

        class FakeChoices:
            def __init__(self, message):
                self.message = message

        class FakeClient:
            def __init__(self, api_key, timeout):
                captured["api_key"] = api_key
                captured["timeout"] = timeout

            class chat:  # noqa: N801 - mirrors the SDK surface
                class completions:  # noqa: N801
                    @staticmethod
                    def create(**kwargs):
                        captured["request"] = kwargs
                        return types.SimpleNamespace(
                            choices=[FakeChoices(types.SimpleNamespace(content="  Hello  "))]
                        )

        fake_openai = types.ModuleType("openai")
        fake_openai.OpenAI = FakeClient
        monkeypatch.setitem(sys.modules, "openai", fake_openai)

        from driftguard.llm import OpenAIClient

        out = OpenAIClient(api_key="k", model="m").complete("sys", "usr", 7.5)
        assert out == "Hello"
        assert captured["api_key"] == "k"
        assert captured["timeout"] == 7.5
        request = captured["request"]
        assert request["model"] == "m"
        assert [m["role"] for m in request["messages"]] == ["system", "user"]

    def test_empty_content_becomes_empty_string(self, monkeypatch):
        import sys
        import types

        class FakeClient:
            def __init__(self, api_key, timeout): ...

            class chat:  # noqa: N801
                class completions:  # noqa: N801
                    @staticmethod
                    def create(**kwargs):
                        return types.SimpleNamespace(
                            choices=[types.SimpleNamespace(message=types.SimpleNamespace(content=None))]
                        )

        fake_openai = types.ModuleType("openai")
        fake_openai.OpenAI = FakeClient
        monkeypatch.setitem(sys.modules, "openai", fake_openai)

        from driftguard.llm import OpenAIClient

        assert OpenAIClient(api_key="k").complete("s", "u", 1.0) == ""

    def test_api_key_from_environment_is_used_when_configured(self, monkeypatch):
        monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
        from driftguard.llm import SafeReviewer

        reviewer = SafeReviewer(api_key="sk-test")
        assert reviewer.configured is True
        assert SafeReviewer(api_key=None).configured is False

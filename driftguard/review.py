"""Review orchestration and rendering.

`Reviewer.review()` is the one call a CI job or an HTTP handler needs: give it a
plan, get back a complete, self-consistent review with a verdict, findings,
cost delta, drift and a markdown comment ready to post on a pull request.

The LLM writes exactly one thing: the opening paragraph of the PR comment. Every
number, verdict, finding and dollar figure in the document comes from the
deterministic analysis, so the comment cannot misrepresent the plan. If the model
is unavailable, the deterministic paragraph is used and the comment is otherwise
identical.
"""

from __future__ import annotations

import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from .drift import DriftReport, detect_drift
from .llm import SafeReviewer
from .plan import PlanSummary
from .policy import PolicyResult, Severity, evaluate, summarize
from .pricing import Catalog, CostEstimate, total_delta

VERDICT_BADGE = {
    "fail": "![blocked](https://img.shields.io/badge/policy-blocked-critical)",
    "warn": "![warn](https://img.shields.io/badge/policy-review-yellow)",
    "pass": "![pass](https://img.shields.io/badge/policy-passed-brightgreen)",
}

SEVERITY_EMOJI = {
    Severity.CRITICAL: ":red_circle:",
    Severity.HIGH: ":orange_circle:",
    Severity.MEDIUM: ":yellow_circle:",
    Severity.LOW: ":large_blue_circle:",
    Severity.INFO: ":white_circle:",
}


@dataclass
class Review:
    """The complete output of a plan review."""

    plan_summary: dict[str, Any]
    policy: PolicyResult
    cost: dict[str, Any]
    cost_estimates: list[CostEstimate] = field(default_factory=list)
    drift: DriftReport | None = None
    headline: str = ""
    headline_source: str = "template"
    verdict: str = "pass"

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "headline": self.headline,
            "headline_source": self.headline_source,
            "plan": self.plan_summary,
            "policy": summarize(self.policy),
            "findings": [f.to_dict() for f in self.policy.findings],
            "cost": self.cost,
            "cost_estimates": [e.to_dict() for e in self.cost_estimates],
            "drift": self.drift.summary() if self.drift else None,
            "drift_items": [i.to_dict() for i in self.drift.items] if self.drift else [],
        }


class Reviewer:
    """Runs the full review pipeline over a parsed plan."""

    def __init__(
        self,
        region: str = "us-east-1",
        fail_on: Severity = Severity.HIGH,
        cost_threshold: float | None = None,
        suppressed: Iterable[str] | None = None,
        llm: SafeReviewer | None = None,
    ) -> None:
        self.region = region
        self.fail_on = fail_on
        # A monthly increase above this blocks the PR even if policy passes.
        self.cost_threshold = cost_threshold
        self.suppressed = list(suppressed or [])
        self.llm = llm if llm is not None else SafeReviewer(api_key=os.getenv("OPENAI_API_KEY"))
        self.catalog = Catalog(region=region)

    def review(
        self,
        plan: PlanSummary,
        live_state: dict[str, dict[str, Any]] | None = None,
        use_llm: bool = True,
    ) -> Review:
        policy = evaluate(plan, suppress=self.suppressed, fail_on=self.fail_on)

        estimates = [self.catalog.estimate(change) for change in plan]
        for change, estimate in zip(plan, estimates, strict=False):
            change.monthly_delta = estimate.delta
        cost = total_delta(estimates)
        cost["threshold"] = self.cost_threshold
        cost["exceeds_threshold"] = bool(
            self.cost_threshold is not None and cost["delta"] > self.cost_threshold
        )

        drift = None
        if live_state is not None:
            declared = {c.address: c.after for c in plan}
            drift = detect_drift(declared, live_state, {c.address: c.type for c in plan})

        verdict = self._resolve_verdict(policy, cost)

        context = {
            "plan": {
                "counts": plan.counts,
                "destructive": len(plan.destructive),
                "resource_types": sorted({c.type for c in plan}),
            },
            "verdict": verdict,
            "policy": summarize(policy),
            "top_findings": [
                {
                    "rule": f.rule_id,
                    "severity": f.severity.value,
                    "resource": f.resource,
                    "message": f.message,
                }
                for f in policy.findings[:6]
            ],
            "cost": cost,
            "drift": drift.summary() if drift else None,
        }

        if use_llm:
            headline, source = self.llm.summarize(context)
        else:
            headline, source = self.llm.template_headline(context), "template"

        return Review(
            plan_summary={
                "counts": plan.counts,
                "total_changes": len(plan),
                "destructive": len(plan.destructive),
                "terraform_version": plan.terraform_version,
            },
            policy=policy,
            cost=cost,
            cost_estimates=estimates,
            drift=drift,
            headline=headline,
            headline_source=source,
            verdict=verdict,
        )

    def _resolve_verdict(self, policy: PolicyResult, cost: dict) -> str:
        if any(f.severity is Severity.CRITICAL for f in policy.findings):
            return "fail"
        if any(
            f.severity.rank <= self.fail_on.rank and f.severity is not Severity.INFO for f in policy.findings
        ):
            return "fail"
        if cost.get("exceeds_threshold"):
            return "fail"
        if policy.findings:
            return "warn"
        return "pass"


# ---------------------------------------------------------------------------
# Markdown rendering
# ---------------------------------------------------------------------------


def render_pr_comment(review: Review, max_findings: int = 12) -> str:
    """Render a review as a GitHub PR comment.

    Constraints that shaped the layout:
    - The verdict must be visible without expanding anything (reviewers skim).
    - Blocking findings are always listed; the rest are collapsed.
    - Nothing is fabricated: every number traces to the review object.
    """
    policy = review.policy
    counts = review.plan_summary["counts"]
    lines: list[str] = [
        f"## DriftGuard plan review {VERDICT_BADGE.get(review.verdict, '')}",
        "",
        review.headline,
        "",
        "| | |",
        "| --- | --- |",
        f"| **Verdict** | `{review.verdict.upper()}` |",
        f"| **Posture score** | {policy.posture_score}/100 |",
        f"| **Changes** | +{counts.get('create', 0)} ~{counts.get('update', 0)} "
        f"-{counts.get('delete', 0)} !{counts.get('replace', 0)} |",
        f"| **Findings** | {len(policy.findings)} total, {len(policy.blocking)} blocking |",
        f"| **Monthly cost delta** | {_money(review.cost['delta'])} "
        f"({_money(review.cost['annualized_delta'])}/yr) |",
    ]

    if review.drift is not None:
        drift_summary = review.drift.summary()
        lines.append(
            f"| **Drift** | {drift_summary['drifted_resources']} resource(s), "
            f"highest risk `{drift_summary['highest_risk'] or 'none'}` |"
        )

    blocking = [f for f in policy.findings if f.severity.blocks_merge]
    if blocking:
        lines += ["", "### Blocking findings", ""]
        for finding in blocking[:max_findings]:
            lines.append(
                f"- {SEVERITY_EMOJI[finding.severity]} **{finding.rule_id} {finding.title}** "
                f"(`{finding.severity.value}`) — `{finding.resource}`"
            )
            lines.append(f"  - {finding.message}")
            if finding.remediation:
                lines.append(f"  - _Fix_: {finding.remediation}")

    advisory = [f for f in policy.findings if not f.severity.blocks_merge]
    if advisory:
        lines += [
            "",
            f"<details><summary>{len(advisory)} advisory finding(s)</summary>",
            "",
        ]
        for finding in advisory[:max_findings]:
            lines.append(
                f"- {SEVERITY_EMOJI[finding.severity]} **{finding.rule_id} {finding.title}** "
                f"(`{finding.severity.value}`) — `{finding.resource}`: {finding.message}"
            )
        if len(advisory) > max_findings:
            lines.append(f"- ...and {len(advisory) - max_findings} more")
        lines += ["", "</details>"]

    if review.cost_estimates:
        movers = sorted(review.cost_estimates, key=lambda e: abs(e.delta), reverse=True)[:5]
        movers = [e for e in movers if abs(e.delta) >= 1.0]
        if movers:
            lines += [
                "",
                "### Cost impact",
                "",
                "| Resource | Before | After | Delta |",
                "| --- | ---: | ---: | ---: |",
            ]
            for estimate in movers:
                lines.append(
                    f"| `{estimate.address}` | {_money(estimate.before_monthly)} | "
                    f"{_money(estimate.after_monthly)} | {_money(estimate.delta, signed=True)} |"
                )
            lines.append("")
            lines.append(
                "_Estimates use an embedded list-price catalog; they exclude data "
                "transfer, requests and any usage-based charges._"
            )

    if review.drift is not None and review.drift.is_drifted:
        lines += ["", "### Drift from live state", ""]
        for item in review.drift.items[:5]:
            lines.append(
                f"- `{item.risk.value}` **{item.address}** `{item.attribute}`: {item.declared} → {item.live}"
            )
            lines.append(f"  - {item.explanation}")

    lines += [
        "",
        "---",
        f"<sub>DriftGuard reviewed {review.plan_summary['total_changes']} change(s) against "
        f"{policy.rules_evaluated} policies. Headline: {review.headline_source}. "
        "Every number above is computed deterministically from the plan.</sub>",
    ]
    return "\n".join(lines)


def _money(value: float, signed: bool = False) -> str:
    if signed:
        return f"{'+' if value > 0 else ('-' if value < 0 else '')}${abs(value):,.2f}"
    return f"${value:,.2f}"


def _wrap(text: str, indent: str = "             ", width: int = 96) -> str:
    """Wrap a sentence for an 100-column terminal, keeping the block indent."""
    import textwrap

    return textwrap.fill(
        text,
        width=width,
        initial_indent=indent,
        subsequent_indent=indent,
        break_long_words=False,
        break_on_hyphens=False,
    )


def render_text(review: Review) -> str:
    """Terminal rendering for the CLI."""
    policy = review.policy
    bar = "=" * 78
    counts = review.plan_summary["counts"]
    out = [
        bar,
        f"  DriftGuard  |  verdict: {review.verdict.upper()}  |  posture: {policy.posture_score}/100",
        bar,
        f"  Changes     +{counts.get('create', 0)}  ~{counts.get('update', 0)}  "
        f"-{counts.get('delete', 0)}  !{counts.get('replace', 0)}",
        f"  Findings    {len(policy.findings)} total, {len(policy.blocking)} blocking",
        f"  Cost        {_money(review.cost['delta'], signed=True)}/mo "
        f"({_money(review.cost['annualized_delta'], signed=True)}/yr)",
        "",
        "  " + review.headline.replace("\n", "\n  "),
    ]
    if review.drift is not None:
        summary = review.drift.summary()
        out.append(
            f"\n  Drift       {summary['drifted_resources']} resource(s), "
            f"highest risk {summary['highest_risk'] or 'none'}"
        )

    if policy.findings:
        out += ["", "-" * 78, "  FINDINGS", "-" * 78]
        for finding in policy.findings:
            marker = "BLOCK" if finding.severity.blocks_merge else "advisory"
            out.append(f"  [{marker:8}] {finding.rule_id} {finding.severity.value:<8} {finding.resource}")
            out.append(_wrap(f"{finding.title}: {finding.message}"))
            if finding.remediation:
                out.append(_wrap(f"fix: {finding.remediation}"))

    movers = sorted(review.cost_estimates, key=lambda e: abs(e.delta), reverse=True)[:5]
    movers = [e for e in movers if abs(e.delta) >= 1.0]
    if movers:
        out += ["", "-" * 78, "  COST DRIVERS", "-" * 78]
        for estimate in movers:
            out.append(f"  {_money(estimate.delta, signed=True):>12}/mo  {estimate.address}")
            for driver in estimate.drivers[:2]:
                out.append(f"                            {driver}")

    out += [bar]
    out.append("  Markdown for a pull request: re-run with --format markdown")
    return "\n".join(out)

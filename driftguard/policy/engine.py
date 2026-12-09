"""Policy evaluation: run the ruleset over a plan and produce a verdict."""

from __future__ import annotations

import logging
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone

from ..plan import PlanSummary
from .ruleset import RULES, Finding, Rule, RuleCategory, Severity

logger = logging.getLogger(__name__)

# Posture score weights by severity.
_SEVERITY_WEIGHT = {
    Severity.CRITICAL: 15,
    Severity.HIGH: 8,
    Severity.MEDIUM: 4,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


@dataclass
class PolicyResult:
    findings: list[Finding] = field(default_factory=list)
    rules_evaluated: int = 0
    resources_evaluated: int = 0
    suppressed: list[dict] = field(default_factory=list)
    # A rule that raises is a bug in the rule, not in the plan. These are surfaced
    # (and asserted empty in tests) rather than swallowed.
    rule_errors: list[dict] = field(default_factory=list)

    @property
    def blocking(self) -> list[Finding]:
        return [f for f in self.findings if f.severity.blocks_merge]

    @property
    def counts_by_severity(self) -> dict[str, int]:
        counts = {severity.value: 0 for severity in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    @property
    def counts_by_category(self) -> dict[str, int]:
        counts = {category.value: 0 for category in RuleCategory}
        for finding in self.findings:
            counts[finding.category.value] += 1
        return counts

    @property
    def verdict(self) -> str:
        """`fail` if any critical/high finding exists, else `warn` or `pass`."""
        if any(f.severity is Severity.CRITICAL for f in self.findings):
            return "fail"
        if any(f.severity is Severity.HIGH for f in self.findings):
            return "fail"
        if self.findings:
            return "warn"
        return "pass"

    @property
    def posture_score(self) -> int:
        """0-100 compliance posture for this plan.

        Deliberately simple and monotonic: start at 100 and subtract a weighted
        penalty per finding, with diminishing penalty for repeated low-severity
        findings so one noisy rule cannot bury the score.
        """
        if not self.findings:
            return 100
        penalty = 0.0
        seen: dict[str, int] = {}
        for finding in self.findings:
            seen[finding.rule_id] = seen.get(finding.rule_id, 0) + 1
            occurrences = seen[finding.rule_id]
            weight = _SEVERITY_WEIGHT[finding.severity]
            # Repeated hits on the same rule count progressively less.
            penalty += weight / (1 + (occurrences - 1) * 0.5)
        return max(0, int(round(100 - penalty)))

    def of_category(self, category: RuleCategory) -> list[Finding]:
        return [f for f in self.findings if f.category is category]


def evaluate(
    plan: PlanSummary,
    rules: Sequence[Rule] | None = None,
    suppress: Iterable[str] | None = None,
    fail_on: Severity = Severity.HIGH,
) -> PolicyResult:
    """Evaluate every applicable rule against every resource in the plan.

    `suppress` accepts rule ids (`SEC004`) or resource-scoped ids
    (`SEC004:aws_security_group.public_alb`) so a team can acknowledge a known,
    deliberate exception without weakening the rule globally.
    """
    active_rules = list(rules if rules is not None else RULES)
    suppressed = {s.strip() for s in (suppress or []) if s and s.strip()}
    result = PolicyResult(rules_evaluated=len(active_rules), resources_evaluated=len(plan))

    for resource in plan:
        for rule in active_rules:
            if not rule.applies_to(resource):
                continue
            try:
                findings = rule.check(resource, rule)
            except Exception as exc:  # noqa: BLE001 - one bad rule must not kill the run
                logger.exception("policy rule %s raised on %s", rule.id, resource.address)
                result.rule_errors.append({"rule": rule.id, "resource": resource.address, "error": repr(exc)})
                continue

            for finding in findings or []:
                scoped = f"{rule.id}:{resource.address}"
                if rule.id in suppressed or scoped in suppressed:
                    result.suppressed.append(
                        {
                            "rule": rule.id,
                            "resource": resource.address,
                            "reason": "suppressed by policy",
                        }
                    )
                    continue
                result.findings.append(finding)

    result.findings.sort(key=lambda f: (f.severity.rank, f.rule_id, f.resource))
    return result


def summarize(result: PolicyResult) -> dict:
    return {
        "verdict": result.verdict,
        "posture_score": result.posture_score,
        "rules_evaluated": result.rules_evaluated,
        "resources_evaluated": result.resources_evaluated,
        "total_findings": len(result.findings),
        "blocking_findings": len(result.blocking),
        "by_severity": result.counts_by_severity,
        "by_category": result.counts_by_category,
        "suppressed": len(result.suppressed),
        "suppressed_rules": sorted({item["rule"] for item in result.suppressed}),
        "rule_errors": len(result.rule_errors),
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
    }

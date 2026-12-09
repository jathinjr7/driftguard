"""DriftGuard CLI.

    driftguard review fixtures/plan-risky.json
    driftguard review plan.json --format markdown --cost-threshold 300
    driftguard review plan.json --format json --fail-on medium
    driftguard drift fixtures/drift-sample.json
    driftguard rules
    driftguard serve --port 8080

Exit codes: 0 = pass, 1 = policy fail (or cost threshold breached), 2 = usage/parse error.
"""

from __future__ import annotations

import argparse
import json
import sys
import textwrap
from pathlib import Path

from .drift import detect_drift
from .plan import PlanFormatError, load_plan
from .policy import RULES, Severity
from .review import Reviewer, render_pr_comment, render_text

__version__ = "2.0.0"


def _short(value: object, limit: int = 44) -> str:
    """Render a value for a one-line diff, truncating nested structures."""
    if isinstance(value, bool):
        return "true" if value else "false"
    text = json.dumps(value, default=str) if isinstance(value, (dict, list)) else str(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def cmd_review(args: argparse.Namespace) -> int:
    try:
        plan = load_plan(args.plan)
    except FileNotFoundError:
        print(f"error: no such file: {args.plan}", file=sys.stderr)
        return 2
    except (json.JSONDecodeError, PlanFormatError) as exc:
        print(f"error: could not parse plan: {exc}", file=sys.stderr)
        return 2

    live_state = None
    if args.live_state:
        payload = json.loads(Path(args.live_state).read_text())
        live_state = payload.get("live", payload)

    reviewer = Reviewer(
        region=args.region,
        fail_on=Severity(args.fail_on),
        cost_threshold=args.cost_threshold,
        suppressed=args.suppress,
    )
    review = reviewer.review(plan, live_state=live_state, use_llm=args.llm)

    if args.format == "json":
        print(json.dumps(review.to_dict(), indent=2, default=str))
    elif args.format == "markdown":
        print(render_pr_comment(review))
    else:
        print(render_text(review))

    if review.policy.rule_errors:
        print(
            f"warning: {len(review.policy.rule_errors)} policy rule(s) raised internally; "
            "this is a bug in DriftGuard, not in your plan",
            file=sys.stderr,
        )
    return 1 if review.verdict == "fail" else 0


def cmd_drift(args: argparse.Namespace) -> int:
    payload = json.loads(Path(args.file).read_text())
    report = detect_drift(
        payload.get("declared", {}),
        payload.get("live", {}),
        payload.get("resource_types", {}),
    )
    if args.format == "json":
        print(
            json.dumps({"summary": report.summary(), "items": [i.to_dict() for i in report.items]}, indent=2)
        )
    else:
        summary = report.summary()
        print("=" * 74)
        print(
            f"  Drift  |  {summary['drifted_resources']} resource(s)  |  "
            f"highest risk: {summary['highest_risk'] or 'none'}"
        )
        print("=" * 74)
        if not report.items:
            print("  No drift detected.")
        for item in report.items:
            print(f"\n  [{item.risk.value.upper():8}] {item.address}")
            print(f"             {item.attribute}: {_short(item.declared)} -> {_short(item.live)}")
            print(
                textwrap.fill(
                    item.explanation,
                    width=96,
                    initial_indent="             ",
                    subsequent_indent="             ",
                    break_long_words=False,
                    break_on_hyphens=False,
                )
            )
    return 1 if report.items else 0


def cmd_rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        print(
            json.dumps(
                [
                    {
                        "id": r.id,
                        "title": r.title,
                        "severity": r.severity.value,
                        "category": r.category.value,
                        "resources": list(r.resource_types),
                        "framework": r.framework,
                        "control": r.control,
                    }
                    for r in RULES
                ],
                indent=2,
            )
        )
        return 0
    current = None
    for rule in sorted(RULES, key=lambda r: (r.category.value, r.id)):
        if rule.category.value != current:
            current = rule.category.value
            print(f"\n{rule.category.value.upper()}")
        print(f"  {rule.id:8} {rule.severity.value:8} {rule.title}")
        if rule.framework:
            print(f"           {rule.framework} {rule.control}")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    uvicorn.run("driftguard.app:app", host=args.host, port=args.port, reload=args.reload)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="driftguard", description="Terraform plan policy and drift review")
    parser.add_argument("--version", action="version", version=f"driftguard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    review = sub.add_parser("review", help="review a terraform plan JSON")
    review.add_argument("plan", help="output of `terraform show -json`")
    review.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    review.add_argument("--region", default="us-east-1")
    review.add_argument("--fail-on", choices=[s.value for s in Severity], default="high")
    review.add_argument(
        "--cost-threshold",
        type=float,
        default=None,
        help="block when the monthly cost increase exceeds this many USD",
    )
    review.add_argument(
        "--suppress", nargs="*", default=[], help="rule ids or rule:resource pairs to acknowledge"
    )
    review.add_argument("--live-state", help="JSON {declared, live} for drift in the same review")
    review.add_argument("--llm", action="store_true", help="allow LLM headline (needs OPENAI_API_KEY)")
    review.set_defaults(func=cmd_review)

    drift = sub.add_parser("drift", help="compare declared state against live state")
    drift.add_argument("file", help="JSON with 'declared' and 'live' maps")
    drift.add_argument("--format", choices=["text", "json"], default="text")
    drift.set_defaults(func=cmd_drift)

    rules = sub.add_parser("rules", help="list the policy ruleset")
    rules.add_argument("--format", choices=["text", "json"], default="text")
    rules.set_defaults(func=cmd_rules)

    serve = sub.add_parser("serve", help="run the HTTP API")
    serve.add_argument("--host", default="0.0.0.0")
    serve.add_argument("--port", type=int, default=8080)
    serve.add_argument("--reload", action="store_true")
    serve.set_defaults(func=cmd_serve)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

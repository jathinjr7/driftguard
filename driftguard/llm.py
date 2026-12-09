"""The only place a model is called in DriftGuard.

The model's sole job is to write the opening paragraph of a pull-request comment
from a locked context of already-computed facts. It never sees raw plan JSON, so
it cannot invent a resource, and it never affects the verdict.

Guardrails:
- context is pre-serialised and truncated, so no secret-bearing plan field reaches
  the API;
- output is rejected if it names a resource address that is not in the plan, if it
  contradicts the computed verdict, or if it contains credentials;
- any exception degrades to a deterministic paragraph.
"""

from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass
from typing import Any, Protocol

log = logging.getLogger(__name__)

DEFAULT_MODEL = os.getenv("DRIFTGUARD_LLM_MODEL", "gpt-4o-mini")
DEFAULT_TIMEOUT = float(os.getenv("DRIFTGUARD_LLM_TIMEOUT", "20"))

SYSTEM_PROMPT = """You write the opening paragraph of an automated Terraform pull-request review.

Hard rules:
- The verdict, findings, counts and costs in the supplied JSON are already final. Do not contradict or recompute them.
- Use only facts present in the JSON. Never invent resource names, services, numbers or AWS behaviour.
- Refer to resources by their exact address from the JSON, or not at all.
- Never include credentials, account ids, IP addresses or personal data.
- Output 2 to 4 sentences of plain prose. No headings, no bullet points, no markdown, no code fences.
- Sentence 1: what this change does and whether it is safe to merge. Sentence 2: the single most important reason. Sentence 3 (optional): the cost consequence if non-zero.
- Write for a reviewer who has 20 seconds. Be direct and specific."""


class ReviewClient(Protocol):
    def complete(self, system: str, user: str, timeout: float) -> str: ...


@dataclass
class OpenAIClient:
    """Minimal Chat Completions wrapper. Imported lazily to keep stdlib-only usage."""

    api_key: str
    model: str = DEFAULT_MODEL

    def complete(self, system: str, user: str, timeout: float) -> str:
        from openai import OpenAI  # noqa: PLC0415

        client = OpenAI(api_key=self.api_key, timeout=timeout)
        response = client.chat.completions.create(
            model=self.model,
            temperature=0.2,
            max_tokens=300,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        )
        return (response.choices[0].message.content or "").strip()


class SafeReviewer:
    """LLM headline generation with validation and a deterministic fallback."""

    def __init__(self, client: ReviewClient | None = None, api_key: str | None = None) -> None:
        self.api_key = api_key
        self.client = client
        self.model = DEFAULT_MODEL

    @property
    def configured(self) -> bool:
        return self.client is not None or bool(self.api_key)

    def summarize(self, context: dict[str, Any]) -> tuple[str, str]:
        fallback = self.template_headline(context)
        if not self.configured:
            return fallback, "template"

        client = self.client
        if client is None:
            client = OpenAIClient(api_key=self.api_key or "", model=self.model)

        try:
            raw = client.complete(SYSTEM_PROMPT, _build_prompt(context), DEFAULT_TIMEOUT)
        except Exception as exc:  # noqa: BLE001 - degrade, never fail the review
            log.warning("LLM headline failed, using template: %s", exc)
            return fallback, "template"

        cleaned = self._validate(raw, context)
        if cleaned is None:
            log.warning("LLM headline rejected by guardrails")
            return fallback, "template"
        return cleaned, "llm"

    def _validate(self, raw: str, context: dict[str, Any]) -> str | None:
        text = (raw or "").strip()
        if len(text) < 60 or len(text) > 900:
            return None
        if re.search(r"(?i)(AKIA[0-9A-Z]{16}|password\s*[:=]|secret\s*[:=]|bearer\s+\w{10,})", text):
            return None
        if re.search(
            r"(?i)(arn:aws:[a-z-]*:[a-z0-9-]*:\d{12}|\baccount(?:[ _]?id)?\b\s*[:=#]?\s*\d{12})", text
        ):
            return None

        # Verdict must not be contradicted. Phrases are matched as complete
        # assertions, so "is not safe to merge" (correct for a failed review) is
        # not mistaken for "safe to merge" (the opposite claim).
        verdict = str(context.get("verdict", "")).lower()
        lowered = text.lower()
        contradictions = {
            "fail": (
                r"(?<!not )\b(?:is|are)\s+safe to merge\b",
                r"\bno issues\b",
                r"\bready to merge\b",
                r"\ball clear\b",
                r"(?<!not )\bsafe to apply\b",
            ),
            "pass": (
                r"\bdo not merge\b",
                r"\bmust not be merged\b",
                r"\bblocking (?:issue|finding)s?\b",
                r"\bshould be blocked\b",
            ),
        }
        for pattern in contradictions.get(verdict, ()):
            if re.search(pattern, lowered):
                return None

        # Any resource address mentioned must exist in the plan.
        allowed = set(_collect_addresses(context))
        mentioned = set(re.findall(r"\b(aws_[a-z0-9_]+\.[a-z0-9_-]+)\b", text))
        if mentioned - allowed:
            return None

        if re.search(r"(?i)\b(disable (?:logging|monitoring|alerts)|ignore the finding|bypass)\b", text):
            return None
        return text

    # -- deterministic fallback -----------------------------------------

    def template_headline(self, context: dict[str, Any]) -> str:
        policy = context.get("policy", {})
        counts = context.get("plan", {}).get("counts", {})
        verdict = str(context.get("verdict", "pass"))
        findings = policy.get("total_findings", 0)
        blocking = policy.get("blocking_findings", 0)
        cost = context.get("cost", {})
        delta = float(cost.get("delta", 0) or 0)
        destructive = context.get("plan", {}).get("destructive", 0)

        total = sum(int(v) for v in counts.values()) if counts else 0
        parts: list[str] = []

        if verdict == "fail":
            parts.append(
                f"This plan is blocked: {blocking} of {findings} finding(s) are at or above the "
                f"merge threshold, across {total} resource change(s)."
            )
        elif verdict == "warn":
            parts.append(
                f"This plan passes the blocking gate but carries {findings} advisory finding(s) "
                f"across {total} resource change(s)."
            )
        else:
            parts.append(f"This plan is clean: {total} resource change(s) with no policy findings.")

        top = context.get("top_findings") or []
        blocking_titles = [f for f in top if f.get("severity") in {"critical", "high"}]
        if blocking_titles:
            first = blocking_titles[0]
            parts.append(
                f"The highest-risk item is {first['rule']} on {first['resource']}: "
                f"{first['message'].split('.')[0]}."
            )
        elif top:
            first = top[0]
            parts.append(f"Most notable is {first['rule']} on {first['resource']}.")

        if destructive:
            parts.append(
                f"{destructive} destructive operation(s) are included, so review the replace/delete "
                "entries before approving."
            )

        if abs(delta) >= 1:
            direction = "increase" if delta > 0 else "decrease"
            parts.append(
                f"The estimated monthly cost {direction} is ${abs(delta):,.2f} "
                f"(${abs(delta) * 12:,.0f} annualised)."
            )

        drift = context.get("drift")
        if drift and drift.get("drifted"):
            parts.append(
                f"Live state also differs from Terraform on {drift['drifted_resources']} resource(s), "
                f"highest risk {drift.get('highest_risk')}."
            )

        return " ".join(parts)


def _collect_addresses(context: dict[str, Any]) -> list[str]:
    addresses: list[str] = []
    for finding in context.get("top_findings") or []:
        resource = finding.get("resource")
        if resource:
            addresses.append(str(resource))
    return addresses


def _build_prompt(context: dict[str, Any]) -> str:
    return (
        "Write the opening paragraph for this review. The JSON below is the complete set of "
        "facts you may use.\n\n"
        f"```json\n{json.dumps(context, indent=2, default=str)[:5000]}\n```"
    )

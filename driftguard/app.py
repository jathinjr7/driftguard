"""FastAPI surface for DriftGuard.

Two ways in:
- `POST /api/v1/review` with a plan document in the body (CI pipes the output of
  `terraform show -json` straight in).
- `POST /api/v1/review/fixture/{name}` to exercise the bundled scenarios.

`POST /api/v1/github/webhook` is a stub-shaped real handler: it verifies the
optional HMAC signature, reviews the plan it is given, and returns the exact
markdown to post back as a PR comment.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import time
import uuid
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .drift import detect_drift
from .plan import PlanFormatError, parse_plan
from .policy import RULES, Severity
from .review import Reviewer, render_pr_comment

log = logging.getLogger("driftguard")
FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"

MAX_BODY_BYTES = 8 * 1024 * 1024


class ReviewOptions(BaseModel):
    # Rejecting unknown keys keeps a typo like `cost_treshold` from silently
    # disabling a guard the caller thought was active.
    model_config = ConfigDict(extra="forbid")

    region: str = "us-east-1"
    fail_on: Severity = Severity.HIGH
    cost_threshold: float | None = Field(default=None, ge=0)
    suppress: list[str] = Field(default_factory=list)
    use_llm: bool = False
    live_state: dict | None = None


class DriftRequest(BaseModel):
    declared: dict[str, dict]
    live: dict[str, dict]
    resource_types: dict[str, str] = Field(default_factory=dict)


def create_app(reviewer_factory=None) -> FastAPI:
    app = FastAPI(
        title="DriftGuard",
        version="2.0.0",
        summary="Terraform plan policy, cost and drift review",
        description=(
            "Reviews a Terraform plan against security, reliability, cost and hygiene "
            "policies, estimates the monthly cost delta, and renders a pull-request "
            "comment. All decisions are deterministic; an LLM may only write the "
            "opening paragraph."
        ),
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[o.strip() for o in os.getenv("DRIFTGUARD_CORS_ORIGINS", "*").split(",")],
        allow_methods=["GET", "POST"],
        allow_headers=["*"],
    )

    def build_reviewer(options: ReviewOptions) -> Reviewer:
        if reviewer_factory is not None:
            return reviewer_factory(options)
        return Reviewer(
            region=options.region,
            fail_on=options.fail_on,
            cost_threshold=options.cost_threshold,
            suppressed=options.suppress,
        )

    @app.middleware("http")
    async def observability(request: Request, call_next):
        started = time.perf_counter()
        request_id = request.headers.get("x-request-id") or uuid.uuid4().hex[:12]
        response = await call_next(request)
        response.headers["x-request-id"] = request_id
        response.headers["x-response-time-ms"] = str(round((time.perf_counter() - started) * 1000, 1))
        return response

    @app.get("/health", tags=["ops"])
    def health():
        return {
            "status": "ok",
            "version": "2.0.0",
            "rules": len(RULES),
            "llm_configured": bool(os.getenv("OPENAI_API_KEY")),
        }

    @app.get("/api/v1/rules", tags=["reference"])
    def list_rules():
        return [
            {
                "id": rule.id,
                "title": rule.title,
                "description": rule.description,
                "severity": rule.severity.value,
                "category": rule.category.value,
                "resource_types": list(rule.resource_types),
                "remediation": rule.remediation,
                "framework": rule.framework,
                "control": rule.control,
            }
            for rule in RULES
        ]

    @app.get("/api/v1/fixtures", tags=["reference"])
    def list_fixtures():
        if not FIXTURES.exists():
            return []
        return sorted(p.stem for p in FIXTURES.glob("plan-*.json"))

    def split_options(document: object, query_params) -> tuple[object, ReviewOptions]:
        """Accept either a bare plan or an envelope.

        `{"plan": {...}, "options": {...}}` is what CI sends, because it keeps the
        review knobs next to the artifact. A bare plan document is also accepted,
        with the knobs supplied as query parameters.
        """
        if isinstance(document, dict) and isinstance(document.get("plan"), (dict, list)):
            try:
                return document["plan"], ReviewOptions(**(document.get("options") or {}))
            except ValidationError as exc:
                raise HTTPException(status_code=422, detail=exc.errors()) from exc
        raw = {k: v for k, v in query_params.items() if k in ReviewOptions.model_fields}
        if "suppress" in raw:
            raw["suppress"] = [item for item in raw["suppress"].split(",") if item]
        try:
            return document, ReviewOptions(**raw)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=exc.errors()) from exc

    @app.post("/api/v1/review", tags=["review"])
    async def review(request: Request):
        raw = await request.body()
        if len(raw) > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="Plan exceeds the 8 MB review limit.")
        if not raw:
            raise HTTPException(status_code=422, detail="A Terraform plan JSON body is required.")
        try:
            document = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail=f"Body is not valid JSON: {exc.msg}") from exc
        try:
            document, opts = split_options(document, request.query_params)
            plan = parse_plan(document)
        except PlanFormatError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        result = build_reviewer(opts).review(plan, live_state=opts.live_state, use_llm=opts.use_llm)
        return result.to_dict()

    @app.post("/api/v1/review/fixture/{name}", tags=["review"])
    def review_fixture(name: str, options: ReviewOptions | None = None):
        if not name.replace("-", "").replace("_", "").isalnum():
            raise HTTPException(status_code=400, detail="Invalid fixture name.")
        path = FIXTURES / f"{name}.json"
        if not path.is_file():
            raise HTTPException(status_code=404, detail=f"No fixture named '{name}'.")
        plan = parse_plan(json.loads(path.read_text()))
        opts = options or ReviewOptions()
        return build_reviewer(opts).review(plan, use_llm=opts.use_llm).to_dict()

    @app.post("/api/v1/drift", tags=["drift"])
    def drift(payload: DriftRequest):
        report = detect_drift(payload.declared, payload.live, payload.resource_types)
        return {"summary": report.summary(), "items": [i.to_dict() for i in report.items]}

    @app.post("/api/v1/render/comment", tags=["render"])
    async def render_comment(request: Request):
        """Same review, returned as the markdown to post on a PR."""
        try:
            document = json.loads(await request.body())
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail=f"Body is not valid JSON: {exc.msg}") from exc
        document, opts = split_options(document, request.query_params)
        try:
            plan = parse_plan(document)
        except PlanFormatError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        review_result = build_reviewer(opts).review(plan, use_llm=opts.use_llm)
        return PlainTextResponse(render_pr_comment(review_result))

    @app.post("/api/v1/github/webhook", tags=["integrations"])
    async def github_webhook(request: Request):
        """Accept a plan payload from a GitHub Actions step and return the comment.

        If `GITHUB_WEBHOOK_SECRET` is set, the `x-hub-signature-256` header must
        match, so this endpoint cannot be used as an open proxy.
        """
        raw = await request.body()
        secret = os.getenv("GITHUB_WEBHOOK_SECRET")
        if secret:
            signature = request.headers.get("x-hub-signature-256", "")
            expected = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(signature, expected):
                raise HTTPException(status_code=401, detail="Invalid webhook signature.")

        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail="Body must be JSON.") from exc

        plan_document = payload.get("plan", payload)
        try:
            plan = parse_plan(plan_document)
        except PlanFormatError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        options = ReviewOptions(**{k: v for k, v in payload.items() if k in ReviewOptions.model_fields})
        result = build_reviewer(options).review(plan, use_llm=options.use_llm)
        return {
            "verdict": result.verdict,
            "comment": render_pr_comment(result),
            "summary": {
                "findings": len(result.policy.findings),
                "blocking": len(result.policy.blocking),
                "cost_delta": result.cost["delta"],
            },
        }

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        log.exception("unhandled error on %s", request.url.path)
        return JSONResponse(status_code=500, content={"detail": "Internal error. See server logs."})

    return app


app = create_app()

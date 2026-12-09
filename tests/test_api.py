"""Tests for the HTTP API."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from driftguard.app import app, create_app

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
RISKY = json.loads((FIXTURES / "plan-risky.json").read_text())
CLEAN = json.loads((FIXTURES / "plan-clean.json").read_text())
DRIFT = json.loads((FIXTURES / "drift-sample.json").read_text())


@pytest.fixture()
def client():
    return TestClient(app)


class TestHealthAndReference:
    def test_health(self, client):
        body = client.get("/health").json()
        assert body["status"] == "ok"
        assert body["version"] == "2.0.0"
        assert body["rules"] == 24
        assert body["llm_configured"] is False

    def test_rules_are_listed(self, client):
        rules = client.get("/api/v1/rules").json()
        assert len(rules) == 24
        assert {r["id"] for r in rules} >= {"SEC001", "DST001", "COST001"}
        assert all(r["severity"] in {"critical", "high", "medium", "low", "info"} for r in rules)
        assert all(r["remediation"] for r in rules)

    def test_fixtures_are_discovered(self, client):
        names = client.get("/api/v1/fixtures").json()
        assert "plan-risky" in names and "plan-clean" in names

    def test_response_carries_request_id(self, client):
        response = client.get("/health", headers={"x-request-id": "abc-123"})
        assert response.headers["x-request-id"] == "abc-123"
        assert float(response.headers["x-response-time-ms"]) >= 0

    def test_request_id_is_generated_when_absent(self, client):
        assert len(client.get("/health").headers["x-request-id"]) == 12


class TestReviewEndpoint:
    def test_bare_plan_is_reviewed(self, client):
        body = client.post("/api/v1/review", content=json.dumps(RISKY)).json()
        assert body["verdict"] == "fail"
        assert body["policy"]["posture_score"] == 2

    def test_envelope_with_options(self, client):
        body = client.post(
            "/api/v1/review",
            json={"plan": CLEAN, "options": {"cost_threshold": 1.0}},
        ).json()
        assert body["verdict"] == "fail"
        assert body["cost"]["exceeds_threshold"] is True

    def test_query_parameters_configure_the_review(self, client):
        body = client.post("/api/v1/review?fail_on=medium", content=json.dumps(RISKY)).json()
        assert body["verdict"] == "fail"

    def test_suppression_via_query_string(self, client):
        body = client.post("/api/v1/review?suppress=SEC001,DST001", content=json.dumps(RISKY)).json()
        assert body["policy"]["suppressed"] >= 2
        assert {"SEC001", "DST001"} <= set(body["policy"]["suppressed_rules"])
        assert not {"SEC001", "DST001"} & {f["rule_id"] for f in body["findings"]}

    def test_live_state_enables_drift(self, client):
        body = client.post(
            "/api/v1/review",
            json={"plan": CLEAN, "options": {"live_state": DRIFT["live"]}},
        ).json()
        assert body["drift"] is not None
        assert body["drift"]["drifted"] is True

    def test_clean_plan_passes(self, client):
        body = client.post("/api/v1/review", content=json.dumps(CLEAN)).json()
        assert body["verdict"] == "pass"

    def test_invalid_json_is_a_400(self, client):
        response = client.post("/api/v1/review", content="{not json")
        assert response.status_code == 400

    def test_wrong_shape_is_a_422(self, client):
        response = client.post("/api/v1/review", json={"hello": "world"})
        assert response.status_code == 422
        assert "resource_changes" in response.json()["detail"]

    def test_empty_body_is_a_422(self, client):
        assert client.post("/api/v1/review").status_code == 422

    def test_unknown_option_is_a_422(self, client):
        response = client.post("/api/v1/review", json={"plan": RISKY, "options": {"nonsense": 1}})
        assert response.status_code == 422

    def test_bad_option_value_is_a_422(self, client):
        response = client.post("/api/v1/review", json={"plan": RISKY, "options": {"fail_on": "sometimes"}})
        assert response.status_code == 422

    def test_cost_threshold_is_reported_in_the_response(self, client):
        body = client.post(
            "/api/v1/review",
            json={"plan": RISKY, "options": {"cost_threshold": 300}},
        ).json()
        assert body["cost"]["exceeds_threshold"] is True


class TestFixtureEndpoint:
    def test_risky_fixture(self, client):
        body = client.post("/api/v1/review/fixture/plan-risky").json()
        assert body["verdict"] == "fail"
        assert body["policy"]["blocking_findings"] == 8
        assert len(body["findings"]) == 16

    def test_clean_fixture(self, client):
        body = client.post("/api/v1/review/fixture/plan-clean").json()
        assert body["verdict"] == "pass"

    def test_unknown_fixture_is_404(self, client):
        assert client.post("/api/v1/review/fixture/nope").status_code == 404

    def test_path_traversal_is_rejected(self, client):
        response = client.post("/api/v1/review/fixture/..%2F..%2Fetc")
        assert response.status_code in {400, 404}

    def test_options_apply_to_fixtures(self, client):
        body = client.post("/api/v1/review/fixture/plan-clean", json={"cost_threshold": 1.0}).json()
        assert body["verdict"] == "fail"


class TestDriftEndpoint:
    def test_drift_is_detected(self, client):
        body = client.post("/api/v1/drift", json=DRIFT).json()
        assert body["summary"]["drifted"] is True
        assert body["summary"]["highest_risk"] == "critical"
        assert any("customer_exports" in item["address"] for item in body["items"])

    def test_no_drift(self, client):
        body = client.post(
            "/api/v1/drift", json={"declared": {"a": {"x": 1}}, "live": {"a": {"x": 1}}}
        ).json()
        assert body["summary"]["drifted"] is False
        assert body["items"] == []

    def test_missing_fields_are_a_422(self, client):
        assert client.post("/api/v1/drift", json={}).status_code == 422


class TestRenderEndpoint:
    def test_markdown_is_returned(self, client):
        response = client.post("/api/v1/render/comment", json={"plan": RISKY})
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/plain")
        assert "DriftGuard plan review" in response.text

    def test_bare_plan_with_query_options(self, client):
        response = client.post("/api/v1/render/comment?cost_threshold=300", content=json.dumps(RISKY))
        assert response.status_code == 200
        assert "`FAIL`" in response.text


class TestWebhook:
    def test_without_secret_the_comment_is_returned(self, client, monkeypatch):
        monkeypatch.delenv("GITHUB_WEBHOOK_SECRET", raising=False)
        response = client.post("/api/v1/github/webhook", json={"plan": RISKY})
        assert response.status_code == 200
        body = response.json()
        assert body["verdict"] == "fail"
        assert "DriftGuard plan review" in body["comment"]
        assert body["summary"]["blocking"] == 8

    def test_invalid_signature_is_rejected(self, client, monkeypatch):
        monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "s3cret")
        response = client.post(
            "/api/v1/github/webhook",
            json={"plan": RISKY},
            headers={"x-hub-signature-256": "sha256=" + "0" * 64},
        )
        assert response.status_code == 401

    def test_valid_signature_is_accepted(self, client, monkeypatch):
        monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "s3cret")
        raw = json.dumps({"plan": RISKY}).encode()
        signature = "sha256=" + hmac.new(b"s3cret", raw, hashlib.sha256).hexdigest()
        response = client.post(
            "/api/v1/github/webhook",
            content=raw,
            headers={"x-hub-signature-256": signature, "content-type": "application/json"},
        )
        assert response.status_code == 200

    def test_missing_signature_is_rejected_when_configured(self, client, monkeypatch):
        monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "s3cret")
        assert client.post("/api/v1/github/webhook", json={"plan": RISKY}).status_code == 401

    def test_non_json_body_is_a_400(self, client, monkeypatch):
        monkeypatch.delenv("GITHUB_WEBHOOK_SECRET", raising=False)
        assert client.post("/api/v1/github/webhook", content="nope").status_code == 400


class TestAppFactory:
    def test_custom_reviewer_factory_is_used(self):
        class Stub:
            def review(self, plan, live_state=None, use_llm=False):
                from driftguard.policy import PolicyResult
                from driftguard.review import Review

                return Review(
                    verdict="pass",
                    headline="stub",
                    headline_source="template",
                    policy=PolicyResult(),
                    cost={},
                    plan_summary={},
                )

        app = create_app(reviewer_factory=lambda options: Stub())
        client = TestClient(app)
        assert client.post("/api/v1/review/fixture/plan-risky").json()["verdict"] == "pass"

    def test_cors_is_enabled(self):
        response = TestClient(app).options(
            "/api/v1/review",
            headers={"Origin": "https://example.com", "Access-Control-Request-Method": "POST"},
        )
        assert response.status_code in {200, 204}

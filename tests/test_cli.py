"""Tests for the command-line interface."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from driftguard.cli import build_parser, main

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
RISKY = str(FIXTURES / "plan-risky.json")
CLEAN = str(FIXTURES / "plan-clean.json")
DRIFT = str(FIXTURES / "drift-sample.json")


def run(capsys, *argv):
    code = main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


class TestReviewCommand:
    def test_risky_plan_fails_with_exit_code_one(self, capsys):
        code, out, _ = run(capsys, "review", RISKY)
        assert code == 1
        assert "SEC001" in out
        assert "FAIL" in out.upper()

    def test_clean_plan_exits_zero(self, capsys):
        code, out, _ = run(capsys, "review", CLEAN)
        assert code == 0
        assert "PASS" in out.upper()

    def test_json_format_is_parseable(self, capsys):
        code, out, _ = run(capsys, "review", RISKY, "--format", "json")
        payload = json.loads(out)
        assert code == 1
        assert payload["verdict"] == "fail"
        assert payload["policy"]["total_findings"] == 16
        assert payload["cost"]["delta"] == 1593.95

    def test_markdown_format(self, capsys):
        _, out, _ = run(capsys, "review", RISKY, "--format", "markdown")
        assert out.startswith("## DriftGuard plan review")
        assert "Blocking findings" in out

    def test_text_format_includes_cost(self, capsys):
        _, out, _ = run(capsys, "review", RISKY)
        assert "COST DRIVERS" in out
        assert "COST" in out

    def test_cost_threshold_overrides_a_passing_plan(self, capsys):
        code, _, _ = run(capsys, "review", CLEAN, "--cost-threshold", "1")
        assert code == 1

    def test_high_threshold_leaves_the_risky_plan_failing(self, capsys):
        code, out, _ = run(capsys, "review", RISKY, "--cost-threshold", "999999")
        assert code == 1

    def test_fail_on_info_is_stricter(self, capsys):
        code, _, _ = run(capsys, "review", CLEAN, "--fail-on", "info")
        assert code == 0  # the clean plan has no findings at all

    def test_region_changes_the_cost_estimate(self, capsys):
        _, out_us, _ = run(capsys, "review", RISKY, "--format", "json", "--region", "us-east-1")
        _, out_in, _ = run(capsys, "review", RISKY, "--format", "json", "--region", "ap-south-1")
        assert json.loads(out_us)["cost"]["delta"] != json.loads(out_in)["cost"]["delta"]

    def test_suppress_acknowledges_a_finding(self, capsys):
        _, out, _ = run(capsys, "review", RISKY, "--format", "json", "--suppress", "SEC001")
        payload = json.loads(out)
        assert payload["policy"]["suppressed"] >= 1
        assert "SEC001" not in {f["rule_id"] for f in payload["findings"]}

    def test_live_state_adds_drift(self, capsys):
        _, out, _ = run(capsys, "review", CLEAN, "--format", "json", "--live-state", DRIFT)
        payload = json.loads(out)
        assert payload["drift"]["drifted"] is True

    def test_llm_flag_without_a_key_still_works(self, capsys):
        code, out, _ = run(capsys, "review", RISKY, "--format", "json", "--llm")
        payload = json.loads(out)
        assert code == 1
        assert payload["headline_source"] == "template"

    def test_missing_file_is_exit_two(self, capsys):
        code, _, err = run(capsys, "review", "/nope/missing.json")
        assert code == 2
        assert "no such file" in err

    def test_unparseable_file_is_exit_two(self, capsys, tmp_path):
        bad = tmp_path / "bad.json"
        bad.write_text("{oops")
        code, _, err = run(capsys, "review", str(bad))
        assert code == 2
        assert "could not parse" in err

    def test_wrong_document_shape_is_exit_two(self, capsys, tmp_path):
        bad = tmp_path / "bad.json"
        bad.write_text(json.dumps({"nope": True}))
        code, _, err = run(capsys, "review", str(bad))
        assert code == 2


class TestDriftCommand:
    def test_drift_is_reported(self, capsys):
        code, out, _ = run(capsys, "drift", DRIFT)
        assert code == 1
        assert "SECURITY" in out or "CRITICAL" in out
        assert "customer_exports" in out

    def test_no_drift_exits_zero(self, capsys, tmp_path):
        path = tmp_path / "same.json"
        path.write_text(json.dumps({"declared": {"a": {"x": 1}}, "live": {"a": {"x": 1}}}))
        code, out, _ = run(capsys, "drift", str(path))
        assert code == 0
        assert "No drift detected" in out

    def test_json_format(self, capsys):
        _, out, _ = run(capsys, "drift", DRIFT, "--format", "json")
        payload = json.loads(out)
        assert payload["summary"]["drifted"] is True
        assert len(payload["items"]) == payload["summary"]["total_differences"]


class TestRulesCommand:
    def test_rules_text(self, capsys):
        code, out, _ = run(capsys, "rules")
        assert code == 0
        assert "SEC001" in out
        assert "COST" in out

    def test_rules_json(self, capsys):
        _, out, _ = run(capsys, "rules", "--format", "json")
        rules = json.loads(out)
        assert len(rules) == 24
        assert all({"id", "title", "severity", "category"} <= set(r) for r in rules)


class TestParser:
    def test_version(self, capsys):
        with pytest.raises(SystemExit) as exc:
            build_parser().parse_args(["--version"])
        assert exc.value.code == 0
        assert "driftguard 2.0.0" in capsys.readouterr().out

    def test_unknown_command_is_rejected(self):
        with pytest.raises(SystemExit) as exc:
            build_parser().parse_args(["teleport"])
        assert exc.value.code == 2

    def test_bad_fail_on_value_is_rejected(self):
        with pytest.raises(SystemExit):
            build_parser().parse_args(["review", RISKY, "--fail-on", "perhaps"])

    def test_bad_format_is_rejected(self):
        with pytest.raises(SystemExit):
            build_parser().parse_args(["review", RISKY, "--format", "yaml"])

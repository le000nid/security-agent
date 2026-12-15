"""Red/Blue strategy integration with saved local evidence and a controlled LLM."""

import json
import re
from threading import Event
from time import monotonic
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.agent.models import AgentState, Status
from app.agent.reporting import finalize
from app.chat import ChatLLM
from app.config import Settings
from app.llm import LLMUsage
from app.llm_output import LLMError
from app.models import Finding
from app.runs import RunPaths
from app.service import RunRequest, RunService
from app.web import ScanRequest, create_app


class StrategyClient:
    def __init__(self, *, failure=False, verification_override=None):
        self.settings = Settings()
        self.failure = failure
        self.verification_override = verification_override
        self.planner_usage = LLMUsage()
        self.usage = LLMUsage()
        self.brief_usage = LLMUsage()
        self.calls = []

    def ensure_model_available(self):
        return None

    def public_metadata(self):
        return {"provider": "controlled-test"}

    def complete_json(self, system, payload, *, max_tokens, role):
        data = json.loads(payload)
        self.calls.append((role, data))
        if role == "planner":
            self.planner_usage.requests += 1
            if self.failure:
                raise LLMError("planner", "unavailable")
            if "context_run_id" in data:
                return json.dumps(
                    {
                        "finding_ids": [item["id"] for item in data["findings"]],
                        "root_causes": ["Public file served without access control."],
                        "fix_steps": ["Restrict access to the saved document."],
                        "regression_checks": ["Repeat the same local HTTP control."],
                        "verification_method_id": self.verification_override
                        if self.verification_override is not None
                        else data["verification_methods"][0]
                        if data["verification_methods"]
                        else None,
                        "limitations": ["No Juice Shop source patch was applied."],
                    }
                )
            eligible = data["eligible_methods"]
            return json.dumps(
                {
                    "categories": sorted({item["category"] for item in eligible}),
                    "method_ids": [item["id"] for item in eligible],
                    "rationale": "Use registered local tools.",
                    "limitations": ["Only registered checks are available."],
                }
            )
        assert role == "brief"
        self.brief_usage.requests += 1
        return json.dumps(
            {
                "headline": "Blue Team: local remediation review"
                if data["run"]["strategy"] == "blue"
                else "Red Team: local investigation",
                "overall_summary": "Only saved scanner evidence is discussed.",
                "top_findings": [],
                "recommended_next_steps": ["Check the local regression control."],
                "limitations": "No source patch was applied or verified.",
                "closing_line": "Review the evidence before claiming remediation.",
            }
        )


def saved_red_run(tmp_path, *, orchestration="agent"):
    paths = RunPaths.create(tmp_path / "runs")
    finding = Finding(
        id="observed-1",
        title="Server banner is disclosed",
        source="DAST",
        tool="nuclei",
        severity="low",
        location="http://juice-shop:3000",
        evidence="local-http-server-banner-disclosure",
        raw_output_ref="logs/raw_nuclei.jsonl#L1",
    )
    state = AgentState(
        run_id=paths.run_id,
        strategy="red",
        orchestration=orchestration,
        mode="dast",
        benchmark_id="juice-shop",
        benchmark_name="OWASP Juice Shop",
        target_url="http://juice-shop:3000",
        selected_methods=["dast:server-banner"],
        method_results=[
            {
                "id": "dast:server-banner",
                "status": "completed",
                "findings_count": 1,
            }
        ],
        findings=[finding],
        sast_status=Status.SKIPPED,
        dast_status=Status.COMPLETED,
        enrichment_status=Status.SKIPPED,
        ai_brief_status=Status.COMPLETED,
        finish_reason="completed",
    )
    state.recount()
    finalize(state, paths)
    return paths.run_id


def service(tmp_path, monkeypatch, client):
    def fixed_fixture(_target, output, **_kwargs):
        output.write_text("", encoding="utf-8")

    monkeypatch.setattr("app.agent.tools.run_nuclei", fixed_fixture)
    return RunService(
        tmp_path / "runs",
        client_factory=lambda settings: client,
        preflight=lambda _target: None,
        catalog_fetcher=lambda _target: None,
    )


def test_blue_uses_saved_red_context_and_local_fixed_control(tmp_path, monkeypatch):
    parent = saved_red_run(tmp_path)
    client = StrategyClient()
    run = service(tmp_path, monkeypatch, client).run(
        RunRequest(
            benchmark_id="juice-shop",
            strategy="blue",
            context_run_id=parent,
            verify_defenses=True,
        )
    )
    assert run.status == "completed"
    assert run.summary["strategy"] == "blue"
    assert run.summary["context_run_id"] == parent
    assert run.summary["findings_origin"] == "saved_context"
    assert run.findings_count == 1
    assert run.summary["stages"]["dast"] == "skipped"
    assert run.summary["method_results"] == []
    assert run.summary["verification_results"][0]["status"] == "not_reproduced"
    assert len(run.summary["defensive_controls"]) == 2
    assert all(item["verified"] for item in run.summary["defensive_controls"])
    assert run.summary["blue_plan"]["finding_ids"] == ["observed-1"]
    assert run.summary["ai_brief"]["headline"].startswith("Blue Team")
    assert [role for role, _ in client.calls] == ["planner", "brief"]
    summary = json.loads(
        (tmp_path / "runs" / run.run_id / "reports" / "summary.json").read_text()
    )
    assert (
        summary["juice_shop_benchmark"]
        == json.loads(
            (tmp_path / "runs" / parent / "reports" / "summary.json").read_text()
        )["juice_shop_benchmark"]
    )


def test_blue_model_refusal_is_not_reported_as_scanner_success(tmp_path, monkeypatch):
    parent = saved_red_run(tmp_path)
    run = service(tmp_path, monkeypatch, StrategyClient(failure=True)).run(
        RunRequest(benchmark_id="juice-shop", strategy="blue", context_run_id=parent)
    )
    assert run.status == "failed"
    assert run.summary["last_error_code"] == "planner_unavailable"
    assert run.summary["blue_plan"] is None
    assert run.summary["method_results"] == []


def test_blue_reads_completed_instrumental_report_without_refreshing_benchmark(
    tmp_path, monkeypatch
):
    parent = saved_red_run(tmp_path, orchestration="deterministic")
    runner = service(tmp_path, monkeypatch, StrategyClient())

    def forbidden(_target):
        raise AssertionError("A fresh catalog must not replace the saved benchmark")

    runner.catalog_fetcher = forbidden
    run = runner.run(
        RunRequest(benchmark_id="juice-shop", strategy="blue", context_run_id=parent)
    )
    assert run.status == "completed"
    summary = json.loads(
        (tmp_path / "runs" / run.run_id / "reports" / "summary.json").read_text()
    )
    context = summary["evidence_context"]
    assert context["origin_run_id"] == parent and context["origin_started_at"]
    assert context["references"][0]["id"] == "A02:2025"


def test_blue_rejects_unregistered_model_method(tmp_path, monkeypatch):
    parent = saved_red_run(tmp_path)
    client = StrategyClient(verification_override="dast:unregistered")
    run = service(tmp_path, monkeypatch, client).run(
        RunRequest(benchmark_id="juice-shop", strategy="blue", context_run_id=parent)
    )
    assert run.status == "failed"
    assert run.summary["last_error_code"] == "planner_verification_not_allowed"
    assert run.summary["verification_results"] == []
    assert all(role == "planner" for role, _ in client.calls)


def test_blue_keeps_saved_analysis_when_local_target_is_offline(tmp_path, monkeypatch):
    parent = saved_red_run(tmp_path)
    runner = service(tmp_path, monkeypatch, StrategyClient())

    def offline(_target):
        raise OSError("offline")

    runner.preflight = offline
    run = runner.run(
        RunRequest(benchmark_id="juice-shop", strategy="blue", context_run_id=parent)
    )
    assert run.status == "completed_with_warnings"
    assert run.summary["blue_plan"]["finding_ids"] == ["observed-1"]
    assert run.summary["verification_results"] == []
    assert "blue_local_control_unavailable" in run.summary["warnings"]


def test_strategy_context_is_validated_and_scan_remains_independent(
    tmp_path, monkeypatch
):
    parent = saved_red_run(tmp_path)
    with pytest.raises(ValidationError):
        ScanRequest(benchmark_id="juice-shop", strategy="blue")
    with pytest.raises(ValidationError):
        RunRequest(benchmark_id="juice-shop", strategy="red", context_run_id=parent)
    with pytest.raises(ValueError, match="blue_context_mismatch"):
        service(tmp_path, monkeypatch, StrategyClient()).run(
            RunRequest(benchmark_id="ssrf-lab", strategy="blue", context_run_id=parent)
        )
    offline = service(tmp_path, monkeypatch, StrategyClient()).run(
        RunRequest(benchmark_id="juice-shop", orchestration="scan")
    )
    assert offline.status == "completed"
    assert offline.summary["strategy"] == "red"
    assert offline.summary["ai_brief_status"] == "skipped"


def test_red_blue_red_switch_has_separate_context(tmp_path, monkeypatch):
    parent = saved_red_run(tmp_path)
    client = StrategyClient()
    runner = service(tmp_path, monkeypatch, client)
    blue = runner.run(
        RunRequest(benchmark_id="juice-shop", strategy="blue", context_run_id=parent)
    )
    red = runner.run(RunRequest(benchmark_id="juice-shop", strategy="red"))
    assert blue.status == "completed"
    assert red.status == "completed_with_warnings"
    assert blue.summary["context_run_id"] == parent
    assert red.summary["context_run_id"] is None
    assert red.summary["research_plan"] is not None
    assert red.summary["blue_plan"] is None
    assert red.summary["method_results"]


def test_blue_api_contract_and_saved_result(tmp_path, monkeypatch):
    parent = saved_red_run(tmp_path)
    runner = service(tmp_path, monkeypatch, StrategyClient())
    assistant = ChatLLM()
    assistant.client = Mock()
    assistant.client.complete_text.return_value = (
        "Сохранённое наблюдение требует проверки."
    )
    assistant.connectivity = "available"
    app = create_app(runs_dir=runner.runs_dir, service=runner, llm=assistant)
    with TestClient(app, base_url="http://localhost") as web:
        token = re.search(r'name="csrf-token" content="([^"]+)"', web.get("/").text)[1]
        web.headers["X-CSRF-Token"] = token
        assert (
            web.post(
                "/api/scans", json={"benchmark_id": "juice-shop", "strategy": "blue"}
            ).status_code
            == 422
        )
        response = web.post(
            "/api/scans",
            json={
                "benchmark_id": "juice-shop",
                "strategy": "blue",
                "context_run_id": parent,
            },
        )
        assert response.status_code == 202
        job_id = response.json()["job_id"]
        deadline = monotonic() + 10
        while monotonic() < deadline:
            job = web.get(f"/api/jobs/{job_id}").json()
            if job["status"] not in {"queued", "running"}:
                break
            Event().wait(0.01)
        assert job["status"] == "completed"
        detail = web.get(f"/api/runs/{job['run_id']}").json()
        assert detail["strategy"] == "blue"
        assert detail["context_run_id"] == parent
        reply = web.post(
            "/api/chat",
            json={
                "run_id": job["run_id"],
                "message": "Что осталось проверить после защитного анализа?",
            },
        )
        assert reply.status_code == 200 and reply.json()["run_id"] == job["run_id"]
        context = json.loads(assistant.client.complete_text.call_args.args[1])
        assert context["run"]["strategy"] == "blue"
        assert context["run"]["context_run_id"] == parent
        assert [item["id"] for item in context["findings"]] == ["observed-1"]
        assistant.client.complete_json.assert_not_called()
        assert web.get(f"/api/runs/{job['run_id']}").json() == detail

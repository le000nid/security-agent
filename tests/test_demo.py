"""The demonstration keeps child evidence and survives an independent lab failure."""

import json
from types import SimpleNamespace
from unittest.mock import Mock

from fastapi.testclient import TestClient

from app.benchmarks import BenchmarkRegistry
from app.config import Settings
from app.demo import DemoService, validate_source_cases
from app.repository import RunRepository
from app.service import RunRequest, RunService
from app.web import create_app


def fake_scanners(monkeypatch):
    calls = []

    def semgrep(source, raw, *, rule_ids):
        calls.append(("semgrep", tuple(rule_ids)))
        raw.write_text(
            json.dumps(
                {"results": [], "errors": [], "paths": {"scanned": [str(source)]}}
            ),
            encoding="utf-8",
        )

    def nuclei(target, raw, *, template_ids):
        calls.append(("nuclei", tuple(template_ids)))
        raw.write_text("", encoding="utf-8")

    def nosqli(target, profiles, raw):
        calls.append(("nosqli", tuple(profiles)))
        raw.write_text(
            json.dumps({"profiles": [{"profile": profile} for profile in profiles]}),
            encoding="utf-8",
        )
        return SimpleNamespace(
            findings=[],
            warnings=[],
            outcomes=[{"profile": profile, "status": "safe"} for profile in profiles],
        )

    monkeypatch.setattr("app.agent.tools.run_semgrep", semgrep)
    monkeypatch.setattr("app.agent.tools.run_nuclei", nuclei)
    monkeypatch.setattr("app.agent.tools.scan_profiles", nosqli)
    monkeypatch.setattr(
        "app.service.Settings.from_env", lambda: Settings(llm_brief_enabled=False)
    )
    return calls


def test_plan_covers_all_registered_methods_with_explicit_scenarios(tmp_path):
    demo = DemoService(RunService(tmp_path / "runs"))
    plan = demo.plan()
    assert len(plan) >= 20
    assert {method for step in plan for method in step.method_ids} == {
        method.id for method in demo.service.methods.list()
    }
    assert len({step.benchmark.id for step in plan}) == len(plan)
    assert (
        "sast:php-local-file-inclusion"
        in next(
            step for step in plan if step.benchmark.id == "sast-lfi-variants"
        ).positive_ids
    )


def test_mixed_dast_engines_both_execute_and_partial_error_is_visible(
    tmp_path, monkeypatch
):
    calls = fake_scanners(monkeypatch)
    service = RunService(tmp_path / "runs", preflight=Mock())
    selected = ["nosqli:catalog-operator", "dast:local-http"]
    result = service.run(
        RunRequest(
            orchestration="scan",
            benchmark_id="nosqli-profile-catalog",
            method_ids=selected,
        )
    )
    assert result.status == "completed"
    assert [kind for kind, _ in calls] == ["nosqli", "nuclei"]
    summary = RunRepository(service.runs_dir).summary(result.run_id)
    assert {item["id"] for item in summary["method_results"]} == set(selected)

    def broken_nuclei(*args, **kwargs):
        raise OSError("synthetic failure")

    monkeypatch.setattr("app.agent.tools.run_nuclei", broken_nuclei)
    partial = service.run(
        RunRequest(
            orchestration="scan",
            benchmark_id="nosqli-profile-catalog",
            method_ids=selected,
        )
    )
    assert partial.status == "completed_with_warnings"
    outcomes = {
        item["id"]: item["status"]
        for item in RunRepository(service.runs_dir).summary(partial.run_id)[
            "method_results"
        ]
    }
    assert outcomes == {
        "nosqli:catalog-operator": "completed",
        "dast:local-http": "failed",
    }


def test_demo_continues_after_lab_error_and_saves_child_reports(tmp_path, monkeypatch):
    fake_scanners(monkeypatch)
    llm = Mock(side_effect=AssertionError("offline demo must not call LLM"))
    service = RunService(tmp_path / "runs", preflight=Mock(), client_factory=llm)
    sessions = []

    class Labs:
        def ensure(self, benchmark_id):
            if benchmark_id in {"ssrf-lab", "nosqli-dast"}:
                raise ValueError("lab_start_failed")
            sessions.append(("start", benchmark_id))
            return "synthetic-session"

        def release(self, benchmark_id, session):
            sessions.append(("stop", benchmark_id))

    updates = []
    result = DemoService(service, Labs()).run(progress=updates.append)
    assert result.status == "completed_with_warnings"
    repository = RunRepository(service.runs_dir)
    summary = repository.summary(result.run_id)
    assert summary["run_type"] == "demo"
    assert summary["stages"]["dast"] == "completed_with_warnings"
    assert summary["stages"]["sast"] == "completed"
    assert len(summary["selected_methods"]) == 57
    assert summary["targets_processed"] == len(summary["children"]) - 1
    assert any(
        item["benchmark_id"] == "ssrf-lab"
        and item["status"] == "completed_with_warnings"
        for item in summary["children"]
    )
    assert any(
        item["benchmark_id"] == "nosqli-dast"
        and item["status"] == "failed"
        and item["error"] == "lab_start_failed"
        for item in summary["children"]
    )
    ssrf = [item for item in summary["coverage"] if item["benchmark_id"] == "ssrf-lab"]
    assert any(
        item["method_id"].startswith("sast:") and item["status"] != "failed"
        for item in ssrf
    )
    assert any(
        item["method_id"].startswith("dast:") and item["status"] == "failed"
        for item in ssrf
    )
    assert any(
        item["benchmark_id"] == "security-key-lab" and item["run_id"]
        for item in summary["children"]
    )
    assert summary["llm_status"] == "skipped"
    assert updates[-1]["event"] == "completed"
    assert [item["index"] for item in updates if item["event"] == "completed"] == list(
        range(1, len(summary["children"]) + 1)
    )
    assert all(
        kind == "start" or (kind == "stop" and target != "")
        for kind, target in sessions
    )
    assert "Покрытие демонстрации" in repository.text(result.run_id, "report.md")
    assert repository.findings(result.run_id) == []
    assert [entry["run_id"] for entry in repository.list()] == [result.run_id]
    llm.assert_not_called()


def test_demo_api_plan_and_csrf(tmp_path):
    app = create_app(runs_dir=tmp_path / "runs")
    client = TestClient(app, base_url="http://127.0.0.1")
    plan = client.get("/api/demo/plan").json()
    assert plan["methods_registered"] == plan["methods_planned"] == 57
    assert len(plan["targets"]) >= 20
    assert client.post("/api/demo", json={}).status_code == 403


def test_source_contract_maps_container_paths_without_mutating_raw(tmp_path):
    benchmark = BenchmarkRegistry.load().get("file-exposure")
    raw = tmp_path / "runs" / "child" / "logs" / "raw_semgrep.json"
    raw.parent.mkdir(parents=True)
    names = [
        "positive.py",
        "positive.js",
        "positive.php",
        "safe.py",
        "safe.js",
        "safe.php",
    ]
    payload = {
        "errors": [],
        "paths": {"scanned": [f"/targets/file-exposure/{name}" for name in names]},
        "results": [
            {
                "check_id": f"rules.{language}-request-file-read",
                "path": f"/targets/file-exposure/positive.{suffix}",
            }
            for language, suffix in (
                ("python", "py"),
                ("javascript", "js"),
                ("php", "php"),
            )
        ],
    }
    original = json.dumps(payload)
    raw.write_text(original, encoding="utf-8")
    result = validate_source_cases(benchmark, "child", tmp_path / "runs")
    assert result == {
        "status": "passed",
        "dangerous_cases": 3,
        "safe_cases": 3,
        "findings": 3,
    }
    assert raw.read_text(encoding="utf-8") == original

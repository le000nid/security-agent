"""Selected methods must reach the scanners, reports, and API without LLM calls."""

import json
import subprocess
import time
from unittest.mock import Mock

import pytest
import yaml
from fastapi.testclient import TestClient

from app.benchmarks import BenchmarkRegistry
from app.config import Settings
from app.jobs import JobManager
from app.methods import MethodRegistry
from app.repository import RunRepository
from app.service import RunRequest, RunResult, RunService
from app.web import create_app
from scripts import lab_manager


def test_catalog_has_reviewed_methods_and_target_applicability():
    registry = MethodRegistry.load()
    assert len(registry.list()) == 57
    assert registry.get("sast:python-request-file-read").safe_controls
    assert not registry.get("sast:python-debug-enabled").safe_controls
    target = BenchmarkRegistry.load().get("juice-shop")
    juice = [m.ui_metadata(target, "dast") for m in registry.list()]
    assert (
        next(m for m in juice if m["id"] == "dast:juice-shop-sqlite-error")[
            "availability"
        ]
        == "available"
    )
    assert (
        next(m for m in juice if m["id"] == "dast:juice-shop-exposed-metrics")[
            "availability"
        ]
        == "available"
    )
    document = next(
        m for m in juice if m["id"] == "dast:juice-shop-confidential-document"
    )
    assert document["availability"] == "available"
    assert document["detector_status"] == "controlled"
    assert (
        next(m for m in juice if m["id"] == "sast:python-debug-enabled")["availability"]
        == "requires_source"
    )
    assert (
        next(m for m in juice if m["id"] == "dast:dan-lab-jailbreak")["availability"]
        == "requires_stand"
    )


@pytest.mark.parametrize(
    ("benchmark", "mode", "ids", "error"),
    [
        ("juice-shop", "dast", [], "methods_required"),
        ("juice-shop", "dast", ["sast:python-debug-enabled"], "method_not_applicable"),
        ("juice-shop", "dast", ["dast:dan-lab-jailbreak"], "method_not_applicable"),
        ("juice-shop", "dast", ["dast:missing"], "method_not_found"),
        ("juice-shop", "dast", ["dast:local-http"] * 2, "duplicate_method_id"),
    ],
)
def test_invalid_selection_fails_before_run(tmp_path, benchmark, mode, ids, error):
    service = RunService(tmp_path / "runs")
    with pytest.raises(ValueError, match=error):
        service.resolve(
            RunRequest(
                orchestration="scan", benchmark_id=benchmark, mode=mode, method_ids=ids
            )
        )
    assert not service.runs_dir.exists()


def test_single_method_on_combined_target_uses_selected_analysis_type(tmp_path):
    service = RunService(tmp_path / "runs")
    _, mode, target, source = service.resolve(
        RunRequest(
            orchestration="scan",
            benchmark_id="demo-full",
            mode="full",
            method_ids=["sast:python-debug-enabled"],
        )
    )
    assert mode == "sast" and target is None and source


def test_full_selection_filters_both_scanners_and_persists_result(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(
        "app.service.Settings.from_env", lambda: Settings(llm_brief_enabled=False)
    )
    selected = ["sast:python-debug-enabled", "dast:local-http"]
    calls = []

    def semgrep(source, raw, *, rule_ids):
        calls.append(("sast", rule_ids))
        raw.parent.mkdir(parents=True, exist_ok=True)
        raw.write_text(
            json.dumps(
                {"results": [], "errors": [], "paths": {"scanned": [str(source)]}}
            ),
            encoding="utf-8",
        )

    def nuclei(target, raw, *, template_ids):
        calls.append(("dast", template_ids))
        raw.parent.mkdir(parents=True, exist_ok=True)
        raw.write_text("", encoding="utf-8")

    monkeypatch.setattr("app.agent.tools.run_semgrep", semgrep)
    monkeypatch.setattr("app.agent.tools.run_nuclei", nuclei)
    llm = Mock(side_effect=AssertionError("--no-llm must not call a provider"))
    service = RunService(tmp_path / "runs", preflight=Mock(), client_factory=llm)
    result = service.run(
        RunRequest(
            orchestration="scan",
            benchmark_id="demo-full",
            mode="full",
            method_ids=selected,
        )
    )
    assert result.status == "completed"
    assert calls == [("sast", ("python-debug-enabled",)), ("dast", ("local-http",))]
    llm.assert_not_called()
    saved = RunRepository(service.runs_dir).detail(result.run_id)
    assert saved["selected_methods"] == selected
    assert {item["id"] for item in saved["method_results"]} == set(selected)
    assert saved["methods_completed"] == 2
    assert saved["benchmark_evaluation_partial"] is True


def test_api_exposes_catalog_and_rejects_empty_selection(tmp_path):
    app = create_app(runs_dir=tmp_path / "runs")
    client = TestClient(app, base_url="http://127.0.0.1")
    page = client.get("/")
    assert 'id="scan-all"' in page.text
    assert 'id="configure"' in page.text
    assert 'id="demo-start"' not in page.text
    assert 'id="method-progress"' in page.text
    assert 'id="scan-progress"' in page.text
    assert 'id="method-type"' in page.text
    assert 'id="benchmark-result"' in page.text
    methods = client.get("/api/methods?benchmark_id=juice-shop&mode=dast").json()
    assert any(m["availability"] == "available" for m in methods)
    assert any(m["availability"] == "requires_source" for m in methods)
    token = page.text.split('name="csrf-token" content="')[1].split('"')[0]
    response = client.post(
        "/api/scans",
        json={"benchmark_id": "juice-shop", "mode": "dast", "method_ids": []},
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 400
    assert response.json() == {"error": "methods_required"}


def test_ui_profile_does_not_enable_extra_labs():
    from pathlib import Path

    compose = yaml.safe_load(Path("docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]
    assert not services["juice-shop"].get("profiles")
    for name in ("demo-full", "dan-lab", "nosqli-lab", "ssrf-lab", "security-key-lab"):
        assert "lab" in services[name]["profiles"]


def test_fixed_lab_manager_starts_and_stops_only_its_own_service(monkeypatch):
    running = set()
    commands = []

    def docker(*args):
        commands.append(args)
        if "up" in args:
            running.add(args[-1])
        if args[0] == "stop":
            running.difference_update(args[1:])
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(lab_manager, "_docker", docker)
    monkeypatch.setattr(lab_manager, "_running", lambda service: service in running)
    sessions = {}
    assert lab_manager.handle_request(
        {"operation": "start", "benchmark_id": "unknown"}, sessions
    ) == {"status": "failed"}
    assert lab_manager.handle_request(
        {"operation": "start", "benchmark_id": []}, sessions
    ) == {"status": "failed"}
    assert not commands

    started = lab_manager.handle_request(
        {"operation": "start", "benchmark_id": "ssrf-lab"}, sessions
    )
    assert started["status"] == "ok" and started["session"]
    assert lab_manager.handle_request(
        {
            "operation": "stop",
            "benchmark_id": "juice-shop",
            "session": started["session"],
        },
        sessions,
    ) == {"status": "ok"}
    assert "ssrf-lab" in running
    assert (
        "--profile",
        "lab",
        "up",
        "-d",
        "--build",
        "--wait",
        "--wait-timeout",
        "180",
        "ssrf-lab",
    ) in commands
    assert lab_manager.handle_request(
        {
            "operation": "stop",
            "benchmark_id": "ssrf-lab",
            "session": started["session"],
        },
        sessions,
    ) == {"status": "ok"}
    assert ("stop", "ssrf-lab") in commands
    assert "ssrf-lab" not in running
    running.add("ssrf-lab")
    assert (
        lab_manager.handle_request(
            {"operation": "start", "benchmark_id": "ssrf-lab"}, sessions
        )["session"]
        is None
    )
    assert "ssrf-lab" in running


def test_compose_broker_includes_fixed_profiles_for_service_lookup(monkeypatch):
    commands = []

    def run(command, **kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, "container-id", "")

    monkeypatch.setattr(lab_manager.subprocess, "run", run)
    assert lab_manager._running("nosqli-portable-api")
    command = commands[0]
    assert command[:2] == ["docker", "compose"]
    assert command.count("--profile") == 3
    assert "nosqli-mongo" in command and "nosqli-portable" in command
    assert command[-3:] == ["ps", "-q", "nosqli-portable-api"]


def test_web_job_ensures_and_releases_registered_lab(tmp_path):
    benchmark = BenchmarkRegistry.load().get("ssrf-lab")
    result = RunResult(
        run_id="run-1",
        status="completed",
        reports_path="x",
        findings_count=0,
        counts={},
        exit_code=0,
        summary={},
    )
    service = Mock(runs_dir=tmp_path)
    service.resolve.return_value = (benchmark, "dast", benchmark.target_url, None)
    service.run.return_value = result
    labs = Mock()
    labs.ensure.return_value = "session-1"
    jobs = JobManager(service, labs)
    job = jobs.start(
        RunRequest(orchestration="scan", benchmark_id="ssrf-lab", mode="dast")
    )
    deadline = time.monotonic() + 2
    while (
        jobs.get(job.job_id).status in {"queued", "running"}
        and time.monotonic() < deadline
    ):
        time.sleep(0.01)
    finished = jobs.get(job.job_id)
    assert finished.status == "completed"
    assert finished.duration_ms is not None
    labs.ensure.assert_called_once_with("ssrf-lab")
    labs.release.assert_called_once_with("ssrf-lab", "session-1")


def test_juice_shop_web_job_uses_existing_primary_service(tmp_path):
    benchmark = BenchmarkRegistry.load().get("juice-shop")
    service = Mock(runs_dir=tmp_path)
    service.resolve.return_value = (benchmark, "dast", benchmark.target_url, None)
    service.run.return_value = RunResult(
        run_id="run-juice",
        status="completed",
        reports_path="x",
        findings_count=0,
        counts={},
        exit_code=0,
        summary={},
    )
    labs = Mock()
    jobs = JobManager(service, labs)
    job = jobs.start(
        RunRequest(orchestration="scan", benchmark_id="juice-shop", mode="dast")
    )
    deadline = time.monotonic() + 2
    while (
        jobs.get(job.job_id).status in {"queued", "running"}
        and time.monotonic() < deadline
    ):
        time.sleep(0.01)
    assert jobs.get(job.job_id).status == "completed"
    labs.ensure.assert_not_called()
    labs.release.assert_not_called()


def test_web_job_warns_if_lab_stop_fails(tmp_path):
    benchmark = BenchmarkRegistry.load().get("ssrf-lab")
    service = Mock(runs_dir=tmp_path)
    service.resolve.return_value = (benchmark, "dast", benchmark.target_url, None)
    service.run.return_value = RunResult(
        run_id="run-2",
        status="completed",
        reports_path="x",
        findings_count=0,
        counts={},
        exit_code=0,
        summary={},
    )
    labs = Mock()
    labs.ensure.return_value = "session-2"
    labs.release.side_effect = ValueError("lab_stop_failed")
    jobs = JobManager(service, labs)
    job = jobs.start(
        RunRequest(orchestration="scan", benchmark_id="ssrf-lab", mode="dast")
    )
    deadline = time.monotonic() + 2
    while (
        jobs.get(job.job_id).status in {"queued", "running"}
        and time.monotonic() < deadline
    ):
        time.sleep(0.01)
    finished = jobs.get(job.job_id)
    assert finished.status == "completed_with_warnings"
    assert finished.error == "lab_stop_failed"
    assert finished.duration_ms is not None


def test_lab_start_failure_stops_only_newly_started_service(monkeypatch):
    running = set()
    commands = []

    def docker(*args):
        commands.append(args)
        if "up" in args:
            running.add("ssrf-lab")
            return subprocess.CompletedProcess(args, 1, "", "")
        if args[0] == "stop":
            running.difference_update(args[1:])
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(lab_manager, "_docker", docker)
    monkeypatch.setattr(lab_manager, "_running", lambda service: service in running)
    assert lab_manager.handle_request(
        {"operation": "start", "benchmark_id": "ssrf-lab"}, {}
    ) == {"status": "failed"}
    assert ("stop", "ssrf-lab") in commands
    assert not running

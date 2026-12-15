"""Loopback-only web adapter. No scanner subprocesses or Docker control here."""

import secrets
from pathlib import Path
from shutil import which
from typing import Literal
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app import __version__
from app.agent.research_plan import DEFAULT_GOAL
from app.benchmarks import BenchmarkId, Mode
from app.chat import ChatController, ChatLLM, ChatRequest, ScanConfirmation
from app.demo import DemoService
from app.jobs import JobManager
from app.methods import MethodId
from app.repository import RunId, RunRepository
from app.run_comparison import compare_runs
from app.safe_logging import redact_data
from app.service import RunRequest, RunService
from benchmark.measurements import load_measurements
from benchmark.red_blue_workshop import source_regressions


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    benchmark_id: BenchmarkId
    mode: Mode | None = None
    orchestration: Literal["scan", "agent"] = "agent"
    strategy: Literal["red", "blue"] = "red"
    context_run_id: RunId | None = None
    verify_defenses: bool = False
    combine_sources: bool = False
    llm_enabled: bool = True
    include_evidence_in_llm: bool = False
    report_tone: Literal["professional", "concise", "funny"] = "professional"
    report_language: Literal["ru", "en"] = "ru"
    method_ids: list[MethodId] | None = None
    research_goal: str | None = Field(
        default=DEFAULT_GOAL, min_length=1, max_length=500
    )

    @model_validator(mode="after")
    def offline_scan_default(self):
        if self.orchestration == "scan" and "llm_enabled" not in self.model_fields_set:
            self.llm_enabled = False
        if self.strategy == "blue" and (
            self.orchestration != "agent" or not self.context_run_id
        ):
            raise ValueError("blue_context_required")
        if self.strategy == "blue" and self.method_ids is not None:
            raise ValueError("blue_methods_not_allowed")
        if self.strategy == "red" and self.context_run_id:
            raise ValueError("red_context_not_allowed")
        return self


class DemoRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    llm_enabled: bool = False


ERRORS = {
    "benchmark_not_found",
    "benchmark_mode_not_supported",
    "scan_already_running",
    "llm_unavailable",
    "llm_busy",
    "agent_requires_llm",
    "blue_context_required",
    "blue_context_mismatch",
    "defensive_controls_require_blue",
    "blue_methods_not_allowed",
    "red_context_not_allowed",
    "run_not_found",
    "invalid_run_id",
    "run_unreadable",
    "invalid_report_file",
    "job_not_found",
    "finding_not_found",
    "benchmark_required",
    "methods_required",
    "method_not_found",
    "method_not_applicable",
    "method_mode_mismatch",
    "methods_require_benchmark",
    "duplicate_method_id",
    "worker_unavailable",
    "demo_run_failed",
    "unsupported_intent",
    "chat_response_truncated",
    "chat_json_invalid",
    "chat_schema_invalid",
    "chat_context_mismatch",
    "chat_internal_error",
    "proposal_expired",
    "comparison_incomplete",
    "comparison_mismatch",
    "comparison_order",
}


def create_app(
    *,
    runs_dir: Path = Path("runs"),
    service: RunService | None = None,
    llm: ChatLLM | None = None,
) -> FastAPI:
    app = FastAPI(
        title="AI Security Agent",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    service = service or RunService(runs_dir)
    repository = RunRepository(runs_dir)
    jobs = JobManager(service)
    llm = llm or ChatLLM()
    chat = ChatController(service.benchmarks, repository, jobs, llm)
    token = secrets.token_urlsafe(32)
    app.state.jobs, app.state.repository, app.state.chat = jobs, repository, chat
    assets = Path(__file__).with_name("ui")
    templates = Jinja2Templates(directory=assets / "templates")
    app.mount("/static", StaticFiles(directory=assets / "static"), name="static")

    @app.middleware("http")
    async def local_boundary(request: Request, call_next):
        host = request.headers.get("host", "")
        try:
            parsed = urlsplit("http://" + host)
            valid_host = (
                parsed.hostname in {"127.0.0.1", "localhost"}
                and parsed.username is None
                and parsed.password is None
                and not parsed.path
                and not parsed.query
                and not parsed.fragment
            )
            _ = parsed.port
        except ValueError:
            valid_host = False
        if not valid_host:
            return JSONResponse({"error": "host_not_allowed"}, status_code=403)
        if request.method == "POST":
            origin = request.headers.get("origin")
            if (
                (origin and origin != f"{request.url.scheme}://{host}")
                or request.headers.get("sec-fetch-site") == "cross-site"
                or not secrets.compare_digest(
                    request.headers.get("x-csrf-token", ""), token
                )
            ):
                return JSONResponse({"error": "csrf_failed"}, status_code=403)
            body = bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body) > 16_384:
                    return JSONResponse({"error": "request_too_large"}, status_code=413)
            request._body = bytes(body)
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(ValueError)
    async def safe_value_error(request, exc):
        code = str(exc) if str(exc) in ERRORS else "invalid_request"
        status = (
            409
            if code == "scan_already_running"
            else 404
            if code in {"run_not_found", "job_not_found", "finding_not_found"}
            else 503
            if code in {"llm_unavailable", "llm_busy"}
            else 400
        )
        return JSONResponse({"error": code}, status_code=status)

    @app.exception_handler(RequestValidationError)
    async def safe_schema_error(request, exc):
        return JSONResponse({"error": "invalid_request"}, status_code=422)

    @app.exception_handler(Exception)
    async def safe_error(request, exc):
        return JSONResponse({"error": "internal_error"}, status_code=500)

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request):
        return templates.TemplateResponse(
            request=request,
            name="index.html",
            context={"csrf_token": token, "version": __version__},
        )

    @app.get("/healthz")
    def health():
        return {"status": "ok", "version": __version__}

    @app.get("/api/benchmarks")
    def benchmarks():
        return [b.ui_metadata() for b in service.benchmarks.list()]

    @app.get("/api/methods")
    def methods(benchmark_id: BenchmarkId | None = None, mode: Mode | None = None):
        benchmark = service.benchmarks.get(benchmark_id) if benchmark_id else None
        tool_available = {
            "semgrep": which("semgrep") is not None,
            "nuclei": which("nuclei") is not None,
            "nosqli": True,
        }
        return [
            {
                **method.ui_metadata(benchmark, mode),
                "tool_available": tool_available[method.tool],
            }
            for method in service.methods.list()
        ]

    @app.get("/api/benchmark-results")
    def benchmark_results():
        return redact_data(
            {
                "measurements": load_measurements(),
                "runs": [
                    {
                        key: run.get(key)
                        for key in (
                            "run_id",
                            "benchmark_id",
                            "benchmark_name",
                            "static_scope",
                            "dependency_inventory",
                            "defensive_controls",
                            "observation_counts",
                            "method_results",
                            "llm_usage",
                            "llm_components",
                        )
                    }
                    | {
                        "official_tasks": {
                            key: (run.get("juice_shop_benchmark") or {}).get(key)
                            for key in (
                                "runtime_version",
                                "total_available",
                                "supported",
                                "checked",
                                "detected",
                            )
                        }
                    }
                    for run in repository.list()[:40]
                ],
            }
        )

    @app.get("/api/demo/plan")
    def demo_plan():
        plan = DemoService(service).plan()
        return {
            "methods_registered": len(service.methods.list()),
            "methods_planned": len({m for step in plan for m in step.method_ids}),
            "targets": [
                {
                    "benchmark_id": step.benchmark.id,
                    "name": step.benchmark.name,
                    "method_ids": step.method_ids,
                    "positive_ids": sorted(step.positive_ids),
                    "control_ids": sorted(step.control_ids),
                }
                for step in plan
            ],
        }

    @app.post("/api/demo", status_code=202)
    def start_demo(request: DemoRequest):
        return jobs.start_demo(llm_enabled=request.llm_enabled).model_dump(mode="json")

    @app.get("/api/runs")
    def runs():
        return repository.list()

    @app.get("/api/blue/source-exercises")
    def blue_source_exercises():
        return {"scope": "synthetic_offline", "examples": source_regressions()}

    @app.get("/api/blue/compare")
    def blue_compare(before: RunId, after: RunId):
        return compare_runs(repository, before, after)

    @app.get("/api/runs/{run_id}")
    def detail(run_id: str):
        return repository.detail(run_id)

    @app.get("/api/runs/{run_id}/findings")
    def findings(
        run_id: str,
        severity: str | None = None,
        source: str | None = None,
        category: str | None = None,
    ):
        return repository.findings(
            run_id, severity=severity, source=source, category=category
        )

    @app.get("/api/runs/{run_id}/artifacts/{filename}")
    def artifact(run_id: str, filename: str):
        text = repository.text(run_id, filename)
        return PlainTextResponse(
            text, headers={"Content-Disposition": f'attachment; filename="{filename}"'}
        )

    @app.post("/api/scans", status_code=202)
    def start_scan(request: ScanRequest):
        return jobs.start(
            RunRequest.model_validate_json(request.model_dump_json())
        ).model_dump(mode="json")

    @app.get("/api/jobs/{job_id}")
    def job(job_id: str):
        return jobs.get(job_id).model_dump(mode="json")

    @app.get("/api/llm")
    def llm_status():
        return llm.status()

    @app.post("/api/llm/check")
    def check_llm():
        return llm.check()

    @app.post("/api/chat")
    def chat_message(request: ChatRequest):
        return chat.handle(request)

    @app.post("/api/chat/confirm")
    def confirm_scan(request: ScanConfirmation):
        return chat.confirm(request)

    return app

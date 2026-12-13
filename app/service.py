"""Shared run setup for CLI, Guided Scan and controlled Chat intents."""

from pathlib import Path
from typing import Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.agent.loop import run_deterministic
from app.agent.models import AgentState, Status
from app.agent.network_policy import execution_policy
from app.agent.planner import Planner
from app.agent.reporting import finalize, llm_components
from app.agent.research_plan import DEFAULT_GOAL
from app.agent.strategies import BLUE_GOAL, STRATEGIES
from app.agent.tools import ToolRegistry
from app.benchmarks import Benchmark, BenchmarkId, BenchmarkRegistry, Mode
from app.config import ReportLanguage, ReportTone, Settings
from app.dependencies import declared_sbom
from app.events import Observer, RunEvent, emit
from app.juice_benchmark import fetch_live_catalog
from app.llm import OpenAICompatibleClient
from app.methods import MethodId, MethodRegistry
from app.models import Finding
from app.preflight import check_target_reachable
from app.presentation import run_banner
from app.repository import RunId, RunRepository
from app.research_sources import juice_source, prior_http_report
from app.runs import RunPaths
from app.validation import validate_source_path, validate_target_url


class RunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    benchmark_id: BenchmarkId | None = None
    mode: Mode | None = None
    orchestration: Literal["scan", "agent"] = "agent"
    strategy: Literal["red", "blue"] = "red"
    context_run_id: RunId | None = None
    verify_defenses: bool = False
    combine_sources: bool = False
    llm_enabled: bool = True
    include_evidence_in_llm: bool = False
    report_tone: ReportTone | None = None
    report_language: ReportLanguage | None = None
    target_url: str | None = None
    source_path: str | None = None
    method_ids: list[MethodId] | None = None
    research_goal: str | None = Field(
        default=DEFAULT_GOAL, min_length=1, max_length=500
    )

    @model_validator(mode="after")
    def offline_scan_default(self):
        if self.orchestration == "scan" and "llm_enabled" not in self.model_fields_set:
            object.__setattr__(self, "llm_enabled", False)
        if self.strategy == "blue" and (
            self.orchestration != "agent"
            or not self.context_run_id
            or not self.benchmark_id
        ):
            raise ValueError("blue_context_required")
        if self.strategy == "blue" and self.method_ids is not None:
            raise ValueError("blue_methods_not_allowed")
        if self.strategy == "red" and self.context_run_id:
            raise ValueError("red_context_not_allowed")
        if self.verify_defenses and self.strategy != "blue":
            raise ValueError("defensive_controls_require_blue")
        if self.combine_sources and (
            self.benchmark_id != "juice-shop"
            or self.strategy != "red"
            or self.method_ids is not None
            or self.mode not in (None, "dast")
        ):
            raise ValueError("combined_research_requires_juice_shop_red")
        return self


class RunResult(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    run_id: str
    status: Literal["completed", "completed_with_warnings", "failed"]
    reports_path: str
    findings_count: int
    counts: dict[str, int]
    exit_code: int
    summary: dict


class RunService:
    def __init__(
        self,
        runs_dir: Path = Path("runs"),
        *,
        registry: BenchmarkRegistry | None = None,
        client_factory=None,
        planner_factory=None,
        preflight=None,
        catalog_fetcher=None,
    ):
        self.runs_dir = runs_dir
        self.benchmarks = registry or BenchmarkRegistry.load()
        self.client_factory = client_factory or OpenAICompatibleClient
        self.planner_factory = planner_factory or Planner
        self.preflight = preflight or check_target_reachable
        self.catalog_fetcher = catalog_fetcher or fetch_live_catalog
        self._methods: MethodRegistry | None = None

    @property
    def methods(self) -> MethodRegistry:
        if self._methods is None:
            self._methods = MethodRegistry.load(self.benchmarks)
        return self._methods

    def resolve(
        self, request: RunRequest
    ) -> tuple[Benchmark | None, Mode, str | None, str | None]:
        if request.orchestration == "agent" and not request.llm_enabled:
            raise ValueError("agent_requires_llm")
        benchmark = None
        target, source = request.target_url, request.source_path
        if request.benchmark_id:
            if target or source:
                raise ValueError("ambiguous_benchmark_input")
            benchmark = self.benchmarks.get(request.benchmark_id)
            if request.method_ids is not None:
                chosen = self.methods.select(request.method_ids, benchmark, "full")
                types = {method.analysis_type for method in chosen}
                mode = "full" if len(types) == 2 else types.pop()
                if request.mode not in (None, "full", mode):
                    raise ValueError("method_mode_mismatch")
            else:
                mode = benchmark.resolve_mode(request.mode)
            target = benchmark.target_url if mode != "sast" else None
            source = benchmark.local_source() if mode != "dast" else None
        else:
            mode = request.mode or (
                "full" if target and source else "sast" if source else "dast"
            )
        if mode in ("dast", "full") and not target:
            raise ValueError("target_required")
        if mode in ("sast", "full") and not source:
            raise ValueError("source_required")
        target = validate_target_url(target) if target else None
        source = str(validate_source_path(source)) if source else None
        if request.method_ids is not None:
            if benchmark is None:
                raise ValueError("methods_require_benchmark")
            self.methods.select(request.method_ids, benchmark, mode)
        if request.strategy == "blue":
            self._blue_context(request, target)
        return benchmark, mode, target, source

    def _blue_context(self, request: RunRequest, target: str | None) -> dict:
        context = RunRepository(self.runs_dir).summary(request.context_run_id)
        if (
            context.get("benchmark_id") != request.benchmark_id
            or context.get("target_url") != target
            or context.get("status") not in {"completed", "completed_with_warnings"}
            or context.get("orchestration") not in {"agent", "deterministic"}
            or context.get("strategy", "red") != "red"
        ):
            raise ValueError("blue_context_mismatch")
        return context

    def run(self, request: RunRequest, observer: Observer | None = None) -> RunResult:
        benchmark, mode, target, source = self.resolve(request)
        context = None
        context_findings = []
        if request.strategy == "blue":
            repository = RunRepository(self.runs_dir)
            context = self._blue_context(request, target)
            context_findings = [
                Finding.model_validate(item)
                for item in repository.findings(request.context_run_id)
            ]
        settings = Settings.from_env()
        overrides = {}
        if request.report_tone is not None:
            overrides["llm_report_tone"] = request.report_tone
        if request.report_language is not None:
            overrides["llm_report_language"] = request.report_language
        settings = settings.model_copy(update=overrides)
        if request.orchestration == "agent" and not settings.llm_brief_enabled:
            settings = settings.model_copy(update={"llm_brief_enabled": True})
        paths = RunPaths.create(self.runs_dir)
        selected_methods = (
            context.get("selected_methods", []) if context else request.method_ids or []
        )
        applicable = self.methods.applicable(benchmark, mode) if benchmark else []
        catalog_counts = (
            {
                "registered": len(self.methods.list()),
                "applicable": len(applicable),
                "agent_allowed": sum(
                    execution_policy(method.id) == "passive" for method in applicable
                ),
            }
            if benchmark
            else {}
        )
        if (
            context is None
            and benchmark
            and benchmark.id == "juice-shop"
            and request.method_ids is None
        ):
            selected_methods = [method.id for method in applicable]
        eligible_methods = []
        blocked = []
        if request.combine_sources and request.orchestration == "scan":
            eligible_methods = [
                {"id": method.id, "type": "dast"}
                for method in applicable
                if execution_policy(method.id) == "passive"
            ]
            selected_methods = [item["id"] for item in eligible_methods]
        if (
            request.orchestration == "agent"
            and request.strategy == "red"
            and benchmark is not None
            and (
                request.research_goal is not None
                or request.method_ids is not None
                or benchmark.id == "juice-shop"
            )
        ):
            requested = [
                method
                for method in applicable
                if request.method_ids is None or method.id in request.method_ids
            ]
            eligible = [
                method
                for method in requested
                if execution_policy(method.id) == "passive"
            ]
            if request.method_ids is not None or request.research_goal == DEFAULT_GOAL:
                blocked = [
                    method.id
                    for method in requested
                    if execution_policy(method.id) == "policy_blocked"
                ]
            selected_methods = [method.id for method in eligible]
            eligible_methods = (
                [
                    {
                        "id": method.id,
                        "name": method.name_ru,
                        "category": method.category,
                        "type": method.analysis_type,
                        "execution_policy": execution_policy(method.id),
                        "limitations": method.applicability[:200],
                    }
                    for method in eligible
                ]
                if request.research_goal is not None
                else []
            )
        state = AgentState(
            run_id=paths.run_id,
            strategy=request.strategy,
            context_run_id=request.context_run_id,
            verify_defenses=request.verify_defenses,
            context_benchmark=context.get("juice_shop_benchmark") if context else None,
            source_provenance=context.get("source_provenance") if context else None,
            static_scope=context.get("static_scope") if context else None,
            dependency_inventory=context.get("dependency_inventory")
            if context
            else None,
            supporting_report=context.get("supporting_report") if context else None,
            findings=context_findings,
            mode=mode,
            benchmark_id=benchmark.id if benchmark else None,
            benchmark_name=benchmark.name if benchmark else None,
            nosqli_profiles=(
                [
                    method.removeprefix("nosqli:")
                    for method in request.method_ids
                    if method.startswith("nosqli:")
                ]
                if request.method_ids is not None
                else benchmark.nosqli_profiles
                if benchmark
                else []
            ),
            selected_methods=selected_methods,
            method_catalog_counts=catalog_counts,
            method_results=[
                {"id": method, "status": "policy_blocked", "findings_count": 0}
                for method in blocked
            ],
            goal=(
                BLUE_GOAL
                if request.strategy == "blue"
                and request.research_goal in {None, DEFAULT_GOAL}
                else request.research_goal or DEFAULT_GOAL
            ),
            eligible_methods=eligible_methods,
            same_application=bool(benchmark and mode == "full"),
            llm_enabled=request.llm_enabled,
            benchmark_expected=benchmark.expected_findings if benchmark else None,
            target_url=target,
            source_path=source,
            target_validated=bool(target),
            source_validated=bool(source),
            source_available=bool(source),
            orchestration="agent"
            if request.orchestration == "agent"
            else "deterministic",
            report_tone=settings.llm_report_tone,
            report_language=settings.llm_report_language,
        )
        state.recount()
        if blocked:
            state.warnings.append("agent_active_methods_not_executed")
        emit(
            observer,
            RunEvent(
                event="run_created",
                run_id=paths.run_id,
                status="running",
                method_statuses=dict.fromkeys(blocked, "policy_blocked"),
            ),
        )
        if mode == "sast":
            state.dast_status = Status.SKIPPED
        if mode == "dast":
            state.sast_status = Status.SKIPPED
        if not request.llm_enabled:
            state.enrichment_status = Status.SKIPPED
        if not request.llm_enabled or not settings.llm_brief_enabled:
            state.ai_brief_status = Status.SKIPPED
        registered_agent_target = target if benchmark is not None else None
        if request.orchestration == "agent" and not registered_agent_target:
            state.dast_status = Status.SKIPPED
            if target:
                state.warnings.append("agent_target_not_registered")
        elif (
            request.orchestration == "agent"
            and request.strategy == "red"
            and not any(method.startswith("dast:") for method in selected_methods)
        ):
            state.dast_status = Status.SKIPPED
        elif mode in ("dast", "full"):
            try:
                self.preflight(target)
                state.target_available = True
            except (ValueError, OSError):
                unavailable_methods = {}
                if request.strategy == "blue":
                    state.warnings.append("blue_local_control_unavailable")
                else:
                    state.dast_status = Status.FAILED
                    unavailable_methods = dict.fromkeys(
                        (
                            method
                            for method in selected_methods
                            if method.startswith(("dast:", "nosqli:"))
                        ),
                        "failed",
                    )
                    state.method_results.extend(
                        {"id": method, "status": "failed", "findings_count": 0}
                        for method in unavailable_methods
                    )
                    if request.orchestration == "scan" or not state.source_available:
                        state.exit_code = 6
                    else:
                        state.warnings.append("target_unreachable")
                    state.last_error = "Local target unreachable; start benchmark services and run doctor"
                emit(
                    observer,
                    RunEvent(
                        event="stage_warning",
                        run_id=paths.run_id,
                        action="RUN_DAST",
                        status="failed",
                        message="target_unreachable",
                        method_statuses=unavailable_methods,
                    ),
                )
        if (
            benchmark
            and benchmark.id == "juice-shop"
            and state.target_available
            and context is None
        ):
            try:
                state.benchmark_snapshot = self.catalog_fetcher(target)
            except (ValueError, OSError, httpx.HTTPError):
                state.warnings.append("juice_shop_catalog_unavailable")
        if request.combine_sources:
            self._combine_juice_sources(state)
        client = None
        if request.llm_enabled:
            try:
                client = self.client_factory(settings=settings)
                client.ensure_model_available()
            except ValueError:
                state.enrichment_status = Status.FAILED
                state.last_error = (
                    "LLM preflight failed; check configuration and model availability"
                )
                if request.orchestration == "agent":
                    state.exit_code = state.exit_code or 4
                    state.finish_reason = "llm_preflight_failed"
                    finalize(state, paths, client.public_metadata() if client else None)
                    return self._result(state, paths, observer)
                state.warnings.append("llm_preflight_failed")
                state.last_error_code = "llm_preflight_failed"
                if state.ai_brief_status != Status.SKIPPED:
                    state.ai_brief_status = Status.FAILED
                client = None
        registry = ToolRegistry(
            paths,
            client,
            include_evidence=request.include_evidence_in_llm,
            batch_size=settings.llm_enrichment_batch_size,
            settings=settings,
            observer=observer,
            agent_target=registered_agent_target,
        )
        if request.orchestration == "agent":
            STRATEGIES[request.strategy].run(
                state, self.planner_factory(client), registry, settings
            )
        else:
            run_deterministic(state, registry)
        return self._result(state, paths, observer)

    def _combine_juice_sources(self, state: AgentState) -> None:
        source, state.source_provenance = juice_source(state.benchmark_snapshot)
        state.supporting_report = prior_http_report(
            RunRepository(self.runs_dir), state.target_url, state.benchmark_snapshot
        )
        if not source:
            state.warnings.append("juice_shop_source_unverified")
        else:
            state.mode = "full"
            state.same_application = True
            state.source_path = source
            state.source_validated = state.source_available = True
            state.sast_status = Status.NOT_STARTED
            try:
                state.dependency_inventory, state.sbom = declared_sbom(Path(source))
            except (OSError, ValueError, TypeError, AttributeError):
                state.warnings.append("source_manifest_unreadable")
            http_count = len(state.eligible_methods)
            for method in self.methods.list():
                if method.tool != "semgrep" or not {
                    "javascript",
                    "typescript",
                    "generic",
                }.intersection(method.supported_technologies):
                    continue
                state.eligible_methods.append(
                    {
                        "id": method.id,
                        "name": method.name_ru,
                        "category": method.category,
                        "type": "sast",
                        "execution_policy": "passive",
                        "limitations": "Pinned first-party source snapshot; excluded files do not contribute evidence.",
                    }
                )
            state.selected_methods = [item["id"] for item in state.eligible_methods]
            static_count = len(state.eligible_methods) - http_count
            state.method_catalog_counts["applicable"] += static_count
            state.method_catalog_counts["agent_allowed"] += static_count

    @staticmethod
    def _result(
        state: AgentState, paths: RunPaths, observer: Observer | None
    ) -> RunResult:
        status = (
            "failed"
            if state.exit_code
            else "completed_with_warnings"
            if state.warnings
            else "completed"
        )
        emit(
            observer,
            RunEvent(
                event="run_completed",
                run_id=paths.run_id,
                status=status,
                findings_count=len(state.findings),
            ),
        )
        return RunResult(
            run_id=paths.run_id,
            status=status,
            reports_path=str(paths.reports),
            findings_count=len(state.findings),
            counts=state.severity_summary,
            exit_code=state.exit_code,
            summary={
                "benchmark_id": state.benchmark_id,
                "strategy": state.strategy,
                "context_run_id": state.context_run_id,
                "findings_origin": "saved_context"
                if state.context_run_id
                else "current_run",
                "blue_plan": state.blue_plan,
                "defensive_controls": state.defensive_controls,
                "mode": state.mode,
                "selected_methods": state.selected_methods,
                "research_goal": state.goal,
                "research_plan": state.research_plan.model_dump(mode="json")
                if state.research_plan
                else None,
                "verification_results": state.verification_results,
                "method_results": state.method_results,
                "warnings": state.warnings,
                "finish_reason": state.finish_reason,
                "ai_brief": state.ai_brief.model_dump() if state.ai_brief else None,
                "ai_brief_status": state.ai_brief_status.value,
                "llm_enabled": state.llm_enabled,
                "llm_components": llm_components(state),
                "enrichment": state.enrichment.model_dump(),
                "last_error_code": state.last_error_code,
                "stages": {
                    name: getattr(state, f"{name}_status").value
                    for name in ("sast", "dast", "enrichment", "ai_brief", "report")
                },
                "ui_banner": run_banner(
                    {
                        "status": status,
                        "strategy": state.strategy,
                        "context_run_id": state.context_run_id,
                        "orchestration": state.orchestration,
                        "total": len(state.findings),
                        "llm_enabled": state.llm_enabled,
                        "warnings": state.warnings,
                        "finish_reason": state.finish_reason,
                        "enrichment": state.enrichment.model_dump(),
                        "llm_components": llm_components(state),
                        "stages": {
                            name: getattr(state, f"{name}_status").value
                            for name in (
                                "sast",
                                "dast",
                                "enrichment",
                                "ai_brief",
                                "report",
                            )
                        },
                    }
                ),
            },
        )

"""Sequential, registry-only demonstration across independent local targets."""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import yaml

from app import __version__
from app.agent.models import AgentState
from app.benchmarks import Benchmark, BenchmarkRegistry
from app.brief import generate_ai_brief
from app.config import Settings
from app.labs import LabManager
from app.llm import OpenAICompatibleClient
from app.methods import MethodRegistry
from app.models import SEVERITY_ORDER, Finding
from app.parser import save_findings
from app.report import _inline, generate_markdown_report
from app.repository import RunRepository
from app.resources import config_directory
from app.runs import RunPaths
from app.safe_logging import redact, redact_data
from app.service import RunRequest, RunResult, RunService


@dataclass(frozen=True)
class DemoStep:
    benchmark: Benchmark
    method_ids: tuple[str, ...]
    positive_ids: frozenset[str]
    control_ids: frozenset[str]


def validate_source_cases(
    benchmark: Benchmark, run_id: str, runs_dir: Path
) -> dict | None:
    """Use existing exact local acceptance contracts; never infer cases from hits."""
    source = Path(benchmark.local_source()) if benchmark.source_path else None
    raw = runs_dir / run_id / "logs" / "raw_semgrep.json"
    if source is None or not raw.is_file():
        return None
    benchmark_id = benchmark.id
    if benchmark_id not in {
        "sast-sqli-variants",
        "sast-sqli-hardening",
        "sast-lfi-variants",
        "sast-rfi-variants",
        "sast-secrets",
        "nosqli-sast",
        "nosqli-sast-matrix",
        "file-exposure",
    }:
        return None
    payload = json.loads(raw.read_text(encoding="utf-8"))
    # Container scan paths refer to /targets; the acceptance contracts run
    # against the same checked-in fixtures on the host as well.
    scan_root = Path(benchmark.source_path)

    def local_path(value: str) -> str:
        path = Path(value)
        return (
            str(source / path.relative_to(scan_root))
            if path.is_relative_to(scan_root)
            else value
        )

    payload["paths"]["scanned"] = [
        local_path(path) for path in payload["paths"]["scanned"]
    ]
    for item in payload["results"]:
        item["path"] = local_path(item["path"])
    if benchmark_id == "sast-sqli-variants":
        from benchmark.verify_sqli_variants import verify

        result = verify(payload, source)
    elif benchmark_id == "sast-sqli-hardening":
        from benchmark.verify_sqli_hardening import EXPECTED, verify

        verify(payload)
        result = {"dangerous_cases": EXPECTED.total(), "safe_cases": 3}
    elif benchmark_id == "sast-lfi-variants":
        from benchmark.verify_lfi_variants import verify

        result = verify(payload, source)
    elif benchmark_id == "sast-rfi-variants":
        from benchmark.verify_rfi_variants import verify

        result = verify(payload, source)
    elif benchmark_id == "sast-secrets":
        from benchmark.verify_secrets import verify

        result = verify(payload, source)
    elif benchmark_id == "nosqli-sast":
        from benchmark.verify_nosqli_sast import verify

        result = verify(payload, source)
    elif benchmark_id == "nosqli-sast-matrix":
        from benchmark.verify_nosqli_sast_matrix import verify

        inventory = json.loads(
            (config_directory() / "nosqli-sast-cases.json").read_text(encoding="utf-8")
        )
        result = verify(payload, source, inventory)
    else:
        expected = {
            ("python-request-file-read", "positive.py"),
            ("javascript-request-file-read", "positive.js"),
            ("php-request-file-read", "positive.php"),
        }
        scanned = {Path(path).name for path in payload["paths"]["scanned"]}
        actual = {
            (item["check_id"].rsplit(".", 1)[-1], Path(item["path"]).name)
            for item in payload["results"]
        }
        if (
            scanned
            != {
                "positive.py",
                "positive.js",
                "positive.php",
                "safe.py",
                "safe.js",
                "safe.php",
            }
            or actual != expected
            or len(payload["results"]) != 3
            or payload.get("errors")
        ):
            raise ValueError("file_exposure_contract_failed")
        result = {"dangerous_cases": 3, "safe_cases": 3, "findings": 3}
    return {"status": "passed", **result}


def build_plan(
    benchmarks: BenchmarkRegistry, methods: MethodRegistry
) -> tuple[DemoStep, ...]:
    entries = benchmarks.list()
    catalog = methods.list()
    by_benchmark: dict[str, set[str]] = defaultdict(set)
    positives: dict[str, set[str]] = defaultdict(set)
    controls: dict[str, set[str]] = defaultdict(set)
    for benchmark in entries:
        compatible = [m for m in catalog if benchmark.id in m.supported_targets]
        selected = {m.id for m in compatible if benchmark.id in m.positive_targets}
        if benchmark.id == "juice-shop":
            selected.update(
                m.id for m in compatible if m.tool == "nuclei" and not m.required_stand
            )
        if benchmark.id == "nosqli-dast":
            selected.update(
                m.id for m in compatible if m.required_stand == benchmark.id
            )
        if benchmark.nosqli_profiles:
            selected.update(m.id for m in compatible if m.tool == "nosqli")
        by_benchmark[benchmark.id].update(selected)
        positives[benchmark.id].update(
            m.id
            for m in compatible
            if m.id in selected and benchmark.id in m.positive_targets
        )
        controls[benchmark.id].update(
            m.id
            for m in compatible
            if m.id in selected and benchmark.id in m.negative_control_targets
        )
    covered = set().union(*by_benchmark.values())
    for method in catalog:
        if method.id in covered:
            continue
        candidate = next((b for b in entries if b.id in method.supported_targets), None)
        if candidate:
            by_benchmark[candidate.id].add(method.id)
    return tuple(
        DemoStep(
            benchmark,
            tuple(sorted(by_benchmark[benchmark.id])),
            frozenset(positives[benchmark.id]),
            frozenset(controls[benchmark.id]),
        )
        for benchmark in entries
        if by_benchmark[benchmark.id]
    )


class DemoService:
    def __init__(self, service: RunService, labs: LabManager | None = None):
        self.service = service
        self.labs = labs
        self.repository = RunRepository(service.runs_dir)

    def plan(self) -> tuple[DemoStep, ...]:
        return build_plan(self.service.benchmarks, self.service.methods)

    def run(
        self,
        *,
        llm_enabled: bool = False,
        progress: Callable[[dict], None] | None = None,
    ) -> RunResult:
        plan = self.plan()
        children = []
        coverage = []
        case_validations = {}
        findings: list[Finding] = []
        finding_targets: dict[str, str] = {}
        seen: set[tuple[str, str]] = set()
        warnings = []
        for index, step in enumerate(plan, 1):
            benchmark = step.benchmark
            if progress:
                progress(
                    {
                        "event": "started",
                        "index": index,
                        "total": len(plan),
                        "target": benchmark.id,
                    }
                )
            session = None
            child = None
            error = None
            run_methods = list(step.method_ids)
            try:
                if self.labs and benchmark.target_url:
                    try:
                        session = self.labs.ensure(benchmark.id)
                    except (OSError, ValueError):
                        run_methods = [
                            method_id
                            for method_id in step.method_ids
                            if self.service.methods.get(method_id).analysis_type
                            == "sast"
                        ]
                        error = "lab_start_failed"
                        if not run_methods:
                            raise
                child = self.service.run(
                    RunRequest(
                        benchmark_id=benchmark.id,
                        orchestration="scan",
                        method_ids=run_methods,
                        llm_enabled=False,
                    )
                )
            except Exception:
                error = error or "child_run_failed"
            finally:
                if self.labs and benchmark.target_url:
                    try:
                        self.labs.release(benchmark.id, session)
                    except (OSError, ValueError):
                        warnings.append(f"{benchmark.id}:lab_stop_failed")
            child_summary = None
            child_findings = []
            child_finding_ids: dict[str, str] = {}
            if child:
                try:
                    child_summary = self.repository.summary(child.run_id)
                    child_findings = self.repository.findings(child.run_id)
                    for record in child_findings:
                        finding = Finding.model_validate(record)
                        key = (benchmark.id, finding.id)
                        if key in seen:
                            continue
                        seen.add(key)
                        unique_id = hashlib.sha256(
                            f"{benchmark.id}:{finding.id}".encode()
                        ).hexdigest()[:20]
                        child_finding_ids[finding.id] = unique_id
                        finding_targets[unique_id] = benchmark.id
                        findings.append(finding.model_copy(update={"id": unique_id}))
                except ValueError:
                    error = "child_report_unreadable"
                try:
                    validation = validate_source_cases(
                        benchmark, child.run_id, self.service.runs_dir
                    )
                    if validation is not None:
                        case_validations[benchmark.id] = validation
                except (OSError, ValueError, KeyError, TypeError):
                    case_validations[benchmark.id] = {"status": "failed"}
                    warnings.append(f"{benchmark.id}:case_validation_failed")
            outcomes = {
                item["id"]: item
                for item in (child_summary or {}).get("method_results", [])
            }
            nosqli_positions = {}
            if child and any(
                method_id.startswith("nosqli:") for method_id in step.method_ids
            ):
                raw_profiles = (
                    self.service.runs_dir / child.run_id / "logs" / "raw_nosqli.json"
                )
                if raw_profiles.is_file():
                    try:
                        nosqli_positions = {
                            entry["profile"]: index
                            for index, entry in enumerate(
                                json.loads(raw_profiles.read_text(encoding="utf-8"))[
                                    "profiles"
                                ],
                                1,
                            )
                        }
                    except (OSError, ValueError, KeyError, TypeError):
                        warnings.append(f"{benchmark.id}:profile_mapping_unavailable")
            for method_id in step.method_ids:
                outcome = outcomes.get(method_id)
                count = outcome["findings_count"] if outcome else 0
                failed = not outcome or outcome["status"] == "failed"
                positive = method_id in step.positive_ids
                control = method_id in step.control_ids
                method = self.service.methods.get(method_id)
                title = method.scanner_ref
                if method.tool == "nuclei":
                    title = yaml.safe_load(
                        (
                            config_directory() / "nuclei" / f"{method.scanner_ref}.yaml"
                        ).read_text(encoding="utf-8")
                    )["info"]["name"]
                relevant = [
                    record
                    for record in child_findings
                    if record["title"] == title
                    if method.tool != "nosqli"
                ]
                if method.tool == "nosqli":
                    profile_index = nosqli_positions.get(method.scanner_ref)
                    relevant = [
                        record
                        for record in child_findings
                        if profile_index
                        and record["raw_output_ref"].endswith(f"#{profile_index}")
                    ]
                finding_ids = [
                    child_finding_ids[record["id"]]
                    for record in relevant
                    if record["id"] in child_finding_ids
                ]
                false_positive = bool(
                    control
                    and method.tool == "semgrep"
                    and any(
                        finding["title"] == method.scanner_ref
                        and re.search(
                            r"(^|[/\\])(benign|safe)[-_.]", finding["location"], re.I
                        )
                        for finding in child_findings
                    )
                )
                validation_status = case_validations.get(benchmark.id, {}).get("status")
                control_status = (
                    "false_positive"
                    if false_positive
                    else "failed"
                    if control and validation_status == "failed"
                    else "passed"
                    if control and validation_status == "passed" and not failed
                    else "passed"
                    if control and method.tool == "nosqli" and not failed and count == 0
                    else "not_separately_verified"
                    if control
                    else "not_available"
                )
                state = (
                    "failed"
                    if failed
                    else "unverified"
                    if positive
                    and case_validations.get(benchmark.id, {}).get("status") == "failed"
                    else "false_positive"
                    if false_positive
                    else "control_passed"
                    if control and not positive and count == 0
                    else "false_positive"
                    if control and not positive and count
                    else "confirmed"
                    if positive and count
                    else "missed"
                    if positive
                    else "potential"
                    if count
                    else "no_finding"
                )
                coverage.append(
                    {
                        "method_id": method_id,
                        "benchmark_id": benchmark.id,
                        "run_id": child.run_id if child else None,
                        "status": state,
                        "scanner_status": outcome["status"] if outcome else "failed",
                        "findings_count": count,
                        "finding_ids": finding_ids,
                        "positive_scenario": positive,
                        "negative_control": control,
                        "control_status": control_status,
                    }
                )
            children.append(
                {
                    "benchmark_id": benchmark.id,
                    "benchmark_name": benchmark.name,
                    "run_id": child.run_id if child else None,
                    "status": "completed_with_warnings"
                    if child and error
                    else child.status
                    if child
                    else "failed",
                    "error": error,
                    "method_ids": list(step.method_ids),
                }
            )
            if error:
                warnings.append(f"{benchmark.id}:{error}")
            if progress:
                progress(
                    {
                        "event": "completed",
                        "index": index,
                        "total": len(plan),
                        "target": benchmark.id,
                        "status": children[-1]["status"],
                    }
                )
        paths = RunPaths.create(self.service.runs_dir)
        save_findings(findings, paths.reports / "findings.json")
        severity = Counter(f.severity for f in findings)
        states = Counter(item["status"] for item in coverage)
        categories = Counter(
            self.service.methods.get(item["method_id"]).category for item in coverage
        )
        selected = {item["method_id"] for item in coverage}
        completed = {
            item["method_id"] for item in coverage if item["status"] != "failed"
        }
        sast_failed = any(
            item["status"] == "failed"
            and self.service.methods.get(item["method_id"]).analysis_type == "sast"
            for item in coverage
        )
        dast_failed = any(
            item["status"] == "failed"
            and self.service.methods.get(item["method_id"]).analysis_type == "dast"
            for item in coverage
        )
        summary = {
            "version": __version__,
            "run_id": paths.run_id,
            "run_type": "demo",
            "benchmark_name": "Полная демонстрация возможностей",
            "benchmark_id": None,
            "mode": None,
            "orchestration": "deterministic",
            "status": "completed_with_warnings"
            if warnings or states["failed"] or states["missed"]
            else "completed",
            "total": len(findings),
            "by_severity": {s: severity[s] for s in SEVERITY_ORDER if severity[s]},
            "by_source": dict(Counter(f.source for f in findings)),
            "selected_methods": sorted(selected),
            "methods_completed": len(completed),
            "method_results": coverage,
            "coverage": coverage,
            "case_validations": case_validations,
            "children": children,
            "finding_targets": finding_targets,
            "targets_processed": sum(bool(item["run_id"]) for item in children),
            "confirmed_findings": sum(
                item["findings_count"]
                for item in coverage
                if item["status"] == "confirmed"
            ),
            "potential_findings": sum(
                item["findings_count"]
                for item in coverage
                if item["status"] == "potential"
            ),
            "unverified_findings": sum(
                item["findings_count"]
                for item in coverage
                if item["status"] == "unverified"
            ),
            "methods_not_applicable": len(self.service.methods.list()) - len(selected),
            "methods_failed": len(
                {item["method_id"] for item in coverage if item["status"] == "failed"}
            ),
            "coverage_counts": dict(states),
            "positive_cases_checked": sum(
                item.get("dangerous_cases", item.get("candidate_cases", 0))
                for item in case_validations.values()
                if item["status"] == "passed"
            ),
            "negative_cases_checked": sum(
                item.get("safe_cases", item.get("clean_files", 0))
                for item in case_validations.values()
                if item["status"] == "passed"
            ),
            "by_category": dict(sorted(categories.items())),
            "warnings": warnings,
            "llm_enabled": llm_enabled,
            "llm_status": "skipped",
            "ai_brief_status": "skipped",
            "stages": {
                "sast": "completed_with_warnings" if sast_failed else "completed",
                "dast": "completed_with_warnings" if dast_failed else "completed",
                "enrichment": "skipped",
                "ai_brief": "skipped",
                "report": "completed",
            },
        }
        brief = {"status": "skipped"}
        if llm_enabled and findings:
            try:
                settings = Settings.from_env()
                client = OpenAICompatibleClient(settings=settings)
                client.ensure_model_available()
                state = AgentState(
                    run_id=paths.run_id, findings=findings, llm_enabled=True
                )
                state.recount()
                generated = generate_ai_brief(state, client, settings)
                brief = generated.model_dump(mode="json")
                summary["ai_brief_status"] = "completed"
                summary["llm_status"] = "completed"
            except Exception:
                summary["ai_brief_status"] = "failed"
                summary["llm_status"] = "failed"
                summary["warnings"].append("demo_brief_failed")
                summary["status"] = "completed_with_warnings"
        (paths.reports / "summary.json").write_text(
            json.dumps(redact_data(summary), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        (paths.reports / "ai_brief.json").write_text(
            json.dumps(redact_data(brief), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        (paths.reports / "agent_trace.json").write_text("[]\n", encoding="utf-8")
        report_path = paths.reports / "report.md"
        generate_markdown_report(
            findings, "trusted local educational targets", report_path
        )
        lines = [
            "",
            "## Покрытие демонстрации",
            "",
            f"- Методов выполнено: {len(completed)} из {len(self.service.methods.list())}",
            f"- Целей обработано: {summary['targets_processed']} из {len(plan)}",
            f"- Подтверждённых учебных обнаружений: {summary['confirmed_findings']}",
            f"- Потенциальных индикаторов: {summary['potential_findings']}",
            f"- Позитивных случаев с точным acceptance contract: {summary['positive_cases_checked']}",
            f"- Безопасных случаев с точным acceptance contract: {summary['negative_cases_checked']}",
            f"- Пропущенных положительных сценариев: {states['missed']}",
            f"- Ложных срабатываний на отдельных отрицательных контролях: {states['false_positive']}",
            "",
            "## Проверки по категориям",
            "",
        ]
        for category in sorted(categories):
            lines.extend([f"### {_inline(category)}", ""])
            for item in coverage:
                method = self.service.methods.get(item["method_id"])
                if method.category == category:
                    lines.append(
                        f"- {_inline(method.name_ru)} — {_inline(item['benchmark_id'])}: "
                        f"{item['status']} ({item['findings_count']}); "
                        f"child run: {_inline(item['run_id'] or 'not created')}"
                    )
            lines.append("")
        report_path.write_text(
            redact(report_path.read_text(encoding="utf-8") + "\n".join(lines) + "\n"),
            encoding="utf-8",
        )
        return RunResult(
            run_id=paths.run_id,
            status=summary["status"],
            reports_path=str(paths.reports),
            findings_count=len(findings),
            counts=summary["by_severity"],
            exit_code=0,
            summary=summary,
        )

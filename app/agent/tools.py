"""Fixed registry. Tool arguments originate exclusively in validated application state."""

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from time import monotonic
from types import MappingProxyType

import yaml

from app.agent.models import Action, AgentState, Status, ToolResult
from app.agent.reporting import write_reports
from app.agent.validator import STAGES, ActionValidator
from app.brief import generate_ai_brief
from app.config import Settings
from app.enrichment import enrich_independently
from app.events import Observer
from app.llm import OpenAICompatibleClient
from app.llm_output import LLMError
from app.nosqli.scanner import scan_profiles
from app.nuclei import run_nuclei
from app.parser import parse_nuclei_jsonl
from app.resources import config_directory
from app.runs import RunPaths
from app.semgrep import parse_semgrep_json, run_semgrep


@dataclass(frozen=True)
class AgentTool:
    name: Action
    description: str
    operation: Callable[[AgentState], ToolResult]

    def can_run(self, state: AgentState) -> bool:
        return self.name in ActionValidator().allowed(state)

    def run(self, state: AgentState) -> ToolResult:
        return self.operation(state)


class ToolRegistry:
    def __init__(
        self,
        paths: RunPaths,
        client: OpenAICompatibleClient | None,
        *,
        include_evidence: bool = False,
        batch_size: int = 1,
        settings: Settings | None = None,
        observer: Observer | None = None,
    ):
        self.paths, self.client = paths, client
        self.observer = observer
        self.include_evidence, self.batch_size = include_evidence, batch_size
        self.settings = settings or Settings()
        self.tools = MappingProxyType(
            {
                Action.RUN_SAST: AgentTool(
                    Action.RUN_SAST, "Local curated Semgrep rules", self._sast
                ),
                Action.RUN_DAST: AgentTool(
                    Action.RUN_DAST,
                    "Local HTTP templates or configured NoSQL JSON comparisons",
                    self._dast,
                ),
                Action.ENRICH_FINDINGS: AgentTool(
                    Action.ENRICH_FINDINGS, "Enrich existing findings", self._enrich
                ),
                Action.GENERATE_REPORT: AgentTool(
                    Action.GENERATE_REPORT, "Write run reports", self._report
                ),
                Action.GENERATE_AI_BRIEF: AgentTool(
                    Action.GENERATE_AI_BRIEF,
                    "Summarize existing findings only",
                    self._brief,
                ),
            }
        )

    def execute(self, action: Action, state: AgentState) -> ToolResult:
        ActionValidator().validate(action, state)
        if action not in self.tools:
            raise ValueError("Action is not a registered tool")
        tool = self.tools[action]
        if not tool.can_run(state):
            raise ValueError("Tool preconditions failed")
        setattr(state, STAGES[action], Status.RUNNING)
        started = monotonic()
        try:
            result = tool.run(state)
        except Exception as exc:
            # Exception messages may contain provider data, source or credentials.
            result = ToolResult(
                tool=action,
                success=False,
                status=Status.FAILED,
                error=exc.message
                if isinstance(exc, LLMError)
                else f"{action.value} failed; inspect local raw logs or run doctor",
                error_code=exc.code
                if isinstance(exc, LLMError)
                else f"{action.value.lower()}_failed",
            )
        result.duration_ms = max(0, int((monotonic() - started) * 1000))
        return result

    def _sast(self, state: AgentState) -> ToolResult:
        raw = self.paths.logs / "raw_semgrep.json"
        selected = tuple(
            method.removeprefix("sast:")
            for method in state.selected_methods
            if method.startswith("sast:")
        )
        if selected:
            run_semgrep(Path(state.source_path), raw, rule_ids=selected)
        else:
            run_semgrep(Path(state.source_path), raw)
        findings = parse_semgrep_json(raw)
        counts = {rule: 0 for rule in selected}
        if selected:
            for record in json.loads(raw.read_text(encoding="utf-8"))["results"]:
                rule = record["check_id"].rsplit(".", 1)[-1]
                if rule in counts:
                    counts[rule] += 1
        return ToolResult(
            tool=Action.RUN_SAST,
            success=True,
            status=Status.COMPLETED,
            findings=findings,
            findings_added=len(findings),
            raw_output_ref=raw.as_posix(),
            method_results=[
                {"id": f"sast:{rule}", "status": "completed", "findings_count": count}
                for rule, count in counts.items()
            ],
        )

    def _dast(self, state: AgentState) -> ToolResult:
        selected = tuple(
            method.removeprefix("dast:")
            for method in state.selected_methods
            if method.startswith("dast:")
        )
        findings = []
        method_results = []
        warnings = []
        completed = 0
        failed = 0
        if state.nosqli_profiles:
            raw_nosqli = self.paths.logs / "raw_nosqli.json"
            try:
                result = scan_profiles(
                    state.target_url, state.nosqli_profiles, raw_nosqli
                )
                findings.extend(result.findings)
                warnings.extend(result.warnings)
                method_results.extend(
                    {
                        "id": f"nosqli:{entry['profile']}",
                        "status": "completed_with_warnings"
                        if entry["status"] == "inconclusive"
                        else "completed",
                        "findings_count": int(entry["status"] == "confirmed"),
                    }
                    for entry in result.outcomes
                )
                completed += 1
            except Exception:
                failed += 1
                warnings.append("nosqli_scan_failed")
                method_results.extend(
                    {"id": f"nosqli:{profile}", "status": "failed", "findings_count": 0}
                    for profile in state.nosqli_profiles
                )
        if selected or not state.selected_methods and not state.nosqli_profiles:
            raw_nuclei = self.paths.logs / "raw_nuclei.jsonl"
            try:
                if selected:
                    run_nuclei(state.target_url, raw_nuclei, template_ids=selected)
                else:
                    run_nuclei(state.target_url, raw_nuclei)
                nuclei_findings = parse_nuclei_jsonl(raw_nuclei)
                findings.extend(nuclei_findings)
                counts = {template: 0 for template in selected}
                if selected:
                    template_ids = {
                        yaml.safe_load(
                            (
                                config_directory() / "nuclei" / f"{template}.yaml"
                            ).read_text(encoding="utf-8")
                        )["id"]: template
                        for template in selected
                    }
                    for line in raw_nuclei.read_text(encoding="utf-8").splitlines():
                        if line.strip():
                            template = template_ids.get(
                                json.loads(line).get("template-id")
                            )
                            if template:
                                counts[template] += 1
                method_results.extend(
                    {
                        "id": f"dast:{template}",
                        "status": "completed",
                        "findings_count": count,
                    }
                    for template, count in counts.items()
                )
                completed += 1
            except Exception:
                failed += 1
                warnings.append("nuclei_scan_failed")
                method_results.extend(
                    {"id": f"dast:{template}", "status": "failed", "findings_count": 0}
                    for template in selected
                )
        return ToolResult(
            tool=Action.RUN_DAST,
            success=bool(completed),
            status=Status.FAILED
            if not completed
            else Status.COMPLETED_WITH_FAILURES
            if failed or warnings
            else Status.COMPLETED,
            findings=findings,
            findings_added=len(findings),
            raw_output_ref=(
                (self.paths.logs / "raw_nuclei.jsonl").as_posix()
                if selected and not state.nosqli_profiles
                else (self.paths.logs / "raw_nosqli.json").as_posix()
                if state.nosqli_profiles and not selected
                else None
            ),
            warnings=warnings,
            method_results=method_results,
        )

    def _enrich(self, state: AgentState) -> ToolResult:
        if self.client is None:
            raise ValueError("Enrichment client unavailable")
        result = enrich_independently(
            state.findings,
            self.client,
            include_evidence=self.include_evidence,
            batch_size=self.batch_size,
        )
        return ToolResult(
            tool=Action.ENRICH_FINDINGS,
            success=not result.stats.failed,
            status=Status.COMPLETED
            if not result.stats.failed
            else Status.COMPLETED_WITH_FAILURES
            if result.stats.completed
            else Status.FAILED,
            findings=result.findings,
            rationales=result.rationales,
            enrichment=result.stats,
            error="Some findings retain their original scanner description."
            if result.stats.failed
            else None,
            error_code=result.stats.failures[-1].error_code
            if result.stats.failures
            else None,
        )

    def _brief(self, state: AgentState) -> ToolResult:
        if self.client is None:
            raise LLMError("brief", "unavailable")
        return ToolResult(
            tool=Action.GENERATE_AI_BRIEF,
            success=True,
            status=Status.COMPLETED,
            ai_brief=generate_ai_brief(state, self.client, self.settings),
        )

    def _report(self, state: AgentState) -> ToolResult:
        write_reports(
            state, self.paths, self.client.public_metadata() if self.client else None
        )
        return ToolResult(
            tool=Action.GENERATE_REPORT, success=True, status=Status.COMPLETED
        )


def apply_result(state: AgentState, result: ToolResult) -> None:
    setattr(state, STAGES[result.tool], result.status)
    state.warnings.extend(result.warnings)
    state.executed_actions.append(result.tool)
    state.method_results.extend(result.method_results)
    if not result.success and result.tool in (Action.RUN_SAST, Action.RUN_DAST):
        prefix = "sast:" if result.tool == Action.RUN_SAST else ("nosqli:", "dast:")
        completed_ids = {item["id"] for item in state.method_results}
        state.method_results.extend(
            {"id": method, "status": "failed", "findings_count": 0}
            for method in state.selected_methods
            if method.startswith(prefix) and method not in completed_ids
        )
    if result.enrichment is not None:
        state.enrichment = result.enrichment
        state.findings = result.findings
        state.rationales = result.rationales
        state.recount()
    if not result.success:
        state.failed_actions.append(result.tool)
        state.last_error = result.error
        state.last_error_code = result.error_code
        if result.tool in (Action.ENRICH_FINDINGS, Action.GENERATE_AI_BRIEF):
            state.warnings.append(result.error_code or "optional_analysis_failed")
            return
        code = (
            4
            if result.tool == Action.ENRICH_FINDINGS
            else 6
            if result.tool == Action.GENERATE_REPORT
            else 3
        )
        state.exit_code = state.exit_code or code
        return
    if result.tool in (Action.RUN_SAST, Action.RUN_DAST):
        state.findings.extend(result.findings)
        state.scanner_finding_counts[result.tool.value] = result.findings_added
    elif result.tool == Action.ENRICH_FINDINGS:
        state.findings = result.findings
        state.rationales = result.rationales
    elif result.tool == Action.GENERATE_AI_BRIEF:
        state.ai_brief = result.ai_brief
    state.recount()

"""Fixed registry. Tool arguments originate exclusively in validated application state."""

import hashlib
import json
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic
from types import MappingProxyType

import yaml

from app.agent.models import Action, AgentState, Status, ToolResult
from app.agent.network_policy import PASSIVE_HTTP_METHODS, validate_passive_templates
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
from app.research_sources import source_digest
from app.resources import config_directory
from app.runs import RunPaths
from app.semgrep import incomplete_paths, parse_semgrep_json, run_semgrep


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
        agent_target: str | None = None,
    ):
        self.paths, self.client = paths, client
        self.observer = observer
        self.agent_target = agent_target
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
        if action in (Action.RUN_SAST, Action.RUN_DAST) and result.findings:
            observed_at = datetime.now(timezone.utc).isoformat()
            result.findings = [
                finding.model_copy(update={"observed_at": observed_at})
                if finding.method_id or finding.scanner_rule
                else finding
                for finding in result.findings
            ]
        return result

    def reproduce_nuclei(self, state: AgentState, method_id: str) -> dict:
        """Repeat one selected reviewed template; do not create a new finding."""
        from app.agent.verification import candidates
        from app.validation import validate_target_url

        if (
            method_id not in PASSIVE_HTTP_METHODS
            or not self.agent_target
            or state.target_url != self.agent_target
            or not state.target_available
            or state.verification_results
        ):
            raise ValueError("verification_not_allowed")
        available = {item["method_id"]: item for item in candidates(state)}
        if method_id not in available:
            raise ValueError("verification_not_allowed")
        target = validate_target_url(state.target_url)
        item = available[method_id]
        original = [
            finding for finding in state.findings if finding.id in item["finding_ids"]
        ]
        raw = self.paths.logs / "raw_nuclei_verify.jsonl"
        try:
            template_ids = (method_id.removeprefix("dast:"),)
            validate_passive_templates(template_ids)
            run_nuclei(
                target,
                raw,
                template_ids=template_ids,
                timeout_seconds=60,
            )
            repeated = parse_nuclei_jsonl(raw)
            reproduced = any(
                later.title == earlier.title
                and later.location == earlier.location
                and later.evidence.startswith(item["template_id"])
                for later in repeated
                for earlier in original
            )
            return {
                "method_id": method_id,
                "finding_ids": item["finding_ids"],
                "status": "reproduced" if reproduced else "not_reproduced",
                "raw_output_ref": raw.as_posix(),
                "limitation": "Same scanner template repeated; exploitation was not tested.",
            }
        except Exception:
            return {
                "method_id": method_id,
                "finding_ids": item["finding_ids"],
                "status": "error",
                "raw_output_ref": raw.as_posix(),
                "limitation": "Reproduction check failed; original finding remains unchanged.",
            }

    def _sast(self, state: AgentState) -> ToolResult:
        raw = self.paths.logs / "raw_semgrep.json"
        source = Path(state.source_path)
        try:
            fingerprint = source_digest(source)
        except (OSError, ValueError):
            fingerprint = None
        selected = tuple(
            method.removeprefix("sast:")
            for method in state.selected_methods
            if method.startswith("sast:")
        )
        partial_allowed = (state.source_provenance or {}).get(
            "scope"
        ) == "first_party_source"
        options = {"allow_partial": True} if partial_allowed else {}
        if selected:
            run_semgrep(source, raw, rule_ids=selected, **options)
        else:
            run_semgrep(source, raw, **options)
        findings = parse_semgrep_json(raw, **options)
        excluded = set()
        try:
            data = json.loads(raw.read_text(encoding="utf-8-sig"))
            excluded = incomplete_paths(data) if partial_allowed else set()
            scanned = sorted(set(data["paths"]["scanned"]) - excluded)
            if not fingerprint or fingerprint != source_digest(source):
                raise ValueError("source_scope_changed")
            state.static_scope = {
                "source_digest": fingerprint,
                "rules_digest": hashlib.sha256(
                    (config_directory() / "semgrep.yaml").read_bytes()
                ).hexdigest(),
                "scanner_version": data.get("version"),
                "scanned_files": len(scanned),
                "scanned_digest": hashlib.sha256(
                    json.dumps(scanned).encode()
                ).hexdigest(),
                "skipped_files": len(data["paths"].get("skipped") or ())
                + len(excluded),
                "partial_parse_files": len(excluded),
            }
        except (OSError, ValueError, TypeError, KeyError):
            state.static_scope = None
        counts = Counter(finding.method_id for finding in findings)
        return ToolResult(
            tool=Action.RUN_SAST,
            success=True,
            status=Status.COMPLETED_WITH_FAILURES if excluded else Status.COMPLETED,
            warnings=["source_partial_parsing"] if excluded else [],
            findings=findings,
            findings_added=len(findings),
            raw_output_ref=raw.as_posix(),
            method_results=[
                {
                    "id": f"sast:{rule}",
                    "status": "completed_with_warnings" if excluded else "completed",
                    "findings_count": counts[f"sast:{rule}"],
                }
                for rule in selected
            ],
        )

    def _dast(self, state: AgentState) -> ToolResult:
        if state.orchestration == "agent" or state.source_provenance is not None:
            selected = tuple(
                method.removeprefix("dast:")
                for method in dict.fromkeys(state.selected_methods)
                if method in PASSIVE_HTTP_METHODS
            )
            if (
                not self.agent_target
                or state.target_url != self.agent_target
                or not selected
            ):
                return ToolResult(
                    tool=Action.RUN_DAST, success=True, status=Status.SKIPPED
                )
            validate_passive_templates(selected)
            return self._scan_http(state, selected, [])

        selected = tuple(
            method.removeprefix("dast:")
            for method in state.selected_methods
            if method.startswith("dast:")
        )
        return self._scan_http(state, selected, state.nosqli_profiles)

    def _scan_http(
        self, state: AgentState, selected: tuple[str, ...], nosqli_profiles: list[str]
    ) -> ToolResult:
        findings = []
        method_results = []
        warnings = []
        completed = 0
        failed = 0
        if nosqli_profiles:
            raw_nosqli = self.paths.logs / "raw_nosqli.json"
            try:
                result = scan_profiles(state.target_url, nosqli_profiles, raw_nosqli)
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
                    for profile in nosqli_profiles
                )
        if selected or not state.selected_methods and not nosqli_profiles:
            raw_nuclei = self.paths.logs / "raw_nuclei.jsonl"
            try:
                if selected:
                    run_nuclei(
                        state.target_url,
                        raw_nuclei,
                        template_ids=selected,
                        **(
                            {"timeout_seconds": 60}
                            if state.orchestration == "agent"
                            else {}
                        ),
                    )
                else:
                    run_nuclei(state.target_url, raw_nuclei)
                nuclei_findings = parse_nuclei_jsonl(raw_nuclei)
                template_ids = {
                    yaml.safe_load(
                        (config_directory() / "nuclei" / f"{template}.yaml").read_text(
                            encoding="utf-8"
                        )
                    )["id"]: f"dast:{template}"
                    for template in selected
                }
                scoped_findings = [
                    finding.model_copy(
                        update={"method_id": template_ids.get(finding.scanner_rule)}
                    )
                    for finding in nuclei_findings
                ]
                findings.extend(scoped_findings)
                counts = Counter(finding.method_id for finding in scoped_findings)
                method_results.extend(
                    {
                        "id": f"dast:{template}",
                        "status": "completed",
                        "findings_count": counts[f"dast:{template}"],
                    }
                    for template in selected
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
                if selected and not nosqli_profiles
                else (self.paths.logs / "raw_nosqli.json").as_posix()
                if nosqli_profiles and not selected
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

"""Run artifacts share one canonical state and deterministic finding order."""

import json
from collections import Counter

from app import __version__
from app.agent.evidence import evidence_context
from app.agent.models import AgentState, Status
from app.juice_benchmark import evaluate_juice_shop
from app.parser import save_findings
from app.report import _inline, generate_markdown_report
from app.research_sources import combined_evidence
from app.resources import config_directory
from app.runs import RunPaths
from app.safe_logging import redact, redact_data
from benchmark.evaluator import evaluate


def llm_components(state: AgentState) -> dict:
    """Independent component outcomes; retain llm_status for older consumers."""
    failures = sum(
        t.status == "rejected" and t.decision_source == "llm_planner"
        for t in state.trace
    )
    requests = state.planner_request_count
    planner_failed = state.exit_code in (4, 5)
    brief_error = next(
        (
            t.error_code
            for t in reversed(state.trace)
            if t.action == "GENERATE_AI_BRIEF" and t.error_code
        ),
        None,
    )
    return {
        "planner": {
            "status": "failed"
            if planner_failed
            else "completed_with_retries"
            if requests and failures
            else "completed"
            if requests
            else "skipped",
            "requests": requests,
            "failures": failures,
        },
        "enrichment": {
            "status": state.enrichment_status.value,
            "requested": state.enrichment.requested,
            "completed": state.enrichment.completed,
            "failed": state.enrichment.failed,
        },
        "brief": {
            "status": state.ai_brief_status.value,
            "attempts": [a.model_dump() for a in state.brief_attempts],
            "error_code": brief_error
            or (
                "llm_preflight_failed"
                if state.ai_brief_status == Status.FAILED
                and state.last_error_code == "llm_preflight_failed"
                else None
            ),
        },
    }


def write_reports(
    state: AgentState, paths: RunPaths, metadata: dict | None = None
) -> None:
    paths.reports.mkdir(parents=True, exist_ok=True)
    save_findings(state.findings, paths.reports / "findings.json")
    if state.sbom:
        (paths.reports / "sbom.json").write_text(
            json.dumps(redact_data(state.sbom), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    trace = [item.model_dump(mode="json") for item in state.trace]
    (paths.reports / "agent_trace.json").write_text(
        json.dumps(redact_data(trace), indent=2), encoding="utf-8"
    )
    summary = {
        "version": __version__,
        "run_id": state.run_id,
        "strategy": state.strategy,
        "context_run_id": state.context_run_id,
        "findings_origin": "saved_context" if state.context_run_id else "current_run",
        "blue_plan": state.blue_plan,
        "defensive_controls": state.defensive_controls,
        "source_provenance": state.source_provenance,
        "dependency_inventory": state.dependency_inventory,
        "static_scope": state.static_scope,
        "supporting_report": state.supporting_report,
        "combined_evidence": combined_evidence(
            state.findings, state.source_provenance, state.supporting_report
        ),
        "benchmark_id": state.benchmark_id,
        "benchmark_name": state.benchmark_name,
        "nosqli_profiles": state.nosqli_profiles,
        "selected_methods": state.selected_methods,
        "research_goal": redact(state.goal),
        "research_plan": state.research_plan.model_dump(mode="json")
        if state.research_plan
        else None,
        "trace": trace,
        "verification_results": state.verification_results,
        "method_results": state.method_results,
        "methods_completed": sum(
            item["status"] in {"completed", "completed_with_warnings"}
            for item in state.method_results
        ),
        "method_catalog_counts": state.method_catalog_counts,
        "observation_counts": {
            "static_matches": sum(f.source == "SAST" for f in state.findings),
            "http_indicators": sum(f.source == "DAST" for f in state.findings),
        },
        "mode": state.mode,
        "same_application": state.same_application,
        "orchestration": state.orchestration,
        "target_url": state.target_url,
        "source_path": state.source_path,
        "status": "failed"
        if state.exit_code
        else (
            "completed_with_warnings"
            if state.finished and state.warnings
            else "completed"
            if state.finished
            else "running"
        ),
        "total": len(state.findings),
        "by_severity": state.severity_summary,
        "by_source": dict(sorted(Counter(f.source for f in state.findings).items())),
        "scanner_finding_counts": state.scanner_finding_counts,
        "llm_status": "failed"
        if state.exit_code in (4, 5) or state.enrichment_status == Status.FAILED
        else state.enrichment_status.value,
        "llm": metadata,
        "llm_enabled": state.llm_enabled,
        "llm_components": llm_components(state),
        "llm_usage": state.llm_usage.report(),
        "enrichment": state.enrichment.model_dump(),
        "ai_brief_status": state.ai_brief_status.value,
        "report_tone": state.report_tone.value,
        "report_language": state.report_language.value,
        "warnings": state.warnings,
        "llm_rationales": dict(sorted(state.rationales.items())),
        "agent_steps": state.agent_step_count,
        "planner_request_count": state.planner_request_count,
        "finish_reason": state.finish_reason,
        "last_error": state.last_error,
        "last_error_code": state.last_error_code,
        "outcome": state.finish_reason or "running",
        "planner_failures": sum(
            t.status == "rejected" and t.decision_source == "llm_planner"
            for t in state.trace
        ),
        "enrichment_failures": sum(
            t.action == "ENRICH_FINDINGS"
            and t.status in ("failed", "completed_with_failures")
            for t in state.trace
        ),
        "stages": {
            name: getattr(state, f"{name}_status").value
            for name in ("sast", "dast", "enrichment", "ai_brief", "report")
        },
    }
    if state.context_benchmark is not None:
        summary["juice_shop_benchmark"] = state.context_benchmark
    elif state.benchmark_id == "juice-shop" and not state.context_run_id:
        summary["juice_shop_benchmark"] = evaluate_juice_shop(
            state.findings,
            state.selected_methods,
            state.method_results,
            scanner_completed=state.dast_status == Status.COMPLETED,
            live_catalog=state.benchmark_snapshot,
        )
    summary["evidence_context"] = evidence_context(
        state.findings, summary.get("juice_shop_benchmark"), state.context_run_id
    )
    if state.benchmark_expected and not state.selected_methods:
        expected = json.loads(
            (config_directory() / "expected" / state.benchmark_expected).read_text(
                encoding="utf-8"
            )
        )
        sources = (
            {"SAST"}
            if state.mode == "sast"
            else {"DAST"}
            if state.mode == "dast"
            else {"SAST", "DAST"}
        )
        summary["benchmark_evaluation"] = evaluate(
            [f.model_dump() for f in state.findings],
            [f for f in expected if f["source"] in sources],
            benchmark_id=state.benchmark_id,
        )
    elif state.benchmark_expected and state.selected_methods:
        summary["benchmark_evaluation_partial"] = True
    (paths.reports / "summary.json").write_text(
        json.dumps(redact_data(summary), indent=2), encoding="utf-8"
    )
    # Always write a small status object on failure/skip; never stale model output.
    brief_data = (
        state.ai_brief.model_dump()
        if state.ai_brief
        else {"status": state.ai_brief_status.value}
    )
    (paths.reports / "ai_brief.json").write_text(
        json.dumps(redact_data(brief_data), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    report = paths.reports / "report.md"
    generate_markdown_report(
        state.findings,
        "SAST source and DAST target are listed separately above",
        report,
    )
    status = (
        "FAILED / PARTIAL"
        if state.exit_code
        else "COMPLETED WITH WARNINGS"
        if state.finished and state.warnings
        else "COMPLETED"
        if state.finished
        else "RUNNING"
    )
    scope = [
        f"Benchmark: {_inline(state.benchmark_name or 'legacy direct input')} ({_inline(state.benchmark_id or 'unregistered')}); mode: {_inline(state.mode or 'legacy')}",
        f"Run status: **{status}**",
        f"Strategy: {state.strategy}",
        f"Context run: {_inline(state.context_run_id or 'none')}",
        f"SAST source: {_inline(state.source_path or 'not configured')} (stage: {state.sast_status.value})",
        f"DAST target: {_inline(state.target_url or 'not configured')} (stage: {state.dast_status.value})",
        "Stages: " + ", ".join(f"{k}={v}" for k, v in summary["stages"].items()),
    ]
    if state.selected_methods:
        scope.append("Selected methods: " + ", ".join(state.selected_methods))
        scope.append(
            "Method results: "
            + ", ".join(
                f"{item['id']}={item['status']} ({item['findings_count']} findings)"
                for item in state.method_results
            )
        )
    if "juice_shop_benchmark" in summary:
        benchmark = summary["juice_shop_benchmark"]
        scope.append(
            "Juice Shop challenge catalog: "
            f"v{benchmark['catalog_version']}; runtime v{benchmark['runtime_version'] or 'unverified'}; "
            f"available={benchmark['total_available'] if benchmark['runtime_verified'] else 'unverified'}; "
            f"supported={benchmark['supported'] if benchmark['runtime_verified'] else 'unverified'}; "
            f"detected={benchmark['detected']}; not detected={benchmark['not_detected']}; "
            f"unmapped indicators={benchmark['potential_indicators']}. "
            "Scanner detections do not imply Score Board completion or exploitability."
        )
    if state.source_provenance:
        source = state.source_provenance
        scope.append(
            "Source snapshot: "
            + _inline(source["origin"])
            + " / "
            + _inline(source.get("scope", "local"))
            + "; "
            f"version={source.get('version') or 'unknown'}; runtime={source.get('runtime_version') or 'unknown'}; "
            f"version verified={source['version_verified']}; complete application=False."
        )
    elif state.same_application:
        scope.append(
            "SAST and DAST correspond to the same application project in the trusted benchmark registry."
        )
    elif state.source_path and state.target_url:
        scope.append(
            "Source and HTTP target are independent inputs; their application identity is not verified. The default sample-app source and Juice Shop target are different applications."
        )
    if state.dependency_inventory:
        inventory = state.dependency_inventory
        scope.append(
            f"Dependency inventory: {inventory['declarations']} manifest declarations, "
            f"{inventory.get('locked_direct', 0)} direct and "
            f"{inventory.get('locked_transitive', 0)} transitive lock entries. "
            "This inventory does not establish installed versions or advisory status."
        )
    if state.defensive_controls:
        scope.append("Synthetic defensive controls (separate from the application):")
        for example in state.defensive_controls:
            for control in example["controls"]:
                scope.append(
                    f"- {_inline(example['model'])} / {_inline(control['id'])}: "
                    f"before={control['before_passed']}; after={control['after_passed']}"
                )
    if state.supporting_report:
        scope.append(
            f"Historical HTTP report: {state.supporting_report['run_id']}. "
            "Historical findings are context only and do not enter current benchmark counts."
        )
    if state.last_error:
        scope.append(
            f"Last error: {_inline(state.last_error_code or 'run_error')} — {_inline(state.last_error)}"
        )
    scope.extend(render_brief(state))
    context = summary["evidence_context"]
    if context["origin_started_at"]:
        scope.append("Context run started: " + context["origin_started_at"])
    if context["references"]:
        scope.extend(
            ["", "## Reference material"]
            + [
                f"- [{ref['id']} — {ref['title']}]({ref['url']})"
                for ref in context["references"]
            ]
        )
    lines = ["", "## Agent execution", "", f"Orchestration: {state.orchestration}", ""]
    for item in state.trace:
        decision_label = {
            "llm_planner": "LLM Planner",
            "deterministic_single_option": "automatic (only valid action)",
            "deterministic": "fixed deterministic workflow",
        }[item.decision_source]
        lines.append(
            f"{item.step}. {_inline(item.action)} — {decision_label} — {_inline(item.status)} — {item.findings_added} findings. {_inline(item.decision_reason)}"
        )
        if item.error:
            lines.append(
                f"   Error: {_inline(item.error_code or 'run_error')} — {_inline(item.error)}"
            )
    if state.finish_reason:
        lines.extend(["", "Finish: " + _inline(state.finish_reason)])
    if "juice_shop_benchmark" in summary:
        benchmark = summary["juice_shop_benchmark"]
        lines.extend(
            [
                "",
                "## Juice Shop challenge coverage",
                "",
                "Only registered detectors are listed here; the full versioned catalog and all challenge statuses are in `summary.json`.",
                "",
                "| Challenge ID | Method | Expected evidence | Result | Finding IDs |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for case in benchmark["cases"]:
            if not case["method_id"]:
                continue
            cells = (
                case["challenge_id"],
                case["method_id"],
                case["expected_evidence"],
                case["status"],
                ", ".join(case["finding_ids"]) or "—",
            )
            lines.append("| " + " | ".join(_inline(str(cell)) for cell in cells) + " |")
    report.write_text(
        redact(
            report.read_text(encoding="utf-8").replace(
                "# Security Scan Report\n",
                "# Security Scan Report\n\n" + "\n\n".join(scope) + "\n",
                1,
            )
            + "\n".join(lines)
            + "\n"
        ),
        encoding="utf-8",
    )


def finalize(state: AgentState, paths: RunPaths, metadata: dict | None = None) -> None:
    """Best-effort final report even after planner or scanner failure."""
    state.finished = True
    if state.report_status != Status.FAILED:
        state.report_status = Status.COMPLETED
    try:
        write_reports(state, paths, metadata)
    except OSError:
        state.report_status = Status.FAILED
        state.exit_code = state.exit_code or 6
        state.last_error = (
            "Reports could not be written; check run directory permissions"
        )


def render_brief(state: AgentState) -> list[str]:
    if not state.ai_brief:
        return [f"AI Security Brief: {state.ai_brief_status.value}."]
    brief = state.ai_brief
    lines = [
        "## AI Security Brief",
        _inline(brief.headline),
        _inline(brief.overall_summary),
    ]
    lines += ["Top findings:"]
    lines += [
        f"- {_inline(item.finding_id)}: {_inline(item.why_it_matters)}"
        for item in brief.top_findings
    ]
    lines += ["Recommended next steps:"]
    lines += [f"- {_inline(step)}" for step in brief.recommended_next_steps]
    lines += ["Limitations: " + _inline(brief.limitations), _inline(brief.closing_line)]
    return lines

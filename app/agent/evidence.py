"""Application-owned evidence labels for the report and model context."""

from collections import defaultdict
from datetime import datetime

from app.knowledge import finding_references
from app.models import Finding, finding_sort_key


def static_reviews(findings: list[dict]) -> list[dict]:
    """Project a static match without source text, paths or scanner log content."""
    return [
        {
            "finding_id": finding["id"],
            "scanner": finding["tool"],
            "confidence": finding.get("confidence", "unknown"),
            "match_recorded": bool(finding.get("evidence")),
            "runtime_verified": False,
        }
        for finding in findings[:50]
        if finding.get("source") == "SAST"
    ]


def evidence_context(
    findings: list[Finding], benchmark: dict | None, origin_run_id: str | None
) -> dict:
    benchmark = benchmark or {}
    confirmed = {
        finding_id: case["challenge_id"]
        for case in benchmark.get("cases", [])
        if benchmark.get("runtime_verified") and case["status"] == "confirmed"
        for finding_id in case["finding_ids"]
    }
    recorded_at = None
    if origin_run_id:
        try:
            recorded_at = (
                datetime.strptime(
                    origin_run_id.split("-", 1)[0], "%Y%m%dT%H%M%SZ"
                ).isoformat()
                + "Z"
            )
        except ValueError:
            pass
    ordered = sorted(findings, key=finding_sort_key)
    sample = [finding.model_dump() for finding in ordered[:50]]
    groups: dict[str, list[str]] = defaultdict(list)
    for finding in sample:
        groups[finding["normalized_category"] or finding["category"]].append(
            finding["id"]
        )
    references = finding_references(sample)
    sources = {finding["id"]: finding["source"] for finding in sample}
    return {
        "origin_run_id": origin_run_id,
        "origin_started_at": recorded_at,
        "observations": [
            {
                "finding_id": finding.id,
                "kind": "benchmark_confirmed"
                if finding.id in confirmed
                else "scanner_indicator",
                "challenge_id": confirmed.get(finding.id),
            }
            for finding in ordered[:50]
        ],
        "observations_total": len(findings),
        "related_observations": [
            {"category": category, "finding_ids": ids}
            for category, ids in groups.items()
            if len(ids) > 1
        ],
        "references": references,
        "cross_source_hypotheses": [
            {
                "reference_id": ref["id"],
                "finding_ids": ref["finding_ids"],
                "status": "shared_category_only",
            }
            for ref in references
            if {sources[id_] for id_ in ref["finding_ids"]} == {"SAST", "DAST"}
        ],
        "static_reviews": static_reviews(sample),
        "exploitation_verified": False,
    }

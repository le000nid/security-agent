"""Application-owned evidence labels for the report and model context."""

from datetime import datetime

from app.knowledge import finding_references
from app.models import Finding, finding_sort_key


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
        "references": finding_references(
            [finding.model_dump() for finding in ordered[:50]]
        ),
        "exploitation_verified": False,
    }

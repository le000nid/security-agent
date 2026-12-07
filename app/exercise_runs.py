"""Persist and compare synthetic offline exercises independently of scanner runs."""

import json
from pathlib import Path

from app.repository import RunRepository
from app.runs import RunPaths


def save_exercise(runs_dir: Path, name: str, report: dict) -> str:
    paths = RunPaths.create(runs_dir / "exercises", publish_latest=False)
    summary = {
        **report,
        "run_id": paths.run_id,
        "benchmark_name": name,
        "kind": "exercise",
        "status": "completed",
        "case_count": len(report["cases"]),
        "total": sum(not case["passed"] for case in report["cases"]),
    }
    temporary = paths.reports / ".summary.tmp"
    temporary.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    temporary.replace(paths.reports / "summary.json")
    return paths.run_id


def compare_exercises(repository: RunRepository, before_id: str, after_id: str) -> dict:
    if before_id == after_id:
        raise ValueError("same_run_comparison")
    before, after = repository.summary(before_id), repository.summary(after_id)
    if not before.get("benchmark_id") or before.get("benchmark_id") != after.get(
        "benchmark_id"
    ):
        raise ValueError("run_scope_mismatch")
    old, new = _case_index(before), _case_index(after)
    result = {
        "kind": "exercise",
        "before": before_id,
        "after": after_id,
        "fixed": [],
        "regressions": [],
        "remaining": [],
        "passing": [],
        "introduced": [],
        "retired": [],
    }
    outcomes = {
        (False, True): "fixed",
        (True, False): "regressions",
        (False, False): "remaining",
        (True, True): "passing",
    }
    for case_id in sorted(old.keys() & new.keys()):
        result[outcomes[old[case_id], new[case_id]]].append(case_id)
    result["introduced"] = sorted(new.keys() - old.keys())
    result["retired"] = sorted(old.keys() - new.keys())
    return result


def _case_index(summary: dict) -> dict[str, bool]:
    cases = summary.get("cases")
    if summary.get("kind") != "exercise" or not isinstance(cases, list):
        raise ValueError("run_unreadable")
    by_id = {}
    for case in cases:
        if not isinstance(case, dict):
            raise ValueError("run_unreadable")
        case_id, passed = case.get("id"), case.get("passed")
        if (
            not case_id
            or not isinstance(case_id, str)
            or case_id in by_id
            or type(passed) is not bool
        ):
            raise ValueError("run_unreadable")
        by_id[case_id] = passed
    return by_id

"""Compare saved observations from equivalent, completed scanner scopes."""

from app.repository import RunRepository


def _scope(run: dict) -> tuple:
    benchmark = run.get("juice_shop_benchmark") or {}
    stages = run.get("stages")
    if (
        not isinstance(benchmark, dict)
        or not isinstance(stages, dict)
        or run.get("strategy", "red") != "red"
        or run.get("context_run_id")
        or run.get("status") not in {"completed", "completed_with_warnings"}
        or not run.get("version")
    ):
        raise ValueError("comparison_incomplete")
    mode = run.get("mode")
    if mode == "sast":
        scope = run.get("static_scope")
        if (
            stages.get("sast") != "completed"
            or not isinstance(scope, dict)
            or not run.get("source_path")
            or scope.get("skipped_files") != 0
            or not all(
                scope.get(k)
                for k in (
                    "source_digest",
                    "rules_digest",
                    "scanner_version",
                    "scanned_files",
                    "scanned_digest",
                )
            )
        ):
            raise ValueError("comparison_incomplete")
        subject = (run["source_path"], scope)
    elif (
        mode == "dast"
        and run.get("benchmark_id") == "juice-shop"
        and stages.get("dast") == "completed"
        and benchmark.get("runtime_verified")
        and benchmark.get("runtime_version")
        and run.get("target_url")
    ):
        subject = (run["target_url"], benchmark["runtime_version"])
    else:
        raise ValueError("comparison_incomplete")
    results = run.get("method_results")
    selected = run.get("selected_methods")
    if (
        not isinstance(results, list)
        or not results
        or not isinstance(selected, list)
        or not all(isinstance(method, str) for method in selected)
        or any(
            not isinstance(item, dict)
            or not isinstance(item.get("id"), str)
            or item.get("status") != "completed"
            for item in results
        )
    ):
        raise ValueError("comparison_incomplete")
    methods = tuple(sorted(item["id"] for item in results))
    if len(set(methods)) != len(methods) or methods != tuple(sorted(selected)):
        raise ValueError("comparison_incomplete")
    return (
        mode,
        run.get("benchmark_id"),
        subject,
        run["version"],
        run.get("orchestration"),
        methods,
    )


def compare_runs(repository: RunRepository, before: str, after: str) -> dict:
    if before == after:
        raise ValueError("comparison_mismatch")
    baseline, followup = repository.summary(before), repository.summary(after)
    if _scope(baseline) != _scope(followup):
        raise ValueError("comparison_mismatch")
    if before.split("-", 1)[0] >= after.split("-", 1)[0]:
        raise ValueError("comparison_order")
    old_entries, new_entries = (
        repository.findings(run_id) for run_id in (before, after)
    )
    if len(old_entries) != baseline["total"] or len(new_entries) != followup["total"]:
        raise ValueError("comparison_incomplete")

    def observations(entries: list[dict]) -> dict:
        # Finding IDs identify records within a run. Even identical Nuclei
        # observations can have different IDs between runs.
        return {
            tuple(
                item[field]
                for field in (
                    "source",
                    "tool",
                    "title",
                    "category",
                    "location",
                    "evidence",
                )
            ): item
            for item in entries
        }

    old, new = observations(old_entries), observations(new_entries)
    return {
        "before": before,
        "after": after,
        "still_observed": [new[i] for i in sorted(old.keys() & new.keys())],
        "newly_observed": [new[i] for i in sorted(new.keys() - old.keys())],
        "not_observed_again": [old[i] for i in sorted(old.keys() - new.keys())],
        "remediation_verified": False,
    }

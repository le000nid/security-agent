"""Common report format for deterministic offline exercises."""

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any


def unique_json_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON field: {key}")
        result[key] = value
    return result


def read_solution_json(path: Path) -> dict:
    with path.open("rb") as file:
        raw = file.read(4097)
    if len(raw) > 4096:
        raise ValueError("solution exceeds 4096 bytes")
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_json_fields)
    if not isinstance(data, dict):
        raise ValueError("solution must be a JSON object")
    return data


def evaluate_cases(benchmark_id: str, cases: Iterable[tuple[str, Any, Any]]) -> dict:
    results = [
        {
            "id": case_id,
            "passed": json.dumps(observed, sort_keys=True)
            == json.dumps(expected, sort_keys=True),
            "expected": expected,
            "observed": observed,
        }
        for case_id, expected, observed in cases
    ]
    return {
        "benchmark_id": benchmark_id,
        "passed": all(result["passed"] for result in results),
        "cases": results,
    }


def print_report(result: dict) -> int:
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result["passed"] else 1

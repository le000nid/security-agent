"""Compare saved observations from the same synthetic exercise (PR #8)."""


def _case_index(summary: dict) -> dict[str, bool]:
    cases = summary.get("cases")
    if not isinstance(cases, list):
        raise ValueError("invalid_exercise_cases")
    by_id = {}
    for case in cases:
        if not isinstance(case, dict):
            raise ValueError("invalid_exercise_cases")
        case_id, passed = case.get("id"), case.get("passed")
        if (
            not isinstance(case_id, str)
            or not case_id
            or case_id in by_id
            or type(passed) is not bool
        ):
            raise ValueError("invalid_exercise_cases")
        by_id[case_id] = passed
    return by_id


def compare_exercises(before: dict, after: dict) -> dict[str, list[str]]:
    benchmark = before.get("benchmark_id")
    if (
        not isinstance(benchmark, str)
        or not benchmark
        or benchmark != after.get("benchmark_id")
    ):
        raise ValueError("exercise_scope_mismatch")
    old, new = _case_index(before), _case_index(after)
    outcomes = {
        (False, True): "fixed",
        (True, False): "regressions",
        (False, False): "remaining",
        (True, True): "passing",
    }
    result = {status: [] for status in outcomes.values()}
    for case_id in sorted(old.keys() & new.keys()):
        result[outcomes[old[case_id], new[case_id]]].append(case_id)
    result["introduced"] = sorted(new.keys() - old.keys())
    result["retired"] = sorted(old.keys() - new.keys())
    return result

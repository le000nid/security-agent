import pytest

from benchmark.compare_exercises import compare_exercises
from benchmark.red_blue_workshop import workshop_report


def summary(scope, **cases):
    return {
        "benchmark_id": scope,
        "cases": [{"id": name, "passed": passed} for name, passed in cases.items()],
    }


def test_comparison_distinguishes_fixes_regressions_and_changed_coverage():
    before = summary("local", a=False, b=True, c=False, d=True, e=True)
    after = summary("local", a=True, b=False, c=False, d=True, f=True)
    assert compare_exercises(before, after) == {
        "fixed": ["a"],
        "regressions": ["b"],
        "remaining": ["c"],
        "passing": ["d"],
        "introduced": ["f"],
        "retired": ["e"],
    }


def test_comparison_rejects_mixed_scope_and_ambiguous_results():
    left = summary("local", match=True)
    with pytest.raises(ValueError, match="exercise_scope_mismatch"):
        compare_exercises(left, summary("other", match=True))
    duplicate = {**left, "cases": left["cases"] * 2}
    with pytest.raises(ValueError, match="invalid_exercise_cases"):
        compare_exercises(left, duplicate)


def test_workshop_exposes_comparison_with_no_regressions():
    comparison = workshop_report()["blue"]["comparison"]
    assert set(comparison["fixed"]) == {
        "P6Z1-cache-isolation",
        "P6Z2-order-ownership",
        "P6Z3-profile-allowlist",
    }
    assert not comparison["regressions"]
    assert not comparison["introduced"] and not comparison["retired"]

import json

import pytest

from app.main import run
from benchmark.file_safety import resolve_document, valid_document_path
from benchmark.offline import evaluate_cases
from benchmark.request_policy import SlidingWindow


@pytest.mark.parametrize(
    ("benchmark_id", "coverage", "count"),
    [
        ("file-safety", {"P2Z1", "P2Z2", "P2Z4", "P3Z1", "P3Z4"}, 7),
        ("input-policy", {"P5Z3", "P5Z5", "P5Z6", "P7Z5", "P7Z6"}, 13),
        ("request-policy", {"P6Z4", "P6Z5"}, 6),
    ],
)
def test_offline_exercise_coverage(benchmark_id, coverage, count, capsys):
    assert run(["benchmarks", "check", benchmark_id]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["passed"]
    assert {case["id"].split("-", 1)[0] for case in report["cases"]} == coverage
    assert len({case["id"] for case in report["cases"]}) == count


@pytest.mark.parametrize(
    "path",
    [
        "",
        "/docs/report.txt",
        "docs//report.txt",
        r"docs\report.txt",
        "C:/file.txt",
        "docs/%2e/file.txt",
    ],
)
def test_file_names_must_be_portable_relative_paths(path):
    assert not valid_document_path(path)


def test_rate_limit_rejects_nonchronological_events():
    limiter = SlidingWindow(limit=1, window=10)
    assert limiter.allow("alice", "read", 10)
    with pytest.raises(ValueError, match="chronological"):
        limiter.allow("alice", "read", 9)
    assert limiter.active(20) == []


def test_offline_evaluator_distinguishes_boolean_and_number():
    assert not evaluate_cases("demo", [("case", True, 1)])["passed"]


def test_file_safety_accepts_only_the_event_supported_by_the_log(tmp_path, capsys):
    assert run(["benchmarks", "starter", "file-safety"]) == 0
    starter = json.loads(capsys.readouterr().out)
    assert len(starter["events"]) == 4
    assert starter["evidence"] == []

    solution = tmp_path / "evidence.json"
    commands = ["benchmarks", "check", "file-safety", "--solution", str(solution)]
    for event_id, passed in (("evt-2", False), ("evt-3", True)):
        starter["evidence"] = [
            {"event_id": event_id, "observed_status": 200, "policy_decision": "DENIED"}
        ]
        solution.write_text(json.dumps(starter), encoding="utf-8")
        assert run(commands) == (0 if passed else 1)
        report = json.loads(capsys.readouterr().out)
        assert [case["id"] for case in report["cases"] if not case["passed"]] == (
            [] if passed else ["P2Z4-audit-evidence"]
        )
        manifest = next(
            case for case in report["cases"] if case["id"] == "P2Z2-release-manifest"
        )
        assert manifest["observed"]["archive_members"] == ["docs/guide.txt"]


def test_workspace_resolver_denies_symlink_to_outside_root(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    target = tmp_path / "outside.txt"
    target.write_text("synthetic example", encoding="utf-8")
    alias = root / "alias.txt"
    try:
        alias.symlink_to(target)
    except OSError:
        pytest.skip("This test environment does not permit creating symlinks")

    assert resolve_document(root, "alias.txt") is None

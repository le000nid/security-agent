import json

import pytest

from app.main import run
from benchmark.access_control import TrainingService


def test_access_control_benchmark_is_deterministic(capsys):
    arguments = ["benchmarks", "check", "access-control"]
    assert run(arguments) == 0
    first = capsys.readouterr().out
    assert run(arguments) == 0
    assert capsys.readouterr().out == first

    report = json.loads(first)
    assert report["passed"]
    assert [case["id"] for case in report["cases"]] == [
        "P6Z1-cache-isolation",
        "P6Z2-order-ownership",
        "P6Z3-profile-allowlist",
    ]
    assert all(case["observed"] == case["expected"] for case in report["cases"])


def test_access_control_benchmark_reports_a_regression(monkeypatch, capsys):
    monkeypatch.setattr(TrainingService, "cancel_order", lambda *_: "UNAVAILABLE")
    assert run(["benchmarks", "check", "access-control"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert [case["passed"] for case in report["cases"]] == [True, False, True]


def test_access_control_starter_supports_incremental_repair(tmp_path, capsys):
    assert run(["benchmarks", "starter", "access-control"]) == 0
    starter = json.loads(capsys.readouterr().out)
    solution = tmp_path / "solution.json"
    commands = ["benchmarks", "check", "access-control", "--solution", str(solution)]

    solution.write_text(json.dumps(starter), encoding="utf-8")
    assert run(commands) == 1
    assert [
        case["passed"] for case in json.loads(capsys.readouterr().out)["cases"]
    ] == [False, False, False]

    starter["order_access"] = "owner"
    solution.write_text(json.dumps(starter), encoding="utf-8")
    assert run(commands) == 1
    assert [
        case["passed"] for case in json.loads(capsys.readouterr().out)["cases"]
    ] == [False, True, False]

    starter.update(cache_scope=["actor", "resource"], profile_fields=["name", "email"])
    solution.write_text(json.dumps(starter), encoding="utf-8")
    assert run(commands) == 0
    assert json.loads(capsys.readouterr().out)["passed"] is True


def test_access_control_extra_profile_permission_fails_closed(tmp_path, capsys):
    solution = tmp_path / "solution.json"
    solution.write_text(
        '{"cache_scope":["actor","resource"],"order_access":"owner","profile_fields":["name","email","role"]}',
        encoding="utf-8",
    )
    assert (
        run(["benchmarks", "check", "access-control", "--solution", str(solution)]) == 1
    )
    profile = json.loads(capsys.readouterr().out)["cases"][-1]
    assert profile["observed"]["final"]["role"] == "member"
    assert profile["observed"]["valid_update"] == "INVALID"


def test_access_control_rejects_duplicate_solution_fields(tmp_path, capsys):
    solution = tmp_path / "solution.json"
    solution.write_text(
        '{"cache_scope":[],"order_access":"owner","order_access":null,"profile_fields":[]}',
        encoding="utf-8",
    )
    with pytest.raises(SystemExit) as exc:
        run(["benchmarks", "check", "access-control", "--solution", str(solution)])
    assert exc.value.code == 2
    assert "invalid solution JSON" in capsys.readouterr().err

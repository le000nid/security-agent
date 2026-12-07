import json

from fastapi.testclient import TestClient

from app.exercise_runs import save_exercise
from app.main import run
from app.web import create_app
from benchmark.offline import evaluate_cases


def test_access_control_reference_and_live_results_are_saved_and_compared(
    tmp_path, capsys
):
    args = [
        "benchmarks",
        "check",
        "access-control",
        "--save",
        "--runs-dir",
        str(tmp_path),
    ]
    assert run([*args, "--reference"]) == 1
    before = json.loads(capsys.readouterr().out)
    assert run(args) == 0
    after = json.loads(capsys.readouterr().out)

    with TestClient(
        create_app(runs_dir=tmp_path), base_url="http://localhost"
    ) as client:
        assert client.get("/api/runs").json() == []
        history = client.get("/api/exercises/runs").json()
        assert {item["run_id"] for item in history} == {
            before["run_id"],
            after["run_id"],
        }
        assert all("cases" not in item for item in history)
        report = client.get("/api/exercises/runs/" + before["run_id"]).json()
        assert report["reference"] is True
        assert report["cases"] == before["cases"]
        response = client.get(
            "/api/exercises/runs/compare",
            params={"before": before["run_id"], "after": after["run_id"]},
        )

    assert response.status_code == 200
    assert response.json()["fixed"] == [case["id"] for case in after["cases"]]
    assert response.json()["regressions"] == []


def test_exercise_comparison_distinguishes_regressions_and_changed_case_inventory(
    tmp_path,
):
    before = save_exercise(
        tmp_path,
        "Exercise",
        evaluate_cases(
            "exercise",
            [
                ("regression", True, True),
                ("retired", True, False),
                ("remaining", True, False),
            ],
        ),
    )
    after = save_exercise(
        tmp_path,
        "Exercise",
        evaluate_cases(
            "exercise",
            [
                ("regression", True, False),
                ("introduced", True, True),
                ("remaining", True, False),
            ],
        ),
    )
    with TestClient(
        create_app(runs_dir=tmp_path), base_url="http://localhost"
    ) as client:
        diff = client.get(
            "/api/exercises/runs/compare", params={"before": before, "after": after}
        ).json()

    assert diff["regressions"] == ["regression"]
    assert diff["remaining"] == ["remaining"]
    assert diff["introduced"] == ["introduced"]
    assert diff["retired"] == ["retired"]
    assert diff["fixed"] == []

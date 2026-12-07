import json

import pytest
from fastapi.testclient import TestClient

from app.models import Finding
from app.web import create_app

BEFORE = "20261208T010000Z-000000000001"
AFTER = "20261208T020000Z-000000000002"


def _finding(finding_id, location):
    return Finding(
        id=finding_id,
        location=location,
        title="training-rule",
        source="SAST",
        tool="semgrep",
        raw_output_ref="logs/raw_semgrep.json",
        evidence="Private test evidence",
    )


def _save_run(base, run_id, findings, **changes):
    reports = base / run_id / "reports"
    reports.mkdir(parents=True)
    summary = {
        "run_id": run_id,
        "benchmark_id": "sample-sast",
        "source_path": "/targets/sample-app",
        "mode": "sast",
        "status": "completed",
        "total": len(findings),
        **changes,
    }
    (reports / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    (reports / "findings.json").write_text(
        json.dumps([finding.model_dump() for finding in findings]), encoding="utf-8"
    )


def test_run_comparison_preserves_locations_and_counts(tmp_path):
    _save_run(
        tmp_path,
        BEFORE,
        [
            _finding("fixed", "sample.py:1"),
            _finding("old", "sample.py:2"),
            _finding("duplicate", "sample.py:2"),
        ],
    )
    _save_run(
        tmp_path,
        AFTER,
        [_finding("old", "sample.py:2"), _finding("new", "sample.py:3")],
        stages={"sast": "completed"},
    )
    with TestClient(
        create_app(runs_dir=tmp_path), base_url="http://localhost"
    ) as client:
        response = client.get(
            "/api/runs/compare", params={"before": BEFORE, "after": AFTER}
        )

    assert response.status_code == 200
    diff = response.json()
    assert [item["location"] for item in diff["removed"]] == [
        "sample.py:1",
        "sample.py:2",
    ]
    assert [item["id"] for item in diff["removed"]] == ["fixed", "duplicate"]
    assert [item["id"] for item in diff["persisting"]] == ["old"]
    assert [item["id"] for item in diff["added"]] == ["new"]
    assert "Private test evidence" not in response.text


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"mode": "dast"}, "run_scope_mismatch"),
        ({"mode": None}, "run_scope_mismatch"),
        ({"nosqli_profiles": ["catalog"]}, "run_scope_mismatch"),
        ({"status": "failed"}, "run_comparison_incomplete"),
        ({"stages": {"sast": "skipped"}}, "run_comparison_incomplete"),
    ],
)
def test_run_comparison_rejects_mismatched_and_incomplete_runs(tmp_path, changes, code):
    _save_run(tmp_path, BEFORE, [])
    _save_run(tmp_path, AFTER, [], **changes)
    with TestClient(
        create_app(runs_dir=tmp_path), base_url="http://localhost"
    ) as client:
        response = client.get(
            "/api/runs/compare", params={"before": BEFORE, "after": AFTER}
        )

    assert response.status_code == 400
    assert response.json() == {"error": code}

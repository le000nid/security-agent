import json
import shutil
from pathlib import Path

import pytest

from app.models import Finding
from app.research_sources import combined_evidence, juice_source, signature
from app.run_comparison import _scope
from app.semgrep import parse_semgrep_json, run_semgrep


def test_snapshot_requires_verified_runtime_version(tmp_path, monkeypatch):
    monkeypatch.setattr("app.research_sources.SNAPSHOT", tmp_path)
    (tmp_path / "package.json").write_text(json.dumps({"version": "20.2.0"}))
    routes = tmp_path / "routes"
    routes.mkdir()
    (routes / "index.ts").write_text("export {};")
    assert juice_source({"verified": True, "version": "20.1.0"})[0] is None
    assert juice_source({"verified": False, "version": "20.2.0"})[0] is None
    path, scope = juice_source({"verified": True, "version": "20.2.0"})
    assert path == str(routes)
    assert scope["version_verified"] and not scope["complete_application"]


def test_prior_findings_are_counted_separately_and_repeats_are_not_independent():
    current = Finding(
        id="new",
        source="DAST",
        title="Observed",
        tool="nuclei",
        scanner_rule="rule",
        raw_output_ref="logs/one",
    )
    prior = {
        "total": 2,
        "run_id": "older",
        "observations": [
            {"id": "old", "signature": signature(current)},
            {"id": "other", "signature": "different"},
        ],
    }
    context = combined_evidence([current], None, prior)
    assert [item["relation"] for item in context["historical_observations"]] == [
        "repeat_same_detector",
        "historical_only",
    ]
    assert context["historical_observations"][0]["repeated_by"] == "new"
    assert "signature" not in str(context)


def test_static_comparison_requires_matching_scope_and_complete_analysis():
    run = {
        "mode": "sast",
        "status": "completed",
        "version": "0.4.1",
        "stages": {"sast": "completed"},
        "source_path": "/targets/sample-app",
        "selected_methods": ["sast:rule"],
        "method_results": [{"id": "sast:rule", "status": "completed"}],
        "static_scope": {
            "source_digest": "a",
            "rules_digest": "b",
            "scanner_version": "1",
            "scanned_files": 2,
            "scanned_digest": "c",
            "skipped_files": 0,
        },
    }
    original = _scope(run)
    assert original != _scope(
        {**run, "static_scope": {**run["static_scope"], "source_digest": "changed"}}
    )
    with pytest.raises(ValueError, match="comparison_incomplete"):
        _scope({**run, "static_scope": {**run["static_scope"], "skipped_files": 1}})


@pytest.mark.skipif(not shutil.which("semgrep"), reason="Semgrep is required")
def test_eval_matches_nonliteral_js_and_ts_but_excludes_constant_controls(
    tmp_path: Path,
):
    source = tmp_path / "source"
    source.mkdir()
    (source / "script.js").write_text(
        'eval("1 + 1");\nfunction a(input) { return eval(input); }\n'
    )
    (source / "script.ts").write_text(
        'eval("2 + 2");\nfunction b(input: string) { return eval(input); }\n'
    )
    out = tmp_path / "raw.json"
    run_semgrep(source, out, rule_ids=("javascript-eval-usage",))
    assert {
        (f.location.rsplit(":", 1)[0].split("/")[-1], f.location.rsplit(":", 1)[1])
        for f in parse_semgrep_json(out)
    } == {("script.js", "2"), ("script.ts", "2")}

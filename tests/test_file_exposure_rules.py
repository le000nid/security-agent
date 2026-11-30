"""The migrated file-read rules distinguish request paths from fixed paths."""

import shutil
from pathlib import Path

import pytest

from app.semgrep import parse_semgrep_json, run_semgrep

RULES = (
    "python-request-file-read",
    "javascript-request-file-read",
    "php-request-file-read",
)


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="Semgrep is not installed")
def test_file_exposure_positive_and_safe_controls(tmp_path):
    fixtures = Path(__file__).parent.parent / "targets" / "file-exposure"
    source = tmp_path / "cases"
    shutil.copytree(fixtures, source)
    raw = tmp_path / "raw_semgrep.json"
    run_semgrep(source, raw, rule_ids=RULES)
    findings = parse_semgrep_json(raw)
    positive = {
        finding.title for finding in findings if "positive." in finding.location
    }
    safe = [finding for finding in findings if "safe." in finding.location]
    assert positive == set(RULES)
    assert not safe

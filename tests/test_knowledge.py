from urllib.parse import urlsplit

import pytest

from app.agent.evidence import evidence_context
from app.chat_analysis import analysis_input
from app.knowledge import REFERENCES, search
from app.models import Finding
from app.repository import RunRepository
from app.runs import RunPaths


def test_search_prefers_specific_advice_without_fabricating_a_match():
    assert search("SQLite error in the search route")[0].id == "CWE-89"
    assert search("NoSQL injection")[0].id == "CWE-943"
    assert search("CWE-862")[0].id == "CWE-862"
    assert not search("CVE-2099-99999")
    assert not search("scorsese")


def test_reference_links_have_exact_verified_sources():
    for ref in REFERENCES:
        url = urlsplit(ref.url)
        assert url.scheme == "https"
        assert not url.query and not url.fragment and not url.username
        if ref.id.startswith("CWE-"):
            assert url.netloc == "cwe.mitre.org"
            assert url.path == f"/data/definitions/{ref.id.removeprefix('CWE-')}.html"
        else:
            assert url.netloc == "top10.owasp.org" and url.path == "/2025/"


def test_evidence_keeps_reference_separate_from_benchmark_confirmation():
    finding = Finding(
        id="item",
        title="SQLite error",
        source="DAST",
        tool="nuclei",
        raw_output_ref="logs/raw.json",
        evidence="raw evidence should stay out of reference projection",
    )
    saved = "20261210T205936Z-edad19d33adc"
    benchmark = {
        "runtime_verified": False,
        "cases": [
            {
                "challenge_id": "lab-example",
                "status": "confirmed",
                "finding_ids": ["item"],
            }
        ],
    }
    initial = evidence_context([finding], benchmark, saved)
    assert initial["observations"] == [
        {"finding_id": "item", "kind": "scanner_indicator", "challenge_id": None}
    ]
    assert initial["origin_started_at"] == "2026-12-10T20:59:36Z"
    assert initial["references"][0]["id"] == "CWE-89"
    assert finding.evidence not in str(initial)
    benchmark["runtime_verified"] = True
    verified = evidence_context([finding], benchmark, saved)
    assert verified["observations"][0]["kind"] == "benchmark_confirmed"
    assert not verified["exploitation_verified"]
    chat = analysis_input({}, [finding.model_dump()], "CWE-862", "analyze")
    assert chat["references"][0]["id"] == "CWE-89"
    assert chat["question_references"][0]["id"] == "CWE-862"


def test_repository_rejects_malformed_and_oversized_saved_artifacts(
    tmp_path, monkeypatch
):
    paths = RunPaths.create(tmp_path)
    artifact = paths.reports / "summary.json"
    repository = RunRepository(tmp_path)
    artifact.write_text("{", encoding="utf-8")
    with pytest.raises(ValueError, match="run_unreadable"):
        repository.text(paths.run_id, "summary.json")
    monkeypatch.setattr("app.repository.MAX_REPORT_BYTES", 8)
    artifact.write_text('{"total": 0}', encoding="utf-8")
    with pytest.raises(ValueError, match="run_unreadable"):
        repository.text(paths.run_id, "summary.json")

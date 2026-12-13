from urllib.parse import urlsplit

import pytest

from app.agent.evidence import evidence_context
from app.chat_analysis import analysis_input, response_from_text
from app.knowledge import REFERENCES, finding_references, search
from app.models import Finding
from app.repository import RunRepository
from app.runs import RunPaths
from benchmark.red_blue_workshop import workshop_report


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


def test_scanner_category_precedes_untrusted_title():
    refs = finding_references(
        [{"id": "sample", "category": "path-traversal", "title": "CWE-999999, CWE-89"}]
    )
    assert [ref["id"] for ref in refs] == ["CWE-22"]


def test_chat_drops_cwe_claims_absent_from_supplied_references():
    payload = analysis_input({}, [], "Что означает CWE-502?", "analyze")
    response = response_from_text("Проверьте CWE–502 и CWE-999999.", payload)
    assert response["status"] == "completed_with_warnings"
    assert "CWE-502" in response["answer"]
    assert "999999" not in response["answer"]


def test_offline_workshop_reports_baseline_and_protected_control():
    result = workshop_report()
    assert result["scope"] == "synthetic_offline"
    assert not result["red"]["baseline"]["passed"]
    assert result["blue"]["control"]["passed"]
    assert all(case["passed"] for case in result["blue"]["control"]["cases"])
    assert result["blue"]["reference"]["id"] == "CWE-862"


def test_same_contracts_verify_source_changes_in_two_models():
    cases = workshop_report()["blue"]["source_regressions"]
    assert {case["model"] for case in cases} == {"order-service", "public-directory"}
    for model in cases:
        assert model["verified"]
        assert [control["before_passed"] for control in model["controls"]] == [
            True,
            False,
        ]
        assert all(control["after_passed"] for control in model["controls"])


def test_static_match_metadata_is_grounded_without_forwarding_source():
    finding = Finding(
        id="static",
        title="Static path rule",
        source="SAST",
        tool="semgrep",
        confidence="high",
        category="path-traversal",
        evidence="PRIVATE_MATCH_TEXT",
        location="PRIVATE_PATH.py:12",
        raw_output_ref="PRIVATE_LOG",
    )
    context = evidence_context([finding], None, None)
    chat = analysis_input({}, [finding.model_dump()], "Что найдено?", "analyze")
    expected = [
        {
            "finding_id": "static",
            "scanner": "semgrep",
            "confidence": "high",
            "match_recorded": True,
            "runtime_verified": False,
        }
    ]
    assert context["static_reviews"] == chat["static_reviews"] == expected
    assert context["references"][0]["id"] == "CWE-22"
    assert "PRIVATE_" not in str(chat)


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


@pytest.mark.parametrize("line_end", ["\n", "\r\n"])
def test_repository_serves_identical_markdown_on_windows_and_posix(tmp_path, line_end):
    paths = RunPaths.create(tmp_path)
    expected = "# Report  \n\nLast line\n"
    (paths.reports / "report.md").write_bytes(
        expected.replace("\n", line_end).encode("utf-8")
    )
    assert RunRepository(tmp_path).text(paths.run_id, "report.md") == expected

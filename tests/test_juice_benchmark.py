"""The challenge denominator and scanner attribution must remain independent."""

import httpx
import pytest
import yaml

from app.juice_benchmark import (
    MAPPINGS,
    evaluate_juice_shop,
    fetch_live_catalog,
    pinned_catalog,
)
from app.methods import MethodRegistry
from app.models import Finding
from app.resources import config_directory


def catalog_transport(version="20.2.0"):
    records = [
        {**item, "id": index, "solved": False}
        for index, item in enumerate(pinned_catalog(), 1)
    ]

    def respond(request):
        if request.url.path == "/rest/admin/application-version":
            return httpx.Response(200, json={"version": version})
        if request.url.path == "/api/Challenges":
            return httpx.Response(200, json={"status": "success", "data": records})
        raise AssertionError("Unexpected HTTP path")

    return httpx.MockTransport(respond)


def finding(identifier, title, evidence):
    return Finding(
        id=identifier,
        title=title,
        source="DAST",
        tool="nuclei",
        evidence=evidence,
        raw_output_ref="logs/raw_nuclei.jsonl#L1",
    )


def test_official_pinned_catalog_matches_local_api_contract():
    snapshot = fetch_live_catalog(
        "http://127.0.0.1:3000", transport=catalog_transport()
    )
    benchmark = evaluate_juice_shop([], [], [], live_catalog=snapshot)
    assert snapshot["verified"] is True
    assert benchmark["total_available"] == sum(
        "Docker" not in (item.get("disabledEnv") or []) for item in pinned_catalog()
    )
    assert benchmark["supported"] == 3
    assert benchmark["detected"] == 0
    assert benchmark["scoreboard_solved"] == 0


def test_challenge_mapping_points_to_registered_matching_templates():
    methods = MethodRegistry.load()
    available_keys = {item["key"] for item in pinned_catalog()}
    for challenge_key, mapping in MAPPINGS.items():
        assert challenge_key in available_keys
        method = methods.get(mapping["method_id"])
        assert method.tool == "nuclei"
        assert method.required_stand == "juice-shop"
        template = yaml.safe_load(
            (config_directory() / "nuclei" / f"{method.scanner_ref}.yaml").read_text(
                encoding="utf-8"
            )
        )
        assert template["id"] == mapping["template_id"]
        assert template["info"]["name"] == mapping["finding_title"]


def test_differential_signals_count_once_per_challenge():
    snapshot = fetch_live_catalog(
        "http://127.0.0.1:3000", transport=catalog_transport()
    )
    findings = [
        finding(
            "one",
            "Juice Shop search SQLite error disclosure",
            "juice-shop-search-sqlite-error",
        ),
        finding(
            "two",
            "Juice Shop search SQLite error disclosure",
            "juice-shop-search-sqlite-error",
        ),
        finding(
            "metric",
            "Juice Shop exposed Prometheus metrics",
            "juice-shop-exposed-metrics",
        ),
        finding("header", "Missing CSP", "local-http-missing-content-security-policy"),
        finding(
            "document",
            "Juice Shop confidential document disclosure",
            "juice-shop-confidential-document",
        ),
    ]
    result = evaluate_juice_shop(
        findings,
        [
            "dast:juice-shop-sqlite-error",
            "dast:juice-shop-exposed-metrics",
            "dast:juice-shop-confidential-document",
        ],
        [
            {"id": "dast:juice-shop-sqlite-error", "status": "completed"},
            {"id": "dast:juice-shop-exposed-metrics", "status": "completed"},
            {"id": "dast:juice-shop-confidential-document", "status": "completed"},
        ],
        live_catalog=snapshot,
    )
    assert result["detected"] == 3
    assert result["potential_indicators"] == 1
    assert result["not_supported"] == result["total_available"] - 3
    assert (
        len(
            next(
                item
                for item in result["cases"]
                if item["challenge_id"] == "errorHandlingChallenge"
            )["finding_ids"]
        )
        == 2
    )


def test_failed_or_unselected_method_is_not_a_miss():
    snapshot = fetch_live_catalog(
        "http://127.0.0.1:3000", transport=catalog_transport()
    )
    result = evaluate_juice_shop(
        [],
        ["dast:juice-shop-sqlite-error"],
        [{"id": "dast:juice-shop-sqlite-error", "status": "failed"}],
        live_catalog=snapshot,
    )
    assert result["detected"] == result["not_detected"] == 0
    assert result["errors"] == 1
    assert result["counts"]["unavailable"] == 2
    assert result["not_checked"] == 2


def test_static_match_does_not_count_as_http_benchmark_indicator():
    static = Finding(
        id="static",
        title="Static match",
        source="SAST",
        tool="semgrep",
        raw_output_ref="logs/static",
    )
    assert evaluate_juice_shop([static], [], [])["potential_indicators"] == 0


def test_document_mapping_requires_exact_scanner_evidence():
    snapshot = fetch_live_catalog(
        "http://127.0.0.1:3000", transport=catalog_transport()
    )
    method = "dast:juice-shop-confidential-document"
    result = evaluate_juice_shop(
        [
            finding(
                "decoy", "Juice Shop confidential document disclosure", "other-template"
            ),
            finding(
                "wrong-title", "Public document", "juice-shop-confidential-document"
            ),
        ],
        [method],
        [{"id": method, "status": "completed"}],
        live_catalog=snapshot,
    )
    case = next(
        item
        for item in result["cases"]
        if item["challenge_id"] == "directoryListingChallenge"
    )
    assert case["status"] == "checked_not_detected"
    assert case["finding_ids"] == []
    assert result["potential_indicators"] == 2


def test_version_mismatch_disables_measured_claims():
    snapshot = fetch_live_catalog(
        "http://127.0.0.1:3000", transport=catalog_transport("20.3.0")
    )
    result = evaluate_juice_shop([], [], [], live_catalog=snapshot)
    assert result["runtime_verified"] is False
    assert result["total_available"] is None
    assert result["supported"] is None
    assert result["warning"]


def test_catalog_fetch_rejects_external_target_before_http():
    with pytest.raises(ValueError):
        fetch_live_catalog(
            "https://example.com", transport=httpx.MockTransport(lambda _: None)
        )

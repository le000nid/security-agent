"""Local control cases for team defensive workshops; no network or VEGA runtime."""

import json

import pytest

from vega.common.workshops import (
    access_control,
    browser_policy,
    file_safety,
    input_policy,
    request_policy,
)


@pytest.mark.parametrize(
    "evaluate",
    [
        access_control.evaluate_access_control,
        browser_policy.evaluate_browser_policy,
        file_safety.evaluate_file_safety,
        input_policy.evaluate_input_policy,
        request_policy.evaluate_request_policy,
    ],
)
def test_synthetic_workshop_controls(evaluate):
    result = evaluate()
    assert result["passed"] is True
    assert result["cases"]
    assert all(case["passed"] for case in result["cases"])
    json.dumps(result)


def test_unprotected_access_policy_fails_control():
    report = access_control.evaluate_access_control(
        policy=access_control.AccessPolicy()
    )
    assert report["passed"] is False
    assert any(not case["passed"] for case in report["cases"])


def test_file_evidence_without_expected_entries_fails_control():
    report = file_safety.evaluate_file_safety(evidence=[])
    assert report["passed"] is False


def test_browser_policy_rejects_bogus_origin():
    assert browser_policy.https_origin("https://partner.example.test.evil.test") != (
        "partner.example.test",
        443,
    )
    assert (
        browser_policy.allows_cors(
            "https://partner.example.test.evil.test",
            browser_policy.PARTNER,
            credentials=True,
            allow_credentials=True,
        )
        is False
    )

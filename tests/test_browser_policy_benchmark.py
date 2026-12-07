import json

import pytest

from app.main import run
from benchmark.browser_policy import https_origin


def test_browser_policy_exercise_reports_all_expected_decisions(capsys):
    assert run(["benchmarks", "check", "browser-policy"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["passed"]
    assert {case["id"].split("-", 1)[0] for case in report["cases"]} == {"P7Z2", "P7Z3"}
    assert {case["observed"] for case in report["cases"]} == {False, True}


@pytest.mark.parametrize(
    "value",
    [
        "http://partner.example.test",
        "https://partner.example.test/",
        "https://partner.example.test:0",
        "https://partner.example.test:65536",
        "https://user@partner.example.test",
    ],
)
def test_https_origin_rejects_an_invalid_origin_for_the_exercise(value):
    assert https_origin(value) is None

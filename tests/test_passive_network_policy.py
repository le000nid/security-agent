import pytest
import yaml

from app.agent.network_policy import PASSIVE_HTTP_METHODS, validate_passive_templates


def test_checked_in_agent_templates_request_only_the_registered_root():
    validate_passive_templates(
        tuple(sorted(method.removeprefix("dast:") for method in PASSIVE_HTTP_METHODS))
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"method": "POST"},
        {"path": ["{{BaseURL}}/different"]},
        {"redirects": True},
        {"raw": ["unexpected"]},
    ],
)
def test_template_name_alone_does_not_authorize_a_changed_request(
    tmp_path, monkeypatch, changes
):
    directory = tmp_path / "nuclei"
    directory.mkdir()
    monkeypatch.setattr("app.agent.network_policy.config_directory", lambda: tmp_path)
    request = {
        "method": "GET",
        "path": ["{{BaseURL}}"],
        "redirects": False,
        "matchers": [],
        **changes,
    }
    (directory / "server-banner.yaml").write_text(
        yaml.safe_dump({"id": "test", "info": {}, "http": [request]}), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="agent_template_not_passive"):
        validate_passive_templates(("server-banner",))

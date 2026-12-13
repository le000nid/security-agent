"""Network permissions independent of model output."""

import yaml

from app.resources import config_directory

PASSIVE_HTTP_METHODS = frozenset(
    {
        "dast:cache-control-missing",
        "dast:missing-content-security-policy",
        "dast:missing-frame-protection",
        "dast:missing-referrer-policy",
        "dast:server-banner",
    }
)


def execution_policy(method_id: str) -> str:
    if method_id.startswith("sast:") or method_id in PASSIVE_HTTP_METHODS:
        return "passive"
    return "approval_required"


def validate_passive_templates(template_ids: tuple[str, ...]) -> None:
    """Keep the allowlist passive even when a checked-in template changes."""
    for template_id in template_ids:
        if f"dast:{template_id}" not in PASSIVE_HTTP_METHODS:
            raise ValueError("agent_template_not_passive")
        path = config_directory() / "nuclei" / f"{template_id}.yaml"
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or set(data) != {"id", "info", "http"}:
            raise ValueError("agent_template_not_passive")
        requests = data["http"]
        if not isinstance(requests, list) or len(requests) != 1:
            raise ValueError("agent_template_not_passive")
        request = requests[0]
        if (
            not isinstance(request, dict)
            or set(request) != {"method", "path", "redirects", "matchers"}
            or request["method"] != "GET"
            or request["path"] != ["{{BaseURL}}"]
            or request["redirects"] is not False
        ):
            raise ValueError("agent_template_not_passive")

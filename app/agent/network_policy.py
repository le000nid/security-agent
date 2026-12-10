"""Network permissions independent of model output."""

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

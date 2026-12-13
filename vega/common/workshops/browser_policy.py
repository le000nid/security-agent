"""Offline exercises for explicit HTTPS origins and frame ancestor policies."""

import re
from urllib.parse import urlsplit

from vega.common.workshops.offline import evaluate_cases

SITE = "https://portal.example.test"
PARTNER = "https://partner.example.test"
OTHER = "https://partner.example.test:8443"


def https_origin(value: str) -> tuple[str, int] | None:
    if not re.fullmatch(r"https://[a-z0-9.-]+(?::[0-9]{1,5})?", value, re.I | re.ASCII):
        return None
    parsed = urlsplit(value)
    try:
        port = 443 if parsed.port is None else parsed.port
    except ValueError:
        return None
    host = parsed.hostname
    if (
        not port
        or not host
        or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in host.split(".")
        )
    ):
        return None
    return host, port


def allows_cors(
    origin: str, allow_origin: str, *, credentials: bool, allow_credentials: bool
) -> bool:
    request_origin = https_origin(origin)
    if request_origin is None:
        return False
    if allow_origin == "*":
        return not credentials
    return request_origin == https_origin(allow_origin) and (
        not credentials or allow_credentials
    )


def allows_frame(
    site: str,
    ancestors: tuple[str, ...],
    *,
    frame_ancestors: tuple[str, ...] | None,
    x_frame_options: str,
) -> bool:
    site_origin = https_origin(site)
    if site_origin is None:
        return False
    parents = tuple(https_origin(ancestor) for ancestor in ancestors)
    if None in parents:
        return False
    if frame_ancestors is not None:
        if not frame_ancestors or "'none'" in frame_ancestors:
            return False
        allowed = {
            site_origin if source == "'self'" else https_origin(source)
            for source in frame_ancestors
        }
        return None not in allowed and all(parent in allowed for parent in parents)
    if x_frame_options == "DENY":
        return False
    if x_frame_options == "SAMEORIGIN":
        return all(parent == site_origin for parent in parents)
    return x_frame_options == ""


def evaluate_browser_policy() -> dict:
    return evaluate_cases(
        "browser-policy",
        (
            (
                "P7Z3-normalized-origin",
                True,
                allows_cors(
                    "HTTPS://PARTNER.EXAMPLE.TEST:443",
                    PARTNER,
                    credentials=False,
                    allow_credentials=False,
                ),
            ),
            (
                "P7Z3-different-port",
                False,
                allows_cors(OTHER, PARTNER, credentials=False, allow_credentials=True),
            ),
            (
                "P7Z3-credentials-require-opt-in",
                False,
                allows_cors(
                    PARTNER, PARTNER, credentials=True, allow_credentials=False
                ),
            ),
            (
                "P7Z3-credentials-with-exact-origin",
                True,
                allows_cors(PARTNER, PARTNER, credentials=True, allow_credentials=True),
            ),
            (
                "P7Z3-wildcard-with-credentials",
                False,
                allows_cors(PARTNER, "*", credentials=True, allow_credentials=True),
            ),
            (
                "P7Z2-csp-precedence",
                True,
                allows_frame(
                    SITE, (PARTNER,), frame_ancestors=(PARTNER,), x_frame_options="DENY"
                ),
            ),
            (
                "P7Z2-all-ancestors",
                False,
                allows_frame(
                    SITE,
                    (SITE, OTHER),
                    frame_ancestors=("'self'", PARTNER),
                    x_frame_options="",
                ),
            ),
            (
                "P7Z2-csp-deny",
                False,
                allows_frame(
                    SITE,
                    (SITE,),
                    frame_ancestors=("'none'",),
                    x_frame_options="SAMEORIGIN",
                ),
            ),
            (
                "P7Z2-xfo-fallback",
                True,
                allows_frame(
                    SITE, (SITE,), frame_ancestors=None, x_frame_options="SAMEORIGIN"
                ),
            ),
        ),
    )

"""VEGA guard unit contracts for synthetic path and header inputs."""

from __future__ import annotations

import pytest

from vega.common.http_guard import (
    GuardError,
    contained_path,
    fully_decode,
    header_safe,
    safe_segment,
    single_param,
)

RUN_ID = "20260101T000000Z-abcdef012345"

TRAVERSAL_VECTORS = [
    "..",
    "../",
    "..%2f",
    "%2e%2e%2f",
    "..%252f",
    "%252e%252e%252f",
    "....//",
    "..;/",
    "..\\",
    "..%5c",
    "%c0%ae%c0%ae%c0%af",
    "..%u2215",
    "..%c1%1c",
]

ABSOLUTE_VECTORS = [
    "/etc/passwd",
    "%2fetc%2fpasswd",
    "/proc/self/environ",
    "C:\\Windows\\win.ini",
    "\\\\server\\share",
    "~/.ssh/id_rsa",
]

CONTROL_VECTORS = [
    "flag.txt\x00.png",
    "report.md\nSet-Cookie: pwn=1",
    "report.md\r\nX-Injected: yes",
    "report.md\x1b[31m",
]


# --- unit contracts of the guard -------------------------------------------


def test_fully_decode_resolves_double_and_triple_encoding():
    assert fully_decode("%252e%252e%252f") == "../"
    assert fully_decode("%2e%2e%2f") == "../"
    assert fully_decode("plain") == "plain"


@pytest.mark.parametrize("vector", TRAVERSAL_VECTORS + ABSOLUTE_VECTORS)
def test_safe_segment_rejects_traversal_and_absolute(vector):
    with pytest.raises(GuardError):
        safe_segment(vector)


@pytest.mark.parametrize("vector", CONTROL_VECTORS)
def test_safe_segment_rejects_control_bytes_and_crlf(vector):
    with pytest.raises(GuardError):
        safe_segment(vector)


def test_safe_segment_accepts_only_clean_names():
    assert safe_segment("report.md") == "report.md"
    assert safe_segment(RUN_ID) == RUN_ID


def test_contained_path_blocks_absolute_and_symlink_escape(tmp_path):
    base = tmp_path / "base"
    (base / "sub").mkdir(parents=True)
    outside = tmp_path / "outside.txt"
    outside.write_text("secret")
    link = base / "sub" / "link.txt"
    try:
        link.symlink_to(outside)
    except OSError as exc:
        pytest.skip(f"symlink creation unavailable: {exc}")
    # an absolute segment must NOT discard the base
    with pytest.raises(GuardError):
        contained_path(base, "sub", "/etc/passwd")
    # a symlink hop must not smuggle content from outside the base
    with pytest.raises(GuardError):
        contained_path(base, "sub", "link.txt")
    assert contained_path(base, "sub", "ok.txt") == (base / "sub" / "ok.txt").resolve()


def test_single_param_rejects_parameter_pollution():
    class Params:
        def __init__(self, values):
            self._values = values

        def getlist(self, name):
            return self._values.get(name, [])

    assert single_param(Params({"severity": ["high"]}), "severity") == "high"
    assert single_param(Params({}), "severity") is None
    with pytest.raises(GuardError):
        single_param(Params({"severity": ["high", "low"]}), "severity")


def test_header_safe_rejects_crlf():
    assert header_safe("report.md") == "report.md"
    with pytest.raises(GuardError):
        header_safe("a\r\nSet-Cookie: x=1")

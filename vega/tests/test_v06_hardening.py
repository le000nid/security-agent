"""Cross-check VEGA profile path vectors against the isolated guard."""

from __future__ import annotations

import re

import pytest

from vega.common import profiles
from vega.common.http_guard import GuardError, fully_decode, safe_segment

RUN_ID = "20260101T000000Z-abcdef012345"

# --- 1. every LFI bypass class dies in the guard ----------------------------


@pytest.mark.parametrize("bypass", profiles.PATH_BYP)
def test_every_lfi_bypass_is_rejected_by_guard(bypass):
    with pytest.raises(GuardError):
        safe_segment(bypass + "flag.txt")


@pytest.mark.parametrize("target", profiles.FIXED_ABS_READS)
def test_every_fixed_abs_read_is_rejected_as_segment(target):
    with pytest.raises(GuardError):
        safe_segment(target.lstrip("/"))


def test_fully_decode_never_produces_a_bypass_shape():
    """After full decoding no vector may silently BE a clean segment."""
    for bypass in profiles.PATH_BYP:
        with pytest.raises(GuardError):
            safe_segment(fully_decode(bypass) + "flag.txt")


# --- 2. assembly double-decode forms vs the guard ---------------------------


@pytest.mark.parametrize(
    "encoded",
    [
        "%252e%252e%252f",
        "..%252f",
        "%252e%252e%252f%252e%252e%252f",
        "%252e%252e/",
        "..%252f..%252f",
        "%25252e%25252e%25252f",
        "%25252f",
        "..%252e%252f",
        "%252E%252E%252F",
        "%2E%2E%252f",
        "..%255c",
    ],
)
def test_double_and_triple_decode_dies_in_guard(encoded):
    with pytest.raises(GuardError):
        safe_segment(encoded + "flag.txt")


def test_fully_decode_hits_the_fixpoint():
    # nested encodings peel one layer per pass; the guard decodes until
    # stable, so the validator always sees the final literal form
    assert fully_decode("%25252e%25252e%25252f") == "../"
    assert fully_decode("..%252e%252f") == ".../"
    assert fully_decode("%25252f") == "/"


# --- 6. profile registry integrity after the v6 upgrade ----------------------


def test_profile_vectors_carry_no_external_task_ids():
    legacy_task_id = re.compile(r"p\d+z\d+")
    blobs = (
        profiles.SQLI_BASE_PAYLOADS
        + profiles.SQLI_ADMIN_PAYLOADS
        + profiles.SQLI_PASSWORD_PAYLOADS
        + profiles.INVERSION_PAYLOADS
        + list(profiles.PATH_BYP)
        + list(profiles.FIXED_ABS_READS)
    )
    for item in blobs:
        assert not legacy_task_id.search(str(item).lower()), item


def test_payload_class_knows_the_new_families():
    assert profiles.payload_class("\\\\") == "escape_quote"
    assert profiles.payload_class("' OR CASE WHEN 1 THEN 1 END -- ") == "conditional"
    assert profiles.payload_class("' AND IF(0,1,0) -- ") == "and_false"
    assert profiles.payload_class("%admin%") == "like_wild"

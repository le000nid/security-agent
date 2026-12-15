"""Shared result vocabulary for scanner methods."""

from typing import Literal

from typing_extensions import TypedDict

MethodStatus = Literal[
    "available",
    "planned",
    "running",
    "completed",
    "completed_with_warnings",
    "failed",
    "skipped",
    "not_applicable",
    "policy_blocked",
]


class MethodExecution(TypedDict):
    id: str
    status: MethodStatus
    findings_count: int

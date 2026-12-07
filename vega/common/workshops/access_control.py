"""Offline exercise for ownership, cache isolation, and atomic profile updates."""

import json
import re
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from vega.common.workshops.offline import (
    evaluate_cases,
    print_report,
    read_solution_json,
)


@dataclass(frozen=True)
class Order:
    owner: str
    status: str = "open"


@dataclass(frozen=True)
class Profile:
    name: str
    email: str
    role: str = "member"


@dataclass(frozen=True)
class AccessPolicy:
    cache_scope: tuple[str, ...] = ()
    order_access: str | None = None
    profile_fields: tuple[str, ...] = ()


DEFAULT_POLICY = AccessPolicy(("actor", "resource"), "owner", ("name", "email"))


def starter_json() -> str:
    return json.dumps(asdict(AccessPolicy()), indent=2)


def read_solution(path: Path) -> AccessPolicy:
    data = read_solution_json(path)
    if set(data) != {"cache_scope", "order_access", "profile_fields"}:
        raise ValueError("expected cache_scope, order_access and profile_fields")
    if data["order_access"] is not None and not isinstance(data["order_access"], str):
        raise ValueError("order_access must be a string or null")
    for field in ("cache_scope", "profile_fields"):
        values = data[field]
        if (
            not isinstance(values, list)
            or not all(isinstance(value, str) for value in values)
            or len(values) != len(set(values))
        ):
            raise ValueError(f"{field} must be a list of distinct strings")
    return AccessPolicy(
        tuple(data["cache_scope"]), data["order_access"], tuple(data["profile_fields"])
    )


class TrainingService:
    def __init__(self, policy: AccessPolicy = DEFAULT_POLICY) -> None:
        self.policy = policy
        self.orders = {"order-1": Order(owner="alice")}
        self.profiles = {"alice": Profile("Alice", "alice@example.test")}
        self.cache: dict[tuple[str, str], str] = {}

    def read_order(self, actor: str, order_id: str) -> str:
        order = self.orders.get(order_id)
        if order is None:
            return "NOT_FOUND"
        if self.policy.order_access != "owner" or actor != order.owner:
            return "DENIED"
        if set(self.policy.cache_scope) != {"actor", "resource"}:
            return order.status
        return self.cache.setdefault((actor, order_id), order.status)

    def cancel_order(self, actor: str, order_id: str) -> str:
        order = self.orders.get(order_id)
        if order is None:
            return "NOT_FOUND"
        if self.policy.order_access != "owner" or actor != order.owner:
            return "DENIED"
        if order.status == "cancelled":
            return "ALREADY_CANCELLED"
        self.orders[order_id] = replace(order, status="cancelled")
        self.cache.pop((actor, order_id), None)
        return "UPDATED"

    def update_profile(self, actor: str, target: str, changes: dict[str, str]) -> str:
        profile = self.profiles.get(target)
        if profile is None:
            return "NOT_FOUND"
        if actor != target:
            return "DENIED"
        fields = {
            "name": r"[A-Za-z ]{1,20}",
            "email": r"[A-Za-z0-9._+-]{1,16}@[A-Za-z0-9.-]{1,16}",
        }
        allowed_fields = set(self.policy.profile_fields)
        if not allowed_fields.issubset(fields):
            return "INVALID"
        for field, value in changes.items():
            if (
                field not in allowed_fields
                or not isinstance(value, str)
                or not re.fullmatch(fields[field], value)
            ):
                return "INVALID"
        self.profiles[target] = replace(profile, **changes)
        return "UPDATED"


def _cache_case(service: TrainingService) -> dict:
    return {
        "owner_read": service.read_order("alice", "order-1"),
        "other_read": service.read_order("bob", "order-1"),
        "cached_reads": sorted([list(key) for key in service.cache]),
    }


def _orders_case(service: TrainingService) -> dict:
    return {
        "owner_read": service.read_order("alice", "order-1"),
        "other_cancel": service.cancel_order("bob", "order-1"),
        "after_denial": service.orders["order-1"].status,
        "owner_cancel": service.cancel_order("alice", "order-1"),
        "owner_retry": service.cancel_order("alice", "order-1"),
        "owner_read_after_cancel": service.read_order("alice", "order-1"),
        "final": service.orders["order-1"].status,
    }


def _profile_case(service: TrainingService) -> dict:
    result = service.update_profile(
        "alice", "alice", {"name": "Changed", "role": "admin"}
    )
    invalid_email = service.update_profile(
        "alice", "alice", {"name": "Changed", "email": "invalid"}
    )
    after_rejection = asdict(service.profiles["alice"])
    other_update = service.update_profile("bob", "alice", {"name": "Changed"})
    valid_update = service.update_profile(
        "alice", "alice", {"name": "Alicia", "email": "new@example.test"}
    )
    return {
        "invalid_update": result,
        "invalid_email": invalid_email,
        "after_rejection": after_rejection,
        "other_update": other_update,
        "valid_update": valid_update,
        "final": asdict(service.profiles["alice"]),
    }


def evaluate_access_control(
    *, reference: bool = False, policy: AccessPolicy = DEFAULT_POLICY
) -> dict:
    cases = (
        (
            "P6Z1-cache-isolation",
            _cache_case,
            {
                "owner_read": "open",
                "other_read": "DENIED",
                "cached_reads": [["alice", "order-1"]],
            },
        ),
        (
            "P6Z2-order-ownership",
            _orders_case,
            {
                "owner_read": "open",
                "other_cancel": "DENIED",
                "after_denial": "open",
                "owner_cancel": "UPDATED",
                "owner_retry": "ALREADY_CANCELLED",
                "owner_read_after_cancel": "cancelled",
                "final": "cancelled",
            },
        ),
        (
            "P6Z3-profile-allowlist",
            _profile_case,
            {
                "invalid_update": "INVALID",
                "invalid_email": "INVALID",
                "after_rejection": {
                    "name": "Alice",
                    "email": "alice@example.test",
                    "role": "member",
                },
                "other_update": "DENIED",
                "valid_update": "UPDATED",
                "final": {
                    "name": "Alicia",
                    "email": "new@example.test",
                    "role": "member",
                },
            },
        ),
    )
    if reference:
        # Fixed teaching observations for "before"; only the protected service is executable.
        observations = {
            "P6Z1-cache-isolation": {"other_read": "open"},
            "P6Z2-order-ownership": {
                "other_cancel": "UPDATED",
                "after_denial": "cancelled",
                "owner_cancel": "ALREADY_CANCELLED",
            },
            "P6Z3-profile-allowlist": {
                "invalid_update": "UPDATED",
                "after_rejection": {
                    "name": "Changed",
                    "email": "alice@example.test",
                    "role": "admin",
                },
                "final": {
                    "name": "Alicia",
                    "email": "new@example.test",
                    "role": "admin",
                },
            },
        }
        report = evaluate_cases(
            "access-control",
            (
                (case_id, expected, expected | observations[case_id])
                for case_id, _, expected in cases
            ),
        )
        return {**report, "reference": True}
    return evaluate_cases(
        "access-control",
        (
            (case_id, expected, exercise(TrainingService(policy)))
            for case_id, exercise, expected in cases
        ),
    )


def evaluate_solution(path: Path) -> dict:
    return evaluate_access_control(policy=read_solution(path))


def main() -> int:
    return print_report(evaluate_access_control())


if __name__ == "__main__":
    raise SystemExit(main())

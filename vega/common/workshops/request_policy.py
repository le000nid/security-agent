"""Offline exercises for HMAC verification and per-principal rate limits."""

import hashlib
import hmac
import re
from collections import defaultdict, deque
from dataclasses import dataclass, replace

from vega.common.workshops.offline import evaluate_cases

TRAINING_KEY = b"training-request-key"


@dataclass(frozen=True)
class SignedRequest:
    algorithm: str
    subject: str
    scope: str
    payload: str
    signature: str


def verify_request(
    token: SignedRequest, *, subject: str, scope: str, key: bytes
) -> bool:
    if (
        token.algorithm != "HS256"
        or token.subject != subject
        or token.scope != scope
        or not re.fullmatch(r"[a-zA-Z0-9:_-]+", subject)
        or not re.fullmatch(r"[a-zA-Z0-9:_-]+", scope)
        or not re.fullmatch(r"[0-9a-f]{64}", token.signature)
    ):
        return False
    message = "\n".join((token.subject, token.scope, token.payload)).encode("utf-8")
    expected = hmac.new(key, message, hashlib.sha256).hexdigest()
    return hmac.compare_digest(token.signature, expected)


class SlidingWindow:
    def __init__(self, *, limit: int, window: int):
        if limit < 1 or window < 1:
            raise ValueError("Invalid rate limit")
        self.limit = limit
        self.window = window
        self.events: dict[tuple[str, str], deque[int]] = defaultdict(deque)
        self.now: int | None = None

    def _advance(self, now: int) -> None:
        if self.now is not None and now < self.now:
            raise ValueError("Expected chronological events")
        self.now = now
        for key in list(self.events):
            timestamps = self.events[key]
            while timestamps and timestamps[0] <= now - self.window:
                timestamps.popleft()
            if not timestamps:
                del self.events[key]

    def allow(self, actor: str, action: str, at: int) -> bool:
        self._advance(at)
        timestamps = self.events[actor, action]
        if len(timestamps) >= self.limit:
            return False
        timestamps.append(at)
        return True

    def active(self, at: int) -> list[list[str | int]]:
        self._advance(at)
        return [
            [actor, action, len(events)]
            for (actor, action), events in sorted(self.events.items())
        ]


def _rate_results() -> dict:
    limiter = SlidingWindow(limit=2, window=10)
    requests = (
        ("alice", "read", 0),
        ("alice", "read", 1),
        ("alice", "read", 9),
        ("bob", "read", 9),
        ("alice", "write", 9),
        ("alice", "read", 10),
    )
    decisions = [limiter.allow(actor, action, now) for actor, action, now in requests]
    return {"decisions": decisions, "active": limiter.active(10)}


def evaluate_request_policy() -> dict:
    sample = SignedRequest(
        "HS256",
        "alice",
        "orders:read",
        "example",
        "4fd277d7eaf001564ee4608524ed2c6c268f598f0b250a25d8d9d575b9b66d51",
    )
    context = {"subject": "alice", "scope": "orders:read", "key": TRAINING_KEY}
    return evaluate_cases(
        "request-policy",
        (
            ("P6Z4-valid-signature", True, verify_request(sample, **context)),
            (
                "P6Z4-required-algorithm",
                False,
                verify_request(replace(sample, algorithm="none"), **context),
            ),
            (
                "P6Z4-payload-integrity",
                False,
                verify_request(replace(sample, payload="changed"), **context),
            ),
            (
                "P6Z4-subject-binding",
                False,
                verify_request(sample, **(context | {"subject": "bob"})),
            ),
            (
                "P6Z4-scope-binding",
                False,
                verify_request(sample, **(context | {"scope": "orders:write"})),
            ),
            (
                "P6Z5-sliding-window",
                {
                    "decisions": [True, True, False, True, True, True],
                    "active": [
                        ["alice", "read", 2],
                        ["alice", "write", 1],
                        ["bob", "read", 1],
                    ],
                },
                _rate_results(),
            ),
        ),
    )

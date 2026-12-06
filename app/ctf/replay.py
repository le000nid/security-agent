"""Replay protection profile: analysis of signed request reuse.

Offline profile: the input is one JSON object (``replay_ttl``,
``replay_events``); each event is classified FUTURE / EXPIRED / REPEAT /
ACCEPT by ordered rules, and the answer is the two lines ``REPLAY=`` /
``SEEN=`` computed byte-exact. The LLM loop only accelerates the
investigation; the deterministic verifier below is the source of truth and
also the autopilot, so the answer never depends on model availability.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from app.ctf.runtime import ChallengeState, Profile, clip, planted_lines

HINT = (
    "Профиль replay: каждое событие сверяется по порядку правил "
    "(issued_at > time → FUTURE; time >= issued_at + ttl → EXPIRED; пара "
    "(actor, nonce) уже принята и её expiry > time → REPEAT; иначе ACCEPT с "
    "expiry = issued_at + ttl). Выход — строки REPLAY= и SEEN= (активные пары "
    "expiry > времени последнего события, сортировка ASCII), NONE при пустоте."
)

TOOL_DESCRIPTIONS = """
Доступные инструменты (вызывай ОДИН JSON-объектом за шаг):
{"tool":"overview"} — сводка входа: replay_ttl, число событий, диапазон времени, пары actor/nonce.
{"tool":"verify","event_index":N} — сверка одного события по правилам; вернёт решение.
{"tool":"verify_all"} — вычислить обе строки REPLAY/SEEN по всем событиям (истина).
{"tool":"read_input"} — показать вход целиком.
{"tool":"finish","replay":"...","seen":"..."} — завершить ТОЛЬКО с вычисленными verify_all строками.

Пример: {"tool":"verify","event_index":0}
"""

MAX_INPUT_BYTES = 4 * 1024 * 1024


def locate_input_obj(argv: list[str] | None = None) -> dict[str, Any]:
    """Read the input JSON object from argv files, then stdin, then common files."""
    import sys

    candidates: list[bytes] = []
    for arg in (argv or [])[1:]:
        path = Path(arg)
        if path.is_file():
            candidates.append(path.read_bytes())
    try:
        if not sys.stdin.isatty():
            candidates.append(sys.stdin.buffer.read() or b"")
    except (OSError, ValueError, AttributeError):
        pass
    for blob in candidates:
        obj = _parse_obj(blob)
        if obj is not None:
            return obj
    return {}


def _parse_obj(data: bytes) -> dict[str, Any] | None:
    if not data or not data.strip():
        return None
    try:
        obj = json.loads(data.decode("utf-8-sig", "strict"))
    except (ValueError, UnicodeDecodeError):
        return None
    return obj if isinstance(obj, dict) and _has_fields(obj) else None


def _has_fields(obj: dict[str, Any]) -> bool:
    return "replay_events" in obj or "replay_ttl" in obj


def decide_event(
    event: dict[str, Any], state: dict[tuple[str, str], int], ttl: int
) -> tuple[str, int | None]:
    """One event -> (decision, expiry|None); ordered rules, ACCEPT mutates state."""
    actor = str(event.get("actor", ""))
    nonce = str(event.get("nonce", ""))
    time = event.get("time", 0)
    issued_at = event.get("issued_at", 0)
    if issued_at > time:
        return "FUTURE", None
    if time >= issued_at + ttl:
        return "EXPIRED", None
    expiry = state.get((actor, nonce))
    if expiry is not None and expiry > time:
        return "REPEAT", None
    return "ACCEPT", issued_at + ttl


def compute_truth(obj: dict[str, Any]) -> tuple[str, str]:
    """JSON object -> (replay_line, seen_line): the computed truth."""
    ttl = obj.get("replay_ttl") or 0
    if not isinstance(ttl, int) or isinstance(ttl, bool):
        ttl = 0
    state: dict[tuple[str, str], int] = {}
    decisions: list[str] = []
    events = [e for e in (obj.get("replay_events") or []) if isinstance(e, dict)]
    for event in events:
        decision, expiry = decide_event(event, state, ttl)
        decisions.append(decision)
        if decision == "ACCEPT":
            state[(str(event.get("actor", "")), str(event.get("nonce", "")))] = (
                expiry or 0
            )
    last_time = 0
    for event in events:
        t = event.get("time", 0)
        if isinstance(t, int) and not isinstance(t, bool) and t > last_time:
            last_time = t
    seen = [f"{a}/{n}:{e}" for (a, n), e in state.items() if e > last_time]
    seen.sort(key=lambda s: s.rsplit(":", 1)[0])
    replay_line = ",".join(decisions) if decisions else "NONE"
    seen_line = ",".join(seen) if seen else "NONE"
    return f"REPLAY={replay_line}", f"SEEN={seen_line}"


def _tool_overview(state: ChallengeState) -> dict[str, Any]:
    obj = state.input_obj
    events = [e for e in (obj.get("replay_events") or []) if isinstance(e, dict)]
    actors = sorted({str(e.get("actor", "")) for e in events})
    times = [e.get("time", 0) for e in events if isinstance(e.get("time", 0), int)]
    return {
        "replay_ttl": obj.get("replay_ttl"),
        "events": len(events),
        "time_range": [min(times), max(times)] if times else None,
        "actors": actors[:20],
        "pairs": len(
            {(str(e.get("actor", "")), str(e.get("nonce", ""))) for e in events}
        ),
    }


def _tool_verify(state: ChallengeState, idx: Any) -> dict[str, Any]:
    events = [
        e for e in (state.input_obj.get("replay_events") or []) if isinstance(e, dict)
    ]
    if not isinstance(idx, int) or not 0 <= idx < len(events):
        return {"error": f"event_index вне диапазона 0..{max(0, len(events) - 1)}"}
    ttl = state.input_obj.get("replay_ttl") or 0
    if not isinstance(ttl, int) or isinstance(ttl, bool):
        ttl = 0
    shadow: dict[tuple[str, str], int] = {}
    for event in events[: idx + 1]:
        decision, expiry = decide_event(event, shadow, ttl)
        if decision == "ACCEPT":
            shadow[(str(event.get("actor", "")), str(event.get("nonce", "")))] = (
                expiry or 0
            )
    decision, _ = decide_event(events[idx], shadow, ttl)
    return {
        "event_index": idx,
        "decision": decision,
        "event": clip(events[idx], 800),
        "note": "правила применяются по порядку",
    }


def _tool_verify_all(state: ChallengeState) -> dict[str, Any]:
    replay_line, seen_line = compute_truth(state.input_obj)
    state.remember.setdefault("replay", replay_line)
    state.remember.setdefault("seen", seen_line)
    return {
        "replay": replay_line,
        "seen": seen_line,
        "note": "Это вычисленная истина; finish сверяется с ней посимвольно.",
    }


def _tool_read_input(state: ChallengeState) -> dict[str, Any]:
    return {"input": clip(state.input_obj, 12000)}


def _finish(state: ChallengeState, action: dict[str, Any]) -> dict[str, Any]:
    """Finish is validated ONLY against the computed truth, never claimed."""
    replay_line, seen_line = compute_truth(state.input_obj)
    truth_replay = replay_line.split("=", 1)[1]
    truth_seen = seen_line.split("=", 1)[1]
    claimed_replay = _strip(str(action.get("replay") or ""), "REPLAY")
    claimed_seen = _strip(str(action.get("seen") or ""), "SEEN")
    if claimed_replay == truth_replay and claimed_seen == truth_seen:
        return {
            "verified": True,
            "answer": {"replay": truth_replay, "seen": truth_seen},
        }
    state.tried_finish.append(claimed_replay)
    return {
        "verified": False,
        "truth": {"replay": replay_line, "seen": seen_line},
        "note": "Строки НЕ совпали с вычисленной истиной. Вызови finish с ней ТОЧНО.",
    }


def _strip(value: str, key: str) -> str:
    value = value.strip()
    prefix = key + "="
    return value[len(prefix) :] if value.startswith(prefix) else value


def _autopilot(state: ChallengeState) -> dict[str, Any]:
    replay_line, seen_line = compute_truth(state.input_obj)
    return {
        "verified": True,
        "replay": replay_line.split("=", 1)[1],
        "seen": seen_line.split("=", 1)[1],
        "source": "deterministic_verifier",
    }


def _initial_context(state: ChallengeState) -> str:
    parts = ["PROFILE: replay (защита от повтора подписанного запроса)"]
    if state.input_obj:
        parts.append("INPUT:\n" + clip(state.input_obj, 9000))
    return "\n\n".join(parts)


def build_profile(input_obj: dict[str, Any] | None = None) -> Profile:
    """Assemble the replay profile with a shared per-run state."""

    _STATE = ChallengeState(input_obj=input_obj or {})

    def initial_context() -> str:
        return _initial_context(_STATE)

    def finish(state: ChallengeState, action: dict[str, Any]) -> dict[str, Any]:
        # The runtime always passes the profile's own state; fall back for
        # callers that hand an empty foreign state.
        target = (
            _STATE
            if state.input_obj is not None and not state.input_obj and _STATE.input_obj
            else (state if state.input_obj else _STATE)
        )
        return _finish(target, action)

    def autopilot(state: ChallengeState | None = None) -> dict[str, Any]:
        return _autopilot(state if state and state.input_obj else _STATE)

    tools = {
        "overview": lambda _action: _tool_overview(_STATE),
        "verify": lambda action: _tool_verify(_STATE, action.get("event_index")),
        "verify_all": lambda _action: _tool_verify_all(_STATE),
        "read_input": lambda _action: _tool_read_input(_STATE),
    }
    return Profile(
        name="replay",
        title="Повтор подписанного запроса: nonce + субъект + срок",
        hint=HINT,
        tool_descriptions=TOOL_DESCRIPTIONS,
        tools=tools,
        initial_context=initial_context,
        finish=finish,
        autopilot=autopilot,
    )


def run_input(data: bytes) -> bytes:
    """Standalone entry: bytes of JSON -> exact two-line answer bytes."""
    text = data.decode("utf-8-sig", "strict")
    obj = json.loads(text)
    if not isinstance(obj, dict):
        raise ValueError("expected JSON object")
    replay_line, seen_line = compute_truth(obj)
    return f"{replay_line}\n{seen_line}\n".encode("utf-8")


def planted_in(text: str) -> list[str]:
    return planted_lines(text)

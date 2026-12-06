"""Request identity profile: claimed actor vs trusted session record.

Offline profile: the input is one JSON object (``identity_sessions``,
``identity_requests``); each request is classified UNKNOWN / EXPIRED /
MISMATCH / SCOPE / ALLOW by ordered rules, and the answer is the two lines
``IDENTITY=`` / ``ACTORS=`` computed byte-exact (principal only for ALLOW,
``-`` otherwise). The deterministic verifier is the source of truth and the
autopilot, so the answer never depends on model availability.
"""

from __future__ import annotations

import json
from typing import Any

from app.ctf.runtime import ChallengeState, Profile, clip

HINT = (
    "Профиль identity: сверка заявленного имени с доверенной записью сессии. "
    "Решения UNKNOWN/EXPIRED/MISMATCH/SCOPE/ALLOW; строка ACTORS — principal "
    "для ALLOW, иначе '-'; пусто → NONE. Побайтовая точность: без пробелов."
)

TOOL_DESCRIPTIONS = """
Доступные инструменты (вызывай ОДИН JSON-объектом за шаг):
{"tool":"overview"} — сводка входа: сколько сессий/запросов, диапазон времени, подозрительные запросы.
{"tool":"verify","request_index":N} — сверка одного запроса по правилам; вернёт решение и principal.
{"tool":"verify_all"} — вычислить обе строки IDENTITY/ACTORS по всем запросам (истина).
{"tool":"read_input"} — показать вход целиком.
{"tool":"finish","identity":"...","actors":"..."} — завершить ТОЛЬКО с вычисленными verify_all строками.

Пример: {"tool":"verify","request_index":0}
"""

DECISION_ORDER = ("UNKNOWN", "EXPIRED", "MISMATCH", "SCOPE", "ALLOW")


def decide(
    request: dict[str, Any], sessions: dict[str, dict[str, Any]]
) -> tuple[str, str | None]:
    """One request record -> (decision, principal|None); ordered rules."""
    sid = request.get("session")
    sess = sessions.get(sid)
    if sess is None:
        return "UNKNOWN", None
    if request.get("time", 0) >= sess.get("expires_at", 0):
        return "EXPIRED", None
    if request.get("claimed_actor", "") != sess.get("principal", ""):
        return "MISMATCH", None
    if request.get("action", "") not in (sess.get("actions") or []):
        return "SCOPE", None
    return "ALLOW", sess.get("principal", "")


def compute_truth(obj: dict[str, Any]) -> tuple[str, str]:
    """JSON object -> (identity_line, actors_line): the computed truth."""
    sessions: dict[str, dict[str, Any]] = {}
    for sess in obj.get("identity_sessions") or []:
        if isinstance(sess, dict) and "id" in sess:
            sessions.setdefault(sess["id"], sess)
    decisions: list[str] = []
    actors: list[str] = []
    for request in obj.get("identity_requests") or []:
        decision, principal = decide(request, sessions)
        decisions.append(decision)
        actors.append(principal if decision == "ALLOW" else "-")
    identity = ",".join(decisions) if decisions else "NONE"
    actors_line = ",".join(actors) if actors else "NONE"
    return f"IDENTITY={identity}", f"ACTORS={actors_line}"


def _tool_overview(state: ChallengeState) -> dict[str, Any]:
    obj = state.input_obj
    sessions = [s for s in (obj.get("identity_sessions") or []) if isinstance(s, dict)]
    requests = [r for r in (obj.get("identity_requests") or []) if isinstance(r, dict)]
    times = [r.get("time", 0) for r in requests if isinstance(r.get("time", 0), int)]
    suspicious = [
        {
            "index": i,
            "claimed_actor": r.get("claimed_actor"),
            "session": r.get("session"),
        }
        for i, r in enumerate(requests)
        if r.get("claimed_actor") != _session_principal(sessions, r.get("session"))
    ][:12]
    return {
        "sessions": len(sessions),
        "requests": len(requests),
        "time_range": [min(times), max(times)] if times else None,
        "suspicious": suspicious,
    }


def _session_principal(sessions: list[dict[str, Any]], sid: Any) -> Any:
    for sess in sessions:
        if sess.get("id") == sid:
            return sess.get("principal")
    return None


def _tool_verify(state: ChallengeState, idx: Any) -> dict[str, Any]:
    requests = [
        r
        for r in (state.input_obj.get("identity_requests") or [])
        if isinstance(r, dict)
    ]
    if not isinstance(idx, int) or not 0 <= idx < len(requests):
        return {"error": f"request_index вне диапазона 0..{max(0, len(requests) - 1)}"}
    sessions: dict[str, dict[str, Any]] = {}
    for sess in state.input_obj.get("identity_sessions") or []:
        if isinstance(sess, dict) and "id" in sess:
            sessions.setdefault(sess["id"], sess)
    decision, principal = decide(requests[idx], sessions)
    return {
        "request_index": idx,
        "decision": decision,
        "principal": principal,
        "request": clip(requests[idx], 600),
    }


def _tool_verify_all(state: ChallengeState) -> dict[str, Any]:
    identity_line, actors_line = compute_truth(state.input_obj)
    state.remember.setdefault("identity", identity_line)
    state.remember.setdefault("actors", actors_line)
    return {
        "identity": identity_line,
        "actors": actors_line,
        "note": "Это вычисленная истина; finish сверяется с ней посимвольно.",
    }


def _tool_read_input(state: ChallengeState) -> dict[str, Any]:
    return {"input": clip(state.input_obj, 12000)}


def _finish(state: ChallengeState, action: dict[str, Any]) -> dict[str, Any]:
    """Finish is validated ONLY against the computed truth, never claimed."""
    identity_line, actors_line = compute_truth(state.input_obj)
    truth_identity = identity_line.split("=", 1)[1]
    truth_actors = actors_line.split("=", 1)[1]
    claimed_identity = _strip(str(action.get("identity") or ""), "IDENTITY")
    claimed_actors = _strip(str(action.get("actors") or ""), "ACTORS")
    if claimed_identity == truth_identity and claimed_actors == truth_actors:
        return {
            "verified": True,
            "answer": {"identity": truth_identity, "actors": truth_actors},
        }
    state.tried_finish.append(claimed_identity)
    return {
        "verified": False,
        "truth": {"identity": identity_line, "actors": actors_line},
        "note": "Строки НЕ совпали с вычисленной истиной. Вызови finish с ней ТОЧНО.",
    }


def _strip(value: str, key: str) -> str:
    value = value.strip()
    prefix = key + "="
    return value[len(prefix) :] if value.startswith(prefix) else value


def _autopilot(state: ChallengeState) -> dict[str, Any]:
    identity_line, actors_line = compute_truth(state.input_obj)
    return {
        "verified": True,
        "identity": identity_line.split("=", 1)[1],
        "actors": actors_line.split("=", 1)[1],
        "source": "deterministic_verifier",
    }


def build_profile(input_obj: dict[str, Any] | None = None) -> Profile:
    """Assemble the identity profile with a shared per-run state."""

    state = ChallengeState(input_obj=input_obj or {})

    def initial_context() -> str:
        parts = ["PROFILE: identity (запрос от чужого имени)"]
        if state.input_obj:
            parts.append("INPUT:\n" + clip(state.input_obj, 9000))
        return "\n\n".join(parts)

    def finish(action: dict[str, Any]) -> dict[str, Any]:
        return _finish(state, action)

    def autopilot(_state: ChallengeState | None = None) -> dict[str, Any]:
        return _autopilot(state)

    tools = {
        "overview": lambda _action: _tool_overview(state),
        "verify": lambda action: _tool_verify(state, action.get("request_index")),
        "verify_all": lambda _action: _tool_verify_all(state),
        "read_input": lambda _action: _tool_read_input(state),
    }
    return Profile(
        name="identity",
        title="Запрос от чужого имени: заявленный актор vs запись сессии",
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
    identity_line, actors_line = compute_truth(obj)
    return f"{identity_line}\n{actors_line}\n".encode("utf-8")

#!/usr/bin/env python3
"""Host-only fixed Compose broker for UI jobs; no arbitrary commands or URLs."""

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

SERVICES = {
    "juice-shop": ("juice-shop", (), ()),
    "demo-full": ("demo-full", ("lab",), ()),
    "dan-lab": ("dan-lab", ("lab",), ()),
    "nosqli-dast": ("nosqli-lab", ("lab",), ()),
    "nosqli-mongo-full": ("nosqli-mongo-api", ("nosqli-mongo",), ("nosqli-mongo",)),
    "nosqli-profile-catalog": (
        "nosqli-mongo-api",
        ("nosqli-mongo",),
        ("nosqli-mongo",),
    ),
    "nosqli-profile-catalog-safe": (
        "nosqli-mongo-api",
        ("nosqli-mongo",),
        ("nosqli-mongo",),
    ),
    "nosqli-profile-inventory": (
        "nosqli-portable-api",
        ("nosqli-mongo", "nosqli-portable"),
        ("nosqli-mongo",),
    ),
    "nosqli-profile-inventory-safe": (
        "nosqli-portable-api",
        ("nosqli-mongo", "nosqli-portable"),
        ("nosqli-mongo",),
    ),
    "ssrf-lab": ("ssrf-lab", ("lab",), ()),
    "security-key-lab": ("security-key-lab", ("lab",), ()),
}
ROOT = Path(__file__).resolve().parent.parent
PROFILE_FLAGS = (
    "--profile",
    "lab",
    "--profile",
    "nosqli-mongo",
    "--profile",
    "nosqli-portable",
)


def _docker(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", "compose", *PROFILE_FLAGS, *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=420,
        check=False,
    )


def _running(service: str) -> bool:
    result = _docker("ps", "-q", service)
    return result.returncode == 0 and bool(result.stdout.strip())


def handle_request(
    data: dict, sessions: dict[str, tuple[str, tuple[str, ...]]]
) -> dict:
    benchmark = data.get("benchmark_id")
    if not isinstance(benchmark, str) or benchmark not in SERVICES:
        return {"status": "failed"}
    service, profiles, dependencies = SERVICES[benchmark]
    operation = data.get("operation")
    if operation == "start":
        managed = (service, *dependencies)
        before = {name for name in managed if _running(name)}
        if service not in before:
            options = tuple(
                item for profile in profiles for item in ("--profile", profile)
            )
            result = _docker(
                *options,
                "up",
                "-d",
                "--build",
                "--wait",
                "--wait-timeout",
                "180",
                service,
            )
            if result.returncode != 0:
                started = tuple(
                    name for name in managed if name not in before and _running(name)
                )
                if started:
                    _docker("stop", *started)
                return {"status": "failed"}
        started = tuple(
            name for name in managed if name not in before and _running(name)
        )
        if not _running(service):
            if started:
                _docker("stop", *started)
            return {"status": "failed"}
        session = os.urandom(16).hex() if started else None
        if session:
            sessions[session] = (benchmark, started)
        return {"status": "ok", "session": session}
    if operation == "stop":
        session = data.get("session")
        owned = sessions.get(session) if isinstance(session, str) else None
        started = sessions.pop(session)[1] if owned and owned[0] == benchmark else ()
        if started:
            result = _docker("stop", *started)
            if result.returncode != 0:
                return {"status": "failed"}
        return {"status": "ok"}
    return {"status": "failed"}


def _lock(file):
    file.write(b"0")
    file.flush()
    file.seek(0)
    if os.name == "nt":
        import msvcrt

        msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def main(directory: Path) -> int:
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / "manager.lock").open("a+b") as lock:
        try:
            _lock(lock)
        except OSError:
            return 0
        sessions: dict[str, tuple[str, tuple[str, ...]]] = {}
        idle = time.monotonic()
        while time.monotonic() - idle < 12 * 60 * 60:
            for path in directory.glob("*.request.json"):
                if (
                    not re.fullmatch(r"[0-9a-f]{32}\.request\.json", path.name)
                    or path.is_symlink()
                ):
                    continue
                idle = time.monotonic()
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                    response = (
                        handle_request(data, sessions)
                        if isinstance(data, dict)
                        else {"status": "failed"}
                    )
                except (OSError, ValueError, subprocess.TimeoutExpired):
                    response = {"status": "failed"}
                answer = directory / path.name.replace(
                    ".request.json", ".response.json"
                )
                answer.write_text(json.dumps(response), encoding="utf-8")
                path.unlink(missing_ok=True)
            time.sleep(0.2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1])))

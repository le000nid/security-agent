"""Challenge profile registry and the integration facade.

The four investigation profiles (replay, identity, offline_builder, ssti)
are assembled here and exposed to the platform through one function:
:func:`run_challenge`. The facade is deliberately small — it resolves the
profile by name, loads the input (file/stdin/inline), wires the model client
the same way :class:`app.service.RunService` does (client present only when
LLM is enabled and configured; ``--no-llm`` keeps the deterministic
verifier-only path) and returns a summary accepted by the reporting layer.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from app.ctf.identity import build_profile as build_identity
from app.ctf.offline_builder import build_profile as build_offline_builder
from app.ctf.replay import build_profile as build_replay
from app.ctf.runtime import Profile, run_profile
from app.ctf.ssti import build_profile as build_ssti

CHALLENGE_PROFILES = ("replay", "identity", "offline_builder", "ssti")


def build_profile(
    name: str,
    *,
    target_url: str | None = None,
    workdir: Path | None = None,
    input_obj: dict[str, Any] | None = None,
) -> Profile:
    """Assemble one named profile around the resolved run inputs."""
    if name == "replay":
        profile = build_replay()
    elif name == "identity":
        profile = build_identity()
    elif name == "offline_builder":
        profile = build_offline_builder(workdir=workdir)
    elif name == "ssti":
        profile = build_ssti(target=target_url or "", workdir=workdir)
    else:
        raise ValueError(f"unknown profile: {name}; use one of {CHALLENGE_PROFILES}")
    if input_obj is not None and getattr(profile, "_state", None) is None:
        pass  # offline profiles read the input from their own state below
    return profile


def load_input_obj(path: Path | None, inline: str | None) -> dict[str, Any]:
    """Read the challenge input object from --input-file, --input or stdin."""
    if path is not None:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    if inline:
        return json.loads(inline)
    if not sys.stdin.isatty():
        data = sys.stdin.buffer.read()
        if data and data.strip():
            return json.loads(data.decode("utf-8-sig"))
    return {}


def run_challenge(
    profile_name: str,
    *,
    client: Any = None,
    runs_dir: Path = Path("runs"),
    target_url: str | None = None,
    workdir: Path | None = None,
    input_obj: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run one profile; returns the run summary with the verified answer."""
    if input_obj is None:
        input_obj = {}
    if profile_name in ("replay", "identity"):
        profile = _offline_profile(profile_name, input_obj)
    else:
        profile = build_profile(
            profile_name, target_url=target_url, workdir=workdir, input_obj=input_obj
        )
    run_dir = runs_dir / f"challenge_{profile_name}"
    logs_dir = run_dir / "logs"
    result = run_profile(profile, client=client, logs_dir=logs_dir)
    result["reports_path"] = str(run_dir)
    return result


def _offline_profile(name: str, input_obj: dict[str, Any]):
    """Offline profiles carry the parsed input inside their shared state."""
    if name == "replay":
        from app.ctf import replay as replay_mod

        return replay_mod.build_profile(input_obj=input_obj)
    from app.ctf import identity as identity_mod

    return identity_mod.build_profile(input_obj=input_obj)


def main(argv: list[str] | None = None) -> int:
    """Standalone CLI: security-agent challenge <profile> [--input-file ...]."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="security-agent challenge", description="Run one challenge profile"
    )
    parser.add_argument("profile", choices=CHALLENGE_PROFILES)
    parser.add_argument("--input-file", type=Path)
    parser.add_argument("--input", help="inline JSON object")
    parser.add_argument("--target-url", default=None)
    parser.add_argument("--workdir", type=Path, default=None)
    parser.add_argument("--runs-dir", type=Path, default=Path("runs"))
    parser.add_argument("--no-llm", action="store_true")
    args = parser.parse_args(argv)

    input_obj = {}
    if args.input_file is not None or args.input is not None:
        input_obj = load_input_obj(args.input_file, args.input)

    client = None
    if not args.no_llm:
        from app.llm import OpenAICompatibleClient

        try:
            client = OpenAICompatibleClient()
        except ValueError:
            client = None

    summary = run_challenge(
        args.profile,
        client=client,
        runs_dir=args.runs_dir,
        target_url=args.target_url,
        workdir=args.workdir,
        input_obj=input_obj,
    )
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0 if summary.get("verified") else 1

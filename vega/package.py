"""Package an existing standalone VEGA task as a four-file submission."""

from __future__ import annotations

import argparse
import json
import stat
import zipfile
from pathlib import Path
from tempfile import NamedTemporaryFile

FILES = ("run.sh", "agent.json", "agent.py", "strategy.md")
TASKS = ("P1Z1", "P2Z3", "P3Z2", "P3Z3", "P4Z2", "P4Z4", "P4Z8")
ROOT = Path(__file__).resolve().parent


def build_task(task: str, output: Path | None = None) -> Path:
    if task not in TASKS:
        raise ValueError("unknown_vega_task")
    source = ROOT / "tasks" / task
    contents = {name: (source / name).read_bytes() for name in FILES}
    manifest = json.loads(contents["agent.json"])
    if not isinstance(manifest, dict) or manifest.get("entrypoint") not in {
        "run.sh",
        "agent.py",
    }:
        raise ValueError("invalid_vega_manifest")
    if not contents["strategy.md"].strip() or b"\r" in contents["run.sh"]:
        raise ValueError("invalid_vega_files")
    compile(contents["agent.py"], "agent.py", "exec")
    destination = output or ROOT / "dist" / f"security-agent-{task.lower()}.zip"
    destination.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(
        dir=destination.parent, prefix=".vega-", suffix=".zip", delete=False
    ) as stream:
        temporary = Path(stream.name)
    try:
        with zipfile.ZipFile(
            temporary, "w", compression=zipfile.ZIP_DEFLATED
        ) as archive:
            for name in FILES:
                entry = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
                entry.create_system = 3
                entry.compress_type = zipfile.ZIP_DEFLATED
                entry.external_attr = (
                    stat.S_IFREG | (0o755 if name == "run.sh" else 0o644)
                ) << 16
                archive.writestr(entry, contents[name])
        with zipfile.ZipFile(temporary) as archive:
            if tuple(archive.namelist()) != FILES or archive.testzip() is not None:
                raise ValueError("invalid_vega_archive")
        temporary.replace(destination)
    finally:
        temporary.unlink(missing_ok=True)
    return destination


def run(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m vega.package")
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build")
    choice = build.add_mutually_exclusive_group(required=True)
    choice.add_argument("--task", choices=TASKS)
    choice.add_argument("--all", action="store_true")
    build.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    if args.all:
        if args.output:
            parser.error("--output requires --task")
        for task in TASKS:
            print(build_task(task))
    else:
        print(build_task(args.task, args.output))
    return 0


if __name__ == "__main__":
    raise SystemExit(run())

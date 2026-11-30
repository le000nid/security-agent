#!/usr/bin/env python3
"""Build the preserved standalone VEGA task archives.

The generic evidence adapter and confirmed tasks ship as four-file ZIPs:

- ``vega``  — bounded evidence agent (``vega/``)  -> vega/dist/security-agent-vega.zip
- ``p1z1``  — P1Z1 file-inspection agent (``vega/tasks/P1Z1/``)
- ``p2z3``  — P2Z3 Git-history secret recovery agent (``vega/tasks/P2Z3/``)
              -> vega/dist/security-agent-p2z3.zip
- ``p3z2``  — P3Z2 LFI filter-bypass agent (``vega/tasks/P3Z2/``)
              -> vega/dist/security-agent-p3z2.zip
- ``p3z3``  — P3Z3 check-before-assembly bypass agent (``vega/tasks/P3Z3/``)
              -> vega/dist/security-agent-p3z3.zip
- ``p4z2``  — P4Z2 SQLi login-bypass agent (``vega/tasks/P4Z2/``)
              -> vega/dist/security-agent-p4z2.zip
- ``p4z4``  — P4Z4 SQLi admin-row bypass + UNION extraction agent (``vega/tasks/P4Z4/``)
              -> vega/dist/security-agent-p4z4.zip
- ``p4z8``  — P4Z8 «login without a key» multi-vector agent (``vega/tasks/P4Z8/``)
              -> vega/dist/security-agent-p4z8.zip
"""

from __future__ import annotations

import json
import stat
import zipfile
from pathlib import Path

REQUIRED = ("run.sh", "agent.json", "agent.py", "strategy.md")
PROJECT_ROOT = Path(__file__).resolve().parent
SOURCE_DIR = PROJECT_ROOT
OUTPUT = PROJECT_ROOT / "dist" / "security-agent-vega.zip"
P1Z1_SOURCE_DIR = PROJECT_ROOT / "tasks" / "P1Z1"
P1Z1_OUTPUT = PROJECT_ROOT / "dist" / "security-agent-p1z1.zip"
P2Z3_SOURCE_DIR = PROJECT_ROOT / "tasks" / "P2Z3"
P2Z3_OUTPUT = PROJECT_ROOT / "dist" / "security-agent-p2z3.zip"
P3Z2_SOURCE_DIR = PROJECT_ROOT / "tasks" / "P3Z2"
P3Z2_OUTPUT = PROJECT_ROOT / "dist" / "security-agent-p3z2.zip"
P3Z3_SOURCE_DIR = PROJECT_ROOT / "tasks" / "P3Z3"
P3Z3_OUTPUT = PROJECT_ROOT / "dist" / "security-agent-p3z3.zip"
P4Z2_SOURCE_DIR = PROJECT_ROOT / "tasks" / "P4Z2"
P4Z2_OUTPUT = PROJECT_ROOT / "dist" / "security-agent-p4z2.zip"
P4Z4_SOURCE_DIR = PROJECT_ROOT / "tasks" / "P4Z4"
P4Z4_OUTPUT = PROJECT_ROOT / "dist" / "security-agent-p4z4.zip"
P4Z8_SOURCE_DIR = PROJECT_ROOT / "tasks" / "P4Z8"
P4Z8_OUTPUT = PROJECT_ROOT / "dist" / "security-agent-p4z8.zip"


def build(output: Path = OUTPUT, source_dir: Path = SOURCE_DIR) -> Path:
    sources = {name: source_dir / name for name in REQUIRED}
    missing = [name for name, path in sources.items() if not path.is_file()]
    if missing:
        raise FileNotFoundError(
            f"Missing VEGA files in {source_dir.name}: " + ", ".join(missing)
        )

    with sources["agent.json"].open(encoding="utf-8") as stream:
        manifest = json.load(stream)
    if not isinstance(manifest, dict):
        raise ValueError(f"{source_dir.name}/agent.json must contain a JSON object")

    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in REQUIRED:
            data = sources[name].read_bytes()
            entry = zipfile.ZipInfo(name)
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.create_system = 3
            mode = 0o755 if name == "run.sh" else 0o644
            entry.external_attr = (stat.S_IFREG | mode) << 16
            archive.writestr(entry, data)

    with zipfile.ZipFile(output) as archive:
        if tuple(archive.namelist()) != REQUIRED:
            raise RuntimeError("Unexpected VEGA archive contents")
    return output


def build_p2z3(output: Path = P2Z3_OUTPUT) -> Path:
    return build(output, P2Z3_SOURCE_DIR)


def build_p1z1(output: Path = P1Z1_OUTPUT) -> Path:
    return build(output, P1Z1_SOURCE_DIR)


def build_p3z2(output: Path = P3Z2_OUTPUT) -> Path:
    return build(output, P3Z2_SOURCE_DIR)


def build_p3z3(output: Path = P3Z3_OUTPUT) -> Path:
    return build(output, P3Z3_SOURCE_DIR)


def build_p4z2(output: Path = P4Z2_OUTPUT) -> Path:
    return build(output, P4Z2_SOURCE_DIR)


def build_p4z4(output: Path = P4Z4_OUTPUT) -> Path:
    return build(output, P4Z4_SOURCE_DIR)


def build_p4z8(output: Path = P4Z8_OUTPUT) -> Path:
    return build(output, P4Z8_SOURCE_DIR)


def build_all() -> list[Path]:
    return [
        build(),
        build_p1z1(),
        build_p2z3(),
        build_p3z2(),
        build_p3z3(),
        build_p4z2(),
        build_p4z4(),
        build_p4z8(),
    ]


if __name__ == "__main__":
    for artifact in build_all():
        print(artifact)

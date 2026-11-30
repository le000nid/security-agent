"""VEGA-local Semgrep runner and normalized hints for offline source scans."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory


@dataclass(frozen=True)
class Finding:
    title: str
    category: str
    location: str


def validate_source_path(value: str) -> Path:
    if not value or "://" in value or value.startswith(("\\\\", "//")):
        raise ValueError("Source must be a local file or directory")
    path = Path(value).expanduser().resolve(strict=True)
    if path == Path(path.anchor) or not path.is_dir() or not os.access(path, os.R_OK):
        raise ValueError("Source must be a readable local directory")
    return path


def scanner_environment(home: str) -> dict[str, str]:
    allowed = {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "LANG", "LC_ALL"}
    env = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    env.update(
        HOME=home,
        USERPROFILE=home,
        XDG_CONFIG_HOME=str(Path(home) / "config"),
        APPDATA=home,
        LOCALAPPDATA=home,
        SEMGREP_SEND_METRICS="off",
        SEMGREP_ENABLE_VERSION_CHECK="0",
    )
    return env


def run_semgrep(
    source: Path, output: Path, *, extra_rules: Path, timeout: int = 180
) -> None:
    executable = shutil.which("semgrep")
    if not executable:
        raise ValueError("semgrep was not found on PATH")
    source = validate_source_path(str(source))
    if not extra_rules.is_file():
        raise ValueError("VEGA Semgrep rules are missing")
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="vega-semgrep-") as home:
        try:
            result = subprocess.run(
                [
                    executable,
                    "scan",
                    "--config",
                    str(extra_rules),
                    "--json",
                    "--metrics=off",
                    "--disable-version-check",
                    "--disable-nosem",
                    "--strict",
                    str(source),
                ],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                env=scanner_environment(home),
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ValueError("VEGA Semgrep execution failed") from exc
    output.write_text(result.stdout, encoding="utf-8")
    if result.returncode:
        raise ValueError("VEGA Semgrep failed; inspect scanner output")


def parse_semgrep_json(path: Path) -> list[Finding]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(payload, dict) or not isinstance(
            payload.get("results"), list
        ):
            raise ValueError("Invalid Semgrep results")
        if payload.get("errors"):
            raise ValueError("Semgrep reported scan errors")
        scanned = payload.get("paths", {}).get("scanned")
        if not isinstance(scanned, list):
            raise ValueError("Invalid Semgrep scanned paths")
        findings = []
        for item in payload["results"]:
            source = item["path"]
            if source not in scanned:
                raise ValueError("Semgrep finding outside scanned paths")
            metadata = item.get("extra", {}).get("metadata") or {}
            findings.append(
                Finding(
                    title=item["check_id"].rsplit(".", 1)[-1],
                    category=metadata.get("category", "uncategorized"),
                    location=f"{source}:{item['start']['line']}",
                )
            )
        return findings
    except (KeyError, TypeError, AttributeError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid VEGA Semgrep JSON") from exc

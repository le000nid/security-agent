"""Local rules only; no autofix, registry, or build execution."""

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml

from app.models import Finding
from app.resources import config_directory
from app.scanner_env import scanner_environment
from app.validation import validate_source_path

RULES = config_directory() / "semgrep.yaml"


def _evidence(extra: dict) -> str:
    """Prefer a short matched line; fall back to the scanner's rule message."""

    lines = extra.get("lines")
    if isinstance(lines, str):
        snippet = " ".join(lines.split()).strip()
        if snippet and snippet.casefold() != "requires login":
            return snippet[:500]
    message = extra.get("message")
    return str(message).strip()[:500] if message else "Semgrep rule matched"


def run_semgrep(
    source: Path,
    output: Path,
    *,
    extra_rules: Path | None = None,
    rule_ids: tuple[str, ...] | None = None,
    timeout: int = 900,
    allow_partial: bool = False,
) -> None:
    source = validate_source_path(str(source))
    executable = shutil.which("semgrep")
    if not executable:
        raise ValueError("semgrep was not found on PATH; use the agent Docker image")
    output.parent.mkdir(parents=True, exist_ok=True)
    with (
        output.open("w", encoding="utf-8") as raw,
        TemporaryDirectory(prefix="semgrep-lab-") as home,
    ):
        local_configs = ["--config", str(RULES)]
        if rule_ids is not None:
            rules = yaml.safe_load(RULES.read_text(encoding="utf-8"))["rules"]
            selected = set(rule_ids)
            if (
                not selected
                or len(selected) != len(rule_ids)
                or not selected.issubset({rule["id"] for rule in rules})
            ):
                raise ValueError("invalid_semgrep_rule_selection")
            subset = Path(home) / "selected-rules.yaml"
            subset.write_text(
                yaml.safe_dump({"rules": [r for r in rules if r["id"] in selected]}),
                encoding="utf-8",
            )
            local_configs = ["--config", str(subset)]
        if extra_rules is not None:
            local_configs.extend(("--config", str(extra_rules)))
        try:
            result = subprocess.run(
                [
                    executable,
                    "scan",
                    *local_configs,
                    "--json",
                    "--metrics=off",
                    "--disable-version-check",
                    "--disable-nosem",
                    "--strict",
                    str(source),
                ],
                stdout=raw,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout,
                check=False,
                env=scanner_environment(home),
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ValueError("Semgrep execution failed") from exc
    if result.returncode != 0 and not (allow_partial and result.returncode == 3):
        raise ValueError(f"Semgrep failed (exit {result.returncode}); inspect logs/")


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field in Semgrep output")
        result[key] = value
    return result


def incomplete_paths(payload: dict) -> set[str]:
    """Only allow explicitly located parse gaps, never rule or transport failures."""
    excluded = set()
    for error in payload["errors"]:
        if not isinstance(error, dict):
            raise ValueError("Invalid Semgrep scan error")
        kind = error.get("type")
        path = error.get("path")
        if (
            error.get("code") != 3
            or not isinstance(kind, list)
            or not kind
            or kind[0] != "PartialParsing"
            or not isinstance(path, str)
            or not path
        ):
            raise ValueError("Semgrep reported an unsupported scan error")
        excluded.add(path)
    return excluded


def _scanned_paths(payload: dict, *, allow_partial: bool) -> set[str]:
    if not isinstance(payload.get("errors"), list):
        raise ValueError("Invalid Semgrep JSON: expected errors array")
    if payload["errors"] and not allow_partial:
        raise ValueError("Semgrep reported scan errors; inspect logs/raw_semgrep.json")
    paths = payload.get("paths")
    if not isinstance(paths, dict) or not isinstance(paths.get("scanned"), list):
        raise ValueError("Invalid Semgrep JSON: expected scanned paths array")
    scanned = paths["scanned"]
    if not scanned:
        raise ValueError(
            "Semgrep scanned no source files; check source and scan filters"
        )
    if any(not isinstance(item, str) or not item or "\x00" in item for item in scanned):
        raise ValueError("Invalid Semgrep scanned path")
    if "skipped_rules" in payload and payload["skipped_rules"] != []:
        raise ValueError("Semgrep skipped configured rules; inspect raw output")
    return set(scanned)


def _finding_identity(record, scanned: set[str]) -> tuple[str, str, int, int]:
    if not isinstance(record, dict):
        raise ValueError("Invalid Semgrep finding object")
    rule = record.get("check_id")
    source = record.get("path")
    start = record.get("start")
    if not isinstance(rule, str) or not rule.strip() or not rule.rsplit(".", 1)[-1]:
        raise ValueError("Invalid Semgrep rule ID")
    if not isinstance(source, str) or source not in scanned:
        raise ValueError("Semgrep finding refers to a file not scanned")
    if not isinstance(start, dict):
        raise ValueError("Invalid Semgrep finding position")
    line, column = start.get("line"), start.get("col", 0)
    if type(line) is not int or line < 1:
        raise ValueError("Invalid Semgrep finding line")
    if type(column) is not int or column < (1 if "col" in start else 0):
        raise ValueError("Invalid Semgrep finding column")
    return rule.rsplit(".", 1)[-1], source, line, column


def parse_semgrep_json(path: Path, *, allow_partial: bool = False) -> list[Finding]:
    try:
        payload = json.loads(
            path.read_text(encoding="utf-8-sig"), object_pairs_hook=_unique_json_object
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("Invalid Semgrep JSON") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        raise ValueError("Invalid Semgrep JSON: expected results array")
    scanned = _scanned_paths(payload, allow_partial=allow_partial)
    excluded = incomplete_paths(payload) if allow_partial else set()
    if not excluded.issubset(scanned) or not scanned - excluded:
        raise ValueError("Invalid or entirely incomplete Semgrep scan")
    findings: dict[str, Finding] = {}
    for index, record in enumerate(payload["results"]):
        try:
            rule_id, source, line, column = _finding_identity(record, scanned)
            if source in excluded:
                continue
            extra = record["extra"]
            metadata = extra.get("metadata")
            if metadata is None:
                metadata = {}
            if not isinstance(metadata, dict):
                raise ValueError("Invalid Semgrep finding metadata")
            severity = {"ERROR": "high", "WARNING": "medium", "INFO": "info"}.get(
                extra["severity"], extra["severity"].lower()
            )
            location = f"{source}:{line}"
            identity = f"{rule_id}:{location}:{column}"
            finding = Finding(
                id="semgrep:" + hashlib.sha256(identity.encode()).hexdigest()[:20],
                title=rule_id,
                source="SAST",
                tool="semgrep",
                method_id="sast:" + rule_id.rsplit(".", 1)[-1],
                scanner_rule=rule_id,
                scanner_cwes=tuple(
                    sorted(
                        set(
                            re.findall(
                                r"\bCWE-[1-9][0-9]{0,5}\b", str(metadata.get("cwe", ""))
                            )
                        )
                    )
                ),
                severity=severity,
                confidence=metadata.get("confidence", "unknown").lower(),
                category=metadata.get("category", "uncategorized"),
                location=location,
                evidence=_evidence(extra),
                description=extra["message"],
                recommendation=metadata.get(
                    "recommendation", "Review the indicated code and rule guidance."
                ),
                raw_output_ref=f"{path.as_posix()}#/results/{index}",
            )
            previous = findings.get(finding.id)
            if previous is not None:
                # Preserve raw record provenance when the same rule and span is repeated.
                finding = previous.model_copy(
                    update={
                        "duplicate_refs": (
                            *previous.duplicate_refs,
                            finding.raw_output_ref,
                        )
                    }
                )
            findings[finding.id] = finding
        except (KeyError, TypeError, AttributeError, ValueError) as exc:
            raise ValueError(f"Malformed Semgrep result {index}") from exc
    return list(findings.values())

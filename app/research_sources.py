"""Bounded local source provenance and read-only supporting report selection."""

import hashlib
import json
from itertools import islice
from pathlib import Path

from app.models import Finding, finding_sort_key
from benchmark.source_snapshot import ARCHIVE_SHA256, COMMIT, URL, VERSION

IMAGE = "bkimminich/juice-shop:v20.2.0"
SNAPSHOT_SHA256 = "67d5b15899585e62065116f95614d7ca991ec59064fcbf1df002aa6d618429e3"
SNAPSHOT = Path("/opt/juice-shop-source")
LIMIT = 25_000_000


def source_digest(root: Path) -> str:
    """Conservative fingerprint for an explicitly selected local source scope."""
    digest = hashlib.sha256()
    files = (
        [root]
        if root.is_file()
        else sorted(
            islice(root.rglob("*"), 2001),
            key=lambda path: path.relative_to(root).as_posix(),
        )
    )
    if len(files) > 2000:
        raise ValueError("source_inventory_too_large")
    remaining = LIMIT
    for path in files:
        if path.is_symlink():
            raise ValueError("source_inventory_symlink")
        if not path.is_file():
            continue
        with path.open("rb") as stream:
            data = stream.read(remaining + 1)
        remaining -= len(data)
        if remaining < 0:
            raise ValueError("source_inventory_too_large")
        name = path.name if root.is_file() else path.relative_to(root).as_posix()
        digest.update(name.encode() + b"\0" + hashlib.sha256(data).digest())
    return digest.hexdigest()


def juice_source(runtime: dict | None) -> tuple[str | None, dict]:
    location = SNAPSHOT if SNAPSHOT.is_dir() else Path("logs/juice-source-v20.2.0")
    scope = {
        "origin": URL,
        "scope": "first_party_source",
        "complete_application": False,
        "version_verified": False,
        "runtime_version": (runtime or {}).get("version"),
    }
    try:
        manifest_path = location / "manifest.json"
        if manifest_path.is_file():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if (
                manifest.get("commit") != COMMIT
                or manifest.get("version") != VERSION
                or manifest.get("archive_sha256") != ARCHIVE_SHA256
            ):
                return None, scope
            root = location / "source"
            version = manifest["version"]
        else:
            # Older installed images have a routes-only snapshot.
            scope.update(origin=IMAGE, scope="routes")
            manifest = None
            root = location / "routes"
            version = json.loads(
                (location / "package.json").read_text(encoding="utf-8")
            )["version"]
        scope["version"] = version
        if (
            not runtime
            or not runtime.get("verified")
            or runtime.get("version") != version
        ):
            return None, scope
        if not root.is_dir() or root.is_symlink():
            return None, scope
        scope["digest"] = source_digest(root)
        if manifest:
            if (
                scope["digest"] != manifest.get("digest")
                or scope["digest"] != SNAPSHOT_SHA256
            ):
                return None, scope
            scope.update(
                commit=COMMIT, archive_sha256=ARCHIVE_SHA256, files=manifest["files"]
            )
        scope["version_verified"] = True
        return str(root.resolve()), scope
    except (OSError, ValueError, KeyError, TypeError):
        return None, scope


def prior_http_report(repository, target: str, runtime: dict | None) -> dict | None:
    if not runtime or not runtime.get("verified"):
        return None
    for run in repository.list():
        scope = run.get("juice_shop_benchmark") or {}
        if (
            not isinstance(scope, dict)
            or not isinstance(run.get("stages"), dict)
            or run.get("benchmark_id") != "juice-shop"
            or run.get("orchestration") != "deterministic"
            or run.get("target_url") != target
            or run.get("mode") != "dast"
            or run.get("status") not in {"completed", "completed_with_warnings"}
            or (run.get("stages") or {}).get("dast") != "completed"
            or not scope.get("runtime_verified")
            or scope.get("runtime_version") != runtime["version"]
        ):
            continue
        try:
            findings = sorted(
                (
                    Finding.model_validate(item)
                    for item in repository.findings(run["run_id"])
                ),
                key=finding_sort_key,
            )
        except ValueError:
            continue
        return {
            "run_id": run["run_id"],
            "runtime_version": scope["runtime_version"],
            "total": len(findings),
            "observations": [
                {
                    "id": f.id,
                    "title": f.title[:160],
                    "source": f.source,
                    "tool": f.tool,
                    "signature": signature(f),
                    "category": f.category[:100],
                }
                for f in findings[:20]
                if f.source == "DAST"
            ],
        }
    return None


def signature(finding: Finding) -> str:
    parts = (
        finding.source,
        finding.tool,
        finding.scanner_rule,
        finding.title,
        finding.location,
        finding.evidence,
    )
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


def combined_evidence(
    findings: list[Finding], source: dict | None, prior: dict | None
) -> dict:
    if not source and not prior:
        return {}
    current = {signature(item): item.id for item in findings}
    observations = []
    for item in (prior or {}).get("observations", []):
        repeat = current.get(item["signature"])
        observations.append(
            {
                **{key: value for key, value in item.items() if key != "signature"},
                "repeated_by": repeat,
                "relation": "repeat_same_detector" if repeat else "historical_only",
            }
        )
    return {
        "source_snapshot": source,
        "prior_run_id": (prior or {}).get("run_id"),
        "prior_total": (prior or {}).get("total", 0),
        "historical_observations": observations,
        "limitations": "Separate static and HTTP evidence by observation. A repeat is not independent corroboration. Related categories are hypotheses, not cross-tool proof.",
    }

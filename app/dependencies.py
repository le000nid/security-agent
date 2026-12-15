"""Read npm manifests, lockfiles and optional verified OSV data without network."""

import argparse
import hashlib
import json
import re
from datetime import date
from pathlib import Path
from urllib.parse import quote

SECTIONS = (
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
)
PACKAGE = re.compile(r"(?:@[a-zA-Z0-9._-]+/)?[a-zA-Z0-9._-]+")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")
ADVISORY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{1,79}")
STABLE = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")


def _lock_inventory(
    project: Path, manifest: dict
) -> tuple[str, str, list[dict], int, set[str]] | None:
    for filename in ("npm-shrinkwrap.json", "package-lock.json"):
        path = project / filename
        if path.is_file():
            break
    else:
        return None
    if path.stat().st_size > 16_000_000:
        raise ValueError("npm_lock_too_large")
    raw = path.read_bytes()
    data = json.loads(raw)
    if data.get("lockfileVersion") not in {2, 3} or not isinstance(
        data.get("packages"), dict
    ):
        raise ValueError("unsupported_npm_lock")
    packages = data["packages"]
    root = packages.get("", {})
    if any(
        (root.get(section) or {}) != (manifest.get(section) or {})
        for section in SECTIONS
    ):
        raise ValueError("npm_manifest_lock_mismatch")
    declared_names = {
        name for section in SECTIONS for name in (manifest.get(section) or {})
    }
    components, direct = [], set()
    skipped = 0
    for location, entry in sorted(packages.items()):
        if not location:
            continue
        segments = location.split("node_modules/")
        if (
            segments[0]
            or len(segments) < 2
            or any(not PACKAGE.fullmatch(part.rstrip("/")) for part in segments[1:])
        ):
            skipped += 1
            continue
        name = entry.get("name", segments[-1])
        version = entry.get("version", "")
        if (
            entry.get("link")
            or not PACKAGE.fullmatch(name)
            or not VERSION.fullmatch(version)
        ):
            skipped += 1
            continue
        is_direct = len(segments) == 2 and segments[-1] in declared_names
        if is_direct:
            direct.add(segments[-1])
        component = {
            "type": "library",
            "name": name,
            "version": version,
            "purl": f"pkg:npm/{quote(name, safe='/')}@{quote(version, safe='.-')}",
            "properties": [
                {
                    "name": "security-agent:relationship",
                    "value": "direct" if is_direct else "transitive",
                },
                {"name": "security-agent:lock-location", "value": location},
                {
                    "name": "security-agent:dev-only",
                    "value": str(entry.get("dev") is True).lower(),
                },
            ],
        }
        components.append(component)
    return (
        filename,
        hashlib.sha256(raw).hexdigest(),
        components,
        skipped,
        declared_names - direct,
    )


def declared_sbom(root: Path) -> tuple[dict, dict]:
    components = []
    manifests = []
    lockfiles = []
    warnings = []
    declarations = direct = transitive = skipped = missing_direct = 0
    for relative in ("package.json", "frontend/package.json"):
        path = root / relative
        if not path.is_file():
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        manifests.append(relative)
        declared_names = {
            name for section in SECTIONS for name in (data.get(section) or {})
        }
        declarations += sum(len(data.get(section) or {}) for section in SECTIONS)
        try:
            lock = _lock_inventory(path.parent, data)
        except (OSError, ValueError, TypeError, AttributeError):
            warnings.append(relative + ":invalid_or_unsupported_lockfile")
            lock = None
        if lock:
            filename, digest, entries, omitted, unresolved = lock
            lockfiles.append(
                {
                    "path": str(path.relative_to(root).with_name(filename).as_posix()),
                    "sha256": digest,
                }
            )
            skipped += omitted
            missing_direct += len(unresolved)
            for entry in entries:
                entry["properties"].append(
                    {"name": "security-agent:manifest", "value": relative}
                )
                if entry["properties"][0]["value"] == "direct":
                    direct += 1
                else:
                    transitive += 1
            components.extend(entries)
            declared_names = unresolved
        for section in SECTIONS:
            for name, constraint in sorted((data.get(section) or {}).items()):
                if name not in declared_names:
                    continue
                component = {
                    "type": "library",
                    "name": name,
                    "properties": [
                        {"name": "security-agent:manifest", "value": relative},
                        {"name": "security-agent:dependency-section", "value": section},
                    ],
                }
                if re.fullmatch(r"[A-Za-z0-9@._/+* ^<>=|~-]{1,120}", constraint):
                    component["properties"].append(
                        {"name": "security-agent:declared-range", "value": constraint}
                    )
                if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", constraint):
                    component["version"] = constraint
                components.append(component)
    return (
        {
            "mode": "lock_and_manifests" if lockfiles else "declared_only",
            "manifests": manifests,
            "declarations": declarations,
            "lockfiles": lockfiles,
            "locked_direct": direct,
            "locked_transitive": transitive,
            "skipped_lock_entries": skipped,
            "unresolved_direct": missing_direct,
            "resolved_inventory": bool(
                manifests
                and len(lockfiles) == len(manifests)
                and not skipped
                and not missing_direct
            ),
            "warnings": warnings,
            "advisory_assessment": "not_performed",
        },
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": components,
        },
    )


def _stable_intervals(range_data: dict) -> list[tuple] | None:
    if range_data.get("type") not in {"SEMVER", "ECOSYSTEM"}:
        return None
    result = []
    lower = None
    for event in range_data.get("events", []):
        if not isinstance(event, dict) or len(event) != 1:
            return None
        kind, ver = next(iter(event.items()))
        match = STABLE.fullmatch(ver) if isinstance(ver, str) else None
        point = tuple(map(int, match.groups())) if match else None
        if kind == "introduced" and ver == "0":
            point = (0, 0, 0)
        if point is None:
            return None
        if kind == "introduced" and lower is None:
            lower = point
        elif (
            kind in {"fixed", "limit", "last_affected"}
            and lower is not None
            and point >= lower
        ):
            result.append((lower, point, kind == "last_affected"))
            lower = None
        else:
            return None
    if lower is not None:
        result.append((lower, None, False))
    return result or None


def assess_osv(sbom: dict, snapshot: Path, sha256: str) -> dict:
    """Match OSV explicit versions and stable npm SEMVER intervals offline."""
    if snapshot.stat().st_size > 32_000_000:
        raise ValueError("advisory_snapshot_too_large")
    raw = snapshot.read_bytes()
    if hashlib.sha256(raw).hexdigest() != sha256:
        raise ValueError("advisory_snapshot_checksum_mismatch")
    payload = json.loads(raw)
    if payload.get("source") not in {
        "https://osv.dev",
        "https://github.com/github/advisory-database",
    }:
        raise ValueError("unknown_advisory_source")
    database_date = date.fromisoformat(payload["date"]).isoformat()
    versions = {
        (component["name"], component["version"])
        for component in sbom["components"]
        if "purl" in component
    }
    matches, covered = set(), set()
    unsupported = 0
    for record in payload["advisories"]:
        identity = record["id"]
        if record.get("withdrawn"):
            continue
        if not ADVISORY_ID.fullmatch(identity):
            raise ValueError("invalid_advisory_id")
        for entry in record.get("affected", []):
            package = entry.get("package", {})
            if package.get("ecosystem") != "npm":
                continue
            name = package["name"]
            explicit = set(entry.get("versions", []))
            intervals = []
            for range_data in entry.get("ranges", []):
                parsed = _stable_intervals(range_data)
                if parsed is None:
                    unsupported += 1
                else:
                    intervals.extend(parsed)
            if explicit or intervals:
                covered.add(name)
            for package_name, version in versions:
                if package_name != name:
                    continue
                match = STABLE.fullmatch(version)
                point = tuple(map(int, match.groups())) if match else None
                if version in explicit or (
                    point is not None
                    and any(
                        lower <= point
                        and (
                            upper is None
                            or point < upper
                            or (inclusive and point == upper)
                        )
                        for lower, upper, inclusive in intervals
                    )
                ):
                    matches.add((identity, name, version))
    return {
        "status": "partial_osv_snapshot" if versions else "no_locked_versions",
        "source": payload["source"],
        "database_date": database_date,
        "snapshot_sha256": sha256,
        "advisories": len(payload["advisories"]),
        "locked_package_versions": len(versions),
        "nonstable_versions_requiring_explicit_advisory_labels": sum(
            not STABLE.fullmatch(version) for _, version in versions
        ),
        "package_versions_with_advisory_records": sum(
            name in covered for name, _ in versions
        ),
        "range_entries_not_evaluated": unsupported,
        "complete": False,
        "matches": [
            {"id": identity, "name": name, "version": version}
            for identity, name, version in sorted(matches)
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--advisories", type=Path)
    parser.add_argument("--sha256")
    args = parser.parse_args()
    if bool(args.advisories) != bool(args.sha256):
        parser.error("--advisories and --sha256 must be supplied together")
    summary, sbom = declared_sbom(args.source)
    if args.advisories:
        summary["advisory_assessment"] = assess_osv(sbom, args.advisories, args.sha256)
    print(json.dumps({"summary": summary, "sbom": sbom}, indent=2))


if __name__ == "__main__":
    main()

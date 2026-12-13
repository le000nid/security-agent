"""Manifest-only npm inventory. Does not install packages or query advisories."""

import json
import re
from pathlib import Path

SECTIONS = (
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
)


def declared_sbom(root: Path) -> tuple[dict, dict]:
    components = []
    manifests = []
    for relative in ("package.json", "frontend/package.json"):
        path = root / relative
        if not path.is_file():
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        manifests.append(relative)
        for section in SECTIONS:
            for name, constraint in sorted((data.get(section) or {}).items()):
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
            "mode": "declared_only",
            "manifests": manifests,
            "declarations": len(components),
            "resolved_inventory": False,
            "advisory_assessment": "not_performed",
        },
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": components,
        },
    )

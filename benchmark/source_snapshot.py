"""Prepare a pinned Juice Shop source snapshot without running upstream code."""

import argparse
import hashlib
import json
import re
import tarfile
from pathlib import Path, PurePosixPath

COMMIT = "5658473cf8814459bf89000ce373b20ed0b4eb37"
VERSION = "20.2.0"
ARCHIVE_SHA256 = "1f56a0e6028f966127a85eea278c33a04dc042bb4f86e5a5e3e45e696c4ad7d2"
URL = f"https://codeload.github.com/juice-shop/juice-shop/tar.gz/{COMMIT}"
DIRS = {
    "config",
    "frontend",
    "lib",
    "models",
    "routes",
    "views",
    "infrastructure",
    "terraform",
    "monitoring",
    "scripts",
    "i18n",
    "vagrant",
}
EXCLUDED = {
    "node_modules",
    "vendor",
    "coverage",
    "generated",
    "dist",
    "build",
    "assets",
    "e2e",
    ".angular",
    ".git",
    "test",
    "tests",
    "third-party",
}
SUFFIXES = {
    ".ts",
    ".tsx",
    ".js",
    ".mjs",
    ".cjs",
    ".json",
    ".yaml",
    ".yml",
    ".tf",
    ".html",
    ".hbs",
    ".toml",
    ".conf",
    ".sh",
    ".py",
    ".scss",
    ".css",
}
ROOT_FILES = {
    "Dockerfile",
    "LICENSE",
    "docker-compose.test.yml",
    "swagger.yml",
    "Vagrantfile",
}
MARKER = re.compile(rb"(?:\/\/|#)[ \t]*vuln-code-snippet[ \t]+([a-z-]+)([^\r\n]*)")


def verify_archive(path: Path, expected: str) -> None:
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
            raise ValueError("archive_checksum_mismatch")


def prepare(archive: Path, destination: Path) -> dict:
    verify_archive(archive, ARCHIVE_SHA256)
    if destination.exists():
        raise ValueError("destination_exists")
    selected = {}
    labels = []
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            root, *parts = PurePosixPath(member.name).parts
            if root != f"juice-shop-{COMMIT}" or ".." in parts:
                raise ValueError("invalid_archive_path")
            if not parts or not member.isfile() or any(p in EXCLUDED for p in parts):
                continue
            if len(parts) > 1 and parts[0] not in DIRS:
                continue
            relative = PurePosixPath(*parts)
            if relative.suffix not in SUFFIXES and relative.name not in ROOT_FILES:
                continue
            if relative.name.endswith((".spec.ts", ".test.ts", ".spec.js", ".min.js")):
                continue
            if relative in selected or member.size > 4_000_000:
                raise ValueError("invalid_source_member")
            stream = tar.extractfile(member)
            data = stream.read()
            for line, text in enumerate(data.splitlines(), 1):
                marker = MARKER.search(text)
                if marker and marker[1] == b"vuln-line":
                    labels.extend(
                        {"challenge": key.decode(), "path": str(relative), "line": line}
                        for key in marker[2].split()
                        if re.fullmatch(rb"[A-Za-z0-9]+Challenge", key)
                    )
            # Preserve file and line numbers. Answer labels are stored outside source/.
            selected[relative] = MARKER.sub(b"", data)
    if json.loads(selected[PurePosixPath("package.json")])["version"] != VERSION:
        raise ValueError("source_version_mismatch")
    if not {"frontend", "lib", "models", "routes", "config", "infrastructure"}.issubset(
        {p.parts[0] for p in selected}
    ):
        raise ValueError("source_inventory_incomplete")
    if sum(map(len, selected.values())) > 32_000_000 or len(selected) > 3000:
        raise ValueError("source_inventory_too_large")
    source = destination / "source"
    digest = hashlib.sha256()
    for path, data in sorted(selected.items(), key=lambda item: str(item[0])):
        output = source.joinpath(*path.parts)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(data)
        digest.update(str(path).encode() + b"\0" + hashlib.sha256(data).digest())
    manifest = {
        "origin": URL,
        "commit": COMMIT,
        "version": VERSION,
        "archive_sha256": ARCHIVE_SHA256,
        "digest": digest.hexdigest(),
        "scope": "first_party_source",
        "files": len(selected),
        "license": "MIT",
        "complete_application": False,
    }
    (destination / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (destination / "coding-labels.json").write_text(
        json.dumps(labels), encoding="utf-8"
    )
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    print(json.dumps(prepare(args.archive, args.destination), indent=2))


if __name__ == "__main__":
    main()

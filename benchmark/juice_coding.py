"""Measure observation overlap with official coding labels, offline and post-scan."""

import argparse
import json
from pathlib import Path, PurePosixPath, PureWindowsPath

from app.juice_benchmark import pinned_catalog
from app.repository import RunRepository
from app.research_sources import source_digest
from app.semgrep import incomplete_paths
from benchmark.measurements import DIRECTORY, save_measurement
from benchmark.source_snapshot import ARCHIVE_SHA256, COMMIT, URL, VERSION

SQL_RULES = {
    "javascript-sql-query-concatenation",
    "javascript-sql-tainted-query",
    "javascript-knex-sqli-taint",
}
# Reviewed class agreement for these challenge labels. Keep mappings outside the scanner.
REVIEWED_RULES = {
    "dbSchemaChallenge": SQL_RULES,
    "loginAdminChallenge": SQL_RULES,
    "loginBenderChallenge": SQL_RULES,
    "loginJimChallenge": SQL_RULES,
    "unionSqlInjectionChallenge": SQL_RULES,
    "noSqlReviewsChallenge": {
        "javascript-nosqli-tainted-where",
        "javascript-nosqli-scalar-operator",
        "javascript-nosqli-untrusted-filter",
        "javascript-nosqli-untrusted-pipeline",
    },
}


def match_locations(labels: list[dict], hits: dict[str, list[tuple]]) -> dict:
    covered = starting = agreement = reviewed = 0
    for label in labels:
        line = label["line"]
        allowed = REVIEWED_RULES.get(label["challenge"])
        reviewed += bool(allowed)
        matches = [
            (start, rule)
            for start, end, rule in hits.get(label["path"], ())
            if start <= line <= end
        ]
        covered += bool(matches)
        starting += any(start == line for start, _ in matches)
        agreement += bool(allowed and any(rule in allowed for _, rule in matches))
    return {
        "same_line_overlaps": starting,
        "location_overlaps": covered,
        "locations_with_reviewed_class": reviewed,
        "classified_detections": agreement,
    }


def evaluate(snapshot: Path, repository: RunRepository, run_id: str) -> dict:
    summary = repository.summary(run_id)
    scope = summary.get("static_scope") or {}
    manifest = json.loads((snapshot / "manifest.json").read_text(encoding="utf-8"))
    if (
        manifest["commit"] != COMMIT
        or manifest["archive_sha256"] != ARCHIVE_SHA256
        or summary.get("stages", {}).get("sast")
        not in {"completed", "completed_with_failures"}
        or scope.get("source_digest") != manifest["digest"]
        or source_digest(snapshot / "source") != manifest["digest"]
    ):
        raise ValueError("coding_evaluation_scope_mismatch")
    raw = repository.base / run_id / "logs" / "raw_semgrep.json"
    payload = json.loads(raw.read_text(encoding="utf-8-sig"))
    source = summary["source_path"]

    def relative(path: str) -> str:
        parser = PureWindowsPath if PureWindowsPath(source).drive else PurePosixPath
        candidate = parser(path)
        name = (
            candidate.relative_to(parser(source))
            if candidate.is_absolute()
            else candidate
        )
        if ".." in name.parts:
            raise ValueError("coding_location_outside_source")
        return name.as_posix()

    scanned = {
        relative(path)
        for path in set(payload["paths"]["scanned"]) - incomplete_paths(payload)
    }
    hits: dict[str, list[tuple[int, int, str]]] = {}
    for item in payload["results"]:
        path = relative(item["path"])
        if path in scanned:
            hits.setdefault(path, []).append(
                (
                    item["start"]["line"],
                    item["end"]["line"],
                    item["check_id"].rsplit(".", 1)[-1],
                )
            )
    labels = json.loads((snapshot / "coding-labels.json").read_text(encoding="utf-8"))
    official = {item["key"] for item in pinned_catalog()}
    labeled = [item for item in labels if item["challenge"] in official]
    processed = [item for item in labeled if item["path"] in scanned]
    return {
        "dataset": "Juice Shop Find It source labels",
        "version": VERSION,
        "commit": COMMIT,
        "archive_sha256": ARCHIVE_SHA256,
        "source": URL,
        "license": "MIT",
        "run_id": run_id,
        "analyzer": scope,
        "conditions": "Scanned locations only. Line-range overlap and reviewed detector class agreement are distinct. No negative truth or Score Board completion is inferred.",
        "official_catalog": len(official),
        "challenges_with_labels_in_snapshot": len(
            {item["challenge"] for item in labeled}
        ),
        "labeled_challenges_in_scanned_files": len(
            {item["challenge"] for item in processed}
        ),
        "labeled_challenges_outside_scanned_files": len(
            {item["challenge"] for item in labeled}
            - {item["challenge"] for item in processed}
        ),
        "labeled_locations": len(labeled),
        "scanned_labeled_locations": len(processed),
        **match_locations(processed, hits),
        "precision": None,
        "recall": None,
        "f1": None,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("run_id")
    parser.add_argument("--runs", type=Path, default=Path("runs"))
    parser.add_argument("--output-dir", type=Path, default=DIRECTORY)
    args = parser.parse_args()
    result = evaluate(args.snapshot, RunRepository(args.runs), args.run_id)
    save_measurement("coding_challenges", result, args.output_dir)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

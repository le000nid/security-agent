"""Measure observation overlap with official coding labels, offline and post-scan."""

import argparse
import json
from pathlib import Path

from app.juice_benchmark import pinned_catalog
from app.repository import RunRepository
from app.research_sources import source_digest
from app.semgrep import incomplete_paths
from benchmark.measurements import DIRECTORY, save_measurement
from benchmark.source_snapshot import ARCHIVE_SHA256, COMMIT, URL, VERSION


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
    source = Path(summary["source_path"])

    def relative(path: str) -> str:
        candidate = Path(path)
        return (
            candidate.relative_to(source).as_posix()
            if candidate.is_absolute()
            else candidate.as_posix()
        )

    scanned = {
        relative(path)
        for path in set(payload["paths"]["scanned"]) - incomplete_paths(payload)
    }
    hits = {
        (relative(item["path"]), item["start"]["line"]) for item in payload["results"]
    }
    labels = json.loads((snapshot / "coding-labels.json").read_text(encoding="utf-8"))
    official = {item["key"] for item in pinned_catalog()}
    labeled = [item for item in labels if item["challenge"] in official]
    processed = [item for item in labeled if item["path"] in scanned]
    overlap = [item for item in processed if (item["path"], item["line"]) in hits]
    return {
        "dataset": "Juice Shop Find It source labels",
        "version": VERSION,
        "commit": COMMIT,
        "archive_sha256": ARCHIVE_SHA256,
        "source": URL,
        "license": "MIT",
        "run_id": run_id,
        "analyzer": scope,
        "conditions": "Exact file/line overlap only. No detector-to-challenge classification or negative ground truth has been validated.",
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
        "same_line_overlaps": len(overlap),
        "classified_detections": None,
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

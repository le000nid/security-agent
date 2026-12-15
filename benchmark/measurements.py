"""Independent measured dimensions, stored outside Git and model context."""

import json
from datetime import datetime, timezone
from pathlib import Path

DIRECTORY = Path("reports/measurements")


def metrics(tp: int, fp: int, tn: int, fn: int) -> dict:
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "f1": (2 * tp) / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
    }


def save_measurement(kind: str, data: dict, directory: Path = DIRECTORY) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    path = directory / f"{now.strftime('%Y%m%dT%H%M%S%fZ')}-{kind}.json"
    with path.open("x", encoding="utf-8") as output:
        json.dump(
            {"kind": kind, "recorded_at": now.isoformat(), **data}, output, indent=2
        )
    return path


def load_measurements(directory: Path = DIRECTORY) -> list[dict]:
    records = []
    for path in sorted(directory.glob("*.json"), reverse=True)[:100]:
        try:
            if path.is_symlink() or path.stat().st_size > 250_000:
                continue
            data = json.loads(path.read_text(encoding="utf-8"))
            if (
                isinstance(data, dict)
                and isinstance(data.get("kind"), str)
                and data.get("recorded_at")
            ):
                records.append(data)
        except (OSError, ValueError):
            continue
    return records

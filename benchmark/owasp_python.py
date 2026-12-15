"""Evaluate selected local Semgrep rules on pinned OWASP BenchmarkPython 0.1 files."""

import argparse
import csv
import hashlib
import io
import json
import re
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory

from app.semgrep import RULES, parse_semgrep_json, run_semgrep
from benchmark.measurements import DIRECTORY, metrics, save_measurement
from benchmark.source_snapshot import verify_archive

COMMIT = "f1291485808b66e20ddb6b01b10dc71b3df8c8ba"
SHA256 = "0defda4cce2ea7675fbeae5b059b4d7cca7d49232529367133feb1adfb529096"
RULE_MAP = {
    "sqli": {"python-sql-tainted-execute", "python-django-raw-sqli-taint"},
    "cmdi": {"python-subprocess-shell-true", "python-subprocess-untrusted-arguments"},
    "deserialization": {"python-unsafe-pickle-deserialization"},
}


def evaluate(archive: Path) -> dict:
    verify_archive(archive, SHA256)
    prefix = f"BenchmarkPython-{COMMIT}"
    with tarfile.open(archive, "r:gz") as tar, TemporaryDirectory() as working:
        labels = tar.extractfile(f"{prefix}/expectedresults-0.1.csv").read()
        cases = {}
        strata: dict[tuple[str, bool], int] = {}
        source = Path(working) / "source"
        source.mkdir()
        for row in csv.reader(io.StringIO(labels.decode("utf-8-sig"))):
            if len(row) < 4:
                continue
            case, category, expected = (value.strip() for value in row[:3])
            if category not in RULE_MAP or not re.fullmatch(
                r"BenchmarkTest[0-9]{5}", case
            ):
                continue
            if expected not in {"true", "false"}:
                raise ValueError("invalid_official_label")
            positive = expected == "true"
            key = (category, positive)
            if strata.get(key, 0) >= 6:
                continue
            member = tar.getmember(f"{prefix}/testcode/{case}.py")
            if not member.isfile() or member.size > 200_000 or case in cases:
                raise ValueError("invalid_case_file")
            (source / f"{case}.py").write_bytes(tar.extractfile(member).read())
            strata[key] = strata.get(key, 0) + 1
            cases[case] = key
        if set(strata) != {
            (category, value) for category in RULE_MAP for value in (True, False)
        }:
            raise ValueError("incomplete_sample")
        raw = Path(working) / "raw.json"
        run_semgrep(source, raw, rule_ids=tuple(sorted(set.union(*RULE_MAP.values()))))
        scores, version = score_cases(raw, cases)
    return {
        "dataset": "OWASP BenchmarkPython",
        "version": "0.1",
        "commit": COMMIT,
        "source": f"https://github.com/OWASP-Benchmark/BenchmarkPython/tree/{COMMIT}",
        "license": "GPL-3.0",
        "archive_sha256": SHA256,
        "analyzer": analyzer_metadata(version),
        "conditions": "First six files per category and label in the pinned official CSV; only case files scanned; no app execution or LLM.",
        "cases": len(cases),
        "by_category": scores,
    }


def analyzer_metadata(version: str) -> dict:
    return {
        "tool": "semgrep",
        "version": version,
        "rules_sha256": hashlib.sha256(RULES.read_bytes()).hexdigest(),
        "rules": {k: sorted(v) for k, v in RULE_MAP.items()},
    }


def score_cases(raw: Path, cases: dict[str, tuple[str, bool]]) -> tuple[dict, str]:
    observations = parse_semgrep_json(raw)
    result = json.loads(raw.read_text(encoding="utf-8"))
    scanned = {Path(path).stem for path in result["paths"]["scanned"]}
    if scanned != set(cases) or len(result["paths"]["scanned"]) != len(cases):
        raise ValueError("incomplete_sample_scan")
    reported = {
        Path(f.location.rsplit(":", 1)[0]).stem
        for f in observations
        if (case := cases.get(Path(f.location.rsplit(":", 1)[0]).stem))
        and f.title.rsplit(".", 1)[-1] in RULE_MAP[case[0]]
    }
    return (
        {
            category: metrics(
                sum(
                    i in reported and truth
                    for i, (k, truth) in cases.items()
                    if k == category
                ),
                sum(
                    i in reported and not truth
                    for i, (k, truth) in cases.items()
                    if k == category
                ),
                sum(
                    i not in reported and not truth
                    for i, (k, truth) in cases.items()
                    if k == category
                ),
                sum(
                    i not in reported and truth
                    for i, (k, truth) in cases.items()
                    if k == category
                ),
            )
            for category in RULE_MAP
        },
        result["version"],
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--output-dir", type=Path, default=DIRECTORY)
    args = parser.parse_args()
    result = evaluate(args.archive)
    save_measurement("detector_accuracy", result, args.output_dir)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

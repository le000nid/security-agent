import hashlib
import io
import json
import tarfile

import pytest

from app.dependencies import assess_osv, declared_sbom
from app.research_sources import source_digest
from benchmark.blue_sql import _control, after, before
from benchmark.juice_coding import match_locations
from benchmark.live_synthetic import smoke
from benchmark.measurements import load_measurements, metrics, save_measurement
from benchmark.source_snapshot import COMMIT, prepare


def test_snapshot_preserves_code_lines_and_keeps_coding_labels_outside_source(
    tmp_path, monkeypatch
):
    archive = tmp_path / "source.tar.gz"
    monkeypatch.setattr("benchmark.source_snapshot.verify_archive", lambda *args: None)
    with tarfile.open(archive, "w:gz") as tar:
        for folder in (
            "routes",
            "models",
            "frontend",
            "config",
            "lib",
            "infrastructure",
        ):
            data = b"const item = 1 // vuln-code-snippet vuln-line exampleChallenge\n"
            entry = tarfile.TarInfo(f"juice-shop-{COMMIT}/{folder}/example.ts")
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
        data = b'{"version":"20.2.0"}'
        entry = tarfile.TarInfo(f"juice-shop-{COMMIT}/package.json")
        entry.size = len(data)
        tar.addfile(entry, io.BytesIO(data))
    target = tmp_path / "snapshot"
    metadata = prepare(archive, target)
    assert metadata["digest"] == source_digest(target / "source")
    assert (target / "source/routes/example.ts").read_text().splitlines() == [
        "const item = 1 "
    ]
    assert not (target / "source/coding-labels.json").exists()
    assert len(json.loads((target / "coding-labels.json").read_text())) == 6


def test_sbom_never_publishes_manifest_credentials_or_asserts_resolution(tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "dependencies": {
                    "exact": "1.0.0",
                    "range": "^2.0.0",
                    "remote": "https://private:secret@local.invalid/source",
                },
            }
        )
    )
    summary, sbom = declared_sbom(tmp_path)
    assert summary["declarations"] == 3 and not summary["resolved_inventory"]
    assert "secret" not in json.dumps(sbom)
    assert [c.get("version") for c in sbom["components"]] == ["1.0.0", None, None]


def test_measurement_roundtrip_and_undefined_precision(tmp_path):
    record = metrics(0, 0, 4, 3)
    assert record["precision"] is None and record["recall"] == 0 and record["f1"] == 0
    save_measurement(
        "detector_accuracy", {"by_category": {"example": record}}, tmp_path
    )
    [stored] = load_measurements(tmp_path)
    assert stored["by_category"]["example"] == record
    assert stored["kind"] == "detector_accuracy"


def test_coding_benchmark_separates_line_range_from_reviewed_class():
    labels = [
        {"path": "app.ts", "line": 3, "challenge": "loginAdminChallenge"},
        {"path": "app.ts", "line": 4, "challenge": "localXssChallenge"},
        {"path": "x.ts", "line": 1, "challenge": "loginJimChallenge"},
    ]
    assert match_locations(
        labels, {"app.ts": [(2, 4, "javascript-sql-tainted-query")]}
    ) == {
        "same_line_overlaps": 0,
        "location_overlaps": 2,
        "locations_with_reviewed_class": 2,
        "classified_detections": 1,
    }


def test_lock_inventory_and_offline_advisory_matching(tmp_path):
    manifest = {"dependencies": {"parent": "^1.0.0"}}
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": manifest,
            "node_modules/parent": {"version": "1.1.0"},
            "node_modules/parent/node_modules/@scope/child": {"version": "2.0.0"},
        },
    }
    (tmp_path / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    summary, sbom = declared_sbom(tmp_path)
    assert summary["resolved_inventory"]
    assert summary["locked_direct"] == summary["locked_transitive"] == 1
    assert sbom["components"][1]["purl"] == "pkg:npm/%40scope/child@2.0.0"
    snapshot = tmp_path / "advisories.json"
    source = {
        "source": "https://osv.dev",
        "date": "2026-01-01",
        "advisories": [
            {
                "id": "TEST-ADVISORY",
                "affected": [
                    {
                        "package": {"ecosystem": "npm", "name": "@scope/child"},
                        "versions": ["2.0.0"],
                    }
                ],
            },
            {
                "id": "TEST-UNSUPPORTED",
                "affected": [
                    {"package": {"ecosystem": "npm", "name": "parent"}, "ranges": [{}]}
                ],
            },
        ],
    }
    snapshot.write_text(json.dumps(source), encoding="utf-8")
    sha = hashlib.sha256(snapshot.read_bytes()).hexdigest()
    result = assess_osv(sbom, snapshot, sha)
    assert result["matches"] == [
        {"id": "TEST-ADVISORY", "name": "@scope/child", "version": "2.0.0"}
    ]
    assert result["range_entries_not_evaluated"] == 1 and not result["complete"]
    with pytest.raises(ValueError, match="checksum_mismatch"):
        assess_osv(sbom, snapshot, "0" * 64)
    lock["packages"][""] = {"dependencies": {"unrelated": "^3.0.0"}}
    (tmp_path / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    assert declared_sbom(tmp_path)[0]["mode"] == "declared_only"


def test_blue_parameter_binding_retains_normal_behavior():
    assert _control(before, "Ada") and _control(after, "Ada")
    assert not _control(before, "O'Reilly")
    assert _control(after, "O'Reilly")


def test_synthetic_live_smoke_rejects_an_unconfirmed_host(monkeypatch):
    monkeypatch.setenv("LLM_BASE_URL", "https://other.invalid/v1")
    with pytest.raises(ValueError, match="provider_host_does_not_match_confirmation"):
        smoke("confirmed.invalid")


def test_offline_osv_npm_range_does_not_count_fixed_or_prerelease(tmp_path):
    data = {
        "source": "https://osv.dev",
        "date": "2026-01-01",
        "advisories": [
            {
                "id": "TEST-NPM",
                "affected": [
                    {
                        "package": {"ecosystem": "npm", "name": "library"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [{"introduced": "1.0.0"}, {"fixed": "1.1.0"}],
                            }
                        ],
                    }
                ],
            },
        ],
    }
    path = tmp_path / "snapshot.json"
    raw = json.dumps(data).encode()
    path.write_bytes(raw)
    bom = {
        "components": [
            {
                "name": "library",
                "version": version,
                "purl": f"pkg:npm/library@{version}",
            }
            for version in ("0.9.9", "1.0.0", "1.0.2", "1.1.0", "1.0.3-beta")
        ]
    }
    result = assess_osv(bom, path, hashlib.sha256(raw).hexdigest())
    assert [item["version"] for item in result["matches"]] == ["1.0.0", "1.0.2"]

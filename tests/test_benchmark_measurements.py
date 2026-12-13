import io
import json
import tarfile

from app.dependencies import declared_sbom
from app.research_sources import source_digest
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

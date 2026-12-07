"""Offline file access, release inventory, and audit evidence exercises."""

import json
import re
from dataclasses import asdict, dataclass
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from vega.common.workshops.offline import evaluate_cases, read_solution_json

PATH_COMPONENT = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}")
RELEASE_FILES = frozenset({"docs/guide.txt", "assets/cover.png"})
BACKUP_SUFFIXES = (".bak", ".old", ".orig", ".backup")


@dataclass(frozen=True)
class Document:
    owner: str
    public: bool = False


DOCUMENTS = {
    "accounts/order.txt": Document("alice"),
    "docs/guide.txt": Document("editor", public=True),
}


def valid_document_path(value: str) -> bool:
    return all(
        PATH_COMPONENT.fullmatch(part) and not part.endswith(".")
        for part in value.split("/")
    )


def resolve_document(root: Path, value: str) -> Path | None:
    if not valid_document_path(value):
        return None
    try:
        base = root.resolve(strict=True)
        file = (base / value).resolve(strict=True)
        if file.is_relative_to(base) and file.is_file():
            return file
    except (OSError, RuntimeError):
        return None
    return None


def download(actor: str, path: str) -> str:
    if not valid_document_path(path):
        return "INVALID"
    document = DOCUMENTS.get(path)
    if document is None:
        return "NOT_FOUND"
    return "ALLOWED" if document.public or actor == document.owner else "DENIED"


def release_audit(paths: tuple[str, ...]) -> dict[str, str]:
    report = {}
    for path in sorted(set(paths)):
        if not valid_document_path(path):
            report[path] = "INVALID_PATH"
        elif path.lower().endswith(BACKUP_SUFFIXES):
            report[path] = "BACKUP"
        else:
            report[path] = "INCLUDED" if path in RELEASE_FILES else "NOT_IN_MANIFEST"
    return report


def _release_case(root: Path, paths: tuple[str, ...]) -> dict:
    report = release_audit(paths)
    archive_bytes = BytesIO()
    with ZipFile(archive_bytes, "w") as archive:
        for path, decision in report.items():
            if decision == "INCLUDED":
                source = resolve_document(root, path)
                if source is None:
                    report[path] = "UNAVAILABLE"
                else:
                    archive.write(source, arcname=path)
    with ZipFile(archive_bytes) as archive:
        return {"decisions": report, "archive_members": sorted(archive.namelist())}


@dataclass(frozen=True)
class AuditEvent:
    id: str
    actor: str
    path: str
    status: int


EVENTS = (
    AuditEvent("evt-1", "alice", "accounts/order.txt", 200),
    AuditEvent("evt-2", "bob", "accounts/order.txt", 403),
    AuditEvent("evt-3", "bob", "accounts/order.txt", 200),
    AuditEvent("evt-4", "bob", "docs/guide.txt", 200),
)
EXPECTED_EVIDENCE = [
    {"event_id": "evt-3", "observed_status": 200, "policy_decision": "DENIED"}
]


def unexplained_successes(events: tuple[AuditEvent, ...]) -> list[dict]:
    evidence = []
    for event in sorted(events, key=lambda event: event.id):
        decision = download(event.actor, event.path)
        if 200 <= event.status < 300 and decision != "ALLOWED":
            evidence.append(
                {
                    "event_id": event.id,
                    "observed_status": event.status,
                    "policy_decision": decision,
                }
            )
    return evidence


def starter_json() -> str:
    return json.dumps(
        {
            "task": "Найдите успешный запрос, который нарушил политику документа, и обоснуйте ответ записью журнала.",
            "documents": {
                name: asdict(document) for name, document in DOCUMENTS.items()
            },
            "events": [asdict(event) for event in EVENTS],
            "evidence": [],
        },
        ensure_ascii=False,
        indent=2,
    )


def evaluate_solution(path: Path) -> dict:
    evidence = read_solution_json(path).get("evidence")
    if not isinstance(evidence, list):
        raise ValueError("evidence must be a list")
    for record in evidence:
        if (
            not isinstance(record, dict)
            or set(record) != {"event_id", "observed_status", "policy_decision"}
            or not isinstance(record["event_id"], str)
            or type(record["observed_status"]) is not int
            or not isinstance(record["policy_decision"], str)
        ):
            raise ValueError("invalid evidence record")
    return evaluate_file_safety(
        evidence=sorted(evidence, key=lambda record: record["event_id"])
    )


def evaluate_file_safety(*, evidence: list[dict] | None = None) -> dict:
    file_name = "accounts/order.txt"
    release_paths = ("docs/guide.txt", "docs/guide.txt.BAK", "private/notes.txt")
    with TemporaryDirectory(prefix="file-safety-") as directory:
        workspace = Path(directory) / "workspace"
        for name in release_paths:
            file = workspace / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text("synthetic tutorial data", encoding="utf-8")
        (workspace.parent / "draft.txt").write_text(
            "outside workspace", encoding="utf-8"
        )
        cases = (
            ("P2Z1-download-owner", "ALLOWED", download("alice", file_name)),
            ("P2Z1-download-other-user", "DENIED", download("bob", file_name)),
            (
                "P2Z2-release-manifest",
                {
                    "decisions": {
                        "docs/guide.txt": "INCLUDED",
                        "docs/guide.txt.BAK": "BACKUP",
                        "private/notes.txt": "NOT_IN_MANIFEST",
                    },
                    "archive_members": ["docs/guide.txt"],
                },
                _release_case(workspace, release_paths),
            ),
            (
                "P2Z4-audit-evidence",
                EXPECTED_EVIDENCE,
                unexplained_successes(EVENTS) if evidence is None else evidence,
            ),
            (
                "P3Z1-relative-root",
                False,
                resolve_document(workspace, "../draft.txt") is not None,
            ),
            (
                "P3Z4-joined-segments",
                False,
                resolve_document(workspace, "docs/../draft.txt") is not None,
            ),
            (
                "P3Z4-valid-public-file",
                {"authorization": "ALLOWED", "inside_root": True},
                {
                    "authorization": download("bob", "docs/guide.txt"),
                    "inside_root": resolve_document(workspace, "docs/guide.txt")
                    is not None,
                },
            ),
        )
    return evaluate_cases("file-safety", cases)

"""Versioned Juice Shop challenge catalog and conservative scanner mapping."""

import hashlib

import httpx
import yaml

from app.models import Finding
from app.resources import config_directory
from app.validation import validate_target_url

APP_ID = "juice-shop"
CATALOG_VERSION = "20.2.0"
CATALOG_URL = (
    "https://github.com/juice-shop/juice-shop/blob/v20.2.0/data/static/challenges.yml"
)
CATALOG_PATH = config_directory() / "juice-shop/challenges-v20.2.0.yml"
CATALOG_SHA256 = "8efa070380ab8f39783eb92cbaaf9df67bcee0f1715eee98a06fb1176051c2b7"

# A narrow match: the differential HTTP template proves an error disclosure,
# not SQL injection or successful completion of any separate challenge.
MAPPINGS = {
    "directoryListingChallenge": {
        "method_id": "dast:juice-shop-confidential-document",
        "template_id": "juice-shop-confidential-document",
        "finding_title": "Juice Shop confidential document disclosure",
        "expected_evidence": (
            "GET /ftp/acquisitions.md возвращает документ с явной пометкой confidential; "
            "контрольный отсутствующий документ такой пометки не содержит."
        ),
        "required_functionality": "Публичный маршрут /ftp/",
        "limitation": "Подтверждена доступность конкретного документа; доступ к другим файлам не установлен.",
    },
    "exposedMetricsChallenge": {
        "method_id": "dast:juice-shop-exposed-metrics",
        "template_id": "juice-shop-exposed-metrics",
        "finding_title": "Juice Shop exposed Prometheus metrics",
        "expected_evidence": (
            "GET /metrics возвращает записи Prometheus HELP и TYPE; "
            "контрольный путь их не возвращает."
        ),
        "required_functionality": "Эндпоинт метрик Prometheus",
        "limitation": "Подтверждена доступность метрик; эксплуатация не установлена.",
    },
    "errorHandlingChallenge": {
        "method_id": "dast:juice-shop-sqlite-error",
        "template_id": "juice-shop-search-sqlite-error",
        "finding_title": "Juice Shop search SQLite error disclosure",
        "expected_evidence": (
            "Обычный поиск: 200 без SQLITE_ERROR; поиск с одинарной "
            "кавычкой: 500 с SQLITE_ERROR."
        ),
        "required_functionality": "Поиск товаров",
        "limitation": "Подтверждено раскрытие ошибки; SQL-инъекция не установлена.",
    },
}


def pinned_catalog() -> list[dict]:
    raw = CATALOG_PATH.read_bytes()
    if hashlib.sha256(raw).hexdigest() != CATALOG_SHA256:
        raise ValueError("juice_shop_catalog_checksum_mismatch")
    records = yaml.safe_load(raw)
    if not isinstance(records, list) or not all(
        isinstance(item, dict) for item in records
    ):
        raise ValueError("juice_shop_catalog_invalid")
    return records


def _available(record: dict) -> bool:
    return "Docker" not in (record.get("disabledEnv") or [])


def fetch_live_catalog(
    target_url: str, *, transport: httpx.BaseTransport | None = None
) -> dict:
    """Fetch only two fixed paths on the validated local target, without redirects."""
    base = validate_target_url(target_url).rstrip("/")
    with httpx.Client(
        timeout=5, trust_env=False, follow_redirects=False, transport=transport
    ) as client:
        version_response = client.get(base + "/rest/admin/application-version")
        challenge_response = client.get(base + "/api/Challenges")
    version_response.raise_for_status()
    challenge_response.raise_for_status()
    version = version_response.json().get("version")
    payload = challenge_response.json()
    records = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(version, str) or not isinstance(records, list):
        raise ValueError("juice_shop_catalog_invalid")
    live = [
        {
            "key": item.get("key"),
            "name": item.get("name"),
            "category": item.get("category"),
            "difficulty": item.get("difficulty"),
            "description": item.get("description"),
            "disabledEnv": item.get("disabledEnv"),
            "solved": item.get("solved") is True,
        }
        for item in records
        if isinstance(item, dict)
    ]
    if len(live) != len(records) or len({item["key"] for item in live}) != len(live):
        raise ValueError("juice_shop_catalog_invalid")
    pinned = {item["key"] for item in pinned_catalog()}
    live_keys = {item["key"] for item in live}
    return {
        "version": version,
        "catalog_version": CATALOG_VERSION,
        "verified": version == CATALOG_VERSION and live_keys == pinned,
        "challenges": live,
    }


def evaluate_juice_shop(
    findings: list[Finding],
    selected_methods: list[str],
    method_results: list[dict],
    *,
    scanner_completed: bool = False,
    live_catalog: dict | None = None,
) -> dict:
    """Count only mapped challenges with observed scanner evidence."""
    live = live_catalog or {}
    verified = live.get("verified") is True
    records = live.get("challenges") if verified else pinned_catalog()
    available = [record for record in records if _available(record)]
    method_status = {item.get("id"): item.get("status") for item in method_results}
    cases = []
    used_findings: set[str] = set()
    for record in available:
        mapping = MAPPINGS.get(record["key"]) if verified else None
        status = "not_supported" if verified else "unavailable"
        matches: list[Finding] = []
        if mapping:
            method_id = mapping["method_id"]
            if selected_methods and method_id not in selected_methods:
                status = "unavailable"
            elif method_status.get(method_id) == "failed":
                status = "error"
            elif method_status.get(method_id) == "completed" or (
                not selected_methods and scanner_completed
            ):
                matches = [
                    finding
                    for finding in findings
                    if finding.source == "DAST"
                    and finding.tool == "nuclei"
                    and finding.title == mapping["finding_title"]
                    and finding.evidence.startswith(mapping["template_id"])
                ]
                status = "confirmed" if matches else "checked_not_detected"
            else:
                status = "unavailable"
        used_findings.update(item.id for item in matches)
        cases.append(
            {
                "challenge_id": record["key"],
                "name": record["name"],
                "category": record["category"],
                "difficulty": record["difficulty"],
                "description": record["description"],
                "available": True,
                "scanner_detectable": mapping is not None,
                "method_id": mapping["method_id"] if mapping else None,
                "expected_evidence": mapping["expected_evidence"] if mapping else None,
                "required_functionality": mapping["required_functionality"]
                if mapping
                else None,
                "limitation": mapping["limitation"]
                if mapping
                else "Для этой задачи нет проверенного автоматического детектора.",
                "finding_ids": sorted({item.id for item in matches}),
                "status": status,
            }
        )
    counts = {
        status: sum(item["status"] == status for item in cases)
        for status in (
            "confirmed",
            "potential",
            "checked_not_detected",
            "unavailable",
            "not_supported",
            "error",
        )
    }
    supported = sum(item["method_id"] is not None for item in cases)
    return {
        "application_id": APP_ID,
        "catalog_version": CATALOG_VERSION,
        "runtime_version": live.get("version"),
        "catalog_source": CATALOG_URL,
        "catalog_sha256": CATALOG_SHA256,
        "runtime_verified": verified,
        "total_available": len(available) if verified else None,
        "catalog_available_estimate": len(available),
        "scoreboard_solved": sum(item.get("solved") is True for item in available)
        if verified
        else None,
        "supported": supported if verified else None,
        "detected": counts["confirmed"],
        "checked": counts["confirmed"] + counts["checked_not_detected"],
        "not_detected": counts["checked_not_detected"],
        "not_checked": counts["unavailable"] if verified else None,
        "not_supported": counts["not_supported"] if verified else None,
        "potential_indicators": sum(
            item.source == "DAST" and item.id not in used_findings for item in findings
        ),
        "errors": counts["error"],
        "counts": counts,
        "cases": cases,
        "warning": None
        if verified
        else "Runtime version or challenge inventory could not be verified; detection benchmark disabled.",
        "limitations": (
            "Scanner evidence is not Score Board completion. Unmapped findings are "
            "potential indicators, not verified challenge detections or false positives. "
            "No overall vulnerability recall or precision is claimed."
        ),
    }

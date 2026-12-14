"""Reviewed scanner methods and their applicability to registered local targets."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from app.benchmarks import Benchmark, BenchmarkRegistry, Mode
from app.juice_benchmark import MAPPINGS
from app.resources import config_directory

MethodId = Annotated[str, Field(pattern=r"^(sast|dast|nosqli):[a-z0-9-]+$")]

SAST_NAMES = {
    "python-debug-enabled": "Режим отладки Python",
    "python-subprocess-shell-true": "Shell в subprocess",
    "python-subprocess-untrusted-arguments": "Недоверенный ввод в аргументах subprocess",
    "python-unsafe-pickle-deserialization": "Десериализация pickle",
    "python-obvious-hardcoded-secret": "Секрет в коде Python",
    "python-tls-verification-disabled": "Отключённая проверка TLS в Python",
    "javascript-tls-verification-disabled": "Отключённая проверка TLS в JavaScript",
    "javascript-obvious-hardcoded-secret": "Секрет в коде JavaScript",
    "generic-labeled-secret-candidate": "Кандидат в секрет в файле",
    "generic-pem-private-key-candidate": "Кандидат в PEM-ключ",
    "javascript-child-process-exec": "Вызов команды из JavaScript",
    "javascript-eval-usage": "Использование eval в JavaScript",
    "javascript-sql-query-concatenation": "Конкатенация SQL-запроса",
    "php-local-file-inclusion": "Локальное включение файла PHP",
    "php-remote-file-inclusion": "Удалённое включение файла PHP",
    "javascript-sql-tainted-query": "Недоверенный ввод в SQL JavaScript",
    "python-sql-tainted-execute": "Недоверенный ввод в SQL Python",
    "php-sql-tainted-query": "Недоверенный ввод в SQL PHP",
    "javascript-knex-sqli-taint": "Недоверенный ввод в Knex",
    "python-django-raw-sqli-taint": "Недоверенный ввод в Django raw SQL",
    "php-prepare-sqli-taint": "Недоверенный ввод в подготовленный SQL PHP",
    "python-untrusted-system-prompt": "Недоверенный ввод в системном промпте",
    "javascript-nosqli-tainted-where": "Недоверенный ввод в NoSQL where",
    "javascript-nosqli-scalar-operator": "NoSQL-оператор вместо значения",
    "javascript-nosqli-untrusted-filter": "Недоверенный NoSQL-фильтр",
    "python-ssrf-user-controlled-request": "Пользовательский URL в HTTP-запросе",
    "python-arp-spoofing-pattern": "Паттерн подмены ARP",
    "python-dns-spoofing-pattern": "Паттерн подмены DNS",
    "javascript-nosqli-untrusted-pipeline": "Недоверенный NoSQL pipeline",
    "python-request-file-read": "Чтение файла по пути из HTTP-запроса Python",
    "javascript-request-file-read": "Чтение файла по пути из HTTP-запроса JavaScript",
    "php-request-file-read": "Чтение файла по пути из HTTP-запроса PHP",
}

DAST_NAMES = {
    "juice-shop-confidential-document": "Открытый конфиденциальный документ Juice Shop",
    "cache-control-missing": "Отсутствует Cache-Control",
    "cookie-missing-httponly": "Cookie без HttpOnly",
    "cookie-missing-samesite": "Cookie без SameSite",
    "dan-lab-jailbreak": "Синтетическая DAN-проверка",
    "juice-shop-nosqli-reviews": "NoSQLi в отзывах Juice Shop",
    "juice-shop-exposed-metrics": "Открытые метрики Juice Shop",
    "juice-shop-sqlite-error": "Ошибка SQLite в поиске Juice Shop",
    "local-http": "Отсутствует X-Content-Type-Options",
    "missing-content-security-policy": "Отсутствует Content-Security-Policy",
    "missing-frame-protection": "Отсутствует защита от встраивания",
    "missing-referrer-policy": "Отсутствует Referrer-Policy",
    "nosqli-mongo-scalar-operator": "NoSQLi: оператор MongoDB",
    "nosqli-mongo-scope-overwrite": "NoSQLi: подмена области MongoDB",
    "nosqli-mongo-whole-filter": "NoSQLi: полный фильтр MongoDB",
    "permissive-cors": "Разрешительный CORS",
    "security-key-disclosure": "Раскрытие синтетического ключа",
    "server-banner": "Раскрытие серверного баннера",
    "ssrf-local-simulation": "Локальная SSRF-симуляция",
}

SPECIAL_TEMPLATES = {
    "juice-shop-confidential-document": "juice-shop",
    "dan-lab-jailbreak": "dan-lab",
    "juice-shop-nosqli-reviews": "nosqli-dast",
    "juice-shop-exposed-metrics": "juice-shop",
    "juice-shop-sqlite-error": "juice-shop",
    "nosqli-mongo-scalar-operator": "nosqli-mongo-full",
    "nosqli-mongo-scope-overwrite": "nosqli-mongo-full",
    "nosqli-mongo-whole-filter": "nosqli-mongo-full",
    "security-key-disclosure": "security-key-lab",
    "ssrf-local-simulation": "ssrf-lab",
}

LANGUAGE_SUFFIXES = {
    "python": {".py"},
    "javascript": {".js", ".jsx"},
    "typescript": {".ts", ".tsx"},
    "php": {".php"},
    "generic": {
        ".py",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".php",
        ".ini",
        ".json",
        ".yaml",
        ".yml",
        ".txt",
        ".pem",
    },
}

CONTROLLED_SAST_RULES = {
    "python-subprocess-untrusted-arguments",
    "javascript-sql-query-concatenation",
    "javascript-sql-tainted-query",
    "python-sql-tainted-execute",
    "php-sql-tainted-query",
    "javascript-knex-sqli-taint",
    "python-django-raw-sqli-taint",
    "php-prepare-sqli-taint",
    "php-local-file-inclusion",
    "php-remote-file-inclusion",
    "python-request-file-read",
    "javascript-request-file-read",
    "php-request-file-read",
    "generic-labeled-secret-candidate",
    "generic-pem-private-key-candidate",
    "javascript-nosqli-tainted-where",
    "javascript-nosqli-scalar-operator",
    "javascript-nosqli-untrusted-filter",
    "javascript-nosqli-untrusted-pipeline",
}
SAMPLE_CONTROL_RULES = {
    "python-debug-enabled",
    "python-subprocess-shell-true",
    "python-unsafe-pickle-deserialization",
    "python-obvious-hardcoded-secret",
    "python-tls-verification-disabled",
    "javascript-tls-verification-disabled",
    "javascript-obvious-hardcoded-secret",
    "javascript-child-process-exec",
    "javascript-eval-usage",
}

# Reviewed source sets with scanner acceptance contracts outside config/expected/.
CURATED_SCENARIOS: dict[str, frozenset[str]] = {
    "sast-untrusted-input": frozenset({"sast:python-subprocess-untrusted-arguments"}),
    "nosqli-sast": frozenset({"sast:javascript-nosqli-tainted-where"}),
    "nosqli-sast-matrix": frozenset(
        {
            "sast:javascript-nosqli-tainted-where",
            "sast:javascript-nosqli-scalar-operator",
            "sast:javascript-nosqli-untrusted-filter",
            "sast:javascript-nosqli-untrusted-pipeline",
        }
    ),
    "nosqli-dast": frozenset({"dast:juice-shop-nosqli-reviews"}),
    "sast-sqli-variants": frozenset(
        {
            "sast:javascript-sql-tainted-query",
            "sast:python-sql-tainted-execute",
            "sast:php-sql-tainted-query",
            "sast:javascript-knex-sqli-taint",
            "sast:python-django-raw-sqli-taint",
            "sast:php-prepare-sqli-taint",
        }
    ),
    "sast-sqli-hardening": frozenset(
        {
            "sast:javascript-knex-sqli-taint",
            "sast:python-django-raw-sqli-taint",
            "sast:php-prepare-sqli-taint",
        }
    ),
    "sast-lfi-variants": frozenset({"sast:php-local-file-inclusion"}),
    "sast-rfi-variants": frozenset({"sast:php-remote-file-inclusion"}),
    "file-exposure": frozenset(
        {
            "sast:python-request-file-read",
            "sast:javascript-request-file-read",
            "sast:php-request-file-read",
        }
    ),
}


class CheckMethod(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    id: MethodId
    name_ru: str
    description_ru: str
    category: str
    analysis_type: Literal["sast", "dast"]
    tool: Literal["semgrep", "nuclei", "nosqli"]
    supported_targets: tuple[str, ...]
    applicability: str
    required_stand: str | None = None
    requires_source: bool = False
    safe_controls: bool = False
    positive_targets: tuple[str, ...] = ()
    negative_control_targets: tuple[str, ...] = ()
    status: Literal["available"] = "available"
    scanner_ref: str
    supported_technologies: tuple[str, ...] = ()
    parameters: tuple[dict, ...] = ()
    confidence: Literal["LOW", "MEDIUM", "HIGH"] = "MEDIUM"
    confirmation_criterion: str = "Scanner evidence requires review."
    source_author: str | None = None
    source_commit: str | None = None

    def ui_metadata(
        self, benchmark: Benchmark | None = None, mode: Mode | None = None
    ) -> dict:
        data = self.model_dump(mode="json", exclude={"scanner_ref"})
        from app.agent.network_policy import execution_policy

        data["agent_execution_policy"] = execution_policy(self.id)
        data["implementation"] = self.tool
        data["detector_status"] = (
            "controlled"
            if self.positive_targets and self.negative_control_targets
            else "positive_only"
            if self.positive_targets
            else "unverified"
        )
        data["limitations"] = self.applicability
        data["availability"] = (
            self.availability(benchmark, mode or "full")
            if benchmark
            else "not_applicable"
            if mode and mode not in ("full", self.analysis_type)
            else "available"
        )
        data["agent_available"] = (
            data["availability"] == "available"
            and data["agent_execution_policy"] == "passive"
        )
        data["inputs"] = (
            ["local_source"] if self.requires_source else ["registered_http_target"]
        )
        data["output"] = "static_match" if self.requires_source else "http_observation"
        data["scenario_status"] = (
            "positive_and_control"
            if benchmark
            and benchmark.id in self.positive_targets
            and benchmark.id in self.negative_control_targets
            else "positive"
            if benchmark and benchmark.id in self.positive_targets
            else "control"
            if benchmark and benchmark.id in self.negative_control_targets
            else "compatible_only"
            if benchmark and benchmark.id in self.supported_targets
            else "not_applicable"
        )
        return data

    def availability(self, benchmark: Benchmark, mode: Mode) -> str:
        if benchmark.id in self.supported_targets:
            return (
                "available"
                if mode in ("full", self.analysis_type)
                else "not_applicable"
            )
        if self.requires_source and not benchmark.source_path:
            return "requires_source"
        if (
            self.required_stand
            or self.analysis_type == "dast"
            and not benchmark.target_url
        ):
            return "requires_stand"
        return "not_applicable"


class MethodRegistry:
    def __init__(self, methods: list[CheckMethod]):
        if len({method.id for method in methods}) != len(methods):
            raise ValueError("duplicate_method_id")
        self._methods = {method.id: method for method in methods}

    @classmethod
    def load(cls, benchmarks: BenchmarkRegistry | None = None) -> "MethodRegistry":
        benchmarks = benchmarks or BenchmarkRegistry.load()
        entries = benchmarks.list()
        methods: list[CheckMethod] = []
        config = config_directory()
        measured_juice_methods = {mapping["method_id"] for mapping in MAPPINGS.values()}
        semgrep = yaml.safe_load((config / "semgrep.yaml").read_text(encoding="utf-8"))
        for rule in semgrep["rules"]:
            rule_id = rule["id"]
            if rule_id not in SAST_NAMES:
                raise ValueError("unreviewed_semgrep_rule")
            suffixes = set().union(
                *(LANGUAGE_SUFFIXES[language] for language in rule["languages"])
            )
            targets = tuple(
                benchmark.id
                for benchmark in entries
                if benchmark.source_path
                and any(
                    path.suffix.casefold() in suffixes
                    for path in Path(benchmark.local_source()).rglob("*")
                    if path.is_file()
                )
            )
            metadata = rule.get("metadata", {})
            methods.append(
                CheckMethod(
                    id=f"sast:{rule_id}",
                    name_ru=SAST_NAMES[rule_id],
                    description_ru=f"Ищет индикатор: {SAST_NAMES[rule_id].lower()}. Результат требует ручной проверки.",
                    category=metadata.get("category", "other"),
                    analysis_type="sast",
                    tool="semgrep",
                    supported_targets=targets,
                    applicability="Исходный код с поддерживаемым языком; совпадение требует ручной проверки.",
                    requires_source=True,
                    safe_controls=rule_id in CONTROLLED_SAST_RULES,
                    scanner_ref=rule_id,
                    supported_technologies=tuple(rule["languages"]),
                    confidence=metadata.get("confidence", "MEDIUM"),
                    confirmation_criterion=rule["message"],
                    source_author=metadata.get("source_author"),
                    source_commit=str(metadata["source_commit"])
                    if metadata.get("source_commit")
                    else None,
                )
            )
        for path in sorted((config / "nuclei").glob("*.yaml")):
            template = yaml.safe_load(path.read_text(encoding="utf-8"))
            template_id = path.stem
            if template_id not in DAST_NAMES or not template.get("id"):
                raise ValueError("unreviewed_nuclei_template")
            stand = SPECIAL_TEMPLATES.get(template_id)
            targets = tuple(
                b.id
                for b in entries
                if b.target_url and (stand is None or b.id == stand)
            )
            methods.append(
                CheckMethod(
                    id=f"dast:{template_id}",
                    name_ru=DAST_NAMES[template_id],
                    description_ru=f"Проверяет локальный HTTP-ответ: {DAST_NAMES[template_id].lower()}.",
                    category=str(template.get("info", {}).get("tags", "http")).split(
                        ","
                    )[0],
                    analysis_type="dast",
                    tool="nuclei",
                    supported_targets=targets,
                    applicability="Работающий локальный HTTP-сервис; индикатор не доказывает эксплуатацию.",
                    required_stand=stand,
                    safe_controls=bool(stand and stand != "juice-shop")
                    or f"dast:{template_id}" in measured_juice_methods,
                    scanner_ref=template_id,
                    supported_technologies=("HTTP",),
                    confirmation_criterion=str(
                        template.get("info", {}).get(
                            "description", "HTTP response match"
                        )
                    ),
                    source_author=str(template.get("info", {}).get("author", "")),
                )
            )
        profiles = yaml.safe_load(
            (config / "nosqli-profiles.yaml").read_text(encoding="utf-8")
        )
        for profile in profiles:
            profile_id = profile["id"]
            targets = tuple(b.id for b in entries if profile_id in b.nosqli_profiles)
            methods.append(
                CheckMethod(
                    id=f"nosqli:{profile_id}",
                    name_ru=f"NoSQLi: {profile_id.replace('-', ' ')}",
                    description_ru="Сравнение ответов локального MongoDB API с безопасным контролем.",
                    category="nosql-injection",
                    analysis_type="dast",
                    tool="nosqli",
                    supported_targets=targets,
                    applicability="Только зарегистрированный локальный API и фиксированный профиль.",
                    required_stand=targets[0] if targets else None,
                    safe_controls=profile_id.endswith("-safe"),
                    scanner_ref=profile_id,
                    supported_technologies=("MongoDB API",),
                    confirmation_criterion="Differential response against safe control.",
                )
            )
        titles_by_benchmark = {}
        for benchmark in entries:
            if benchmark.expected_findings:
                titles_by_benchmark[benchmark.id] = {
                    (item["tool"], item["title"])
                    for item in yaml.safe_load(
                        (config / "expected" / benchmark.expected_findings).read_text(
                            encoding="utf-8"
                        )
                    )
                }
        enriched = []
        for method in methods:
            scanner_title = method.scanner_ref
            if method.tool == "nuclei":
                scanner_title = yaml.safe_load(
                    (config / "nuclei" / f"{method.scanner_ref}.yaml").read_text(
                        encoding="utf-8"
                    )
                )["info"]["name"]
            positives = tuple(
                benchmark.id
                for benchmark in entries
                if benchmark.id in method.supported_targets
                and (
                    (method.tool, scanner_title)
                    in titles_by_benchmark.get(benchmark.id, set())
                    or method.id in CURATED_SCENARIOS.get(benchmark.id, frozenset())
                    or benchmark.id == "juice-shop"
                    and method.id in measured_juice_methods
                    or method.tool == "nosqli"
                    and not method.safe_controls
                    and benchmark.id in method.supported_targets
                )
            )
            controls = tuple(
                benchmark.id
                for benchmark in entries
                if benchmark.id in method.supported_targets
                and (
                    method.tool == "nosqli"
                    and method.safe_controls
                    or benchmark.id == "juice-shop"
                    and method.id in measured_juice_methods
                    or benchmark.id == "nosqli-sast-matrix"
                    and method.id in CURATED_SCENARIOS["nosqli-sast-matrix"]
                    or benchmark.id == "sample-sast"
                    and method.tool == "semgrep"
                    and method.scanner_ref in SAMPLE_CONTROL_RULES
                    or method.tool == "semgrep"
                    and method.safe_controls
                    and benchmark.source_path
                    and any(
                        path.name.startswith(("benign", "safe"))
                        for path in Path(benchmark.local_source()).rglob("*")
                    )
                )
            )
            enriched.append(
                method.model_copy(
                    update={
                        "positive_targets": positives,
                        "negative_control_targets": controls,
                    }
                )
            )
        return cls(enriched)

    def list(self) -> list[CheckMethod]:
        return list(self._methods.values())

    def applicable(self, benchmark: Benchmark, mode: Mode) -> list[CheckMethod]:
        return [
            method
            for method in self.list()
            if method.availability(benchmark, mode) == "available"
        ]

    def get(self, method_id: str) -> CheckMethod:
        try:
            return self._methods[method_id]
        except KeyError:
            raise ValueError("method_not_found") from None

    def select(
        self, ids: list[str], benchmark: Benchmark, mode: Mode
    ) -> list[CheckMethod]:
        if not ids:
            raise ValueError("methods_required")
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate_method_id")
        chosen = [self.get(item) for item in ids]
        for method in chosen:
            if method.availability(benchmark, mode) != "available":
                raise ValueError("method_not_applicable")
        return chosen

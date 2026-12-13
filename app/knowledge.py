"""Curated local reference lookup. Reference matches are not findings."""

import re
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Reference:
    id: str
    title: str
    url: str
    guidance: str
    control: str
    aliases: tuple[str, ...]


OWASP = "https://top10.owasp.org/2025/"
CWE = "https://cwe.mitre.org/data/definitions/"
REFERENCES = (
    Reference(
        "CWE-22",
        "Path traversal",
        CWE + "22.html",
        "Преобразуйте внешний идентификатор в заранее разрешённый ресурс и проверьте границы каталога после разрешения пути.",
        "Проверьте разрешённый файл и отказ для файла за пределами каталога на временных фикстурах.",
        ("path traversal", "local file inclusion", "lfi", "обход каталога"),
    ),
    Reference(
        "CWE-78",
        "OS command injection",
        CWE + "78.html",
        "Используйте библиотечный API или фиксированную операцию с типизированными аргументами.",
        "В unit-тесте перехватите вызов процесса и убедитесь, что неизвестные операции отклоняются до вызова.",
        ("command execution", "command injection", "os command"),
    ),
    Reference(
        "CWE-502",
        "Deserialization of untrusted data",
        CWE + "502.html",
        "Для недоверенных данных используйте формат без восстановления объектов и проверяйте схему.",
        "Проверьте валидную запись и отказ для неверной структуры на синтетических данных.",
        ("deserialization", "unsafe deserialization", "pickle"),
    ),
    Reference(
        "CWE-918",
        "Server-Side Request Forgery",
        CWE + "918.html",
        "Проверяйте назначение серверного запроса и его перенаправлений по разрешённому перечню.",
        "На подменном HTTP-транспорте убедитесь, что недопустимое назначение отклоняется до отправки.",
        ("ssrf", "server side request forgery"),
    ),
    Reference(
        "A01:2025",
        "OWASP Broken Access Control",
        OWASP,
        "Проверяйте право на ресурс при каждом обращении. Отдельно проверяйте область ключей кэша.",
        "На синтетических записях проверьте сохранение доступа владельца и отказ другому пользователю.",
        ("broken access control", "authorization", "ssrf"),
    ),
    Reference(
        "CWE-89",
        "SQL injection",
        CWE + "89.html",
        "Передавайте значения отдельно от текста SQL через параметризованный API.",
        "В локальном тесте проверьте, что строковое значение остаётся данными запроса.",
        ("sql injection", "sqli", "sqlite error", "sql инъекция"),
    ),
    Reference(
        "CWE-943",
        "Data query injection",
        CWE + "943.html",
        "Проверяйте типы входных полей и собирайте структуру запроса на сервере.",
        "На синтетических данных проверьте отказ для объекта вместо ожидаемой строки.",
        ("nosql injection", "nosqli", "data query injection"),
    ),
    Reference(
        "CWE-862",
        "Missing authorization",
        CWE + "862.html",
        "Проверяйте право пользователя на конкретный объект на сервере.",
        "На локальных фикстурах сравните доступ владельца и пользователя без прав.",
        (
            "missing authorization",
            "broken access control",
            "authorization",
            "авторизация",
        ),
    ),
    Reference(
        "CWE-798",
        "Hard-coded credentials",
        CWE + "798.html",
        "Храните учётные данные вне исходников и отзывайте подтверждённые утечки.",
        "Проверьте конфигурацию с учебным секретом. Совпадение шаблона не подтверждает действительность ключа.",
        (
            "secrets",
            "hard coded credentials",
            "hardcoded secret",
            "private key",
            "секреты",
        ),
    ),
    Reference(
        "A02:2025",
        "OWASP Security Misconfiguration",
        OWASP,
        "Сверьте заголовки и параметры доступа с политикой для этого типа ответа.",
        "Сравните заголовки локального ответа с ожидаемой политикой. Один маршрут не характеризует всё приложение.",
        (
            "security headers",
            "content security policy",
            "frame protection",
            "referrer policy",
            "server banner",
            "cache control",
            "security misconfiguration",
            "cors",
        ),
    ),
    Reference(
        "A05:2025",
        "OWASP Injection",
        OWASP,
        "Разделяйте входные данные и команды интерпретатора.",
        "На локальной фикстуре проверьте обработку входа как данных. Ошибка анализатора не доказывает эксплуатацию.",
        ("injection", "инъекция"),
    ),
    Reference(
        "A07:2025",
        "OWASP Authentication Failures",
        OWASP,
        "Проверяйте состояние сессии на сервере и инвалидируйте её при выходе.",
        "Проверьте действующую и завершённую синтетические сессии на защищённом маршруте.",
        ("authentication", "аутентификация"),
    ),
)


def _words(value: str) -> str:
    return " ".join(re.findall(r"[^\W_]+", value[:600].casefold()))


def search(query: str, *, limit: int = 3) -> tuple[Reference, ...]:
    """Rank exact IDs and bounded phrase matches. A miss returns no references."""
    normalized = _words(query)
    if not normalized or limit <= 0:
        return ()
    matches = []
    for ref in REFERENCES:
        score = 0
        identifier = _words(ref.id)
        if f" {identifier} " in f" {normalized} ":
            score = 200 + len(identifier)
        for alias in (ref.title, *ref.aliases):
            term = _words(alias)
            if normalized == term:
                score = max(score, 100 + len(term))
            elif f" {term} " in f" {normalized} ":
                score = max(score, len(term))
        if score:
            matches.append((-score, ref.id, ref))
    return tuple(ref for _, _, ref in sorted(matches)[:limit])


def finding_references(findings: list[dict]) -> list[dict]:
    """Associate at most two reference topics per finding, without raw evidence."""
    hits: dict[str, dict] = {}
    for finding in findings[:50]:
        scanner_cwes = set(finding.get("scanner_cwes") or ())
        classified = tuple(ref for ref in REFERENCES if ref.id in scanner_cwes)[:2]
        if not classified:
            classified = search(str(finding.get("category") or ""), limit=2)
        if not classified:
            classified = search(str(finding.get("normalized_category") or ""), limit=2)
        if not classified or all(ref.id.startswith("A05:") for ref in classified):
            fallback = search(str(finding.get("title") or ""), limit=2)
            classified = tuple(dict.fromkeys((*fallback, *classified)))[:2]
        for ref in classified:
            if ref.id not in hits:
                hits[ref.id] = {
                    **{
                        key: value
                        for key, value in asdict(ref).items()
                        if key != "aliases"
                    },
                    "finding_ids": [],
                }
            if finding["id"] not in hits[ref.id]["finding_ids"]:
                hits[ref.id]["finding_ids"].append(finding["id"])
    return list(hits.values())


_CWE_MENTION = re.compile(r"\bCWE[\s\-‐‑–—]*([0-9]+)\b", re.IGNORECASE)


def ground_cwe_mentions(text: str, supplied: list[dict]) -> str:
    allowed = {ref["id"] for ref in supplied}
    return _CWE_MENTION.sub(
        lambda match: (
            f"CWE-{match[1]}"
            if f"CWE-{match[1]}" in allowed
            else "[CWE не подтверждён источниками запуска]"
        ),
        text,
    )

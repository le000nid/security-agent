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
        ("secrets", "hard coded credentials", "hardcoded secret", "секреты"),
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
        for alias in (ref.id, *ref.aliases):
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
        query = " ".join(
            str(finding.get(key) or "")[:160]
            for key in ("category", "normalized_category", "title")
        )
        for ref in search(query, limit=2):
            if ref.id not in hits:
                hits[ref.id] = {
                    **{
                        key: value
                        for key, value in asdict(ref).items()
                        if key != "aliases"
                    },
                    "finding_ids": [],
                }
            hits[ref.id]["finding_ids"].append(finding["id"])
    return list(hits.values())

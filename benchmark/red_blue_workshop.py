"""Reproduce the two strategy roles against an in-memory VEGA training model."""

import json

from app.knowledge import search
from benchmark import blue_after, blue_before
from benchmark.compare_exercises import compare_exercises

SOURCE_GUIDANCE = {
    "order-service": {
        "observation": "Заказ возвращается пользователю, который им не владеет.",
        "cause": "Чтение заказа не учитывает владельца записи.",
        "fix": "Сравнить идентификаторы пользователя и владельца перед выдачей заказа.",
    },
    "public-directory": {
        "observation": "Публичный профиль раскрывает адрес электронной почты.",
        "cause": "В публичный ответ попадает поле, предназначенное для закрытого профиля.",
        "fix": "Формировать публичный ответ из явно разрешённых полей.",
    },
}


def source_regressions() -> list[dict]:
    """Run the same contracts on both versions of each pure Python model."""
    scenarios = (
        (
            "order-service",
            (
                (
                    "owner_keeps_access",
                    lambda source: source.read_order("a", "a", "open"),
                    "open",
                ),
                (
                    "other_user_denied",
                    lambda source: source.read_order("b", "a", "open"),
                    "DENIED",
                ),
            ),
        ),
        (
            "public-directory",
            (
                (
                    "name_visible",
                    lambda source: source.public_profile("Ada", "ada@example.test").get(
                        "name"
                    ),
                    "Ada",
                ),
                (
                    "contact_is_private",
                    lambda source: (
                        "email" in source.public_profile("Ada", "ada@example.test")
                    ),
                    False,
                ),
            ),
        ),
    )
    results = []
    for model, checks in scenarios:
        controls = []
        for check, observe, expected in checks:
            before, after = observe(blue_before), observe(blue_after)
            controls.append(
                {
                    "id": check,
                    "before_passed": before == expected,
                    "after_passed": after == expected,
                }
            )
        results.append(
            {
                "model": model,
                **SOURCE_GUIDANCE[model],
                "controls": controls,
                "verified": any(not case["before_passed"] for case in controls)
                and all(case["after_passed"] for case in controls),
            }
        )
    return results


def workshop_report() -> dict:
    """Red reads fixed observations. Blue evaluates the protected training model."""
    from vega.common.workshops.access_control import evaluate_access_control

    reference = search("CWE-862", limit=1)[0]
    baseline = evaluate_access_control(reference=True)
    control = evaluate_access_control()
    return {
        "scope": "synthetic_offline",
        "red": {
            "role": "analyze_saved_observations",
            "baseline": baseline,
            "interpretation": "Проверьте, где сервер связывает право с владельцем записи.",
        },
        "blue": {
            "role": "verify_defensive_policy",
            "control": control,
            "comparison": compare_exercises(baseline, control),
            "source_regressions": source_regressions(),
            "recommendation": reference.guidance,
            "reference": {"id": reference.id, "url": reference.url},
        },
        "provenance": "Stepan Gaponov, 70499a8, VEGA defensive access-control workshop",
    }


def main() -> int:
    report = workshop_report()
    print(json.dumps(report, ensure_ascii=True, indent=2))
    blue = report["blue"]
    return int(
        not blue["control"]["passed"]
        or not all(item["verified"] for item in blue["source_regressions"])
    )


if __name__ == "__main__":
    raise SystemExit(main())

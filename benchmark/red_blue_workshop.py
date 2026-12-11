"""Reproduce the two strategy roles against an in-memory VEGA training model."""

import json

from app.knowledge import search
from vega.common.workshops.access_control import evaluate_access_control


def workshop_report() -> dict:
    """Red reads fixed observations. Blue evaluates the protected training model."""
    reference = search("CWE-862", limit=1)[0]
    return {
        "scope": "synthetic_offline",
        "red": {
            "role": "analyze_saved_observations",
            "baseline": evaluate_access_control(reference=True),
            "interpretation": "Проверьте, где сервер связывает право с владельцем записи.",
        },
        "blue": {
            "role": "verify_defensive_policy",
            "control": evaluate_access_control(),
            "recommendation": reference.guidance,
            "reference": {"id": reference.id, "url": reference.url},
        },
        "provenance": "Stepan Gaponov, 70499a8, VEGA defensive access-control workshop",
    }


if __name__ == "__main__":
    print(json.dumps(workshop_report(), ensure_ascii=True, indent=2))

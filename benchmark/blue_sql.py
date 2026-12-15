"""Verify one SQL parameter-binding fix with static and behavioral controls."""

import json
import sqlite3
from contextlib import closing
from inspect import getsource
from pathlib import Path
from tempfile import TemporaryDirectory

from app.knowledge import search
from app.semgrep import parse_semgrep_json, run_semgrep
from benchmark.measurements import save_measurement
from benchmark.owasp_python import analyzer_metadata

RULE = "python-sql-tainted-execute"


def before(request, connection):
    name = request.args.get("name")
    return connection.execute(
        f"SELECT name FROM inventory WHERE name = '{name}'"
    ).fetchone()


def after(request, connection):
    name = request.args.get("name")
    return connection.execute(
        "SELECT name FROM inventory WHERE name = ?", (name,)
    ).fetchone()


def _control(lookup, name: str) -> bool:
    from types import SimpleNamespace

    with closing(sqlite3.connect(":memory:")) as connection:
        connection.execute("CREATE TABLE inventory(name TEXT)")
        connection.execute("INSERT INTO inventory VALUES (?)", (name,))
        try:
            return lookup(SimpleNamespace(args={"name": name}), connection) == (name,)
        except sqlite3.OperationalError:
            return False


def evaluate() -> dict:
    reference = search("CWE-89", limit=1)[0]
    results = {}
    with TemporaryDirectory() as working:
        root = Path(working)
        for lookup in (before, after):
            stage = lookup.__name__
            path = root / f"{stage}.py"
            path.write_text(getsource(lookup), encoding="utf-8")
            output = root / f"{stage}.json"
            run_semgrep(path, output, rule_ids=(RULE,))
            findings = parse_semgrep_json(output)
            version = json.loads(output.read_text(encoding="utf-8"))["version"]
            results[stage] = {
                "static_matches": len(findings),
                "ordinary_name_preserved": _control(lookup, "Ada"),
                "apostrophe_name_preserved": _control(lookup, "O'Reilly"),
            }
    return {
        "dataset": "Blue: SQLite parameter-binding fix",
        "version": "1",
        "conditions": "Fixed synthetic source and in-memory SQLite. No network or attack inputs.",
        "analyzer": {**analyzer_metadata(version), "rules": [RULE]},
        "reference": {"id": reference.id, "url": reference.url},
        "recommendation": reference.guidance,
        "controls": results,
        "verified": results
        == {
            "before": {
                "static_matches": 1,
                "ordinary_name_preserved": True,
                "apostrophe_name_preserved": False,
            },
            "after": {
                "static_matches": 0,
                "ordinary_name_preserved": True,
                "apostrophe_name_preserved": True,
            },
        },
    }


if __name__ == "__main__":
    result = evaluate()
    save_measurement("defensive_regression", result)
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["verified"] else 1)

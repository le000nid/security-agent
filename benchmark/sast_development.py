"""Reproduce synthetic development controls without running their source."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

from app.semgrep import run_semgrep
from benchmark.measurements import save_measurement
from benchmark.owasp_python import RULE_MAP, analyzer_metadata, score_cases

CASES = {
    "sqli": {
        "cli_query": (
            True,
            'query = input()\nconnection.execute(f"SELECT name FROM inventory WHERE name = {query}")',
        ),
        "json_statement": (
            True,
            'text = request.get_json()["statement"]\nconnection.executescript(text)',
        ),
        "bound_values": (
            False,
            'connection.execute("SELECT name FROM inventory WHERE name = ?", (input(),))',
        ),
        "chosen_identifier": (
            False,
            'column = "quantity" if input() == "stock" else "name"\nconnection.execute(f"SELECT {column} FROM inventory")',
        ),
    },
    "cmdi": {
        "cli_shell": (True, "import subprocess\nsubprocess.run(input(), shell=True)"),
        "dynamic_program": (
            True,
            'import subprocess\nsubprocess.run([request.values.get("program")])',
        ),
        "fixed_shell": (
            False,
            'import subprocess\nsubprocess.run("printf ok", shell=True)',
        ),
        "validated_operand": (
            False,
            'import subprocess\nimport ipaddress\naddress = str(ipaddress.ip_address(request.args.get("address")))\nsubprocess.run(["ping", address])',
        ),
    },
    "deserialization": {
        "request_pickle": (True, "import pickle\npickle.loads(request.get_data())"),
        "cli_pickle": (
            True,
            'import sys\nfrom pickle import load\nload(open(sys.argv[1], "rb"))',
        ),
        "program_literal": (False, 'import pickle\npickle.loads(b"example")'),
        "data_only": (False, "import json\njson.loads(request.get_data())"),
    },
}


def evaluate() -> dict:
    with TemporaryDirectory() as working:
        work = Path(working)
        source = work / "source"
        source.mkdir()
        cases = {}
        for category, examples in CASES.items():
            for name, (expected, code) in examples.items():
                (source / f"{name}.py").write_text(code + "\n", encoding="utf-8")
                cases[name] = category, expected
        raw = work / "raw.json"
        rule_ids = tuple(sorted(set.union(*RULE_MAP.values())))
        run_semgrep(source, raw, rule_ids=rule_ids)
        results, version = score_cases(raw, cases)
    return {
        "dataset": "Security Agent Python development controls",
        "version": "1",
        "analyzer": analyzer_metadata(version),
        "conditions": "Synthetic development controls; balanced categories; source never executed.",
        "cases": len(cases),
        "by_category": results,
    }


if __name__ == "__main__":
    result = evaluate()
    save_measurement("detector_accuracy", result)
    print(json.dumps(result, indent=2))
    raise SystemExit(
        any(value["fp"] or value["fn"] for value in result["by_category"].values())
    )

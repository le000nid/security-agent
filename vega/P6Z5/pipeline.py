import json
import re
import sys
from decimal import Decimal

from archive_check import package_files
from normalize import format_findings


QUERY_OPERATORS = {"$ne", "$gt", "$in", "$regex"}
DATA_LINE = re.compile(r"DATA\|([A-Z0-9_]{1,12})\|([a-z]{1,12})")
TEMPLATE_SYNTAX = re.compile(
    r"(?:[A-Za-z0-9 .,;:!?/_-]|\{\{[a-z][a-z0-9_]{0,15}\}\})+\Z"
)
PLACEHOLDER = re.compile(r"\{\{([a-z][a-z0-9_]{0,15})\}\}")
VARIABLE_NAME = re.compile(r"[a-z][a-z0-9_]{0,15}\Z")
VARIABLE_VALUE = re.compile(r"[A-Za-z0-9 _-]{0,32}\Z")


def structurally_equal(left, right):
    """Compare JSON values recursively without coercing their types."""
    if type(left) is not type(right):
        return False
    if isinstance(left, list):
        return len(left) == len(right) and all(
            structurally_equal(a, b) for a, b in zip(left, right)
        )
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            structurally_equal(left[key], right[key]) for key in left
        )
    return left == right


def password_kind(login):
    password = login["password"]
    if (login["user"] == "admin"
            and isinstance(password, dict)
            and QUERY_OPERATORS.intersection(password)):
        return "operator"
    return "literal"


def evidence_ids(document, selector):
    ids = set()
    for record in document.split("\n"):
        match = DATA_LINE.fullmatch(record)
        if match is not None and match.group(2) == selector:
            ids.add(match.group(1))
    return ",".join(sorted(ids)) if ids else "NONE"


def trusted_role(principal, role_registry):
    matches = [entry for entry in role_registry if entry["id"] == principal["id"]]
    if len(matches) != 1:
        return "invalid"
    role = matches[0]["role"]
    return role if role in {"admin", "analyst", "guest"} else "invalid"


def render_template(template, variables):
    """Validate all input, then replace placeholders exactly once."""
    if (not isinstance(template, str) or not 1 <= len(template) <= 80
            or TEMPLATE_SYNTAX.fullmatch(template) is None
            or not isinstance(variables, dict)):
        return None
    for name, value in variables.items():
        if (VARIABLE_NAME.fullmatch(name) is None
                or not isinstance(value, str)
                or VARIABLE_VALUE.fullmatch(value) is None):
            return None
    for match in PLACEHOLDER.finditer(template):
        if match.group(1) not in variables:
            return None
    result = PLACEHOLDER.sub(lambda match: variables[match.group(1)], template)
    return result if len(result) <= 120 else None


def main():
    report = json.load(sys.stdin, parse_int=Decimal, parse_float=Decimal)
    print("FINDINGS=" + format_findings(report))
    print("PASSWORD=" + password_kind(report["login"]))
    comparison = report["comparison"]
    result = structurally_equal(comparison["left"], comparison["right"])
    print("COMPARE=" + ("equal" if result else "different"))
    request = report["request"]
    print("ACTION=" + request["action"])
    print("EVIDENCE=" + evidence_ids(report["document"], request["selector"]))
    role = trusted_role(report["principal"], report["role_registry"])
    print("ROLE=" + role)
    allowed = role == "admin" or (role == "analyst" and request["action"] == "audit")
    print("AUTH=" + ("allow" if allowed else "deny"))
    files = package_files(report.get("archive_b64"))
    print("PACKAGE=" + ("safe" if files is not None else "unsafe"))
    print("FILES=" + (",".join(files) if files is not None else "NONE"))
    rendered = render_template(report.get("template"), report.get("variables"))
    print("TEMPLATE=" + ("ok" if rendered is not None else "reject"))
    print("RENDER=" + (rendered if rendered is not None else "NONE"))


if __name__ == "__main__":
    main()
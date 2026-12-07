import json
import re
import sys
from pathlib import Path


HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
ORIGIN = re.compile(
    rf"https://({HOST_LABEL}(?:\.{HOST_LABEL})*)(?::([0-9]+))?",
    re.ASCII | re.IGNORECASE,
)


def normalize_origin(origin):
    match = ORIGIN.fullmatch(origin)
    if match is None:
        return None

    host, port = match.groups()
    if port is None:
        return host.lower(), 443

    digits = port.lstrip("0")
    if not digits or len(digits) > 5:
        return None
    number = int(digits)
    if number > 65535:
        return None

    return host.lower(), number


def solve(data):
    policy = data.get("cors_policy", {})
    allowed = {normalize_origin(origin) for origin in policy.get("allowed", [])}
    decisions = []
    allowed_indices = []
    for index, request in enumerate(data.get("cors_requests", []), start=1):
        origin = normalize_origin(request["origin"])
        if origin is not None and origin in allowed and (
            not request["credentials"] or policy["allow_credentials"]
        ):
            decisions.append("ALLOW")
            allowed_indices.append(str(index))
        else:
            decisions.append("DENY")

    return f"CORS={','.join(decisions) or 'NONE'}\nALLOWED={','.join(allowed_indices) or 'NONE'}\n"


if __name__ == "__main__":
    raw = b"" if sys.stdin.isatty() else sys.stdin.buffer.read()
    if not raw:
        raw = Path("input.txt").read_bytes()
    data = json.loads(raw.decode("utf-8-sig"))
    sys.stdout.buffer.write(solve(data).encode("ascii"))

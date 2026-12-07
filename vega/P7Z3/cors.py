import json
import os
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


def read_input():
    if len(sys.argv) > 1:
        return Path(sys.argv[1]).read_bytes()

    if not sys.stdin.isatty():
        raw = sys.stdin.buffer.read()
        if raw.strip():
            return raw

    explicit = os.environ.get("VEGA_INPUT_FILE") or os.environ.get("INPUT_FILE")
    if explicit:
        return Path(explicit).read_bytes()

    roots = [Path.cwd(), Path(__file__).resolve().parent]
    if task_dir := os.environ.get("VEGA_TASK_DIR"):
        roots.extend((Path(task_dir), Path(task_dir) / "materials"))
    for root in dict.fromkeys(roots):
        for name in ("input.txt", "input.json"):
            path = root / name
            if path.is_file():
                raw = path.read_bytes()
                if raw.strip():
                    return raw

    return b""


if __name__ == "__main__":
    data = json.loads((read_input() or b"{}").decode("utf-8-sig"))
    sys.stdout.buffer.write(solve(data).encode("ascii"))

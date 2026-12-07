import hashlib
import json
import os
import sys
from pathlib import Path


def classify(password, breached):
    if any(not "!" <= char <= "~" for char in password):
        return "INVALID"
    if hashlib.sha1(password.encode("ascii")).hexdigest().upper() in breached:
        return "BREACHED"
    if not 12 <= len(password) <= 64:
        return "LENGTH"

    classes = (
        any(char.islower() for char in password),
        any(char.isupper() for char in password),
        any(char.isdigit() for char in password),
        any(not char.isalnum() for char in password),
    )
    return "STRONG" if sum(classes) >= 3 else "CLASSES"


def solve(data):
    breached = set(data.get("breached_sha1", []))
    categories = [classify(password, breached) for password in data.get("password_candidates", [])]
    strong = [str(index) for index, category in enumerate(categories, 1) if category == "STRONG"]
    return f"PASSWORDS={','.join(categories) or 'NONE'}\nSTRONG={','.join(strong) or 'NONE'}\n"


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

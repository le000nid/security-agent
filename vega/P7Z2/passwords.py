import hashlib
import json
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


if __name__ == "__main__":
    raw = b"" if sys.stdin.isatty() else sys.stdin.buffer.read()
    if not raw:
        raw = Path("input.txt").read_bytes()
    data = json.loads(raw.decode("utf-8-sig"))
    sys.stdout.buffer.write(solve(data).encode("ascii"))

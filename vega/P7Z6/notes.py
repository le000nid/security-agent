import json
import os
import sys
from pathlib import Path


HTML_ENTITIES = str.maketrans({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
    "\n": "<br>",
})


def solve(data):
    action = data["note_action"]
    text = data["note_text"]

    if len(text) > 80 or any(
        (character < "\x20" and character != "\n") or character == "\x7f"
        for character in text
    ):
        return f"ADMIN_ACTION={action}\nNOTE_STATUS=REJECT\nNOTE_HTML=NONE\n"

    html = text.translate(HTML_ENTITIES) if text else "EMPTY"
    return f"ADMIN_ACTION={action}\nNOTE_STATUS=OK\nNOTE_HTML={html}\n"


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
    data = json.loads(read_input().decode("utf-8-sig"))
    sys.stdout.buffer.write(solve(data).encode("utf-8"))

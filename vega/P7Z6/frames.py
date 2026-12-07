import json
import os
import re
import sys
from pathlib import Path


HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
ORIGIN = re.compile(rf"https://{HOST_LABEL}(?:\.{HOST_LABEL})*")


def allows_embedding(site, page):
    parent = page["parent"]
    ancestors = []
    for directive in page["csp"].split(";"):
        words = directive.split()
        if words and words[0] == "frame-ancestors":
            ancestors.append(words[1:])

    if not ancestors:
        xfo = page["xfo"]
        return xfo == "" or (xfo == "SAMEORIGIN" and parent == site)

    if len(ancestors) != 1 or not ancestors[0]:
        return False

    sources = ancestors[0]
    if "'none'" in sources:
        return False
    if any(source != "'self'" and ORIGIN.fullmatch(source) is None for source in sources):
        return False

    return parent in sources or ("'self'" in sources and parent == site)


def solve(data):
    decisions = []
    blocked = []
    for index, page in enumerate(data.get("embed_pages", []), start=1):
        if allows_embedding(data["embed_site"], page):
            decisions.append("ALLOW")
        else:
            decisions.append("DENY")
            blocked.append(str(index))

    return f"FRAME={','.join(decisions) or 'NONE'}\nBLOCKED={','.join(blocked) or 'NONE'}\n"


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

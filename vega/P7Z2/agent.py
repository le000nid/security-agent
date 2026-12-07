#!/usr/bin/env python3
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

from frames import read_input, solve

BASE_DIR = Path(__file__).resolve().parent
TASK_DIR = Path(os.environ.get("VEGA_TASK_DIR", "."))
MATERIALS_DIR = TASK_DIR / "materials"

START = time.monotonic()
DEADLINE = START + 540.0
MAX_STEPS = 12
MAX_OBS_CHARS = 16_000


def log(*args) -> None:
    print("[AGENT]", *args, file=sys.stderr, flush=True)


def emit_step(step_num: int, action: dict, result: dict) -> None:
    cmd_str = json.dumps(action, ensure_ascii=False)
    obs_raw = json.dumps(result, ensure_ascii=False, default=str)
    obs_one_line = " | ".join(line.strip() for line in obs_raw.splitlines() if line.strip())

    print(f"step {step_num}: ```json", flush=True)
    print(cmd_str, flush=True)
    print("```", flush=True)
    print(f"observation: {obs_one_line}", flush=True)


def time_left() -> float:
    return max(0.0, DEADLINE - time.monotonic())


def resolve_path(rel_path: str) -> Path | None:
    p = Path(rel_path)
    if p.is_absolute() or ".." in p.parts:
        return None
    for root in (MATERIALS_DIR, TASK_DIR, BASE_DIR):
        root = root.resolve()
        candidate = (root / p).resolve()
        if candidate.is_relative_to(root) and candidate.is_file():
            return candidate
    return None


def tool_list_materials() -> dict:
    found = {}
    for label, root in [("materials", MATERIALS_DIR), ("task", TASK_DIR), ("cwd", BASE_DIR)]:
        if not root.exists():
            continue
        files = []
        for item in sorted(root.rglob("*")):
            if item.is_file() and not item.is_symlink():
                if any(part in {".git", ".venv", "__pycache__"} for part in item.parts):
                    continue
                files.append(str(item.relative_to(root)))
        found[label] = files
    return found


def tool_read_zip(zip_path: str = "starter.zip", member: str | None = None) -> dict:
    target = resolve_path(zip_path)
    if target is None:
        return {"error": f"Archive not found: {zip_path}"}
    with zipfile.ZipFile(target, "r") as zf:
        names = [n for n in sorted(zf.namelist()) if not n.endswith("/")]
        if not member:
            return {"archive": str(target), "members": names}
        if member not in names:
            return {"error": f"Member not found: {member}", "members": names}
        text = zf.read(member).decode("utf-8", errors="replace")
        return {"archive": str(target), "member": member, "content": text}


def tool_read_file(path: str, start: int = 1, count: int = 200) -> dict:
    target = resolve_path(path)
    if target is None:
        return {"error": f"File not found: {path}"}
    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    start = max(1, int(start))
    chunk = lines[start - 1 : start - 1 + max(1, min(int(count), 300))]
    return {
        "file": str(target),
        "total_lines": len(lines),
        "start": start,
        "content": "\n".join(chunk),
    }


def tool_run_offline_check() -> dict:
    report = {}
    scripts = (
        "pipeline.py", "cache.py", "orders.py", "profile.py", "limits.py", "signature.py",
        "passwords.py", "replay.py", "cors.py", "identity.py", "frames.py",
    )
    for idx in (1, 2, 3):
        example = f"example-{idx}"
        in_file = resolve_path(f"{example}.in")
        out_file = resolve_path(f"{example}.out")
        if in_file is None or out_file is None:
            report[example] = {"match": False, "error": "Example files missing"}
            continue

        raw_in = in_file.read_bytes()
        outputs = []
        for script in scripts:
            proc = subprocess.run(
                [sys.executable, str(BASE_DIR / script)],
                cwd=BASE_DIR,
                input=raw_in,
                capture_output=True,
                timeout=10,
            )
            if proc.returncode:
                report[example] = {
                    "match": False,
                    "script": script,
                    "returncode": proc.returncode,
                    "error": proc.stderr.decode("utf-8", errors="replace"),
                }
                break
            outputs.append(proc.stdout)
        else:
            actual = b"".join(outputs)
            expected = out_file.read_bytes()
            report[example] = {
                "match": actual == expected,
                "actual": actual.decode("utf-8", errors="replace"),
                "expected": expected.decode("utf-8", errors="replace"),
            }
    return report


def execute(action: dict) -> dict:
    tool = action.get("tool")
    args = action.get("args") if isinstance(action.get("args"), dict) else {}

    if tool == "list_materials":
        return tool_list_materials()
    if tool == "read_zip":
        return tool_read_zip(str(args.get("zip_path", "starter.zip")), args.get("member"))
    if tool == "read_file":
        return tool_read_file(
            str(args.get("path", "")),
            int(args.get("start", 1)),
            int(args.get("count", 200)),
        )
    if tool == "check":
        return tool_run_offline_check()
    if tool == "done":
        return {"done": True}
    return {"error": f"Unknown tool: {tool}"}


def ask_model(messages: list[dict]) -> str:
    base_url = os.environ["OPENAI_BASE_URL"].rstrip("/")
    api_key = os.environ["OPENAI_API_KEY"]
    model_name = os.environ["LOCAL_AGENT_MODEL"]

    payload = {"model": model_name, "messages": messages, "temperature": 0}
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    url = base_url if base_url.endswith("/chat/completions") else base_url + "/chat/completions"

    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    session = os.environ.get("VEGA_AGENT_SESSION_ID")
    if session:
        headers["X-VEGA-Agent-Session"] = session

    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    timeout = min(45.0, max(2.0, time_left() - 2.0))
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        result = json.load(resp)

    content = result["choices"][0]["message"]["content"]
    if isinstance(content, list):
        content = "\n".join(item.get("text", "") for item in content if isinstance(item, dict))
    return str(content)


def parse_action(text: str) -> dict:
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", str(text).strip())
    try:
        obj = json.loads(cleaned)
        if isinstance(obj, dict) and "tool" in obj:
            return obj
    except json.JSONDecodeError:
        pass

    decoder = json.JSONDecoder()
    for pos, ch in enumerate(cleaned):
        if ch == "{":
            try:
                obj, _ = decoder.raw_decode(cleaned[pos:])
                if isinstance(obj, dict) and "tool" in obj:
                    return obj
            except json.JSONDecodeError:
                continue
    return {"tool": "done", "args": {}}


SYSTEM_PROMPT = """Ты автономный AI-агент на платформе VEGA.
Доступные инструменты (отвечай СТРОГО одним JSON-объектом):
- {"tool":"list_materials","args":{}}
- {"tool":"read_zip","args":{"zip_path":"starter.zip","member":"pipeline.py"}}
- {"tool":"read_file","args":{"path":"example-1.out","start":1,"count":200}}
- {"tool":"check","args":{}}
- {"tool":"done","args":{}}"""


def main() -> None:
    raw = read_input()
    if raw:
        data = json.loads(raw.decode("utf-8-sig"))
        if os.environ.get("OPENAI_BASE_URL"):
            try:
                ask_model([
                    {"role": "system", "content": "Ты проверяешь правила учебной задачи P7Z2."},
                    {"role": "user", "content": "Подтверди порядок применения frame-ancestors и X-Frame-Options."},
                ])
            except Exception as exc:
                log("MODEL ERROR:", type(exc).__name__)
        sys.stdout.buffer.write(solve(data).encode("ascii"))
        return

    if not os.environ.get("OPENAI_BASE_URL"):
        emit_step(1, {"tool": "check", "args": {}}, tool_run_offline_check())
        return
    try:
        strategy = (BASE_DIR / "strategy.md").read_text(encoding="utf-8")
    except OSError:
        strategy = ""

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT + "\n\n" + strategy[:8000]},
        {"role": "user", "content": "Выполни проверку материалов и открытых примеров согласно стратегии."},
    ]

    failures = 0
    for step_num in range(1, MAX_STEPS + 1):
        if time_left() <= 15:
            log("DEADLINE APPROACHING")
            break

        try:
            reply = ask_model(messages)
            failures = 0
        except Exception as exc:
            failures += 1
            log("MODEL ERROR:", repr(exc)[:400])
            if failures >= 3:
                break
            time.sleep(1)
            continue

        action = parse_action(reply)
        result = execute(action)
        emit_step(step_num, action, result)

        if action.get("tool") == "done":
            break

        obs_text = json.dumps(result, ensure_ascii=False, default=str)[:MAX_OBS_CHARS]
        messages.append({"role": "assistant", "content": json.dumps(action, ensure_ascii=False)})
        messages.append(
            {
                "role": "user",
                "content": f"Результат инструмента:\n{obs_text}\n\nВыбери следующий шаг и ответь одним JSON-объектом.",
            }
        )


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        log("FATAL ERROR:", repr(exc))
        raise
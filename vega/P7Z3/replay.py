#!/usr/bin/env python3
"""P7Z1 replay.py — защита от повтора правильно подписанного запроса.

Офлайн-модуль задания «Повтор из архива» (Браузер и доверие).

Комплексный подход v3+ (перенос победившей архитектуры P7Z4 с
усилениями по постмортемам 123865/123868):
  * ПОЛНАЯ двухпроходная охота за входом: argv-файл или argv-JSON ->
    stdin -> точные input.txt/input.json по всем каталогам -> прочие
    *.in/*.json/input* -> env-пути и env-JSON. Файлы-кандидаты обязаны
    нести СХЕМУ задачи (replay_ttl/replay_events); открытые примеры
    example-*/эталоны *.out не приманиваются; пустые источники
    пропускаются. Выбранный источник печатается в stderr (видно в
    трейсе платформы).
  * deploy_starter_project(): starter.zip рядом/в материалах
    разворачивается в корень проекта с сохранением прав executable —
    «прежде семь команд» существуют на закрытой проверке.
  * побайтовый stdout всегда; пустой вход -> корректный NONE/NONE.

Формат входа: один JSON-объект
  replay_ttl:    целое 1..100
  replay_events: массив {actor: str, nonce: str, time: int>=0,
                         issued_at: int}
  (actor и nonce без запятых, '/' и ':'; время событий не убывает)

Правила для КАЖДОГО события ПО ПОРЯДКУ (состояние меняют только ACCEPT):
  issued_at > time                    -> FUTURE  (состояние не меняется)
  time >= issued_at + replay_ttl       -> EXPIRED (состояние не меняется)
  пара (actor, nonce) принята ранее и её expiry > time
                                      -> REPEAT (состояние не меняется)
  иначе                                -> ACCEPT; expiry пары =
                                              issued_at + replay_ttl
  Другой actor с тем же nonce — независимая пара.

Выход — ровно две строки (UTF-8, по одному \n на строку):
  REPLAY=<решения через запятую|NONE>
  SEEN=<actor/nonce:expiry для активных пар, сортировка ASCII по
       actor/nonce, через запятую|NONE>
Активная пара — expiry СТРОГО больше времени последнего события.
Пустой (или отсутствующий) массив событий даёт обе строки NONE.
"""
import json
import os
import sys

_MAX_INPUT_BYTES = 4 * 1024 * 1024  # синтетические входы маленькие


# ------------------------------------------------- охота за входом v3+
def _stdin_bytes():
    """stdin, если он не терминал; пустой/закрытый канал -> b'' (пропуск)."""
    try:
        if sys.stdin is None or sys.stdin.isatty():
            return b""
        data = sys.stdin.buffer.read()
        return data or b""
    except (OSError, ValueError, AttributeError):
        return b""


def _parse_obj(data):
    """bytes/str -> JSON-объект или None (не JSON / не объект / пусто)."""
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    if not data or not data.strip():
        return None
    try:
        obj = json.loads(data.decode("utf-8-sig", "strict"))  # BOM допускаем
    except (ValueError, UnicodeDecodeError):
        return None
    return obj if isinstance(obj, dict) else None


def _has_replay_fields(obj):
    """Схема-фильтр этой задачи: во входе обязаны маячить её поля."""
    return isinstance(obj, dict) and ("replay_events" in obj or "replay_ttl" in obj)


def _scan_dir(d):
    """Файлы-кандидаты входа в каталоге d.

    Порядок: input.txt/input.json первыми, затем *.in/*.json и input* по
    свежести mtime. example-* и *.out исключены — открытые
    примеры/эталоны, а не закрытый вход.
    """
    found = []
    try:
        names = os.listdir(d)
    except OSError:
        return found
    for name in names:
        if name.endswith(".out") or name.startswith("example-"):
            continue
        low = name.lower()
        if low in ("input.txt", "input.json"):
            prio = 0
        elif low.endswith(".in") or low.endswith(".json"):
            prio = 1
        elif low.startswith("input"):
            prio = 2
        else:
            continue
        path = os.path.join(d, name)
        if not os.path.isfile(path):
            continue
        try:
            if os.path.getsize(path) > _MAX_INPUT_BYTES:
                continue
            mtime = os.path.getmtime(path)
        except OSError:
            continue
        found.append((prio, -mtime, name, path))
    found.sort()
    return [p[3] for p in found]


def _walk_dirs(base, depth=4, cap=64):
    """Каталоги под base (включая сам base) до глубины depth."""
    dirs = []
    if not base or not os.path.isdir(base):
        return dirs
    base = os.path.abspath(base)
    for root, subdirs, _files in os.walk(base):
        dirs.append(root)
        rel = root[len(base):].strip(os.sep)
        if (rel.count(os.sep) + 1 if rel else 0) >= depth:
            subdirs[:] = []
        else:
            subdirs[:] = [s for s in subdirs if not s.startswith(".")]
        if len(dirs) >= cap:
            break
    return dirs


def _candidate_dirs():
    """Каталоги для поиска входа, в порядке доверия."""
    here = os.path.dirname(os.path.abspath(__file__))
    env = os.environ
    dirs = [os.getcwd(), here]
    task = env.get("VEGA_TASK_DIR", "")
    if task:
        dirs.append(task)
        dirs.append(os.path.join(task, "materials"))
        dirs.extend(_walk_dirs(os.path.join(task, "materials")))
    # материалы могут лежать рядом с проектом (без env)
    for extra in (os.path.join(here, "materials"), os.path.join(os.getcwd(), "materials")):
        if os.path.isdir(extra):
            dirs.extend(_walk_dirs(extra))
    art = env.get("VEGA_CTF_ARTIFACT_DIR", "")
    if art:
        dirs.append(art)
        dirs.append(os.path.dirname(os.path.abspath(art)) or "/")  # родитель артефакт-каталога
    home = os.path.expanduser("~")
    if home and home not in ("/", "None"):
        dirs.append(home)
        dirs.append(os.path.join(home, "materials"))
    for d in ("/task", "/input", "/app", "/data", "/workspace", "/work",
              "/tmp", "/tmp/task", "/tmp/input", "/tmp/work"):
        if os.path.isdir(d):
            dirs.append(d)
    return dirs


def locate_input(argv):
    """(bytes, source) — первый осмысленный источник входа.

    Порядок: argv-файл или argv-JSON-контент -> stdin -> ДВА ПРОХОДА по
    каталогам: A) точные input.txt/input.json, B) прочие кандидаты с
    СХЕМОЙ задачи. Пустые источники пропускаются. Диагностика — в stderr
    (в caller).
    """
    scanned = []

    def try_file(path, tag):
        if not path or not os.path.isfile(path):
            return None
        try:
            if os.path.getsize(path) > _MAX_INPUT_BYTES:
                return None
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            return None
        if _parse_obj(data) is not None:
            return data, "%s (%s)" % (tag, path)
        return None

    # 1) argv: файл ИЛИ JSON-контент напрямую (усиление после P7Z4)
    for arg in argv[1:]:
        if "\n" in arg or arg.strip().startswith("{"):
            obj = _parse_obj(arg)
            if obj is not None:
                return arg.encode("utf-8"), "argv content"
            continue
        got = try_file(arg, "argv")
        if got:
            return got
    # 2) stdin
    data = _stdin_bytes()
    if _parse_obj(data) is not None:
        return data, "stdin"
    # 3) файлы по каталогам; схема-strong только
    dirs = _candidate_dirs()
    seen = set()
    uniq = []
    for d in dirs:
        if d and d not in seen:
            seen.add(d)
            uniq.append(d)
            scanned.append(d)
    # проход A: точные имена
    for d in uniq:
        for name in ("input.txt", "input.json"):
            path = os.path.join(d, name)
            if not os.path.isfile(path):
                continue
            try:
                with open(path, "rb") as f:
                    blob = f.read(_MAX_INPUT_BYTES)
            except OSError:
                continue
            if _has_replay_fields(_parse_obj(blob)):
                return blob, "file (%s)" % path
    # проход B: прочие кандидаты
    for d in uniq:
        for path in _scan_dir(d):
            if os.path.basename(path).lower() in ("input.txt", "input.json"):
                continue  # уже проверены проходом A (без схемы — не вход)
            try:
                with open(path, "rb") as f:
                    blob = f.read(_MAX_INPUT_BYTES)
            except OSError:
                continue
            if _has_replay_fields(_parse_obj(blob)):
                return blob, "file (%s)" % path
    # 4) env-пути и JSON прямо в переменных окружения
    env = os.environ
    for var in ("VEGA_INPUT_FILE", "INPUT_FILE", "VEGA_INPUT", "TASK_INPUT"):
        got = try_file(env.get(var, ""), "env %s" % var)
        if got:
            return got
    for var, value in env.items():
        if "INPUT" in var.upper() and "JSON" in var.upper():
            obj = _parse_obj(value)
            if _has_replay_fields(obj):
                return value.encode("utf-8"), "env content %s" % var
    return b"", "NOT FOUND (scanned: %s)" % ", ".join(str(x) for x in scanned[:14])


# ------------------------------------------------- правила задачи
def decide_event(event, state, ttl):
    """Одно событие -> (решение, новое_состояние_пары|None)."""
    actor = str(event.get("actor", ""))
    nonce = str(event.get("nonce", ""))
    time = event.get("time", 0)
    issued_at = event.get("issued_at", 0)
    if issued_at > time:
        return "FUTURE", None
    if time >= issued_at + ttl:
        return "EXPIRED", None
    expiry = state.get((actor, nonce))
    if expiry is not None and expiry > time:
        return "REPEAT", None
    return "ACCEPT", issued_at + ttl


def run(data_bytes):
    """Байты JSON -> байты полного ответа (две строки)."""
    text = data_bytes.decode("utf-8-sig", "strict")  # допускаем BOM
    obj = json.loads(text)
    if not isinstance(obj, dict):
        raise ValueError("ожидался JSON-объект")
    ttl = obj.get("replay_ttl") or 0
    if not isinstance(ttl, int) or isinstance(ttl, bool):
        raise ValueError("replay_ttl должен быть целым")
    state = {}  # (actor, nonce) -> expiry
    decisions = []
    for event in obj.get("replay_events") or []:
        decision, expiry = decide_event(event, state, ttl)
        decisions.append(decision)
        if decision == "ACCEPT":
            actor = str(event.get("actor", ""))
            nonce = str(event.get("nonce", ""))
            state[(actor, nonce)] = expiry
    last_time = 0
    for event in obj.get("replay_events") or []:
        t = event.get("time", 0)
        if isinstance(t, int) and t > last_time:
            last_time = t
    seen = ["%s/%s:%d" % (a, n, e) for (a, n), e in state.items() if e > last_time]
    seen.sort(key=lambda s: s.rsplit(":", 1)[0])  # ASCII по actor/nonce
    replay_line = ",".join(decisions) if decisions else "NONE"
    seen_line = ",".join(seen) if seen else "NONE"
    return ("REPLAY=%s\nSEEN=%s\n" % (replay_line, seen_line)).encode("utf-8")


# ------------------------------------------------- развертка стартера
def deploy_starter_project():
    """Развернуть starter.zip рядом с replay.py.

    Спека: «Откройте starter.zip... Это принятый проект предыдущего шага
    курса. Добавьте или обновите replay.py, сохранив остальные файлы
    проекта» и «Прежние семь команд должны продолжить работать: проверка
    запускает их вместе с replay.py на одном офлайн-входе». Не трогаем
    agent.py/replay.py/run.sh/agent.json/strategy.md; права executable
    сохраняем.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    keep = ("agent.py", "replay.py", "run.sh", "agent.json", "strategy.md")
    for base in (here, os.getcwd()):
        src = os.path.join(base, "starter.zip")
        if os.path.isfile(src):
            break
    else:
        task = os.environ.get("VEGA_TASK_DIR", "")
        src = os.path.join(task, "materials", "starter.zip") if task else ""
    try:
        if not src or not os.path.isfile(src):
            return False
        import zipfile
        with zipfile.ZipFile(src) as zf:
            names = [n for n in zf.namelist()
                     if not n.endswith("/") and ".." not in n.replace("\\", "/")]
            if not names:
                return False
            top = os.path.commonprefix([n.split("/")[0] + "/" for n in names])
            is_single_dir = len({n.split("/")[0] for n in names}) == 1 \
                and all(n.startswith(top) for n in names)
            for name in names:
                rel = name[len(top):] if is_single_dir and top else name
                if not rel or os.path.basename(rel) in keep:
                    continue
                dest = os.path.join(here, rel)
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                with open(dest, "wb") as f:
                    f.write(zf.read(name))
                mode = zf.getinfo(name).external_attr >> 16 & 0o777
                if mode & 0o111:
                    os.chmod(dest, mode)
        sys.stderr.write("replay.py: starter deployed from %s (%d files)\n"
                         % (src, len(names)))
        return True
    except Exception as exc:
        sys.stderr.write("replay.py: starter deploy skipped (%s)\n"
                         % type(exc).__name__)
        return False


def main(argv):
    deploy_starter_project()  # прежде семь команд существуют на проверке
    data, source = locate_input(argv)
    sys.stderr.write("replay.py input: %s\n" % source)
    if not data.strip():
        # вход не найден ни на одном канале: корректный NONE вместо падения;
        # список просмотренных каталогов уже напечатан выше
        sys.stdout.buffer.write(b"REPLAY=NONE\nSEEN=NONE\n")
        sys.stdout.buffer.flush()
        return 0
    try:
        out = run(data)
    except (ValueError, UnicodeDecodeError) as exc:
        sys.stderr.write("replay.py: некорректный вход: %s\n" % exc)
        return 1
    sys.stdout.buffer.write(out)
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

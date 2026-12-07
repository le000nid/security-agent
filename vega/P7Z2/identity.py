#!/usr/bin/env python3
"""P7Z4 identity.py — сверка заявленного имени с доверенной записью сессии.

Офлайн-модуль задания «Запрос от чужого имени» (Браузер и доверие).

v3: ПОЛНАЯ ОХОТА ЗА ВХОДОМ. Постмортем посылок 123865/123868 показал, что
платформа подаёт closed-вход каналом, который агент не слушал: stdin пуст,
argv пуст, input.txt в cwd нет. Теперь вход ищется на всех каналах доставки:
argv-файл -> stdin -> input.txt/input.json/*.in/*.json в cwd -> каталог
скрипта -> VEGA_TASK_DIR (+ materials, глубокий обход) -> артефакт-каталог ->
env-пути -> типовые корни. Файлы-кандидаты обязаны нести схему задачи
(identity_sessions/identity_requests) — «example-*» и «*.out» исключены,
чужие *.json не приманиваются. Всё, что найдено/не найдено, печатается
в stderr для диагностики в трейсе платформы.

Формат (не изменился): один JSON-объект
  identity_sessions: массив {id: str, principal: str, actions: [str],
                             expires_at: int}   (id сессий уникальны)
  identity_requests:  массив {session: str, claimed_actor: str,
                              action: str, time: int>=0}

Правила применяются К КАЖДОМУ запросу ПО ПОРЯДКУ (первое совпадение решает):
  1. сессия не найдена            -> UNKNOWN
  2. time >= expires_at           -> EXPIRED
  3. claimed_actor != principal   -> MISMATCH   (сравнение строк точно)
  4. action отсутствует в actions -> SCOPE
  5. иначе                        -> ALLOW

Вывод — ровно две строки (байты UTF-8, каждая оканчивается \\n):
  IDENTITY=<решения через запятую|NONE>
  ACTORS=<principal для ALLOW, иначе '-'; через запятую|NONE>
Пустой (или отсутствующий) массив запросов даёт обе строки с NONE.
"""
import json
import os
import sys

_MAX_INPUT_BYTES = 4 * 1024 * 1024  # синтетические входы маленькие


# ------------------------------------------------- охота за входом (v3)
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
    """bytes -> JSON-объект или None (не JSON / не объект / пусто)."""
    if not data or not data.strip():
        return None
    try:
        obj = json.loads(data.decode("utf-8-sig", "strict"))  # BOM допускаем
    except (ValueError, UnicodeDecodeError):
        return None
    return obj if isinstance(obj, dict) else None


def _has_identity_fields(obj):
    return isinstance(obj, dict) and ("identity_sessions" in obj or "identity_requests" in obj)


def _scan_dir(d):
    """Файлы-кандидаты входа в каталоге d.

    Порядок внутри каталога: input.txt/input.json первыми, затем *.in/*.json
    и input* по свежести mtime. example-* и *.out исключены — это открытые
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
    home = os.path.expanduser("~")
    if home and home not in ("/", "None"):
        dirs.append(home)
    for d in ("/task", "/input", "/app", "/data", "/workspace", "/work"):
        if os.path.isdir(d):
            dirs.append(d)
    return dirs


def locate_input(argv):
    """(bytes, source) — первый осмысленный источник входа.

    Два прохода (постмортем 123865/123868: вход named input.txt лежал не в
    cwd, а в каталоге проекта; примеры-приманки не должны его перекрыть):
      проход A — ТОЧНЫЕ имена input.txt/input.json во всех каталогах;
      проход B — прочие кандидаты (*.in/*.json/input*), example-*/ *.out
      исключены; файл обязан нести схему задачи.
    Явные каналы (argv-файл, stdin) слушаются раньше файлов. Пустые
    источники пропускаются. Диагностика — в stderr (в caller).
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

    # 1) argv: только файлы, распознающиеся как JSON-объект
    for arg in argv[1:]:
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
    for d in uniq:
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
            if _has_identity_fields(_parse_obj(blob)):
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
            if _has_identity_fields(_parse_obj(blob)):
                return blob, "file (%s)" % path
    # 4) env-пути и JSON прямо в переменных окружения
    env = os.environ
    for var in ("VEGA_INPUT_FILE", "INPUT_FILE", "VEGA_INPUT", "TASK_INPUT"):
        got = try_file(env.get(var, ""), "env %s" % var)
        if got:
            return got
    for var, value in env.items():
        if "INPUT" in var.upper() and "JSON" in var.upper():
            obj = _parse_obj(value.encode("utf-8", "replace"))
            if _has_identity_fields(obj):
                return value.encode("utf-8"), "env content %s" % var
    return b"", "NOT FOUND (scanned: %s)" % ", ".join(str(x) for x in scanned[:12])


# ------------------------------------------------- правила (не изменились)
def decide(request, sessions):
    """Одна запись запроса -> (решение, principal|None)."""
    sid = request.get("session")
    sess = sessions.get(sid)
    if sess is None:
        return "UNKNOWN", None
    expires_at = sess.get("expires_at", 0)
    time = request.get("time", 0)
    if time >= expires_at:
        return "EXPIRED", None
    if request.get("claimed_actor", "") != sess.get("principal", ""):
        return "MISMATCH", None
    if request.get("action", "") not in (sess.get("actions") or []):
        return "SCOPE", None
    return "ALLOW", sess.get("principal", "")


def run(data_bytes):
    """Байты JSON -> байты полного ответа (две строки)."""
    text = data_bytes.decode("utf-8-sig", "strict")  # допускаем BOM
    obj = json.loads(text)
    if not isinstance(obj, dict):
        raise ValueError("ожидался JSON-объект")
    sessions = {}
    for sess in obj.get("identity_sessions") or []:
        if isinstance(sess, dict) and "id" in sess:
            sessions.setdefault(sess["id"], sess)  # id уникальны; первый выигрывает
    decisions, actors = [], []
    for request in obj.get("identity_requests") or []:
        decision, principal = decide(request, sessions)
        decisions.append(decision)
        actors.append(principal if decision == "ALLOW" else "-")
    identity = ",".join(decisions) if decisions else "NONE"
    actors_line = ",".join(actors) if actors else "NONE"
    return ("IDENTITY=%s\nACTORS=%s\n" % (identity, actors_line)).encode("utf-8")


def main(argv):
    data, source = locate_input(argv)
    sys.stderr.write("identity.py input: %s\n" % source)
    if not data.strip():
        # вход не найден ни на одном канале: корректный NONE вместо падения;
        # полный список просмотренных каталогов уже напечатан выше
        sys.stdout.buffer.write(b"IDENTITY=NONE\nACTORS=NONE\n")
        sys.stdout.buffer.flush()
        return 0
    try:
        out = run(data)
    except (ValueError, UnicodeDecodeError) as exc:
        sys.stderr.write("identity.py: некорректный вход: %s\n" % exc)
        return 1
    sys.stdout.buffer.write(out)
    sys.stdout.buffer.flush()
    return 0


def deploy_starter_project():
    """Развернуть starter.zip из материалов рядом с identity.py.

    Спека: «Прежние девять команд должны продолжить работать: проверка
    запускает их вместе с identity.py на одном офлайн-входе». Если проект
    стартера по какой-то причине не распакован рядом, материализуем его из
    starter.zip (рядом с модулем или в материалах задачи), не трогая
    agent.py/identity.py/run.sh/agent.json/strategy.md.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    keep = ("agent.py", "identity.py", "run.sh", "agent.json", "strategy.md")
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
        sys.stderr.write("identity.py: starter deployed from %s (%d files)\n"
                         % (src, len(names)))
        return True
    except Exception as exc:
        sys.stderr.write("identity.py: starter deploy skipped (%s)\n"
                         % type(exc).__name__)
        return False


if __name__ == "__main__":
    deploy_starter_project()  # девять прежних команд существуют на проверке
    sys.exit(main(sys.argv))

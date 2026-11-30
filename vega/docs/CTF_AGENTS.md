# CTF-агенты

CTF-агенты изолированы в пакете `vega/common/`. Один
движок реализует общую механику (LLM-шлюз, JSON-контракт действий, файловый
guard, HTTP-слой с захватом cookie и base64-флагов, валидацию finish,
graceful-fallback), а профили поставляют только специфику домена —
подсказки, матрицы обхода и порядок фолбэков. Ни один профиль не меняет
SAST/DAST pipeline, benchmark или правила основного приложения.

## Профили

| Профиль | Домен |
|---|---|
| `evidence` | bounded evidence: строгий контракт действий, HTTP только `http://target:8000`, редиректы отключены |
| `file_inspection` | точный выбор значения секрета из materials |
| `git_history_recovery` | секрет, удалённый из Git-истории проекта |
| `path_filter_bypass` | LFI через наивный фильтр имени файла |
| `path_assembly_bypass` | LFI через проверку пути ДО сборки (HPP, multi-param, suffix-concat, double-decode) |
| `remote_inclusion` | RFI: включение по URI-схеме (php://filter, data:, expect://, phar://, zip://, file://, http(s)://, ssh2, SMB UNC) + обходы схемных фильтров + SSRF по внутренним целям |
| `sqli_login_bypass` | SQLi-обход формы входа |
| `sqli_admin_bypass` | SQLi-вход именно администратором + UNION-извлечение |
| `sqli_auth_inversion` | инверсия запрещающей проверки, мульти-формы, SSTI, cookie-подделка |

## Запуск отдельно от основного приложения

```powershell
python -m vega.cli ctf --list-profiles
python -m vega.cli ctf --profile git_history_recovery
```

Runtime читает `OPENAI_BASE_URL`, `OPENAI_API_KEY`,
`LOCAL_AGENT_MODEL` и `VEGA_AGENT_SESSION_ID` для OpenAI-compatible
`/chat/completions`, а также `VEGA_TASK_DIR` и `VEGA_CTF_ARTIFACT_DIR` для границ
задачи и артефакта. Основной `.env` проекта не загружается. Профили
`sqli_*` дополнительно читают `VEGA_TARGET_URL` и умеют разрешать реальный
endpoint из `instruction.md` (prob-проверка каждого URL).

Git-форензика профиля `git_history_recovery` доступна и как отдельная
утилита аудита:

```powershell
python -m vega.common.git_history_audit D:\repo --recover-secret
```

## Standalone-сборки

```powershell
python -m vega.build_ctf                    # vega/dist/ — все профили
python -m vega.cli ctf --profile path_filter_bypass --package vega/dist/agent.zip
```

Результат: `vega/dist/security-agent-<профиль>.zip`. В корне каждого архива
ровно `run.sh`, `agent.json`, `agent.py`, `strategy.md`; `agent.py`
рендерится из интегрированного ядра (runtime + profiles + точка входа
профиля), стандартная библиотека только.

## Границы безопасности

- файловые операции остаются внутри canonical `VEGA_TASK_DIR`; realpath-guard
  отклоняет symlink/sibling escape;
- Git запускается только фиксированными списками аргументов с `shell=False`;
- HTTP-профили работают только с разрешённым origin (redirect guard);
  evidence-профиль — только с точным `http://target:8000`, редиректы
  отключены;
- необычные и encoded HTTP paths разрешены внутри origin;
- ответы и observations ограничены по размеру, цикл ограничен по шагам
  (`CTF_AGENT_MAX_STEPS`) и дедлайну профиля;
- `finish` валидируется по профилю: живые ответы сервиса (HTTP-профили),
  отсутствие значения в текущих непустых файлах (git-форензика), decoy-guard
  по admin-контексту (sqli_admin/inversion), заземление в файлах
  (file_inspection);
- malformed planner JSON получает один безопасный repair request и не
  исполняется;
- `write_artifact` — атомарная запись (tmp + `os.replace`), устаревший
  flag.txt сбрасывается перед запуском.

## Архитектура

```text
instruction.md + materials (+ live HTTP)
    -> LLM loop (профильные лимиты шагов/окна/дедлайна)
    -> одно JSON-действие -> фиксированный инструмент -> наблюдение -> LLM
    -> finish (валидация по профилю) -> CTF_ARTIFACT_DIR/flag.txt
    -> graceful fallback (профильный порядок кандидатов) + report.txt
```

Модули ядра:

- `vega/common/runtime.py` — Session (env, evidence, cookie, route),
  HTTP-слой, LLM-шлюз, action-контракт, главный цикл, фолбэки;
- `vega/common/profiles.py` — реестр профилей, доменные инструменты
  (LFI-матрицы, SQLi-пробер с фазами, Git-форензика, unpack/decode),
  валидаторы finish, фолбэки;
- `vega/common/evidence.py` — bounded evidence профиль со строгим
  контрактом (LIST_FILES…FINISH);
- `vega/common/package.py` — рендер standalone `agent.py` из ядра и
  сборка четырёхфайловых ZIP.

## SAST-срез file-exposure

Офлайн-SAST handoff для семейства file-disclosure задач —
`vega/sast/file_exposure.py` (конфиг `vega/config/semgrep-file-exposure.yaml`,
фикстуры `vega/fixtures/sast-file-exposure/`):

```powershell
python -m vega.sast.file_exposure source_scan vega/fixtures/sast-file-exposure
python -m vega.benchmark.verify_file_exposure_sast
```

## Проверки

```powershell
python -m pytest -c vega/pytest.ini -q vega/tests/test_ctf_engine.py vega/tests/test_ctf_evidence.py vega/tests/test_ctf_cli.py
```

> The minimal `agent.json` manifest (`name`/`version`/`entrypoint`) may
> require adjustment to your runner's validator before a production upload.

## ??????-????? ??????

??????: `python -m vega.cli audit`. ???????? ? ??????????? ??????? ?
[CTF_BOUNDARY_AUDIT.md](CTF_BOUNDARY_AUDIT.md).

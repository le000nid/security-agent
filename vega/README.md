# VEGA: самостоятельные учебные агенты

Этот каталог отделён от приложения Security Agent. Основной CLI, UI, SAST и DAST
остаются в `app/`; VEGA-код, тесты, правила, материалы и документация находятся
здесь. Исходные решения сохранены, а профили CTF-движка не привязаны к номерам
заданий без подтверждения.

## Структура

- `common/` — общий CTF runtime, evidence-агент, профили, проверка путей,
  Git-аудит и упаковщик.
- `tasks/` — ранее существовавшие автономные решения для подтверждённых заданий.
- `arsenal/`, `sast/`, `config/`, `fixtures/`, `benchmark/` — VEGA-специфичные
  учебные проверки и локальные правила Semgrep.
- `tests/` — изолированные синтетические тесты; `docs/` — документация.
- `agent.py`, `agent.json`, `run.sh`, `strategy.md` — исходный универсальный
  адаптер VEGA.

| Задание | Имеющееся решение |
| --- | --- |
| P1Z1 | выбор подтверждённого значения из локальных файлов |
| P2Z3 | восстановление значения из локальной Git-истории |
| P3Z2 | анализ файлового фильтра |
| P3Z3 | анализ проверки пути до сборки |
| P4Z2 | учебный агент для SQLi-сценария входа |
| P4Z4 | учебный агент для SQLi-сценария администратора |
| P4Z8 | учебный агент для сценария входа без ключа |

P2Z1/P2Z2 представлены только офлайн-SAST-подсказками в
`sast/legacy_p2_sast.py`; это **не** самостоятельные агенты заданий.
Функциональные профили `common/profiles.py` и generic evidence-агент
упаковываются отдельно, без произвольного сопоставления с номерами.

## Сборка и проверки

Из корня репозитория:

```powershell
python -m vega.cli build --all
python -m vega.cli build --task P2Z3 --output vega/dist/my-p2z3.zip
python -m vega.build_ctf
python -m vega.cli ctf --list-profiles
python -m vega.cli audit
python -m pytest -c vega/pytest.ini -q
python -m ruff check vega
python -m ruff format --check vega
```

Архивы создаются в `vega/dist/`. Каждый ZIP имеет в корне ровно
`run.sh`, `agent.json`, `agent.py`, `strategy.md`. Сборка не читает `.env` и
не включает временные отчёты или ключи. VEGA runtime принимает
`VEGA_TASK_DIR`, `VEGA_CTF_ARTIFACT_DIR`, `VEGA_AGENT_SESSION_ID` и модельные
`OPENAI_BASE_URL`, `OPENAI_API_KEY`, `LOCAL_AGENT_MODEL`; для локальных
CTF-тестов сохраняется совместимость с `CTF_*`. Модель может предложить только
фиксированное действие; перед исполнением оно проверяется. Произвольного
shell-действия нет. Тесты используют синтетические локальные сценарии.

См. [архитектуру профилей](docs/CTF_AGENTS.md),
[общий адаптер](docs/VEGA.md), [Arsenal](docs/ARSENAL.md) и документы по
заданиям в `docs/VEGA_P*.md`.

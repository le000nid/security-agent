# AI Security Agent 0.4.1

[Проверка контейнерного контракта CTF Arena](docs/ARENA_CONTRACT.md) запускается отдельно на локальном симуляторе.
[Приёмка и краткая демонстрация для преподавателя](docs/FINAL_SUBMISSION.md) содержат матрицу требований и воспроизводимые шаги.

Учебный ИИ-агент для локального анализа безопасности приложений. Агент составляет
ограниченный план по зарегистрированным методам, запускает Semgrep, Nuclei и NoSQLi,
проверяет наблюдения и формирует ответ по сохранённым результатам. Все сетевые проверки ограничены
зарегистрированными локальными стендами.

Проект предназначен для обучения, демонстраций и регрессионных проверок. Он не
заменяет профессиональный аудит и не доказывает возможность эксплуатации найденных
паттернов.

## Возможности

- SAST: проверка локальных исходников набором проверяемых Semgrep rules.
- DAST: безопасные HTTP-проверки локальных стендов через Nuclei templates.
- FULL: SAST и DAST одного зарегистрированного проекта, если benchmark это гарантирует.
- `agent`: основной режим с двумя стратегиями. Red планирует только зарегистрированные методы и исследует цель; Blue разбирает сохранённые находки Red и планирует исправления.
- `scan`: отдельная фиксированная последовательность для CI, диагностики и работы без LLM.
- единая модель `Finding` для SAST и DAST;
- отдельные raw-логи сканеров и нормализованные JSON/Markdown-отчёты;
- Web UI на loopback-адресе;
- Chat Analyst для обсуждения уже сохранённого запуска;
- полностью рабочий режим `--no-llm` с нулём LLM-запросов;
- эталонная оценка ожидаемых, найденных и неожиданных находок.

## Архитектура

```text
CLI / Web UI / Chat
        │
        ▼
  RunRequest + registry
        │
        ▼
    RunService
        │
        ├── Agent Core → RedStrategy / BlueStrategy → проверенный план
        ├── ToolRegistry → Semgrep / Nuclei / NoSQLi → Finding[]
        ├── одна ограниченная проверка воспроизводимости при необходимости
        ├── AI Brief → ответ агента по сохранённым данным
        └── отчёты, журнал действий и benchmark ◀─────────┘
```

`RunService` остаётся единственной точкой запуска. Registry задаёт разрешённые
исходники, HTTP-цели, режимы и Docker services. LLM возвращает только данные и не
получает shell, Docker socket, произвольный URL, путь или scanner arguments.

## Выбор цели и методов проверки

В интерфейсе `http://127.0.0.1:8080` выберите сценарий исследования. **OWASP Juice Shop** объединяет локальные пассивные наблюдения и исходники закреплённой версии при успешной проверке происхождения. **Sample SAST** доступен для самостоятельного анализа синтетического кода. Переключатель **Red Team / Blue Team** не требует перезапуска. При недоступной LLM доступен отдельный запуск без ИИ. **«Настроить проверки»** открывает каталог с поиском, входными данными и причинами недоступности.

В Blue откройте **«Проверка исправлений»**, чтобы выполнить два синтетических упражнения без LLM. Здесь же можно сравнить завершённые HTTP-отчёты Juice Shop с одинаковой целью, подтверждённой версией стенда и совпадающим набором выполненных методов. Сравнение показывает повторные, новые и отсутствующие в повторном отчёте наблюдения. Для подтверждения исправления нужен отдельный защитный контроль. Сохранённые SAST-отчёты доступны в истории и в ИИ-помощнике.

Основной запуск Red для Juice Shop объединяет пассивные HTTP-наблюдения, анализ исходников, инвентаризацию объявленных зависимостей и совместимые сохранённые отчёты. Docker-образ агента содержит фиксированный снимок собственного кода Juice Shop 20.2.0, включая сервер, Angular, модели и конфигурацию. Semgrep анализирует его при совпадении версии с проверенным локальным стендом. Интерфейс показывает границу снимка, а отчёт сохраняет отпечаток исходников и реально просмотренных файлов. Сохранённые наблюдения используются как исторический контекст и не меняют счётчики текущего запуска. Сравнение SAST требует явного набора завершённых правил, одинакового снимка, версии Semgrep и состава просмотренных файлов. Подготовка снимка без Docker и независимая оценка описаны в [руководстве по измерениям](docs/BENCHMARK_EVIDENCE.md).

В разделе **«Бенчмарки»** сопоставляются измерения до и после на совместимых наборах. `python -m app.dependencies <каталог>` собирает CycloneDX из npm-манифестов и lock-файлов v2/v3. Опциональный локальный снимок OSV проверяется по SHA-256. `python -m benchmark.blue_sql` повторяет SAST и проверяет штатное поведение при параметризации SQL на SQLite в памяти.

Экран результата отдельно показывает доступные задачи официального каталога, поддерживаемые задачи, подтверждённые текущим сканированием, пропущенные проверенные сценарии, неподдерживаемые задачи и несопоставленные индикаторы. Числа не изменяются LLM. Новый контроль публичного конфиденциального документа сопоставляется только с `directoryListingChallenge` после ответа Nuclei и проверки версии каталога. Подробный контракт и ограничения приведены в [бенчмарке Juice Shop](docs/JUICE_SHOP_BENCHMARK.md) и [матрице всех 98 задач](docs/JUICE_COVERAGE_MATRIX.md).

В CLI выбор передаётся повторяемым параметром `--method`:

```bash
./run.sh scan --benchmark juice-shop --mode dast --no-llm --method dast:local-http --method dast:missing-content-security-policy
./run.sh scan --benchmark sample-sast --mode sast --no-llm --method sast:python-debug-enabled
```

Без `--method` запуск `juice-shop` выбирает только применимые к нему шаблоны. При явном выборе достаточно одного метода. Каталог доступен в `GET /api/methods?benchmark_id=juice-shop`; технический план многостендовой регрессии — в `GET /api/demo/plan`. Подробности см. в [каталоге проверок](docs/CHECKS.md).

При `./run.sh ui` или `.\run.ps1 ui` запускается Juice Shop, а остальные HTTP-лаборатории остаются выключенными. Для проверки Juice Shop UI использует уже запущенный сервис и preflight. Локальный помощник стендов нужен только техническим лабораториям. Docker socket не монтируется в UI или агент.

## Режимы анализа

| Режим | Что выполняется | Требования |
| --- | --- | --- |
| SAST | Semgrep по зарегистрированным исходникам | локальный `source_path` |
| DAST | Nuclei по зарегистрированному HTTP-стенду | локальный `target_url` |
| FULL | SAST и DAST | обе возможности у одного benchmark |

`scan` выполняет выбранные методы детерминированно и работает без ИИ при `--no-llm`. `agent --strategy red` строит план из разрешённых методов для доступных источников. Полный план охватывает каждый доступный тип источника. Validator проверяет допуск, а ToolRegistry использует аргументы из серверного контекста. Сеть ограничена фиксированными пассивными методами зарегистрированного стенда. Исключённые политикой методы маркируются `policy_blocked` вне плана. При наблюдаемом пассивном сигнале доступен один повтор с лимитом 60 секунд. Blue использует сохранённые наблюдения и по выбору пользователя добавляет в отчёт результаты встроенных синтетических упражнений.

Каталог описывает методы и их входные данные. План хранит выбранные методы, а журнал — состояния их выполнения. Наблюдения содержат исходную классификацию сканера, ссылку на его запись и доступные сведения о методе и времени. Вывод модели хранится отдельно в `model_assessment`; фильтры, серьёзность и бенчмарк используют факты сканера. Старые отчёты читаются без новых полей.

```bash
./run.sh agent --benchmark juice-shop
./run.sh agent --benchmark juice-shop --goal "Проверь раскрытие информации"
./run.sh agent --strategy blue --benchmark juice-shop --context-run-id <ID_ЗАВЕРШЁННОГО_RED_RUN>
./run.sh scan --benchmark juice-shop --mode dast --no-llm
```

## Доступные benchmark

| ID | Режим | Назначение |
| --- | --- | --- |
| `sample-sast` | SAST | базовые Python/JavaScript-паттерны, девять ожидаемых находок |
| `juice-shop` | DAST | локальный OWASP Juice Shop |
| `demo-full` | FULL | один проект; стабильный baseline 4 SAST + 3 DAST |
| `sast-contours` | SAST | SQL Injection, LFI, RFI и безопасные контрольные примеры |
| `sast-secrets` | SAST | синтетические кандидаты в секреты и PEM-блоки с безопасными контролями |
| `dan-lab` | FULL | учебная детерминированная симуляция prompt injection |
| `nosqli-sast` | SAST | NoSQLi в JavaScript и безопасные контрольные примеры |
| `nosqli-dast` | DAST | локальная проверка NoSQLi в Juice Shop |
| `nosqli-mongo-full` | FULL | MongoDB API, три NoSQLi-сценария и безопасные пары |
| `ssrf-lab` | FULL | локальная SSRF-симуляция без произвольных URL |
| `spoofing-sast` | SAST | статический поиск ARP/DNS spoofing-паттернов |
| `security-key-lab` | FULL | синтетический training key в коде и локальном HTTP-ответе |

Список из установленного проекта:

```powershell
python -m app.main benchmarks list
```

### Границы учебных контуров

- DAN DAST раскрывает только синтетический маркер по фиксированному условию. Это не
  настоящая LLM и не доказательство jailbreak реальной модели.
- SSRF DAST не принимает внешний URL, не обращается к cloud metadata и не выполняет
  исходящие HTTP-запросы. Он сравнивает два локальных детерминированных endpoint.
- Spoofing — только SAST. Код не импортируется и не выполняется; пакеты не
  отправляются. В Compose нет host network, `NET_ADMIN` и `CAP_NET_RAW`.
- Security Key использует только строку с префиксом `TRAINING_KEY_`. Реальные `.env`,
  credentials и пользовательские секреты стенд не читает.
- MongoDB не публикуется на host и доступна API только через внутреннюю Docker network.

## Быстрый старт в Windows

Требования: Windows 10/11, Docker Desktop с Linux containers, PowerShell 5.1 или 7,
Git. Установка Semgrep/Nuclei на host не требуется.
Для автоматического запуска дополнительных стендов из UI нужен Python 3 на host.

```powershell
git clone <URL-репозитория>
Set-Location security-agent
Copy-Item .env.example .env
.\run.ps1 doctor --check-benchmarks
.\run.ps1 ui
```

Откройте `http://127.0.0.1:8080`.

После изменения `.env` повторите `.\run.ps1 ui`. Wrapper собирает локальный образ,
поднимает зарегистрированные HTTP-стенды и делает `force-recreate` контейнера UI.
Каталоги `runs`, `logs`, `reports` bind-mounted и не удаляются.

## Быстрый старт в Linux

Требования: Docker Engine, Compose v2, Git и доступ текущего пользователя к Docker.
Не используйте `chmod 777` для Docker socket.

```bash
git clone <URL-репозитория>
cd security-agent
cp .env.example .env
./run.sh doctor --check-benchmarks
./run.sh ui
```

Wrapper передаёт UID/GID текущего пользователя, поэтому отчёты не должны создаваться
от имени root.

## Быстрый старт в macOS

Установите Docker Desktop и Git. На Apple Silicon используйте обычный Linux arm64
режим Docker Desktop без принудительного `linux/amd64`.

```bash
git clone <URL-репозитория>
cd security-agent
cp .env.example .env
./run.sh doctor --check-benchmarks
./run.sh ui
```

Образ поддерживает `linux/amd64` и `linux/arm64`. Полный smoke желательно выполнить
на той архитектуре, на которой проект будет демонстрироваться.

## Docker и CLI

Проверка конфигурации и сборка:

```powershell
docker compose config --quiet
docker compose --profile agent build agent
```

Примеры запуска без LLM:

```powershell
.\run.ps1 scan --benchmark demo-full --mode full --no-llm
.\run.ps1 scan --benchmark sast-contours --mode sast --no-llm
.\run.ps1 scan --benchmark sast-secrets --mode sast --no-llm
.\run.ps1 scan --benchmark dan-lab --mode full --no-llm
.\run.ps1 scan --benchmark nosqli-mongo-full --mode full --no-llm
.\run.ps1 scan --benchmark ssrf-lab --mode full --no-llm
.\run.ps1 scan --benchmark spoofing-sast --mode sast --no-llm
.\run.ps1 scan --benchmark security-key-lab --mode full --no-llm
```

В Linux/macOS замените `.\run.ps1` на `./run.sh`.

Прямой Compose-запуск:

```powershell
docker compose --profile agent run --rm --no-deps agent scan --benchmark demo-full --mode full --no-llm
```

Для MongoDB-стенда wrapper автоматически включает профиль `nosqli-mongo`.

## Web UI

```powershell
.\run.ps1 ui
```

UI доступен только на `127.0.0.1:8080`. Он читает registry, поэтому новые benchmark
появляются без жёстко заданного списка в JavaScript. Карточка показывает доступные
SAST/DAST/FULL, русское описание и размер baseline. Категории находок отображаются
понятными русскими названиями, а технические ID остаются неизменными.

UI поддерживает Guided Scan, прогресс этапов, историю запусков, фильтры findings,
просмотр отчётов, состояния Planner/enrichment/AI Brief и Chat Analyst.

UI не управляет Docker и не монтирует Docker socket. Wrapper заранее поднимает
стенды. Запуск нового scan из Chat требует отдельного подтверждения.

## Chat Analyst

Chat анализирует только сохранённый run. Он умеет ранжировать findings, отделять
наблюдение сканера от интерпретации, перечислять ручные проверки, составлять краткий
remediation plan и сравнивать SAST/DAST.

Примеры вопросов:

- «Что здесь самое опасное и почему?»
- «Какие утверждения подтверждены сканерами, а какие требуют ручной проверки?»
- «Что исправлять первым?»
- «Сравни SAST и DAST».

Chat не должен повышать HIGH до CRITICAL и не считает найденный паттерн доказанной
эксплуатацией. Выполненный enrichment не равен exploit validation.

При truncation Analyst делает один краткий retry. Если ответ снова обрезан, UI
сохраняет полезную часть, показывает предупреждение и пять готовых follow-up действий.

## Настройка LLM

LLM необязательна. Заполните локальный `.env`:

```dotenv
LLM_PROVIDER=openai_compatible
LLM_BASE_URL=https://your-approved-provider.example/api
LLM_MODEL=exact-model-id
LLM_API_KEY=replace_me
```

Не коммитьте `.env`. Проверка подключения выполняется только явно:

```powershell
.\run.ps1 doctor --check-llm
```

Бюджеты задаются переменными `LLM_PLANNER_*`, `LLM_ENRICHMENT_*`,
`LLM_BRIEF_*` и `LLM_CHAT_*` из `.env.example`. Defaults: Planner `320/512`,
enrichment `1800/3200`, AI Brief `6000/10000`, Chat Analyst `6000/10000` токенов
для основной/повторной попытки; технический верхний предел — `32768`.

AI Brief имеет ограниченный pipeline: обычная попытка, один содержательный retry после
truncation и один schema repair после ошибки JSON/schema. Максимум три логические
попытки. Raw-ответ и reasoning не сохраняются; безопасная диагностика находится в
`summary.json`.

Запуск с LLM:

```powershell
.\run.ps1 scan --benchmark demo-full --mode full
.\run.ps1 agent --benchmark demo-full --mode full
```

## Работа без LLM

```powershell
.\run.ps1 scan --benchmark demo-full --mode full --no-llm
```

Planner, enrichment и AI Brief пропускаются, а `llm_usage.total.requests` равен
нулю. Semgrep, Nuclei, baseline и отчёты работают полностью.

## Отчёты

```text
runs/<run-id>/
├── logs/
│   ├── raw_semgrep.json
│   └── raw_nuclei.jsonl
└── reports/
    ├── findings.json
    ├── summary.json
    ├── report.md
    ├── agent_trace.json
    └── ai_brief.json
```

Raw scanner output остаётся только в `logs`. Нормализованный `Finding` содержит
`raw_output_ref`, но не полный record. Последний запуск: `.\run.ps1 latest`.

## Проверка разработки

```powershell
python -m pip install -r requirements.txt
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m ruff check .
python -m ruff format --check .
docker compose config --quiet
```

Инструментальная проверка в образе:

```powershell
docker compose --profile agent run --rm --no-deps --entrypoint semgrep agent --metrics off --validate --config /agent/config/semgrep.yaml
docker compose --profile agent run --rm --no-deps --entrypoint nuclei agent -validate -disable-update-check -t /agent/config/nuclei
```

## Как добавить benchmark

1. Добавьте fixture в `targets/<id>`; FULL должен анализировать один проект.
2. Добавьте Semgrep rule и/или безопасный Nuclei template.
3. Зарегистрируйте benchmark в `config/benchmarks.yaml`.
4. Добавьте `config/expected/<id>.json`, если нужен baseline.
5. HTTP-service публикуйте только на loopback, с `no-new-privileges` и `cap_drop: [ALL]`.
6. Добавьте vulnerable и benign/safe controls.
7. Добавьте parser, registry, acceptance и offline-тесты.
8. Проверьте уникальность rule/template/benchmark ID.
9. Выполните pytest, Ruff, валидацию tools и Docker smoke.

URL, путь, shell-команда и scanner flags не могут приходить из Chat/LLM.

## Диагностика

| Симптом | Что проверить |
| --- | --- |
| Docker недоступен | запустите Docker Desktop/Engine и выполните `docker info` |
| Стенд unhealthy | `docker compose ps -a` и `docker compose logs --tail 100 <service>` |
| Порт занят | остановите конфликтующий локальный процесс |
| UI видит старый `.env` | повторите `run.ps1 ui` или `run.sh ui` |
| UI содержит старый код | выполните build и затем `force-recreate` UI |
| LLM недоступна | используйте `doctor --check-llm`; offline scan продолжает работать |
| Brief failed | смотрите `llm_components.brief.attempts` в `summary.json` |
| DAST target unreachable | поднимите нужный benchmark через wrapper и дождитесь healthcheck |
| Нет прав на отчёты | проверьте владельца `runs/logs/reports` и UID/GID |
| MongoDB benchmark не готов | проверьте профиль `nosqli-mongo`, Mongo health и API logs |

Подробности: [устранение неполадок](docs/TROUBLESHOOTING.md),
[реестр benchmark](docs/BENCHMARKS.md), [DAN-стенд](docs/DAN.md),
[архитектура](docs/ARCHITECTURE.md).

Самостоятельные решения VEGA и их сборка находятся в [vega/](vega/README.md).

Происхождение проверенных командных изменений, причины отбора и оставленные ограничения описаны в [инвентаризации веток](docs/TEAM_INVENTORY.md).

## Модель безопасности и ограничения

- DAST разрешён только для `localhost`, `127.0.0.1` и зарегистрированных
  одноуровневых Docker service names; `0.0.0.0` не является целью сканирования.
- Nuclei работает с локальными HTTP templates, без Interactsh, DNS/TCP и updates.
- Semgrep использует локальный curated config без registry/login.
- Docker socket не монтируется; scanner container не получает capabilities.
- LLM не выполняет shell, не меняет цель и не создаёт findings.
- ARP/DNS poisoning отсутствует.
- SSRF и DAN — simulation, Security Key — synthetic data.
- Enrichment не меняет scanner identity.
- Успешный baseline подтверждает учебные индикаторы, а не безопасность приложения.

Версия 0.4.1 остаётся локальной однопользовательской учебной платформой. Для
production нужны отдельные auth, multi-user isolation, audit storage и deployment review.

### Материалы для сдачи

Короткая демонстрация: Red на локальном Juice Shop → отчёт и статусы пропущенных методов → Blue по сохранённому запуску → вопрос о различии доказательства и гипотезы. В сведениях о запуске видны запросы LLM и токены, если провайдер их передал. Без подключения к LLM защитные регрессии воспроизводятся командой `python -m benchmark.red_blue_workshop`.

[Руководство по демонстрации](docs/FINAL_SUBMISSION.md) описывает Red/Blue, локальную базу знаний, проверку бенчмарка и границы текущей версии.

Версия для сдачи находится в [main](https://github.com/le000nid/security-agent/tree/main) после [PR #9](https://github.com/le000nid/security-agent/pull/9). [CI коммита объединения](https://github.com/le000nid/security-agent/actions/runs/49084795501) прошёл на Ubuntu, Windows, macOS и в Docker.

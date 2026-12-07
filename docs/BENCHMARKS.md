# Реестр учебных benchmark

`config/benchmarks.yaml` — единственный источник разрешённых benchmark. Запись
проверяется Pydantic до запуска scanner. Chat и LLM не могут добавлять benchmark,
URL, путь или Docker service.

## Состав реестра

| ID | Возможности | Baseline | Особенность |
| --- | --- | ---: | --- |
| `sample-sast` | SAST | 9 | базовые Python/JavaScript fixtures |
| `juice-shop` | DAST | — | локальный OWASP Juice Shop |
| `demo-full` | FULL | 7 | стабильные 4 SAST + 3 DAST одного проекта |
| `sast-contours` | SAST | 6 | SQL Injection, LFI, RFI |
| `dan-lab` | FULL | 2 | симуляция prompt injection |
| `nosqli-sast` | SAST | — | NoSQLi source fixtures |
| `nosqli-dast` | DAST | — | Juice Shop NoSQLi |
| `nosqli-mongo-full` | FULL | 5 типов | MongoDB API и безопасные пары |
| `ssrf-lab` | FULL | 2 | локальная SSRF-симуляция |
| `spoofing-sast` | SAST | 2 | только статические ARP/DNS-паттерны |
| `security-key-lab` | FULL | 2 | только synthetic training key |

Baseline считает ожидаемые типы находок. Некоторые acceptance-тесты дополнительно
проверяют число экземпляров и differential evidence.

## Поля записи

```yaml
- id: example-lab
  name: Пример
  description: Русское пользовательское описание.
  description_ru: Русское пользовательское описание.
  capabilities: [sast, dast]
  source_path: /targets/example-lab
  target_url: http://example-lab:3000
  docker_service: example-lab
  expected_findings: example-lab.json
  tags: [educational, same-application]
```

- `id` и `docker_service` — одноуровневые DNS-имена без точки.
- `source_path` начинается с `/targets/` и не содержит traversal.
- DAST URL использует только `http` и разрешённый локальный host.
- FULL требует SAST и DAST одного проекта и тег `same-application`.
- `expected_findings` указывает только имя JSON в `config/expected`.
- Duplicate benchmark ID отклоняется при загрузке.

## Безопасность стендов

- host-порты публикуются только на `127.0.0.1`;
- Docker socket не монтируется;
- сервисы получают `no-new-privileges` и `cap_drop: [ALL]`;
- MongoDB находится во внутренней network без host-порта;
- source mounts доступны agent только read-only;
- SSRF не принимает произвольный URL;
- spoofing fixture никогда не запускается;
- DAN и security-key используют synthetic marker/key.

## Добавление benchmark

1. Создайте vulnerable и safe/benign fixtures.
2. Добавьте локальные Semgrep/Nuclei checks с уникальными ID.
3. Добавьте registry-запись и, при необходимости, expected JSON.
4. Добавьте Docker service только для DAST.
5. Добавьте unit и acceptance-тесты.
6. Выполните pytest, Ruff, Semgrep/Nuclei validation и smoke с `--no-llm`.
7. Убедитесь, что `summary.llm_usage.total.requests == 0`.

Registry не является способом разрешить внешние цели. Новая цель требует
reviewed кода, fixture, тестов и явного изменения конфигурации.


## Офлайн-практикум «Доступ к заказам и профилю»

Команда запускает три поведенческих сценария по мотивам P6Z1–P6Z3. Для WSL и Linux сначала [настройте окружение Python](../README.md#офлайн-практикумы).

```bash
./.venv/bin/python -m app.main benchmarks check access-control
```

Ответ содержит ID каждого сценария, ожидаемый и наблюдаемый результаты.
Любое расхождение даёт код выхода 1. Практикум использует синтетическое
состояние в памяти и запускается без Docker, сканеров, сети и LLM.

- P6Z1 проверяет доступ второго пользователя после того, как владелец прогрел кэш.
- P6Z2 проверяет состояние заказа после отказа, законной отмены и её повтора.
- P6Z3 проверяет отклонение запрещённых полей и неверных значений без частичной записи.

Точки для учебных изменений находятся в `benchmark/access_control.py`.
После изменения политики запустите сценарии снова и сверьте поля `expected` и `observed`.

## Практическое задание с собственным решением

Из корня репозитория подготовьте отдельный JSON и сохраните первый прогон.

```bash
mkdir -p runs
./.venv/bin/python -m app.main benchmarks starter access-control > runs/access-control-solution.json
./.venv/bin/python -m app.main benchmarks check access-control --solution runs/access-control-solution.json --save
```

В стартовом файле правила пустые. В отчёте найдите, какие действия законного
пользователя не выполняются, затем измените JSON и повторите вторую команду.

- В `cache_scope` задайте измерения, которые вместе изолируют кэш пользователя и ресурса.
- В `order_access` укажите, кто вправе читать и отменять заказ.
- В `profile_fields` перечислите допустимые поля профиля.

Отчёт показывает фактические ответы двух пользователей и итоговое состояние.
После изменений сравните два прогона в истории Web UI по ID сценариев.
Во время упражнения загружается только JSON с правилами. Пустое правило доступа
закрывает операцию, а недопустимое поле профиля оставляет профиль без изменений.

## Сравнение сохранённых сканирований

В разделе «История запусков» выберите запуск «До» и запуск «После».
Режим и область сканирования должны совпадать, сканеры в обоих запусках
должны успешно завершиться. Отчёт показывает появившиеся, исчезнувшие
и сохранившиеся находки. Сопоставление учитывает источник, инструмент,
название, категорию и место находки. Для Semgrep также используется ID,
который учитывает столбец. Если строка или столбец меняются, находка может
исчезнуть из прежнего места и появиться в новом.


## Офлайн-практикум «CORS и защита от встраивания»

Запустите `./.venv/bin/python -m app.main benchmarks check browser-policy`.

Сценарии P7Z2–P7Z3 проверяют совпадение HTTPS origin с учётом порта, доступ с
учётными данными, приоритет действующей CSP над X-Frame-Options и всю цепочку
родительских страниц. Это модель фиксированных примеров с одной действующей CSP
и источниками `'none'`, `'self'` и точными HTTPS origin. Справка:
[CORS](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS),
[приоритет frame-ancestors](https://www.w3.org/TR/CSP3/#frame-ancestors-and-frame-options).


## Демонстрация «До / После»

Из корня репозитория в WSL или Linux сохраните учебный снимок «До», затем
результат текущего исполнения.

```bash
./.venv/bin/python -m app.main benchmarks check access-control --reference --save
./.venv/bin/python -m app.main benchmarks check access-control --save
./.venv/bin/python -m app.main ui
```

Снимок «До» содержит три заранее заданных расхождения и завершается с кодом 1.
Второй запуск выполняет текущую реализацию. Откройте «Историю запусков» в UI
на `http://127.0.0.1:8080`, выберите сохранённые результаты и нажмите «Сравнить».
В группе «Стали проходить» появятся три ID. В карточке эталона можно открыть
любой сценарий и сверить ожидаемый ответ, исходное наблюдение и состояние.
Для следующих прогонов можно менять политику в `benchmark/access_control.py`
и снова сохранять результаты через `--save`.

Результаты практикумов хранятся в `runs/exercises/`. Сопоставление по ID
отдельно показывает сценарии, которые начали или перестали проходить,
и сценарии, которые добавились в набор или были из него убраны.

## Остальные практикумы

| ID | Сценарии |
| --- | --- |
| `file-safety` | Доступ к документам, манифест сборки, резервные копии, относительные имена и ID событий журналов |
| `input-policy` | Строгое сравнение, схема JSON и дубликаты ключей, пароли на синтетическом списке и экранирование HTML |
| `request-policy` | HMAC-подпись, привязка к субъекту и действию, раздельные лимиты и граница скользящего окна |
| `browser-policy` | CORS и политика родительских страниц |

Для любого ID используйте `./.venv/bin/python -m app.main benchmarks check <id>`.
В заданиях по файлам используются временный рабочий каталог, учебный ZIP
и фиксированный журнал с ID событий. В проверке подписей используется
синтетический ключ. Все проверки в таблице выполняются локально.

### Обоснование по журналу

Из корня репозитория подготовьте файл задания и откройте его в редакторе.

```bash
mkdir -p runs
./.venv/bin/python -m app.main benchmarks starter file-safety > runs/file-safety-evidence.json
```

Сравните владельцев и параметры доступа из `documents` с ответами из `events`.
В массиве `evidence` для подозрительного успешного запроса укажите `event_id`,
`observed_status` и `policy_decision`. Оставьте исходный журнал как справочный материал.
Отклонённый сервером запрос сам по себе не подтверждает выдачу файла.

```bash
./.venv/bin/python -m app.main benchmarks check file-safety --solution runs/file-safety-evidence.json --save
```

При проверке используется фиксированный эталон. В том же отчёте поле
`archive_members` показывает фактический состав учебного ZIP.


## Проверка политик в Chromium

Отдельное задание CI запускает headless Chromium через Playwright. Два сервиса
на loopback отдают фиксированные HTTP-заголовки и синтетическую строку. Браузер
проверяет доступ к ответу при разных origin и режиме credentials, а также
встраивание с CSP, X-Frame-Options и несколькими родителями. Инструкции по
установке браузерных зависимостей приведены в [документации Playwright](https://playwright.dev/python/docs/ci).

```bash
./.venv/bin/python -m pip install playwright==1.65.3
./.venv/bin/python -m playwright install chromium --only-shell
./.venv/bin/python -m benchmark.verify_browser_policy
```

"use strict";
const $ = id => document.getElementById(id);
let benchmarks = [], methods = [], selectedMethods = new Set(), selectedRun = null, allFindings = [], rationales = {};
let methodNames = new Map();
let methodRequest = 0;
let reportRequest = 0, selectedEvidence = null;
let submitting = false;
let chatRuns = [], chatFindings = [], chatBusy = false;
let chatListRequest = 0, chatContextRequest = 0, chatEpoch = 0, chatKey = "";
let blueRuns = [], compareRequest = 0;
const DEFAULT_GOAL = "Проверь защищённость приложения всеми применимыми методами.";
const BLUE_GOAL = "Проанализируй сохранённые находки и предложи проверяемый план исправлений.";
const csrf = document.querySelector('meta[name="csrf-token"]').content;
const statuses = {
  approval_required: "заблокировано политикой агента",
  policy_blocked: "заблокировано политикой агента",
  planned: "запланировано", not_applicable: "неприменимо",
  completed: "завершено", completed_with_warnings: "завершено с предупреждениями",
  completed_with_retries: "завершено после повторных запросов",
  completed_with_failures: "завершено с частичными ошибками", failed: "ошибка",
  skipped: "пропущено", running: "выполняется", not_started: "не начато",
  queued: "в очереди", rejected: "ответ отклонён", available: "доступно",
  unavailable: "недоступно", unchecked: "не проверено", confirmed:"учебное обнаружение",
  potential:"потенциальный индикатор", missed:"не обнаружено на позитивном сценарии",
  no_finding:"находок нет", control_passed:"контроль пройден", false_positive:"ложное срабатывание",
  unverified:"контракт учебного сценария не пройден", reproduced:"сигнал повторился",
  not_reproduced:"сигнал не повторился", error:"ошибка"
};
const stages = {sast:"SAST", dast:"DAST", enrichment:"Обогащение", ai_brief:"Итог ИИ", report:"Отчёт"};
const actions = {
  PLAN_RESEARCH:"Планирование исследования", PLAN_REMEDIATION:"Планирование исправлений", REVIEW_OBSERVATIONS:"Анализ наблюдений",
  VERIFY_METHOD:"Повторная проверка сигнала",
  RUN_DEFENSIVE_CONTROLS:"Синтетические защитные проверки",
  RUN_SAST:"Проверка исходного кода (SAST)", RUN_DAST:"Проверка HTTP-сервиса (DAST)",
  ENRICH_FINDINGS:"Обогащение находок", GENERATE_AI_BRIEF:"Формирование итога ИИ",
  GENERATE_REPORT:"Сохранение отчёта", FINISH:"Завершение",
  INVALID:"Некорректное решение", run_created:"Создание запуска",
  run_completed:"Завершение запуска", plan_ready:"План исследования готов", verification_completed:"Повторная проверка сигнала", stage_started:"Начало этапа",
  stage_completed:"Завершение этапа", stage_warning:"Предупреждение этапа"
};
const decisionSources = {
  llm_planner:"Решение LLM Planner",
  deterministic_single_option:"Автоматически: единственный допустимый шаг",
  deterministic:"Фиксированная последовательность"
};
const errors = {
  agent_active_methods_not_executed: "Активные методы из плана не выполнялись.",
  juice_shop_source_unverified: "Снимок маршрутов отсутствует либо его версия не подтверждена.",
  source_partial_parsing: "Semgrep не полностью разобрал часть файлов. Эти файлы исключены из подтверждённого охвата.",
  agent_target_not_registered: "Сетевые проверки агента доступны только для зарегистрированного стенда.",
  llm_unavailable:"LLM недоступен или подключение чата не проверено. Доступны локальные фильтры и обычное сканирование без ИИ.",
  llm_preflight_failed:"Проверка доступности LLM не пройдена.",
  llm_busy:"LLM уже обрабатывает запрос. Дождитесь ответа.",
  agent_requires_llm:"Для режима «ИИ-агент» включите ИИ. Обычное сканирование работает без него.",
  blue_context_required:"Blue Team нужен завершённый запуск того же локального стенда.",
  blue_context_mismatch:"Сохранённый запуск не подходит для Blue Team.",
  blue_methods_not_allowed:"Blue Team использует методы только из сохранённого запуска.",
  scan_already_running:"Анализ уже выполняется. Дождитесь завершения.",
  run_not_found:"Сохранённый запуск не найден. Сначала выполните анализ.",
  run_unreadable:"Не удалось прочитать результаты запуска.",
  finding_not_found:"Эта находка отсутствует в выбранном запуске.",
  invalid_run_id:"Некорректный идентификатор запуска.",
  job_not_found:"Задача недоступна после перезапуска. Проверьте историю сохранённых запусков.",
  csrf_failed:"Защитный токен страницы устарел. Обновите локальную страницу.",
  brief_response_truncated:"Ответ для итога ИИ обрезан провайдером; результаты сканеров сохранены.",
  enrichment_response_refused:"Провайдер отказался обогащать находку. Исходная запись сканера сохранена.",
  enrichment_schema_validation_error:"Ответ обогащения не прошёл проверку формата. Исходная запись сканера сохранена.",
  planner_response_truncated:"Ответ Planner обрезан. Повтор ограничен бюджетом запросов.",
  chat_response_truncated:"Ответ ИИ достиг ограничения длины. Полезная часть сохранена, можно продолжить готовым действием.",
  chat_json_invalid:"ИИ вернул некорректный JSON. Подключение сохранено.",
  chat_schema_invalid:"Ответ ИИ не прошёл проверку структуры или ссылок на находки. Подключение сохранено.",
  chat_response_empty:"Модель не вернула текст после повторного запроса.",
  chat_response_refused:"Модель отказалась отвечать.",
  chat_context_mismatch:"Контекст ответа не совпал с выбранным запуском или находкой.",
  comparison_incomplete:"Нужны два полных отчёта. Для HTTP требуется подтверждённая версия Juice Shop, для SAST — отпечатки исходников, правил и набора просмотренных файлов.",
  comparison_mismatch:"Отчёты выполнены в разных условиях: проверьте стенд, версию, режим и набор методов.",
  comparison_order:"Выберите повторный запуск с более поздним временем начала.",
  proposal_expired:"Предложение устарело, отменено или уже использовано. Запросите новый запуск.",
  benchmark_not_found:"Учебный стенд не найден в реестре.",
  benchmark_mode_not_supported:"Этот тип анализа не поддерживается выбранным стендом.",
  methods_required:"Выберите хотя бы один применимый метод проверки.",
  method_not_found:"Метод проверки отсутствует в доверенном каталоге.",
  method_not_applicable:"Этот метод неприменим к выбранной цели и режиму.",
  method_mode_mismatch:"Выбранные методы не соответствуют указанному типу анализа.",
  demo_run_failed:"Общая демонстрация не завершилась. Дочерние результаты, если они были созданы, доступны в истории.",
  duplicate_method_id:"Один метод выбран дважды.",
  benchmark_required:"Выберите учебный стенд.",
  target_unreachable:"HTTP-стенд недоступен. Запустите его и проверьте doctor.",
  run_failed:"Запуск завершился с ошибкой. Проверьте сохранённый отчёт.",
  invalid_request:"Некорректный запрос.",
  internal_error:"Внутренняя ошибка. Сохранённые результаты остаются доступны.",
  chat_internal_error:"Не удалось обработать ответ помощника.",
  worker_unavailable:"Не удалось запустить обработчик анализа.",
  lab_start_failed:"Не удалось запустить выбранный локальный стенд. Проверьте Docker Compose и повторите запуск.",
  lab_stop_failed:"Проверка завершена, но временный стенд не удалось остановить автоматически. Остановите его через Docker Compose.",
  lab_manager_unavailable:"Локальный помощник стендов недоступен. Запустите интерфейс через run.ps1 ui или run.sh ui.",
  host_not_allowed:"Разрешён только локальный адрес.",
  request_too_large:"Запрос слишком большой.",
  unsupported_intent:"Это действие не поддерживается.",
  invalid_report_file:"Этот файл отчёта недоступен."
};
function node(tag, text, cls) {
  const el = document.createElement(tag);
  if (text !== undefined) el.textContent = text;
  if (cls) el.className = cls;
  return el;
}
function status(value) { return statuses[value] || "нет данных"; }
function errorText(code) { return (errors[code] || "Не удалось выполнить операцию.") + (code ? " (" + code + ")" : ""); }
function counts(data) { return Object.entries(data || {}).map(([key, value]) => key.toUpperCase() + ": " + value).join(" · ") || "нет"; }
function plural(value, one, few, many) { const n = Math.abs(value) % 100, d = n % 10; return n > 10 && n < 20 ? many : d === 1 ? one : d >= 2 && d <= 4 ? few : many; }
const categoryNames = {
  security_headers:"Заголовки безопасности", cors:"CORS", secrets:"Секреты и ключи",
  code_execution:"Выполнение кода", unsafe_deserialization:"Небезопасная десериализация",
  tls_configuration:"Настройки TLS", debug_configuration:"Режим отладки",
  injection:"Инъекция", authentication:"Аутентификация", authorization:"Авторизация",
  information_exposure:"Раскрытие информации", other:"Другая категория",
  "sql-injection":"SQL Injection", "local-file-inclusion":"LFI",
  "remote-file-inclusion":"RFI", "prompt-injection":"Prompt Injection",
  "nosql-injection":"NoSQL Injection", ssrf:"SSRF", spoofing:"Подмена ARP/DNS",
  headers:"HTTP-заголовки", "juice-shop":"Juice Shop", nosqli:"NoSQLi-профили",
  configuration:"Конфигурация", "command-execution":"Выполнение команд",
  "path-traversal":"Пути и чтение файлов", deserialization:"Десериализация",
  "transport-security":"Безопасность транспорта", "code-injection":"Выполнение кода"
};
function categoryName(value) { return categoryNames[value] || value || "Без категории"; }
function orchestration(value) { return value === "agent" ? "ИИ-агент" : "Обычное сканирование"; }
function strategyName(value) { return value === "blue" ? "Blue Team" : "Red Team"; }
function notify(message) { $("notice").textContent = message; }
function fail(error) { notify(error.message || "Не удалось выполнить операцию."); }
async function api(path, body) {
  const response = await fetch(path, body === undefined ? {} : {
    method:"POST", headers:{"Content-Type":"application/json", "X-CSRF-Token":csrf}, body:JSON.stringify(body)
  });
  const data = await response.json();
  if (!response.ok) throw new Error(errorText(data.error));
  return data;
}
function show(id, refresh = true) {
  // A prior job's banner must not describe a different selected run or chat.
  notify("");
  document.querySelectorAll(".view").forEach(el => el.hidden = el.id !== id);
  document.querySelectorAll("nav>button").forEach(el => el.setAttribute("aria-current", el.dataset.view === id ? "page" : "false"));
  if (id === "runs") refreshRuns().catch(fail);
  if (id === "chat" && refresh) refreshChatRuns().catch(fail);
  if (id === "benchmark-dashboard") loadBenchmarkDashboard().catch(fail);
}
document.querySelectorAll("[data-view]").forEach(b => b.onclick = () => show(b.dataset.view));
function selectBenchmark() {
  const benchmark = benchmarks.find(b => b.id === $("benchmark").value);
  if (!benchmark) return;
  $("scope-title").textContent = "Цель: " + benchmark.name;
  $("scope-intro").textContent = benchmark.source_path
    ? "Semgrep проверяет зарегистрированный локальный набор исходников. HTTP-запросы не требуются."
    : "Red исследует стенд пассивными HTTP-методами. Blue использует сохранённый отчёт.";
  $("method-scope").textContent = benchmark.source_path && benchmark.target_url
    ? "Для этой цели доступны анализ исходников и HTTP-сервиса одного учебного проекта."
    : benchmark.source_path ? "Доступны только проверки исходного кода. HTTP-сервис к этому набору не привязан."
    : "Доступны только HTTP-проверки. Исходники именно этой цели не предоставлены.";
  renderBlueContexts();
  selectedMethods.clear(); return loadMethods();
}
function selectedCount() {
  $("selected-method-count").textContent = "Выбрано методов: " + selectedMethods.size;
}
function methodControl(method, disabled) {
  const card = node("div", undefined, "method-choice");
  const input = node("input"); input.type = "checkbox"; input.value = method.id;
  input.setAttribute("aria-label", method.name_ru);
  input.disabled = disabled; input.checked = selectedMethods.has(method.id);
  input.onchange = () => { if (input.checked) selectedMethods.add(method.id); else selectedMethods.delete(method.id); selectedCount(); };
  const text = node("span", method.name_ru);
  const reason = node("small", disabled ? methodAvailability(method) : !method.agent_available ? "Только инструментальный режим" : "Разрешено агенту · " + method.analysis_type.toUpperCase());
  const details = node("details", undefined, "method-explanation");
  details.append(node("summary", "Что проверяется"), node("p", method.description_ru), node("p", method.applicability), node("p", "Инструмент: " + method.implementation + " · Статус: " + method.detector_status + " · Уверенность: " + method.confidence), node("p", "Технологии: " + (method.supported_technologies.join(", ") || "не ограничены") + " · Параметры: " + (method.parameters.length ? "см. определение" : "нет")), node("p", "Критерий: " + method.confirmation_criterion), node("p", "Положительный контроль: " + (method.positive_targets.length ? "есть" : "нет") + " · Отрицательный контроль: " + (method.negative_control_targets.length ? "есть" : "нет")));
  if (method.source_author || method.source_commit) details.append(node("p", "Источник: " + (method.source_author || "не указан") + (method.source_commit ? " · " + method.source_commit : "")));
  card.append(input, text, reason, details); return card;
}
function methodAvailability(method) {
  if (method.availability === "available" && !method.tool_available) return "Не установлен инструмент " + method.implementation;
  if (method.availability === "available" && !method.agent_available) return "Метод доступен только в инструментальном режиме";
  const stand = benchmarks.find(b => b.id === method.required_stand);
  return {requires_source:"Требует исходного кода этой цели", requires_stand:method.required_stand ? "Требует отдельного стенда: " + (stand?.name || method.required_stand) : "Требует работающего HTTP-стенда", not_applicable:"Неприменим к выбранной цели или режиму"}[method.availability] || "Недоступен";
}
async function loadMethods() {
  const request = ++methodRequest;
  const benchmark = $("benchmark").value;
  if (!benchmark) return;
  const loaded = await api("/api/methods?benchmark_id=" + encodeURIComponent(benchmark));
  if (request !== methodRequest) return;
  methods = loaded;
  const available = methods.filter(m => m.availability === "available");
  selectedMethods = new Set(available.filter(methodSelectable).map(m => m.id));
  updateStrategy();
  const categories = [...new Set(methods.map(m => m.category))].sort();
  const previous = $("method-category").value;
  $("method-category").replaceChildren(Object.assign(node("option", "Все категории"), {value:""}));
  for (const category of categories) $("method-category").append(Object.assign(node("option", categoryName(category)), {value:category}));
  $("method-category").value = categories.includes(previous) ? previous : "";
  renderMethodPicker();
}
function renderMethodPicker() {
  const openCategories = new Set([...document.querySelectorAll(".method-category-group[open]")].map(group => group.dataset.category));
  const search = $("method-search").value.trim().toLocaleLowerCase("ru");
  const selectedCategory = $("method-category").value;
  const analysisType = $("method-type").value;
  const visible = methods.filter(m => (!selectedCategory || m.category === selectedCategory) && (!analysisType || m.analysis_type === analysisType) && (!search || (m.name_ru + " " + m.description_ru + " " + categoryName(m.category)).toLocaleLowerCase("ru").includes(search)));
  $("method-list").replaceChildren();
  for (const category of [...new Set(visible.map(m => m.category))].sort()) {
    const group = node("details", undefined, "method-category-group");
    group.dataset.category = category;
    group.open = openCategories.has(category);
    const categoryMethods = visible.filter(m => m.category === category);
    const groupMethods = categoryMethods.filter(methodSelectable);
    const select = node("button", "Выбрать категорию"); select.type = "button";
    select.onclick = () => { groupMethods.forEach(m => selectedMethods.add(m.id)); renderMethodPicker(); };
    group.append(node("summary", categoryName(category) + " · " + categoryMethods.length + " " + plural(categoryMethods.length, "метод", "метода", "методов") + " (доступно " + groupMethods.length + ")"), select);
    for (const method of categoryMethods) group.append(methodControl(method, !methodSelectable(method)));
    $("method-list").append(group);
  }
  selectedCount();
}
function methodSelectable(method) {
  return method.availability === "available" && method.tool_available && ($("orchestration").value === "scan" || method.agent_available);
}
function refreshSelection() {
  for (const method of methods) if (!methodSelectable(method)) selectedMethods.delete(method.id);
  renderMethodPicker();
}
$("method-search").oninput = renderMethodPicker;
$("method-category").onchange = renderMethodPicker;
$("method-type").onchange = renderMethodPicker;
function llmControls() {
  const enabled = $("llm").checked;
  $("orchestration").querySelector('[value="agent"]').disabled = !enabled;
  if (!enabled) $("orchestration").value = "scan";
  for (const id of ["tone", "language", "evidence"]) $(id).disabled = !enabled;
}
$("select-all-methods").onclick = () => { selectedMethods = new Set(methods.filter(methodSelectable).map(m => m.id)); renderMethodPicker(); };
$("clear-methods").onclick = () => { selectedMethods.clear(); renderMethodPicker(); };
$("configure").onclick = () => {
  const open = $("single-panel").hidden;
  $("single-panel").hidden = !open;
  $("configure").setAttribute("aria-expanded", String(open));
  if (open) $("single-panel").scrollIntoView({behavior:"smooth"});
};
$("llm").onchange = () => { llmControls(); refreshSelection(); };
$("orchestration").onchange = refreshSelection;
async function loadBlueContexts() {
  const runs = await api("/api/runs");
  const registered = new Set(benchmarks.map(benchmark => benchmark.id));
  blueRuns = runs.filter(run => registered.has(run.benchmark_id) && ["agent", "deterministic"].includes(run.orchestration)
    && (run.strategy || "red") === "red" && !run.context_run_id && ["completed", "completed_with_warnings"].includes(run.status));
  renderBlueContexts();
}
function renderBlueContexts() {
  const previous = $("blue-context").value;
  const eligible = blueRuns.filter(run => run.benchmark_id === $("benchmark").value);
  $("blue-context").replaceChildren(...eligible.map(run => Object.assign(node("option", run.run_id + " · " + (run.orchestration === "agent" ? "Red" : "сканирование") + " · находок: " + run.total), {value:run.run_id})));
  $("blue-context").value = eligible.some(run => run.run_id === previous) ? previous : eligible[0]?.run_id || "";
  updateStrategy();
}
function updateStrategy() {
  const blue = $("strategy").value === "blue";
  $("blue-context-label").hidden = !blue;
  $("blue-context").hidden = !blue;
  $("blue-lab").hidden = !blue;
  const baseline = blueRuns.find(run => run.run_id === $("blue-context").value);
  $("scan-all").disabled = submitting || Boolean(sessionStorage.getItem("activeJob")) || (blue ? baseline?.benchmark_id !== $("benchmark").value : !methods.some(method => method.agent_available && method.tool_available));
  $("available-count").textContent = blue
    ? baseline ? "Blue анализирует сохранённые результаты. Повторный локальный контроль не означает исправление кода." : "Для этого стенда пока нет завершённого запуска Red или инструментального сканирования."
    : methods.length ? methods.filter(method => method.agent_available && method.tool_available).length + " методов доступно агенту · " + methods.filter(method => method.availability === "available").length + " применимо к цели" : "Загрузка применимых проверок…";
  $("research-goal").placeholder = blue ? "Например: предложи порядок исправления" : "Например: проверь раскрытие информации";
  updateBlueFollowup();
}
$("strategy").onchange = updateStrategy;
$("blue-context").onchange = updateStrategy;
function updateBlueFollowup() {
  const baseline = $("blue-context").value;
  const previous = $("blue-followup").value;
  const original = blueRuns.find(run => run.run_id === baseline);
  const later = blueRuns.filter(run => original && run.mode === original.mode && run.benchmark_id === original.benchmark_id && run.run_id.slice(0, 16) > baseline.slice(0, 16));
  $("blue-followup").replaceChildren(...later.map(run =>
    Object.assign(node("option", run.run_id), {value:run.run_id})));
  if (later.some(run => run.run_id === previous)) $("blue-followup").value = previous;
  $("blue-compare").disabled = !later.length;
  ++compareRequest;
  $("blue-diff").textContent = later.length ? "" : "Более поздних завершённых запусков пока нет.";
}
$("blue-followup").onchange = () => { ++compareRequest; $("blue-diff").replaceChildren(); $("blue-compare").disabled = false; };
$("blue-compare").onclick = async () => {
  const request = ++compareRequest;
  const button = $("blue-compare"), output = $("blue-diff");
  const query = new URLSearchParams({before:$("blue-context").value, after:$("blue-followup").value});
  button.disabled = true; output.textContent = "Сравниваем отчёты…";
  try {
    const data = await api("/api/blue/compare?" + query);
    if (request !== compareRequest) return;
    output.replaceChildren(node("p", data.before + " → " + data.after),
      node("p", "Отсутствие повторного наблюдения само по себе не подтверждает исправление."));
    for (const [label, entries] of [["Сохранились", data.still_observed], ["Появились", data.newly_observed], ["Не наблюдались повторно", data.not_observed_again]]) {
      output.append(node("h4", label + " · " + entries.length));
      const list = node("ul");
      for (const finding of entries) list.append(node("li", finding.title + " · " + finding.location));
      output.append(list);
    }
  } catch (error) {
    if (request === compareRequest) output.textContent = error.message;
  } finally { if (request === compareRequest) button.disabled = false; }
};
function renderSourceExercises(output, examples) {
    const labels = {owner_keeps_access:"Владелец сохраняет доступ", other_user_denied:"Постороннему отказано", name_visible:"Имя остаётся видимым", contact_is_private:"Контакт остаётся закрытым"};
    output.replaceChildren(node("p", "Синтетические проверки, отдельные от Juice Shop."));
    for (const item of examples) {
      const list = node("ul");
      for (const check of item.controls) {
        const change = check.after_passed ? (check.before_passed ? "штатное поведение сохранено" : "исправлено") : (check.before_passed ? "новая регрессия" : "ошибка осталась");
        list.append(node("li", labels[check.id] + " · до: " + (check.before_passed ? "пройдено" : "ошибка") + " · после: " + (check.after_passed ? "пройдено" : "ошибка") + " · " + change));
      }
      output.append(node("h4", item.model === "order-service" ? "Сервис заказов" : "Публичный каталог"), node("p", "Наблюдение: " + item.observation), node("p", "Первопричина: " + item.cause), node("p", "Исправление: " + item.fix), list);
    }
}
$("blue-exercise").onclick = async () => {
  const button = $("blue-exercise"), output = $("blue-exercise-result");
  button.disabled = true; output.textContent = "Выполняем локальные проверки…";
  try {
    const result = await api("/api/blue/source-exercises");
    renderSourceExercises(output, result.examples);
  } catch (error) { output.textContent = error.message; }
  finally { button.disabled = false; }
};
async function loadBenchmarks() {
  const [loadedBenchmarks, catalog] = await Promise.all([api("/api/benchmarks"), api("/api/methods")]);
  benchmarks = loadedBenchmarks.filter(b => b.id !== "demo-full");
  methodNames = new Map(catalog.map(method => [method.id, method.name_ru]));
  if (!benchmarks.length) throw new Error("OWASP Juice Shop отсутствует в реестре целей.");
  await selectBenchmark();
}
async function loadBenchmarkDashboard() {
  const select = $("benchmark-stand");
  if (!select.options.length) {
    const stands = (await api("/api/benchmarks")).filter(stand => stand.id !== "demo-full");
    select.replaceChildren(...stands.map(stand => Object.assign(node("option", stand.name), {value:stand.id})));
  }
  const results = await api("/api/benchmark-results");
  benchmarkRuns = results.runs;
  await renderBenchmarkInventory();
  renderBenchmarkMeasurements(results);
}
let inventoryRequest = 0;
let benchmarkRuns = [];
async function renderBenchmarkInventory() {
  const request = ++inventoryRequest;
  const selected = $("benchmark-stand").value;
  if (!selected) return;
  const catalog = await api("/api/methods?benchmark_id=" + encodeURIComponent(selected));
  if (request !== inventoryRequest) return;
  const groups = node("details");
  groups.append(node("summary", "Матрица применимости · " + catalog.length + " методов"));
  const recent = benchmarkRuns.find(run => run.benchmark_id === selected && run.method_results?.length);
  const observed = new Map((recent?.method_results || []).map(result => [result.id, result]));
  if (recent) groups.append(node("p", "Результаты из запуска " + recent.run_id));
  for (const method of catalog) {
    const detail = node("details");
    detail.append(node("summary", method.name_ru + " · " + method.id),
      node("p", method.implementation + " · " + method.inputs.join(", ") + " · " + method.supported_technologies.join(", ")),
      node("p", method.availability !== "available" ? methodAvailability(method) : !method.tool_available ? "Инструмент не установлен" : method.agent_available ? "Доступно агенту" : "Только инструментальный режим"),
      node("p", "Положительные примеры: " + (method.positive_targets.join(", ") || "не указаны")),
      node("p", "Отрицательные примеры: " + (method.negative_control_targets.join(", ") || "не указаны")),
      node("p", observed.has(method.id) ? "Выполнение: " + observed.get(method.id).status +
        " · совпадений: " + (observed.get(method.id).findings_count ?? "—") : "Результат выполнения для этого запуска отсутствует."),
      node("p", method.applicability));
    groups.append(detail);
  }
  $("benchmark-inventory").replaceChildren(groups);
}
function renderBenchmarkMeasurements(results) {
  const measurements = $("benchmark-measurements");
  measurements.replaceChildren(node("h2", "Независимые измерения"));
  if (!results.measurements.length) measurements.append(node("p", "Сохранённых независимых измерений пока нет."));
  const score = value => value == null ? "—" : value.toFixed(2);
  const comparable = new Map();
  for (const record of results.measurements.filter(item => item.kind === "detector_accuracy")) {
    const key = JSON.stringify([record.dataset, record.version, record.archive_sha256, record.cases, record.conditions]);
    const records = comparable.get(key) || [];
    if (!records.some(previous => JSON.stringify(previous.analyzer) === JSON.stringify(record.analyzer))) records.push(record);
    comparable.set(key, records);
  }
  for (const records of comparable.values()) {
    if (records.length < 2) continue;
    const after = records[0];
    const before = records.at(-1);
    const card = node("article", undefined, "card");
    card.append(node("h3", "Сравнение: " + after.dataset),
      node("p", "До: Semgrep " + before.analyzer.version + " · после: Semgrep " + after.analyzer.version));
    for (const [category, metric] of Object.entries(after.by_category)) {
      const previous = before.by_category[category];
      if (!previous) continue;
      card.append(node("p", category + " · " + ["precision", "recall", "f1"].map(key =>
        key.toUpperCase() + " " + score(previous[key]) + " → " + score(metric[key])).join(" · ")));
    }
    measurements.append(card);
  }
  for (const record of results.measurements) {
    const card = node("article", undefined, "card");
    card.append(node("h3", record.dataset + " · " + record.version), node("p", record.recorded_at), node("p", record.conditions));
    const analyzerVersion = record.analyzer?.scanner_version || record.analyzer?.version;
    if (analyzerVersion) card.append(node("p", "Semgrep " + analyzerVersion));
    if (Number.isFinite(record.seconds)) card.append(node("p", "Время выполнения: " + record.seconds.toFixed(2) + " с"));
    if (record.by_category) for (const [category, metric] of Object.entries(record.by_category)) {
      card.append(node("p", category + ": TP " + metric.tp + " · FP " + metric.fp + " · TN " + metric.tn + " · FN " + metric.fn +
        " · Precision " + score(metric.precision) + " · Recall " + score(metric.recall) + " · F1 " + score(metric.f1)));
    }
    if (record.kind === "coding_challenges") card.append(node("p",
      "В каталоге: " + record.official_catalog + " · есть разметка в снимке: " + record.challenges_with_labels_in_snapshot +
      " · в просмотренных файлах: " + record.labeled_challenges_in_scanned_files + " · совпадений по начальной строке: " + record.same_line_overlaps +
      " · по диапазону: " + (record.location_overlaps ?? "—") + " · по классу: " +
      (record.classified_detections ?? "—") + " из " + (record.locations_with_reviewed_class ?? "—") + " вручную сопоставленных мест"));
    if (record.kind === "defensive_regression") {
      const {before, after} = record.controls;
      card.append(node("p", "Статические совпадения: " + before.static_matches + " → " + after.static_matches),
        node("p", "Защитный контроль: " + (record.verified ? "пройден, штатное поведение сохранено" : "не пройден")),
        node("p", record.recommendation));
    }
    if (record.kind === "dependency_inventory") {
      const {inventory, assessment} = record;
      card.append(node("p", "Зафиксировано прямых: " + inventory.locked_direct + " · транзитивных: " + inventory.locked_transitive),
        node("p", "Дата снимка бюллетеней " + assessment.database_date + " · записей: " + assessment.advisories +
          " · совпадений: " + assessment.matches.length + " · пропущено диапазонов: " +
          (assessment.range_entries_not_evaluated ?? "—") + " · охват частичный"));
    }
    measurements.append(card);
  }
  const history = $("benchmark-history");
  history.replaceChildren(node("h2", "История измерений запусков"));
  for (const run of results.runs) {
    if (!run.static_scope && !run.official_tasks?.runtime_version && !run.defensive_controls?.length) continue;
    const card = node("article", undefined, "card");
    card.append(node("h3", run.benchmark_name || "Локальный анализ"), node("p", run.run_id));
    if (run.static_scope) card.append(node("p", "Просмотрено файлов: " + run.static_scope.scanned_files +
      " · пропущено: " + (run.static_scope.skipped_files ?? "—") + " · Semgrep " + run.static_scope.scanner_version));
    if (run.official_tasks?.runtime_version) card.append(node("p", "Juice Shop " + run.official_tasks.runtime_version +
      " · заданий проверено: " + (run.official_tasks.checked ?? "—") + " · подтверждено: " + (run.official_tasks.detected ?? "—")));
    if (run.defensive_controls?.length) card.append(node("p", "Синтетических упражнений Blue: " + run.defensive_controls.length));
    const open = node("button", "Открыть отчёт");
    open.onclick = () => openRun(run.run_id).catch(fail);
    card.append(open); history.append(card);
  }
}
$("benchmark-stand").onchange = () => renderBenchmarkInventory().catch(fail);
$("benchmark-select").onclick = () => {
  if (!$("benchmark-stand").value) return;
  show("guided");
  selectScenario($("benchmark-stand").value, "red").catch(fail);
};
async function selectScenario(benchmark, strategy, compare = false) {
  $("benchmark").value = benchmark;
  $("strategy").value = strategy;
  methods = [];
  updateStrategy();
  await selectBenchmark();
  if (compare) $("compare-title").focus();
}
$("scenario-app").onclick = () => selectScenario("juice-shop", "red").catch(fail);
$("scenario-source").onclick = () => selectScenario("sample-sast", "red").catch(fail);
$("scenario-defense").onclick = () => selectScenario($("benchmark").value, "blue").catch(fail);
$("scenario-compare").onclick = () => selectScenario($("benchmark").value, "blue", true).catch(fail);
function displayLLM(data) {
  const detail = data.error_message ? " · " + data.error_message : "";
  $("llm-status").textContent = "Подключение ИИ: " + status(data.connectivity) + " · " + data.provider + " / " + data.model + detail;
}
$("check-llm").onclick = async () => {
  $("check-llm").disabled = true;
  try { displayLLM(await api("/api/llm/check", {})); }
  catch (error) { fail(error); }
  finally { $("check-llm").disabled = false; }
};
async function startScan(ids, kind = "agent", combine = false) {
  if (submitting || sessionStorage.getItem("activeJob")) return;
  submitting = true;
  notify(""); $("start").disabled = true; $("scan-all").disabled = true;
  try {
    const agent = kind === "agent";
    const strategy = agent ? $("strategy").value : "red";
    if (strategy === "red" && !ids.length) throw new Error(errorText("methods_required"));
    const baseline = strategy === "blue" ? blueRuns.find(run =>
      run.run_id === $("blue-context").value && run.benchmark_id === $("benchmark").value) : null;
    if (strategy === "blue" && !baseline) throw new Error(errorText("blue_context_required"));
    const request = {
      benchmark_id:$("benchmark").value, orchestration:kind, strategy,
      context_run_id:baseline?.run_id ?? null,
      ...(baseline?.mode ? {mode:baseline.mode} : {}),
      verify_defenses:strategy === "blue" && $("verify-defenses").checked,
      method_ids:strategy === "blue" || combine ? null : ids,
      combine_sources:combine,
      llm_enabled:agent, include_evidence_in_llm:agent && $("evidence").checked,
      report_tone:$("tone").value, report_language:$("language").value,
      research_goal:agent ? ($("research-goal").value.trim() || (strategy === "blue" ? BLUE_GOAL : DEFAULT_GOAL)) : null
    };
    if (agent) {
      const connection = await api("/api/llm/check", {});
      displayLLM(connection);
      if (connection.connectivity !== "available") {
        $("scan-only").hidden = false;
        throw new Error("LLM недоступна. Проверьте подключение или явно запустите проверку без ИИ.");
      }
    }
    const job = await api("/api/scans", request);
    watchJob(job.job_id);
  } catch (error) { fail(error); $("start").disabled = false; }
  finally { submitting = false; updateStrategy(); }
}
$("scan-form").onsubmit = event => {
  event.preventDefault(); startScan([...selectedMethods], $("orchestration").value);
};
$("scan-all").onclick = () => startScan(methods.filter(m => m.agent_available && m.tool_available).map(m => m.id), "agent", $("benchmark").value === "juice-shop" && $("strategy").value === "red");
$("scan-only").onclick = () => startScan(methods.filter(m => m.availability === "available" && m.tool_available).map(m => m.id), "scan", $("benchmark").value === "juice-shop");
function watchJob(id) {
  $("start").disabled = true; $("scan-all").disabled = true; sessionStorage.setItem("activeJob", id);
  $("progress").hidden = false; $("open-result").hidden = true; pollJob(id);
}
async function pollJob(id) {
  if (sessionStorage.getItem("activeJob") !== id) return;
  try {
    const job = await api("/api/jobs/" + encodeURIComponent(id));
    if (sessionStorage.getItem("activeJob") !== id) return;
    const elapsed = job.duration_ms ?? (job.started_at ? Date.now() - job.started_at * 1000 : 0);
    const methodStatuses = Object.assign(Object.create(null), ...job.events.map(item => item.method_statuses || {}));
    for (const item of job.result?.summary?.method_results || []) methodStatuses[item.id] = item.status;
    const controlDone = job.events.some(item => item.event === "verification_completed");
    const chosen = job.selected_methods || [];
    const blocked = Object.values(methodStatuses).filter(value => ["approval_required", "policy_blocked"].includes(value)).length;
    const selected = chosen.length;
    const completed = job.strategy === "blue" ? Number(controlDone) : chosen.filter(id => ["completed", "completed_with_warnings"].includes(methodStatuses[id])).length;
    const finished = !["queued", "running"].includes(job.status);
    const latest = job.events.at(-1);
    const plan = [...job.events].reverse().find(item => item.event === "plan_ready");
    $("agent-plan").hidden = !plan;
    if (plan) {
      $("plan-categories").textContent = "Направления: " + plan.categories.map(categoryName).join(", ");
      $("plan-methods").replaceChildren(...plan.method_ids.map(method => node("li", methodNames.get(method) || method)));
    }
    const phase = finished ? (job.status === "completed" ? "Ответ агента и отчёт сохранены" : job.status === "completed_with_warnings" ? "Анализ завершён частично" : "Проверка прервана") : latest?.event === "stage_started" ? (actions[latest.action] || "Выполняется проверка") : latest?.event === "plan_ready" ? "План готов, запускаются разрешённые методы" : plan ? "Анализируются наблюдения" : "Составляется план исследования";
    $("job-status").textContent = status(job.status) + " · " + phase + " · " + Math.round(elapsed / 1000) + " с";
    $("progress-count").textContent = completed + " / " + selected + " выполнено." + (blocked ? " Активных методов пропущено: " + blocked + "." : "") + (finished ? " Откройте результат ниже." : "");
    $("scan-progress").max = selected || 1;
    $("scan-progress").value = completed;
    $("method-progress").replaceChildren(...(job.selected_methods || []).map(method => {
      const action = method.startsWith("sast:") ? "RUN_SAST" : "RUN_DAST";
      const last = [...job.events].reverse().find(event => event.action === (job.strategy === "blue" ? "VERIFY_METHOD" : action));
      const current = methodStatuses[method] || (last?.event === "stage_started" ? "running" : job.strategy === "blue" ? last?.status || "queued" : finished ? "skipped" : "queued");
      return node("li", (methodNames.get(method) || method) + ": " + status(current));
    }));
    $("events").replaceChildren(...job.events.map(e => node("li",
      (actions[e.action || e.event] || "Этап") + ": " + status(e.status) + " · находок: " + e.findings_count +
      (e.message ? " · " + errorText(e.message) : ""))));
    if (["queued", "running"].includes(job.status)) { setTimeout(() => pollJob(id), 1000); return; }
    sessionStorage.removeItem("activeJob"); $("start").disabled = false; updateStrategy();
    if (job.run_id) {
      $("open-result").hidden = false; $("open-result").onclick = () => openRun(job.run_id).catch(fail);
    }
    notify(job.error ? errorText(job.error) : job.result?.summary?.ui_banner || "Анализ: " + status(job.status));
    refreshChatRuns().catch(fail);
    loadBlueContexts().catch(fail);
  } catch (error) {
    if (sessionStorage.getItem("activeJob") !== id) return;
    sessionStorage.removeItem("activeJob"); $("start").disabled = false; updateStrategy(); fail(error);
  }
}
async function refreshRuns() {
  const list = $("run-list"), refresh = $("refresh-runs");
  if (refresh.disabled) return;
  const loading = node("p", "Загружаем историю…");
  loading.setAttribute("role", "status");
  if (!list.childElementCount) list.append(loading);
  list.setAttribute("aria-busy", "true");
  refresh.disabled = true;
  let runs;
  try { runs = (await api("/api/runs")).filter(run => run.benchmark_id === "juice-shop" || run.mode === "sast"); }
  finally { refresh.disabled = false; list.removeAttribute("aria-busy"); loading.remove(); }
  list.replaceChildren();
  if (!runs.length) { $("run-list").append(node("p", "Сохранённых запусков пока нет. Начните со сканирования.")); return; }
  for (const run of runs) {
    const card = node("article", undefined, "card");
    card.append(node("h2", run.benchmark_name || (run.mode === "sast" ? "Локальный анализ исходников" : "Прямой запуск")),
      node("p", run.run_id, "muted"),
      node("p", status(run.status) + " · находок: " + run.total + " · " + (run.mode || "—").toUpperCase() + " / " + orchestration(run.orchestration) + (run.orchestration === "agent" ? " / " + strategyName(run.strategy) : "")),
      node("p", counts(run.by_severity)));
    const open = node("button", "Открыть запуск"); open.onclick = () => openRun(run.run_id).catch(fail);
    card.append(open); $("run-list").append(card);
  }
}
$("refresh-runs").onclick = () => refreshRuns().catch(fail);
function renderComponents(el, run) {
  const components = run.llm_components;
  el.append(node("h3", "Компоненты ИИ"));
  if (!components) {
    el.append(node("p", "Старый формат: обогащение — " + status(run.llm_status) + "; запросов Planner: " + (run.planner_request_count || 0)));
    return;
  }
  const p = components.planner, e = components.enrichment, b = components.brief;
  el.append(node("p", "Planner: " + status(p.status) + " · запросов: " + p.requests + " · отклонённых ответов: " + p.failures),
    node("p", "Обогащение: " + status(e.status) + " · успешно: " + e.completed + " из " + e.requested + " · ошибок: " + e.failed),
    node("p", "Итог ИИ: " + status(b.status) + (b.error_code ? " · " + errorText(b.error_code) : "")));
  const usage = run.llm_usage?.total;
  if (usage?.requests > 0) {
    const observed = [usage.prompt_tokens, usage.completion_tokens, usage.total_tokens].some(value => value > 0);
    el.append(node("p", "Запросов LLM: " + usage.requests + (observed
      ? " · токены по данным провайдера: вход " + (usage.prompt_tokens || "—") + ", выход " + (usage.completion_tokens || "—")
      : " · данные о токенах недоступны")));
  }
  if (b.attempts?.length) {
    const detail = node("details"); detail.append(node("summary", "Безопасная диагностика AI Brief"));
    for (const attempt of b.attempts) {
      detail.append(node("p", "Попытка " + attempt.attempt + " · " + attempt.kind + " · бюджет " + attempt.max_tokens + " · " + (attempt.error_code || "completed") + " · finish_reason=" + (attempt.finish_reason || "unknown")));
      for (const issue of attempt.validation_issues || []) detail.append(node("p", issue.field + ": " + issue.type));
    }
    el.append(detail);
  }
}
function renderDemoResult(run, catalog) {
  const cards = $("demo-summary"); cards.hidden = false; cards.replaceChildren();
  const values = [
    ["Методов проверено", run.methods_completed ?? 0],
    ["Целей обработано", run.targets_processed ?? 0],
    ["Учебных обнаружений", run.confirmed_findings ?? 0],
    ["Потенциальных индикаторов", run.potential_findings ?? 0],
    ["Позитивных случаев проверено", run.positive_cases_checked ?? 0],
    ["Безопасных случаев проверено", run.negative_cases_checked ?? 0],
    ["Ошибок методов", run.methods_failed ?? 0],
    ["Неприменимых методов", run.methods_not_applicable ?? 0],
    ["Находок без точного подтверждения", run.unverified_findings ?? 0],
    ["Пропущено позитивных сценариев", run.coverage_counts?.missed ?? 0],
    ["Проверенных отрицательных контролей", (run.coverage || []).filter(item => item.control_status === "passed").length],
    ["Ложных срабатываний", (run.coverage || []).filter(item => item.control_status === "false_positive").length]
  ];
  for (const [label, value] of values) {
    const card = node("article", undefined, "metric-card");
    card.append(node("strong", String(value)), node("span", label)); cards.append(card);
  }
  const severity = node("article", undefined, "metric-card");
  severity.append(node("strong", counts(run.by_severity)), node("span", "Распределение по серьёзности"));
  cards.append(severity);
  const categories = $("demo-categories"); categories.hidden = false;
  categories.replaceChildren(node("h2", "Покрытие по категориям"), node("p", "Совпадение на учебном сценарии не доказывает эксплуатацию в другом приложении. Откройте метод или отдельный запуск для свидетельств и ограничений.", "muted"));
  const names = new Map(catalog.map(method => [method.id, method]));
  for (const category of [...new Set((run.coverage || []).map(item => names.get(item.method_id)?.category || "other"))].sort()) {
    const entries = (run.coverage || []).filter(item => (names.get(item.method_id)?.category || "other") === category);
    const group = node("details", undefined, "coverage-group");
    group.append(node("summary", categoryName(category) + " · " + entries.length + " " + plural(entries.length, "сценарий", "сценария", "сценариев")));
    for (const item of entries) {
      const method = names.get(item.method_id);
      const target = benchmarks.find(b => b.id === item.benchmark_id);
      const row = node("article", undefined, "coverage-row");
      row.append(node("h3", method?.name_ru || item.method_id),
        node("p", (target?.name || item.benchmark_id) + " · " + status(item.status) + " · находок: " + item.findings_count),
        node("small", "Позитивный сценарий: " + (item.positive_scenario ? "есть" : "нет") + " · Отрицательный контроль: " + ({passed:"прошёл",false_positive:"ложное срабатывание",not_separately_verified:"не проверен отдельно",not_available:"отсутствует"}[item.control_status] || item.control_status)));
      const sample = allFindings.find(f => (item.finding_ids || []).includes(f.id));
      if (sample) {
        const evidence = node("details"); evidence.append(node("summary", "Свидетельство и рекомендация"),
          node("p", "Свидетельство: " + (sample.evidence || "не указано").slice(0, 500)),
          node("p", "Рекомендация: " + (sample.recommendation || "не указана").slice(0, 500)));
        row.append(evidence);
      }
      row.append(node("small", "Ограничение: " + (method?.applicability || "результат требует ручной проверки")));
      if (item.run_id) {
        const open = node("button", "Открыть свидетельства");
        open.onclick = () => openRun(item.run_id).catch(fail); row.append(open);
      }
      group.append(row);
    }
    categories.append(group);
  }
}
function renderJuiceBenchmark(result) {
  const root = $("benchmark-result");
  root.hidden = !result;
  root.replaceChildren();
  if (!result) return;
  root.append(node("p", "ЭТАЛОН ЗАДАНИЙ", "eyebrow"), node("h2", "Покрытие OWASP Juice Shop"));
  const version = result.runtime_version || "не проверена";
  root.append(node("p", "Версия приложения: " + version + " · версия каталога: " + result.catalog_version));
  if (result.warning) root.append(node("p", "Оценка отключена: " + result.warning, "chat-warning"));
  const cards = node("div", undefined, "benchmark-metrics");
  const values = [
    ["Доступно заданий", result.total_available],
    ["Поддерживается сканером", result.supported],
    ["Фактически проверено", result.checked ?? result.detected + result.not_detected],
    ["Подтверждённые соответствия", result.detected],
    ["Проверено, не обнаружено", result.not_detected],
    ["Не проверено в запуске", result.not_checked ?? (result.runtime_verified ? result.counts?.unavailable ?? null : null)],
    ["Не поддерживается", result.not_supported],
    ["Другие индикаторы", result.potential_indicators],
    ["Ошибок проверки", result.errors]
  ];
  for (const [label, value] of values) {
    const card = node("article", undefined, "metric-card");
    card.append(node("strong", value === null ? "—" : String(value)), node("span", label));
    cards.append(card);
  }
  root.append(cards);
  if (result.supported) {
    const measured = result.detected + result.not_detected;
    const coverage = node("progress"); coverage.max = result.supported; coverage.value = measured;
    root.append(node("p", "Проверено поддерживаемых: " + measured + " / " + result.supported), coverage,
      node("p", measured ? "Обнаружено среди проверенных: " + result.detected + " / " + measured : "В этом запуске поддерживаемые задания не проверялись."));
  }
  root.append(node("p", "Score Board на момент начала проверки: " + (result.scoreboard_solved === null ? "недоступен" : result.scoreboard_solved + " решено") + ". Это отдельный показатель приложения, не результат сканера.", "muted"));
  root.append(node("p", "Свидетельство сканера не означает выполнения задачи в Score Board. Находки без соответствия задаче показаны как возможные индикаторы. Общая полнота и точность обнаружения уязвимостей не заявляются.", "muted"));
  const filter = node("select");
  for (const [value, label] of [["", "Все задания"], ["found", "Обнаружено"], ["not_found", "Проверено, не найдено"], ["not_checked", "Не проверено"], ["not_supported", "Не поддерживается"], ["error", "Ошибки"]]) {
    const option = node("option", label); option.value = value; filter.append(option);
  }
  const filterLabel = node("label", "Показать задания"); filterLabel.append(filter); root.append(filterLabel);
  const list = node("div"); root.append(list);
  const statusNames = {confirmed:"Подтверждено сканером", potential:"Потенциальная находка",
    checked_not_detected:"Проверено, не обнаружено", unavailable:"Проверка недоступна",
    not_supported:"Не поддерживается текущим сканером", error:"Ошибка выполнения"};
  const render = () => {
    list.replaceChildren();
    const allowed = {found:["confirmed","potential"], not_found:["checked_not_detected"], not_checked:["unavailable"],
      not_supported:["not_supported"], error:["error"]}[filter.value];
    const cases = (result.cases || []).filter(item => !allowed || allowed.includes(item.status));
    for (const category of [...new Set(cases.map(item => item.category))].sort()) {
      const entries = cases.filter(item => item.category === category);
      const group = node("details", undefined, "challenge-group");
      group.append(node("summary", category + " · " + entries.length));
      for (const item of entries) {
        const row = node("article", undefined, "challenge-row");
        row.append(node("h3", item.name + " · " + statusNames[item.status]),
          node("small", "Сложность: " + item.difficulty + " · ID: " + item.challenge_id));
        if (item.method_id) row.append(node("p", "Проверка: " + (methodNames.get(item.method_id) || item.method_id)));
        if (item.expected_evidence) row.append(node("p", "Критерий: " + item.expected_evidence));
        if (item.finding_ids?.length) {
          for (const id of item.finding_ids) row.append(findingLink(selectedRun, id, "Открыть свидетельство сканера"));
        }
        const details = node("details");
        details.append(node("summary", "Описание и ограничения"), node("p", item.description),
          node("p", "Требуемая функциональность: " + (item.required_functionality || "не определена")),
          node("p", item.limitation));
        row.append(details); group.append(row);
      }
      list.append(group);
    }
    if (!cases.length) list.append(node("p", "В этой группе нет заданий."));
  };
  filter.onchange = render; render();
}
async function openRun(id) {
  const request = ++reportRequest;
  const safeId = encodeURIComponent(id);
  const markdown = fetch("/api/runs/" + safeId + "/artifacts/report.md")
    .then(response => response.ok ? response.text() : "Отчёт недоступен")
    .catch(() => "Отчёт недоступен");
  const [run, findings, catalog, report] = await Promise.all([api("/api/runs/" + safeId), api("/api/runs/" + safeId + "/findings"), api("/api/methods"), markdown]).catch(error => {
    if (request === reportRequest) throw error;
    return [];
  });
  if (request !== reportRequest) return false;
  selectedRun = id; allFindings = findings; rationales = run.llm_rationales || {};
  selectedEvidence = run.evidence_context || null;
  methodNames = new Map(catalog.map(method => [method.id, method.name_ru]));
  renderJuiceBenchmark(run.juice_shop_benchmark);
  if (run.context_run_id && !$("benchmark-result").hidden) $("benchmark-result").append(node("p", "Показатели сохранённого запуска " + run.context_run_id + (run.evidence_context?.origin_started_at ? " · " + run.evidence_context.origin_started_at : "")));
  $("run-title").textContent = run.benchmark_name || "Прямой запуск";
  const demo = run.run_type === "demo";
  $("brief").hidden = run.orchestration !== "agent" && run.ai_brief_status === "skipped";
  $("saved-plan").hidden = !run.research_plan && !run.blue_plan;
  if (run.research_plan) {
    $("saved-plan").replaceChildren(node("h2", "План исследования"), node("p", "Цель: " + run.research_goal), node("p", "Направления: " + run.research_plan.categories.map(categoryName).join(", ")));
    $("saved-plan").append(node("p", "Обоснование выбора: " + run.research_plan.rationale));
    const planned = node("ul");
    for (const id of run.research_plan.method_ids) planned.append(node("li", methodNames.get(id) || id));
    $("saved-plan").append(planned, node("p", "Ограничения: " + (run.research_plan.limitations.join("; ") || "не указаны")));
    for (const result of run.verification_results || []) $("saved-plan").append(node("p", "Повторная проверка " + (methodNames.get(result.method_id) || result.method_id) + ": " + ({reproduced:"сигнал повторился", not_reproduced:"сигнал не повторился", error:"ошибка проверки"}[result.status] || result.status) + ". Это не доказывает эксплуатацию."));
  }
  if (run.blue_plan) {
    $("saved-plan").replaceChildren(node("h2", "План Blue Team"), node("p", "Источник: " + run.context_run_id + (run.evidence_context?.origin_started_at ? " · " + run.evidence_context.origin_started_at : "")));
    for (const [label, items] of [["Первопричины", run.blue_plan.root_causes], ["Исправления", run.blue_plan.fix_steps], ["Локальные регрессионные проверки", run.blue_plan.regression_checks], ["Ограничения", run.blue_plan.limitations]]) {
      $("saved-plan").append(node("h3", label));
      const list = node("ul");
      for (const item of items || []) list.append(node("li", item));
      $("saved-plan").append(list);
    }
    for (const result of run.verification_results || []) $("saved-plan").append(node("p", "Контроль " + (methodNames.get(result.method_id) || result.method_id) + ": " + status(result.status) + ". Проверка исправления исходного кода не выполнялась."));
    if (run.defensive_controls?.length) {
      const target = node("div");
      renderSourceExercises(target, run.defensive_controls);
      $("saved-plan").append(target);
    }
  }
  $("findings-panel").open = !demo;
  $("findings-panel-label").textContent = demo ? "Все находки (" + findings.length + ")" : "Найденные проблемы";
  $("run-details").hidden = demo; $("method-results").hidden = demo || run.strategy === "blue";
  $("run-details").open = false;
  $("demo-summary").hidden = !demo; $("demo-categories").hidden = !demo;
  if (demo) renderDemoResult(run, catalog);
  $("run-meta").replaceChildren(node("p", id, "muted"), node("p", run.ui_banner),
    node("p", (run.mode || "—").toUpperCase() + " / " + orchestration(run.orchestration) + (run.orchestration === "agent" ? " / " + strategyName(run.strategy) : "")),
    ...(run.context_run_id ? [node("p", "Источник сохранённых находок: " + run.context_run_id + ".")] : []),
    node("p", "Серьёзность: " + counts(run.by_severity)),
    node("p", "Этапы: " + Object.entries(run.stages || {}).map(([k,v]) => (stages[k] || k) + ": " + status(v)).join(" · ")),
    node("p", "Предупреждения: " + ((run.warnings || []).map(errorText).join("; ") || "нет")),
    node("p", "SAST: " + (run.source_path || "—") + " · DAST: " + (run.target_url || "—")),
    node("p", run.same_application ? "Исходники и HTTP-сервис одного проекта (из проверенного реестра)." : "Соответствие исходников и HTTP-сервиса не подтверждено либо выбран один тип анализа."));
  renderComponents($("run-meta"), run);
  const names = methodNames;
  const methodResults = run.method_results || [];
  const blockedMethods = methodResults.filter(item => ["approval_required", "policy_blocked"].includes(item.status));
  if (blockedMethods.length) $("run-meta").append(node("p", "Политика исключила методы: " + blockedMethods.map(item => names.get(item.id) || item.id).join(", ")));
  if (run.observation_counts) $("run-meta").append(node("p", "Статические совпадения: " + run.observation_counts.static_matches + " · HTTP-индикаторы: " + run.observation_counts.http_indicators));
  if (run.source_provenance) {
    const source = run.source_provenance;
    $("run-meta").append(node("p", "Исходники: " + (source.scope === "routes" ? "маршруты" : "сервер, клиент и конфигурация") + " · версия снимка " + (source.version || "неизвестна") + " · версия стенда " + (source.runtime_version || "неизвестна") + " · " + (source.version_verified ? "версии совпадают" : "версия не подтверждена, SAST пропущен")));
  }
  if (run.dependency_inventory) {
    const inventory = run.dependency_inventory;
    $("run-meta").append(node("p", "Объявлений зависимостей: " + inventory.declarations +
      " · зафиксировано прямых: " + (inventory.locked_direct ?? "—") +
      " · транзитивных: " + (inventory.locked_transitive ?? "—") + ". Установленные версии и бюллетени требуют отдельной проверки."));
  }
  if (run.static_scope) $("run-meta").append(node("p", "Файлов в отчёте Semgrep: " + run.static_scope.scanned_files + " · пропущено сканером: " + run.static_scope.skipped_files));
  if (run.combined_evidence?.prior_run_id) {
    $("run-meta").append(node("p", "Исторический HTTP-отчёт: " + run.combined_evidence.prior_run_id + " · отдельный контекст"));
    for (const observation of run.combined_evidence.historical_observations) {
      $("run-meta").append(node("p", observation.title + " · " + (observation.repeated_by ? "повтор того же наблюдения" : "только в сохранённом отчёте")));
    }
  }
  if (run.method_catalog_counts?.registered) $("run-meta").append(node("p", "Зарегистрировано методов: " + run.method_catalog_counts.registered + " · применимо: " + run.method_catalog_counts.applicable + " · разрешено агенту: " + run.method_catalog_counts.agent_allowed + " · завершено: " + run.methods_completed));
  const technical = node("details");
  technical.append(node("summary", "Технический лог методов · " + methodResults.filter(item => item.status === "completed").length + " / " + (run.selected_methods?.length || methodResults.length) + " выполнено"));
  for (const item of methodResults) technical.append(node("p", (names.get(item.id) || item.id) + " · " + status(item.status) + " · находок: " + item.findings_count));
  if (run.strategy !== "blue") for (const id of (run.selected_methods || []).filter(id => !methodResults.some(item => item.id === id))) technical.append(node("p", (names.get(id) || id) + " · пропущено или не удалось выполнить"));
  $("method-results").replaceChildren(technical);
  if (run.benchmark_evaluation_partial) $("method-results").append(node("small", "Учебный эталон целиком не сравнивается при выборочной проверке."));
  if (run.benchmark_evaluation) {
    const b = run.benchmark_evaluation;
    $("run-meta").append(node("h3", "Покрытие учебного эталона"),
      node("p", "Ожидалось: " + b.expected_count + " · обнаружено: " + b.detected_expected_count + " · пропущено: " + b.missed_findings.length + " · вне эталона: " + b.unexpected_findings.length),
      node("small", "Это покрытие учебных примеров, а не показатель точности для реальных продуктов."));
  }
  renderBrief($("brief"), run.ai_brief || {status:run.ai_brief_status}, run.orchestration === "agent");
  renderReferenceMaterial(run.evidence_context);
  $("trace").replaceChildren();
  for (const entry of run.trace || []) {
    const row = node("article", undefined, "card");
    row.append(node("h3", entry.step + ". " + (actions[entry.action] || entry.action)),
      node("p", decisionSources[entry.decision_source] || "Источник решения не указан"),
      node("p", status(entry.status) + " · добавлено находок: " + entry.findings_added));
    // The trace contains safe decision metadata; raw model reasoning is not stored.
    if (entry.error_code) row.append(node("p", errorText(entry.error_code)));
    $("trace").append(row);
  }
  $("downloads").replaceChildren();
  for (const filename of run.artifacts || []) {
    const a = node("a", "Скачать " + filename);
    a.href = "/api/runs/" + safeId + "/artifacts/" + encodeURIComponent(filename); a.download = filename;
    $("downloads").append(a);
  }
  $("report").textContent = report;
  $("severity").value = ""; $("source").value = "";
  const all = node("option", "Все категории"); all.value = ""; $("category").replaceChildren(all);
  for (const category of [...new Set(findings.map(f => f.normalized_category || f.category))].sort()) {
    const option = node("option", categoryName(category)); option.value = category; $("category").append(option);
  }
  $("finding-detail").hidden = true; renderFindings(); show("detail");
  return true;
}
function renderFindings() {
  const findings = allFindings.filter(f =>
    (!$("severity").value || f.severity === $("severity").value) &&
    (!$("source").value || f.source === $("source").value) &&
    (!$("category").value || (f.normalized_category || f.category) === $("category").value));
  $("findings").replaceChildren();
  for (const f of findings) {
    const tr = node("tr"); tr.append(node("td", f.severity.toUpperCase(), "severity " + f.severity));
    const title = node("td"), button = node("button", f.title); button.onclick = () => findingDetail(f); title.append(button);
    tr.append(title, node("td", f.source + " / " + f.tool), node("td", categoryName(f.normalized_category || f.category)), node("td", f.location));
    $("findings").append(tr);
  }
  $("finding-count").textContent = "Показано находок: " + findings.length + " из " + allFindings.length;
}
["severity", "source", "category"].forEach(id => $(id).onchange = renderFindings);
function findingDetail(f) {
  const el = $("finding-detail"); el.hidden = false;
  el.replaceChildren(node("h2", f.title), node("p", f.id, "muted"),
    node("p", f.severity.toUpperCase() + " · уверенность: " + f.confidence),
    node("p", f.description), node("h3", "Рекомендация"), node("p", f.recommendation),
    node("h3", "Свидетельства"), node("pre", f.evidence || "Нормализованные свидетельства отсутствуют"),
    node("p", "Ссылка на сырой лог (не доступен через веб): " + f.raw_output_ref));
  if (rationales[f.id]) el.append(node("h3", "Краткое обоснование"), node("p", rationales[f.id]));
  if (f.method_id || f.observed_at) el.append(node("p", [f.method_id, f.observed_at].filter(Boolean).join(" · ")));
  if (f.duplicate_refs?.length) el.append(node("p", "Дополнительных записей в журнале: " + f.duplicate_refs.length));
  if (f.model_assessment) {
    const assessment = f.model_assessment;
    el.append(node("h3", "Интерпретация ИИ · требует проверки"),
      node("p", assessment.description),
      node("p", "Оценка ИИ: " + assessment.severity.toUpperCase()),
      node("p", "Рекомендация ИИ: " + assessment.recommendation));
  }
  if (f.source === "SAST") {
    el.append(node("p", "SAST: совпадение в исходном коде. Достижимость при выполнении требует отдельной проверки."));
  }
  const refs = (selectedEvidence?.references || []).filter(ref => ref.finding_ids?.includes(f.id));
  if (refs.length) el.append(node("p", "Справочные темы: " + refs.map(ref => ref.id).join(", ")));
  const explain = node("button", "Объяснить в ИИ-помощнике");
  explain.onclick = () => selectChatContext(selectedRun, f.id).catch(fail);
  el.append(explain); el.scrollIntoView({behavior:"smooth", block:"nearest"});
}
function renderReferenceMaterial(context) {
  const panel = $("reference-material");
  const references = context?.references || [];
  panel.hidden = !references.length;
  panel.replaceChildren(node("h2", "Справочные источники"));
  for (const reference of references) {
    const card = node("details");
    card.append(node("summary", reference.id + " · " + reference.title),
      node("p", reference.guidance), node("p", reference.control));
    if (/^https:\/\/(?:cwe\.mitre\.org\/data\/definitions\/\d+\.html|top10\.owasp\.org\/2025\/)$/u.test(reference.url)) {
      const link = node("a", "Открыть источник");
      link.href = reference.url;
      link.rel = "noopener noreferrer";
      link.target = "_blank";
      card.append(link);
    }
    panel.append(card);
  }
}

function renderBrief(el, brief, agent = false) {
  el.replaceChildren(node("h2", agent ? "Ответ ИИ-агента" : "Итог ИИ"));
  if (!brief.headline) {
    el.append(node("p", "Итог ИИ: " + status(brief.status)), node("small", "Доступность результатов сканеров и обычного отчёта указана в статусах этапов выше."));
    return;
  }
  el.append(node("h3", brief.headline), node("p", brief.overall_summary, "answer"));
  if (brief.top_findings?.length) {
    el.append(node("h3", "Главные находки"));
    const findings = node("ul");
    for (const item of brief.top_findings) {
      const row = node("li", item.finding_id + " — " + item.why_it_matters + " ");
      const finding = allFindings.find(f => f.id === item.finding_id);
      if (finding) { const evidence = node("button", "Свидетельство"); evidence.type = "button"; evidence.onclick = () => findingDetail(finding); row.append(evidence); }
      findings.append(row);
    }
    el.append(findings);
  }
  if (brief.recommended_next_steps?.length) {
    el.append(node("h3", "Что делать дальше"));
    const steps = node("ol");
    for (const step of brief.recommended_next_steps) steps.append(node("li", step));
    el.append(steps);
  }
  el.append(node("h3", "Ограничения"), node("p", brief.limitations, "answer"), node("p", brief.closing_line, "answer"));
}
async function refreshChatRuns(preferred, findingId) {
  const request = ++chatListRequest;
  const previousRun = preferred || $("chat-run").value;
  const previousFinding = findingId === undefined ? $("chat-finding").value : findingId;
  const runs = await api("/api/runs");
  if (request !== chatListRequest) return false;
  if (preferred && !runs.some(run => run.run_id === preferred)) throw new Error("Выбранный отчёт недоступен.");
  chatRuns = runs; $("chat-run").replaceChildren();
  for (const run of chatRuns) {
    const option = node("option", (run.benchmark_name || "Прямой запуск") + " · " + run.run_id);
    option.value = run.run_id; $("chat-run").append(option);
  }
  if (chatRuns.some(r => r.run_id === previousRun)) $("chat-run").value = previousRun;
  return await updateChatContext(previousFinding);
}
async function updateChatContext(findingId = "") {
  const request = ++chatContextRequest;
  const id = $("chat-run").value, run = chatRuns.find(r => r.run_id === id);
  if (chatKey !== id) {
    chatKey = id;
    ++chatEpoch;
    $("chat-history").replaceChildren();
  }
  const all = node("option", "Весь запуск"); all.value = ""; $("chat-finding").replaceChildren(all);
  if (!run) { $("chat-context").textContent = "Запусков пока нет. Сначала выполните сканирование."; chatFindings = []; return true; }
  $("chat-context").textContent = (run.benchmark_name || "Прямой запуск") + " · " + run.run_id + " · найдено проблем: " + run.total + " · " + status(run.status);
  const loaded = await api("/api/runs/" + encodeURIComponent(id) + "/findings");
  if (request !== chatContextRequest || $("chat-run").value !== id) return false;
  chatFindings = loaded;
  for (const finding of chatFindings) {
    const option = node("option", finding.severity.toUpperCase() + " · " + finding.title + " · " + finding.id);
    option.value = finding.id; $("chat-finding").append(option);
  }
  if (chatFindings.some(f => f.id === findingId)) $("chat-finding").value = findingId;
  return true;
}
async function selectChatContext(runId, findingId = "") {
  if (await refreshChatRuns(runId, findingId)) {
    show("chat", false); $("chat-message").focus();
  }
}
$("chat-run").onchange = () => { ++chatListRequest; updateChatContext().catch(fail); };
$("chat-finding").onchange = () => { ++chatEpoch; };
$("refresh-chat-runs").onclick = () => refreshChatRuns().catch(fail);
$("discuss-run").onclick = () => selectChatContext(selectedRun).catch(fail);
function chatEntry(label, message) {
  const el = node("article", undefined, "card"); el.append(node("strong", label), node("p", message));
  $("chat-history").append(el);
  while ($("chat-history").children.length > 30) $("chat-history").firstChild.remove();
  el.scrollIntoView({behavior:"smooth", block:"nearest"}); return el;
}
function findingLink(runId, findingId, title) {
  const button = node("button", title || findingId);
  button.onclick = async () => {
    try { if (await openRun(runId)) { const finding = allFindings.find(f => f.id === findingId); if (finding) findingDetail(finding); } }
    catch (error) { fail(error); }
  };
  return button;
}
function chatReply(data) {
  const card = chatEntry("ИИ-помощник", data.message || "Сохранённые результаты");
  if (data.offline && data.error_code) card.append(node("p", errorText(data.error_code), "chat-warning"));
  if (data.benchmarks) for (const b of data.benchmarks) card.append(node("p", b.name + " · " + b.id + " · " + b.capabilities.map(c => c.toUpperCase()).join(" + ")));
  if (data.summary) {
    const s = data.summary;
    card.append(node("p", s.run_id), node("p", (s.benchmark_name || "Прямой запуск") + " · " + status(s.status) + " · находок: " + s.total));
  }
  if (data.analysis) {
    const a = data.analysis;
    if (a.truncated) {
      const warning = node("p", a.notice || "Ответ сокращён из-за ограничения длины. Показана первая часть.", "chat-warning");
      warning.setAttribute("role", "status"); card.append(warning);
    }
    if (a.warnings?.includes("chat_claim_corrected")) card.append(node("p", "Противоречивые формулировки скорректированы по сохранённым данным.", "chat-warning"));
    if (a.summary) card.append(node("p", a.summary, "answer"));
    if (a.answer) card.append(node("p", a.answer, "answer"));
    for (const [key, title] of [["confirmed_points", "Подтверждено сканерами"], ["assumptions_or_manual_checks", "Требует ручной проверки"], ["remediation_priorities", "Почему это важно / приоритеты исправления"]]) {
      if (!a[key]?.length) continue;
      card.append(node("h3", title));
      const list = node("ul"); for (const point of a[key]) list.append(node("li", point)); card.append(list);
    }
    if (a.finding_facts?.length) {
      const facts = node("details"); facts.append(node("summary", "Сохранённая серьёзность находок (не оценка чата)"));
      for (const fact of a.finding_facts) facts.append(node("p", fact.title + " · " + fact.severity.toUpperCase() + " · " + fact.source));
      card.append(facts);
    }
    if (a.enrichment_status) card.append(node("small", "Обогащение в сохранённом запуске: " + status(a.enrichment_status)));
    if (a.exploit_validation_performed === false) card.append(node("p", "Эксплуатационная проверка не выполнялась."));
    if (a.previous_partial) {
      const prior = node("details"); prior.append(node("summary", "Первая часть исходного ответа (до повтора)"));
      prior.append(node("p", analysisText(a.previous_partial), "answer")); card.append(prior);
    }
    if (a.referenced_finding_ids?.length) card.append(node("h3", "Связанные находки"));
    for (const id of (a.referenced_finding_ids || [])) card.append(findingLink(data.run_id, id, chatFindings.find(f => f.id === id)?.title || id));
    if (a.caveats?.length) card.append(node("h3", "Ограничения"));
    for (const text of (a.caveats || [])) card.append(node("p", text));
    if (a.suggested_next_questions?.length) card.append(node("h3", "Можно спросить дальше"));
    for (const question of (a.suggested_next_questions || [])) {
      const b = node("button", question); b.onclick = () => sendChat({message:question, run_id:data.run_id}, question); card.append(b);
    }
    if (a.truncated) {
      const followups = node("div", undefined, "actions");
      for (const [label, mode] of [["Продолжить", "continue"], ["Сжать ответ", "shorten"], ["Только подтверждённые факты", "confirmed"], ["Только то, что требует ручной проверки", "manual"]]) {
        if (a.follow_up_actions && !a.follow_up_actions.includes(mode)) continue;
        const button = node("button", label);
        button.onclick = () => sendChat({run_id:data.run_id, finding_id:data.finding_id || null,
          action:{intent:"ANALYZE_RUN"}, follow_up:mode, previous_answer:analysisText(a).slice(0,12000), message:data.question || "Анализ выбранного запуска"}, label);
        followups.append(button);
      }
      const one = node("button", "Разобрать по одной находке");
      one.onclick = async () => {
        try {
          await selectChatContext(data.run_id, "");
          const choices = chatEntry("ИИ-помощник", "Выберите находку для отдельного разбора:");
          for (const finding of chatFindings) {
            const button = node("button", finding.title + " · " + finding.severity.toUpperCase());
            button.onclick = () => sendChat({run_id:data.run_id, finding_id:finding.id,
              action:{intent:"EXPLAIN_FINDING"}, message:"Объясни наблюдение, условный риск и необходимую ручную проверку этой находки."}, finding.title);
            choices.append(button);
          }
        } catch (error) { fail(error); }
      };
      followups.append(one); card.append(followups);
    }
  }
  if (data.findings) {
    card.append(node("p", "Найдено по фильтру: " + data.findings.length));
    for (const f of data.findings) card.append(findingLink(data.run_id, f.id, f.severity.toUpperCase() + " · " + f.title + " · " + f.source));
  }
  if (data.finding) {
    const f = data.finding;
    card.append(node("h3", f.title), node("p", f.severity.toUpperCase() + " · " + f.source),
      node("p", f.description), node("p", "Рекомендация: " + f.recommendation));
    if (data.rationale) card.append(node("p", "Обоснование: " + data.rationale));
  }
  if (data.counts) card.append(node("p", counts(data.counts)));
  if (data.report) card.append(node("pre", data.report));
  if (data.proposal) {
    const p = data.proposal;
    card.append(node("h3", "Будет запущен анализ"), node("p", "Стенд: " + p.benchmark_name),
      node("p", "Тип: " + p.mode.toUpperCase() + " · режим: " + orchestration(p.orchestration) + " · ИИ: " + (p.llm_enabled ? "включён" : "отключён")));
    const start = node("button", "Запустить", "primary"), cancel = node("button", "Отмена");
    const confirm = async value => {
      const epoch = chatEpoch;
      start.disabled = cancel.disabled = true;
      try {
        const reply = await api("/api/chat/confirm", {proposal_id:p.proposal_id, confirm:value});
        if (epoch === chatEpoch) handleChatData(reply);
        else if (reply.job?.job_id) watchJob(reply.job.job_id);
      } catch (error) {
        if (epoch === chatEpoch) chatEntry("ИИ-помощник", error.message);
        start.disabled = cancel.disabled = false;
      }
    };
    start.onclick = () => confirm(true); cancel.onclick = () => confirm(false);
    card.append(start, cancel);
  }
  return card;
}
function analysisText(analysis) {
  return [analysis.summary, analysis.answer, ...(analysis.confirmed_points || []),
    ...(analysis.assumptions_or_manual_checks || []), ...(analysis.remediation_priorities || [])].filter(Boolean).join("\n");
}
function handleChatData(data) {
  const card = chatReply(data);
  if (data.run_id) {
    const open = node("button", "Открыть запуск"); open.onclick = () => openRun(data.run_id).catch(fail); card.append(open);
  }
  if (data.job) {
    watchJob(data.job.job_id);
    const progress = node("button", "Показать ход анализа"); progress.onclick = () => show("guided"); card.append(progress);
  }
}
async function sendChat(payload, label) {
  if (chatBusy) return;
  const contextRun = payload.run_id || $("chat-run").value;
  const contextFinding = Object.prototype.hasOwnProperty.call(payload, "finding_id") ? payload.finding_id :
    (contextRun === $("chat-run").value ? $("chat-finding").value : "");
  if (contextRun) payload.run_id = contextRun;
  if (contextFinding) payload.finding_id = contextFinding;
  const epoch = chatEpoch;
  chatBusy = true; $("chat-form").querySelector("button").disabled = true;
  chatEntry("Вы", label);
  try {
    const response = await api("/api/chat", payload);
    if (epoch === chatEpoch) handleChatData(response);
  } catch (error) { if (epoch === chatEpoch) chatEntry("ИИ-помощник", error.message); }
  finally { chatBusy = false; $("chat-form").querySelector("button").disabled = false; }
  api("/api/llm").then(displayLLM).catch(fail);
}
document.querySelectorAll("[data-intent]").forEach(b => b.onclick = () => sendChat({action:{intent:b.dataset.intent}, message:b.textContent}, b.textContent));
$("chat-high").onclick = () => sendChat({action:{intent:"SHOW_FINDINGS", severity:"high"}}, "Показать HIGH");
$("chat-form").onsubmit = event => {
  event.preventDefault(); if (chatBusy) return;
  const message = $("chat-message").value; $("chat-message").value = ""; sendChat({message}, message);
};
llmControls(); loadBenchmarks().then(loadBlueContexts).catch(fail);
api("/api/llm").then(displayLLM).catch(fail);
const restored = sessionStorage.getItem("activeJob"); if (restored) watchJob(restored);

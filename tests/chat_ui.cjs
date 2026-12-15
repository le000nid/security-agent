// Exercise the production renderer and button handlers with a minimal DOM.
// No browser, provider, scan, network or additional npm packages are needed.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, '../app/ui/static/app.js'), 'utf8');
const cards = [], sent = [];
function node(tag, text, cls) {
  return {tag, textContent:text || '', className:cls, children:[],
    append(...items) {this.children.push(...items);},
    setAttribute(key, value) {this[key] = value;}};
}
function flatten(n) {return [n, ...n.children.flatMap(flatten)];}
const context = vm.createContext({node, chatEntry:(_label, text) => {
  const card = node('article', text); cards.push(card); return card;
}, chatFindings:[{id:'high-1', title:'Pattern', severity:'high'}],
status:value => value, findingLink:(_run, id) => node('button', id),
sendChat:(payload, label) => sent.push({payload, label}),
selectChatContext:async (id) => assert.equal(id, 'original-run'), fail:error => {throw error;}});
vm.runInContext(source.slice(source.indexOf('function chatReply('), source.indexOf('function handleChatData(')), context);
const answer = {summary:'Полезная первая часть <script>unsafe()</script>', answer:'',
  confirmed_points:['Observed pattern'], assumptions_or_manual_checks:['Check input'],
  remediation_priorities:['Fix after validation'], truncated:true, notice:'Ответ сокращён',
  referenced_finding_ids:[], caveats:[], suggested_next_questions:[],
  finding_facts:[{id:'high-1', title:'Pattern', severity:'high', source:'SAST'}],
  enrichment_status:'completed'};
async function main() {
  const card = context.chatReply({run_id:'original-run', finding_id:null, question:'Все findings?', analysis:answer});
  const items = flatten(card);
  assert(items.some(n => n.textContent === answer.summary && n.tag === 'p'));
  assert(!items.some(n => n.tag === 'script'));
  assert(items.some(n => n.className === 'chat-warning' && n.role === 'status'));
  for (const heading of ['Подтверждено сканерами', 'Требует ручной проверки', 'Почему это важно / приоритеты исправления']) {
    assert(items.some(n => n.tag === 'h3' && n.textContent === heading));
  }
  for (const [label, mode] of [['Продолжить','continue'], ['Сжать ответ','shorten'],
    ['Только подтверждённые факты','confirmed'], ['Только то, что требует ручной проверки','manual']]) {
    const button = items.find(n => n.tag === 'button' && n.textContent === label);
    assert(button); button.onclick();
    const {payload} = sent.at(-1);
    assert.equal(payload.follow_up, mode);
    assert.equal(payload.run_id, 'original-run');
    assert.equal(payload.finding_id, null);
    assert.equal(payload.action.intent, 'ANALYZE_RUN');
    assert(payload.previous_answer.includes('Полезная первая часть'));
  }
  await items.find(n => n.textContent === 'Разобрать по одной находке').onclick();
  flatten(cards.at(-1)).find(n => n.tag === 'button').onclick();
  assert.equal(sent.at(-1).payload.finding_id, 'high-1');
  assert.equal(sent.at(-1).payload.action.intent, 'EXPLAIN_FINDING');
  const complete = context.chatReply({analysis:{...answer, truncated:false}});
  assert(!flatten(complete).some(n => n.textContent === 'Продолжить'));
  const longText = 'Абзац с подробным анализом.\n\n'.repeat(200);
  const modern = context.chatReply({analysis:{answer:longText, truncated:false}});
  assert(flatten(modern).some(n => n.textContent === longText && n.className === 'answer'));
  // Exercise sendChat with different currently-selected finding: explicit context wins.
  const requests = [];
  context.$ = id => ({value:id === 'chat-run' ? 'original-run' : 'other-finding', querySelector:() => ({})});
  context.api = async (url, payload) => {requests.push({url, payload}); return {};};
  context.handleChatData = () => {};
  context.displayLLM = () => {};
  context.chatBusy = false;
  context.chatEpoch = 0;
  vm.runInContext(source.slice(source.indexOf('async function sendChat('), source.indexOf('document.querySelectorAll("[data-intent]"')), context);
  await context.sendChat({run_id:'original-run', finding_id:null, follow_up:'continue'}, 'continue');
  assert.equal(requests[0].payload.finding_id, null);
  let release, replies = 0;
  context.api = url => url === '/api/chat' ? new Promise(resolve => { release = resolve; }) : Promise.resolve({});
  context.handleChatData = () => { replies++; };
  const pending = context.sendChat({message:'Old report'}, 'Old report');
  context.chatEpoch++;
  release({run_id:'original-run'});
  await pending;
  assert.equal(replies, 0);
  context.orchestration = value => value;
  const watched = [];
  context.watchJob = id => watched.push(id);
  context.api = () => new Promise(resolve => { release = resolve; });
  const proposal = context.chatReply({proposal:{proposal_id:'proposal', benchmark_name:'Local',
    mode:'sast', orchestration:'scan', llm_enabled:false}});
  const confirm = flatten(proposal).find(n => n.tag === 'button' && n.textContent === 'Запустить').onclick();
  context.chatEpoch++;
  release({job:{job_id:'running-job'}});
  await confirm;
  assert.deepEqual(watched, ['running-job']);
  assert.equal(replies, 0);

  const controls = {
    strategy:{value:'blue'}, benchmark:{value:'juice-shop'},
    'blue-context':{value:'selected-red'}, 'verify-defenses':{checked:true},
    evidence:{checked:false}, tone:{value:'professional'}, language:{value:'ru'},
    'research-goal':{value:'Analyze selected Red'}, start:{}, 'scan-all':{},
  };
  context.$ = id => controls[id];
  context.submitting = false;
  context.blueRuns = [{run_id:'selected-red', benchmark_id:controls.benchmark.value, mode:'sast'}];
  context.sessionStorage = {getItem:() => null};
  context.notify = () => {};
  context.updateStrategy = () => {};
  context.BLUE_GOAL = 'Blue'; context.DEFAULT_GOAL = 'Red';
  let started;
  context.api = (url, body) => url === '/api/llm/check' ?
    new Promise(resolve => { release = resolve; }) :
    Promise.resolve((started = body, {job_id:'next-job'}));
  vm.runInContext(source.slice(source.indexOf('async function startScan('), source.indexOf('$("scan-form").onsubmit')), context);
  const checking = context.startScan([], 'agent');
  controls['blue-context'].value = 'another-red';
  controls['verify-defenses'].checked = false;
  release({connectivity:'available'});
  await checking;
  assert.equal(started.context_run_id, 'selected-red');
  assert.equal(started.verify_defenses, true);
  assert.equal(started.mode, 'sast');
  controls['blue-context'].replaceChildren = (...options) => { controls['blue-context'].options = options; };
  vm.runInContext(source.slice(source.indexOf('function renderBlueContexts('), source.indexOf('function updateStrategy(')), context);
  context.blueRuns.push({run_id:'other-stand', benchmark_id:'sast-untrusted-input', mode:'sast'});
  controls.benchmark.value = 'sast-untrusted-input';
  context.renderBlueContexts();
  assert.deepEqual(controls['blue-context'].options.map(option => option.value), ['other-stand']);
  assert.equal(controls['blue-context'].value, 'other-stand');
  controls.benchmark.value = 'no-history';
  context.renderBlueContexts();
  assert.equal(controls['blue-context'].value, '');
  console.log('Chat DOM rendering and all follow-up actions passed');
}
main().catch(error => {console.error(error); process.exitCode = 1;});

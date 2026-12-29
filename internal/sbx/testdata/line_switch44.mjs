// Offline harness for both production tabs. No browser, network or real timers.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext, Script } from 'node:vm';

const read = file => readFileSync(new URL('../' + file, import.meta.url), 'utf8');
const detail = read('web/detail.js'), app = read('web/app.js');
const labels = JSON.parse(read('english/detail.js.json'));
const words = JSON.parse(read('english/line-switch.json'));
for (const [k, v] of Object.entries(words)) {
  assert.ok(k && !/['"\x60<>\\\r\n]|\$\{/.test(v), k);
  if (Object.hasOwn(labels, k)) assert.equal(v, labels[k]);
  labels[k] = v;
}
labels['/*line-switch-messages*/{}'] = JSON.stringify(words);
// workspaceAsset performs a longest-first, single-pass replacement.
const patterns = Object.keys(labels).sort((a, b) => b.length - a.length)
  .map(k => k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
const translate = text => text.replace(new RegExp(patterns.join('|'), 'g'), key => labels[key]);
new Script(translate(detail));
function part(source, from, to) {
  const begin = source.indexOf(from), end = source.indexOf(to, begin);
  assert.ok(begin >= 0 && end > begin, from);
  return source.slice(begin, end);
}
const sourceFor = (app, detail) => [
  part(app, 'function el(', 'function svgIcon('),
  part(app, 'function actionButton(', 'async function startWorkspace('),
  part(detail, 'function pair(', 'function renderOverview('),
  part(detail, 'function loadingBox(', '// bars '),
  part(detail, 'const routeActionsPending', 'function renderTrafficTab('),
  part(detail, 'function renderLinesTab(', 'function renderEngineTab('),
].join('\n');
const source = sourceFor(app, detail);
const served = process.argv[2] === '--served' ? JSON.parse(readFileSync(0,'utf8')) : null;
const englishSource = served ? sourceFor(served['app.js'], served['detail.js']) : translate(source);

class Element {
  constructor(tag) { this.tag = tag; this.children = []; this.disabled = false; this.textContent = ''; }
  get isConnected() { return this.tag === 'body' || !!this.parent?.isConnected; }
  get all() { return [this, ...this.children.flatMap(c => c.all)]; }
  setAttribute(key, value) { this[key] = value; }
  addEventListener(key, action) { this[key] = () => action({ currentTarget: this }); }
  append(...children) {
    for (const c of children) {
      if (!(c instanceof Element)) continue;
      c.remove();
      c.parent = this;
      this.children.push(c);
    }
  }
  remove() {
    if (this.parent) this.parent.children.splice(this.parent.children.indexOf(this), 1);
    this.parent = null;
  }
  after(next) {
    next.remove();
    next.parent = this.parent;
    this.parent.children.splice(this.parent.children.indexOf(this) + 1, 0, next);
  }
  replaceChildren(...children) {
    for (const c of [...this.children]) c.remove();
    this.append(...children);
  }
  closest(cls) {
    return this.className?.split(' ').includes(cls.slice(1)) ? this : this.parent?.closest(cls);
  }
  querySelectorAll(css) {
    return this.all.filter(c => !c.disabled && css.includes(c.tag + ':not(:disabled)'));
  }
}

const flush = () => new Promise(resolve => setImmediate(resolve));
const result = (id, tab, verified, running = true) => {
  const lines = [{egress_id: 'A', active: !verified}, {egress_id: 'B', active: !!verified}];
  const nodes = lines.map(l => ({name: 'Node-' + l.egress_id, active: l.active, probe_state: 'ok'}));
  return {
    [tab]: {sandbox_id: id, verification: verified, mode: 'manual', kernel: 'clash', running, lines, nodes,
      route_state: running ? 'verified' : 'stopped', selected: verified ? 'Node-B' : 'Node-A'},
    message: tab === 'lines' ? '线路已切换' : '节点已切换',
  };
};
const verification = {attempts: 5, valid: 3, duration_ms: 34800, tls_timeouts: 1};

for (const english of [false, true]) {
  const text = zh => english ? labels[zh] : zh;
  const body = new Element('body'), posts = [], gets = [], toasts = [], timers = new Map();
  let readState, readFailure;
  const ui = {
    window: {leeDiagnostics: true},
    document: { createElement: tag => new Element(tag) },
    detail: {}, detailSeq: 0,
    setTimeout(fn, ms) { timers.set(fn, ms); return fn; },
    clearTimeout(fn) { timers.delete(fn); },
    toast(message, error) { toasts.push({message, error: !!error}); },
    getJSON(url) {
      if (url === '/api/egresses') return Promise.resolve({egresses: [{id: 'C', name: 'Node C'}]});
      gets.push(url);
      if (readFailure) return Promise.reject(new Error(readFailure));
      const report = result(ui.detail.sb.id, ui.detail.tab, undefined, ui.detail.sb.status === 'running');
      if (readState === 'legacy') delete report[ui.detail.tab].route_state;
      else if (readState) report[ui.detail.tab].route_state = readState;
      return Promise.resolve(report);
    },
    postJSON(url, payload) { return new Promise((resolve, reject) => posts.push({url, payload, resolve, reject})); },
    renderDetail() {
      body.replaceChildren();
      if (ui.detail.tab === 'lines') ui.renderLinesTab(body);
      if (ui.detail.tab === 'nodes') ui.renderNodesTab(body);
    },
  };
  runInNewContext(english ? englishSource : source, ui);
  ui.window.leeDiagnostics = false;
  assert.equal(ui.lineSwitchSummary('Connected', verification),'Connected');
  ui.window.leeDiagnostics = true;
  async function open(tab, id = 'QA', status = 'running') {
    if (ui.detail.sb?.id !== id) ui.detailSeq++;
    ui.detail = {tab, sb: {id, status}};
    ui.renderDetail();
    await flush();
  }
  function button(name) {
    const b = body.all.find(c => c.tag === 'button' && c.textContent === text(name));
    assert.ok(b, name);
    return b;
  }
  function progress() { return body.all.find(c => c.role === 'status')?.textContent; }
  const notice = () => body.all.find(c => c.className === 'note note-error')?.textContent;
  const contains = label => body.all.some(c => c.textContent === text(label));
  function assertNotActive() {
    assert.ok(!contains('生效') && !contains('运行中'));
    assert.ok(!body.all.some(c => c.className?.includes('badge-running') ||
      c.className?.includes('is-active') || c.style?.includes('var(--ok)')));
  }
  function slow() {
    assert.deepEqual([...timers.values()], [20000]);
    for (const fn of timers.keys()) { timers.delete(fn); fn(); }
    assert.equal(progress(), text('线路响应较慢，正在补测沙箱实际出口…'));
  }
  for (const tab of ['lines', 'nodes']) {
    await open(tab);
    const b = button(tab === 'lines' ? '切换' : '切到这里');
    const count = posts.length;
    b.click(); b.click();
    assert.equal(posts.length, count + 1);
    const req = posts.at(-1);
    assert.equal(req.url, '/api/sandboxes/QA/' + tab);
    assert.deepEqual({...req.payload}, tab === 'lines' ? {action: 'select', egress_id: 'B'} : {action: 'select', name: 'Node-B'});
    assert.equal(progress(), text('正在核验沙箱实际出口…'));
    assert.equal(b.textContent, text('切换中…'));
    assert.ok(body.all.filter(c => ['button','input','select'].includes(c.tag)).every(c => c.disabled));
    slow();
    req.resolve(result('QA', tab, verification));
    await flush();
    const toast = toasts.at(-1);
    assert.equal(toast.error, false);
    assert.ok(toast.message.includes(text('有效回复 ') + '3/5'));
    assert.ok(toast.message.includes('34.8 s') && toast.message.includes(text('TLS 握手超时 ') + '1'));
    assert.equal(/\p{Script=Han}/u.test(toast.message), !english);
    assert.equal(progress(), undefined);
    assert.equal(timers.size, 0);
  }

  // A second tab may see progress, but must read its own result after completion.
  await open('lines');
  const stale = button('切换');
  stale.click();
  const previous = posts.at(-1), before = [gets.length, posts.length, toasts.length];
  await open('nodes');
  stale.click();
  slow();
  assert.deepEqual([gets.length, posts.length, toasts.length], before);
  previous.resolve(result('QA', 'lines', verification));
  await flush();
  assert.equal(gets.at(-1), '/api/sandboxes/QA/nodes');
  assert.equal(gets.length, before[0] + 1);
  assert.equal(toasts.length, before[2]);
  assert.equal(button('切到这里').disabled, false);

  // Different sandboxes remain independent, including failed late requests.
  button('切到这里').click();
  const old = posts.at(-1);
  await open('lines', 'other/box');
  button('切换').click();
  assert.equal(posts.at(-1).url, '/api/sandboxes/other%2Fbox/lines');
  old.reject(new Error('stale'));
  await flush();
  assert.equal(toasts.length, before[2]);
  assert.equal(progress(), text('正在核验沙箱实际出口…'));
  const failure = '操作失败：已切回原线路：新线路真实代理探测失败：path_failed: 出口检查已取消或超时（检测 5 站，有效回复 1 站，TLS 握手超时 3 站，用时 44000 毫秒）';
  posts.at(-1).reject(new Error(failure));
  await flush();
  const toast = toasts.at(-1);
  assert.ok(toast.error);
  if (english) {
    assert.doesNotMatch(toast.message, /\p{Script=Han}/u);
    assert.match(toast.message, /sites checked 5, valid replies 1, TLS timeouts 3, duration 44000 ms/);
  } else assert.equal(toast.message, failure);
  assert.equal(button('切换').disabled, false);
  assert.equal(timers.size, 0);

  // Stopped sandboxes only save a choice. Never invent verification results.
  await open('nodes', 'offline', 'stopped');
  button('切到这里').click();
  assert.equal(progress(), text('正在保存线路选择…'));
  assert.equal(timers.size, 0);
  posts.at(-1).resolve(result('offline', 'nodes', undefined, false));
  await flush();
  assert.equal(toasts.at(-1).message, text('线路选择已保存，启动沙箱后核验。'));
  assertNotActive();
  assert.ok(contains('已保存') && contains('已保存的节点'));
  assert.equal(button('测一遍延迟').disabled, true);
  await open('nodes');
  const nodeReads = gets.length;
  button('测一遍延迟').click();
  assert.equal(posts.at(-1).payload.action, 'test');
  assert.equal(timers.size, 0);
  posts.at(-1).resolve(result('QA','nodes'));
  await flush();
  assert.equal(gets.length, nodeReads);
  assert.equal(toasts.at(-1).message, text('检测通过 ') + '2/2');

  await open('lines');
  for (const [name, payload] of [
    ['加入线路池', {action:'add',egress_id:'C'}],
    ['移除', {action:'remove',egress_id:'A'}],
    ['改为自动选择', {action:'mode',mode:'auto'}],
  ]) {
    body.all.find(c => c.tag === 'select').value = 'C';
    button(name).click();
    assert.deepEqual({...posts.at(-1).payload},payload);
    assert.equal(timers.size, 0);
    posts.at(-1).resolve(result('QA','lines'));
    await flush();
  }
  button('切换').click();
  posts.at(-1).resolve(result('wrong','lines',verification));
  await flush();
  assert.ok(toasts.at(-1).error && !button('切换').disabled);
  assert.equal(timers.size, 0);
  // A stalled switch followed by a tab change must still surface a failed
  // rollback. The saved choice and sandbox running flag are not route proof.
  for (const [from, to] of [['lines', 'nodes'], ['nodes', 'lines']]) {
    const id = 'recovery-' + from;
    await open(from, id);
    const count = toasts.length;
    button(from === 'nodes' ? '切到这里' : '切换').click();
    await open(to, id);
    slow();
    readState = 'unverified';
    const error = from === 'lines'
      ? '操作失败：切线未生效，原线路恢复未确认（degraded：无法确认代理进程身份）：新线路真实代理探测失败：出口检查已取消或超时'
      : '操作失败：切线后代理归属或实际出口发生变化；原线路恢复未确认（degraded：控制口请求失败或超时\n恢复后回读失败：原节点配置已变化），请重新核实运行线路';
    posts.at(-1).reject(new Error(error));
    await flush();
    assert.equal(toasts.length, count + 1);
    assert.ok(toasts.at(-1).error && toasts.at(-1).message.includes('degraded'));
    assert.ok(notice().includes(toasts.at(-1).message));
    assert.equal(/\p{Script=Han}/u.test(notice()), !english);
    assertNotActive();
    assert.ok(contains('未核实'));
    if (to === 'nodes') assert.equal(button('测一遍延迟').disabled, false);
    assert.equal(progress(), undefined);
    readState = 'legacy';
    await open(from, id);
    assertNotActive();
    readState = 'verified';
    await open(to, id);
    assert.ok(contains('生效') && notice().includes('degraded'));
    await open(to, 'independent');
    assert.equal(notice(), undefined);
    await open(to, id);
    button(to === 'nodes' ? '切到这里' : '切换').click();
    posts.at(-1).resolve(result(id, to, verification));
    await flush();
    assert.ok(contains('生效'));
    assert.equal(notice(), undefined);
    readState = undefined;
  }

  // A failed follow-up read cannot erase a same-tab rollback warning.
  await open('nodes', 'read-error');
  button('切到这里').click();
  readFailure = 'read failed';
  posts.at(-1).reject(new Error('操作失败：重启后无法确认运行线路（degraded）：无法确认代理进程身份'));
  await flush();
  assert.ok(notice().includes('degraded'));
  assertNotActive();
  readFailure = undefined;

  // A successful HTTP response with unverified state is not a green switch.
  await open('nodes', 'not-verified');
  button('切到这里').click();
  const unverified = result('not-verified', 'nodes', verification);
  unverified.nodes.route_state = 'unverified';
  posts.at(-1).resolve(unverified);
  await flush();
  assert.ok(toasts.at(-1).error && contains('未核实'));
  assertNotActive();
  console.log('PASS', english ? 'en-US' : 'zh-CN', 'route actions, cross-tab rollback failures, verified/stopped/unverified status, sandbox isolation');
}

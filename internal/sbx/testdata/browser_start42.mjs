// node internal/sbx/testdata/browser_start42.mjs
// Exercise the real NDJSON parser, progress dialog and action handlers offline.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const app = readFileSync(new URL('../web/app.js', import.meta.url), 'utf8');
function section(first, last) {
  const start = app.indexOf(first), end = app.indexOf(last, start);
  assert.ok(start >= 0 && end > start, first);
  return app.slice(start, end);
}

const parts = {};
const $ = id => parts[id] ??= {
  classList: { remove(name) { delete this[name]; }, toggle(name,value) { this[name]=value; } },
  showModal() { this.open = true; }, close() { this.open = false; },
  replaceChildren() { this.lines = []; }, append(line) { this.lines.push(line); },
};
const bodies = [], calls = [], logs = [], notices = [], selected = [], busy = new Set();
let reply;
const ui = {
  $, el: (_, attrs) => attrs, apiHeaders: x => x, TextDecoder,
  setTimeout: () => 1, clearTimeout() {},
  state: { busy }, setBusy: id => busy.add(id), clearBusy: id => busy.delete(id),
  appendLog: (...entry) => logs.push(entry), toast: (...entry) => notices.push(entry),
  selectSandbox: id => selected.push(id), refresh: async () => {},
  fetch: async (url, options) => {
    assert.equal(options.method, 'POST');
    calls.push(url); bodies.push(JSON.parse(options.body));
    return new Response(JSON.stringify(await reply) + '\n');
  },
};
runInNewContext([
  section('let progressAutoClose', 'function fmtTime('),
  section('async function postStream(', 'function appendLog('),
  section('async function runAction(', 'function deleteSandbox('),
].join('\n'), ui);

const sb = { id: 'qa', name: 'QA' }, retry = $('progress-retry');
const reason = 'local proxy unavailable <test>';
reply = { ok: true, browser_error: reason };
await ui.runAction(sb, 'start');
assert.deepEqual(selected, ['qa']);
assert.equal(busy.size, 0);
assert.match($('progress-title').textContent, /沙箱已运行，浏览器未打开/);
assert.equal($('progress-sub').textContent, reason);
assert.equal(retry.hidden, false);
assert.equal($('progress-network').hidden, false);
assert.equal($('progress-dialog').open, true);
assert.equal(retry.textContent, '重试打开浏览器');
assert.ok(logs.at(-1)[0].includes(reason) && notices.at(-1)[0].includes(reason));
assert.deepEqual(calls, ['/api/sandboxes/qa/start']);

reply = { ok: false, error: 'proxy still offline' };
await retry.onclick();
assert.equal($('progress-sub').textContent, reply.error);
reply = { ok: true, browser_opened: true };
await retry.onclick();
assert.deepEqual(calls.slice(1), ['/api/sandboxes/qa/browser', '/api/sandboxes/qa/browser']);
assert.equal(retry.hidden, true);
assert.match($('progress-title').textContent, /打开浏览器完成/);
assert.equal($('progress-dialog').open, false, 'success cannot depend on a throttled timer');

await ui.runAction(sb, 'start');
assert.equal($('progress-dialog').open, false);
assert.match(notices.at(-1)[0], /浏览器已打开/);
assert.doesNotMatch(notices.at(-1)[0], /下一步/);

reply = { ok: false, error: 'guest offline' };
await ui.runAction(sb, 'start');
assert.match($('progress-title').textContent, /启动失败/);
assert.equal(retry.hidden, true);
assert.deepEqual(selected, ['qa', 'qa']);

// A late result must not attach the old sandbox's retry button to a new dialog.
let resolve;
reply = new Promise(done => { resolve = done; });
const pending = ui.runAction(sb, 'start');
assert.equal($('progress-dialog').classList['is-processing'],true);
$('progress-dialog').close();
ui.openProgress('Other sandbox', 'new operation');
resolve({ ok: true, browser_error: reason });
await pending;
assert.equal($('progress-title').textContent, 'Other sandbox');
assert.equal(retry.hidden, true);
assert.equal(busy.size, 0);
assert.deepEqual(selected, ['qa', 'qa']);

reply = new Promise(done => { resolve = done; });
const switched = ui.runAction(sb, 'start');
$('progress-dialog').close();
ui.state.selectedId = 'other';
resolve({ ok: true, browser_opened: true });
await switched;
assert.deepEqual(selected, ['qa', 'qa'], 'late completion must not change the active sandbox');
for (const action of ['start','browser']) {
  const recovery = {browser_recovery:'update_extensions'};
  reply = action==='start' ? {ok:true, browser_error:reason,...recovery} : {ok:false, error:reason,...recovery};
  await ui.runAction(sb,action);
  assert.match($('progress-title').textContent,/浏览器扩展待更新/);
  assert.equal($('progress-network').hidden,true);
  assert.equal($('progress-network').onclick,null);
  assert.equal(retry.textContent,'已关闭旧窗口，重新打开');
  const prior = calls.length;
  reply={ok:true,browser_opened: true};
  await retry.onclick();
  assert.deepEqual(calls.slice(prior),['/api/sandboxes/qa/browser']);
}
console.log('PASS extension update instructions for direct launch and start, no network button or implicit close');
const upgrade = $('progress-upgrade');
let accepted = false, consent = '';
ui.nativeConfirm = async (title, text) => { consent = text; return accepted; };
const expected = 'ab'.repeat(32);
const offer = {browser_recovery:'update_extensions',browser_generation:expected,browser_windows:2};
for (const invalid of [{browser_generation:expected.toUpperCase()},{browser_windows:0},{browser_windows:'2'},{browser_windows:4097},{browser_recovery:'review_windows'}]) {
  reply = {ok:false,error:reason,...offer,...invalid};
  await ui.runAction(sb,'browser');
  assert.equal(upgrade.hidden,true);
  assert.equal(upgrade.onclick,null);
}
for (const action of ['start','browser']) {
  reply = action==='start'?{ok:true,browser_error:reason,...offer}:{ok:false,error:reason,...offer};
  await ui.runAction(sb,action);
  assert.equal(upgrade.hidden,false);
  const request = upgrade.onclick, prior = calls.length;
  accepted = false;
  await request();
  assert.ok(consent.includes(sb.name) && consent.includes('2 ') && consent.includes('可能丢失'));
  assert.equal(calls.length,prior);
  accepted = true;
  busy.add(sb.id);
  await request();
  busy.delete(sb.id);
  assert.equal(calls.length,prior);
  reply = {ok:false,error:'windows changed',browser_recovery:'review_windows'};
  const pending = request();
  await request();
  await pending;
  assert.equal($('progress-network').hidden,true);
  assert.equal(upgrade.hidden,true);
  assert.deepEqual(calls.slice(prior),['/api/sandboxes/qa/browser-update']);
  assert.deepEqual(bodies.at(-1),{confirm:true,generation:expected});
  reply = {ok:true,browser_opened: true};
  await retry.onclick();
  assert.equal(calls.at(-1),'/api/sandboxes/qa/browser');
  assert.deepEqual(bodies.at(-1),{});
}
console.log('PASS explicit update confirmation, refusal, busy, duplicate click, changed windows and fresh retry');
const showOld=$('progress-show');
let showCount=0, showResolve;
ui.postJSON=(path,body)=>{
  assert.equal(path,'/api/sandboxes/qa/browser/show');
  assert.equal(JSON.stringify(body),'{}');
  showCount++;
  return new Promise(done=>{showResolve=done});
};
ui.browserLaunchMessage=x=>x;
reply={ok:false,error:reason,...offer};
await ui.runAction(sb,'browser');
assert.equal(showOld.hidden,false);
const previous=calls.length;
const displaying=showOld.onclick();
assert.ok(showOld.disabled && retry.disabled && upgrade.disabled);
await showOld.onclick();
await upgrade.onclick();
await retry.onclick();
assert.equal(calls.length,previous);
assert.equal(showCount,1);
showResolve({shown:true});
await displaying;
assert.ok(!showOld.disabled && !retry.disabled && !upgrade.disabled);
assert.equal($('progress-dialog').open,true);
const staleShow=showOld.onclick();
ui.openProgress('Later','later');
showResolve({});
await staleShow;
assert.equal(showOld.hidden,true);
assert.equal(showOld.onclick,null);
assert.equal($('progress-title').textContent,'Later');
assert.equal($('progress-log').lines.length,0);
console.log('PASS show old browser without close, upgrade or launch and ignore stale results');

// Opening Browser settings must not send a navigation request. The dedicated
// action cannot launch another sandbox or change the ordinary launch URL.
{
  const prior = calls.length;
  const browser = {id:'a/b', name:'B', status:'running', features:['browser']};
  const source = readFileSync(new URL('../web/detail.js',import.meta.url),'utf8');
  let button;
  const panel = {
    detail:{sb:browser,tab:'browser',settings:{}},detailSeq:1,state:ui.state,
    detailActionsPending:new Set(),browserLiveStatusSection(){},browserCheckSection(){},
    el(){},noteBox(){},actionButton:(text,click) => button={text,click,isConnected:true},
    runDetailAction(id,action){assert.equal(id,browser.id);return ui.runAction(browser,action);}
  };
  ui.state.sandboxes=[browser];
  ui.hasFeature=(item,name)=>item.features.includes(name);
  runInNewContext(source.slice(source.indexOf('function renderBrowserTab('),source.indexOf('function renderEnvironmentTab(')),panel);
  panel.renderBrowserTab({append(){}});
  assert.equal(calls.length,prior);
  assert.equal(button.id,'browser-google');
  panel.detailSeq++;
  await button.click();
  assert.equal(calls.length,prior);
  panel.renderBrowserTab({append(){}});
  reply = {ok:false,error:'offline'};
  await button.click();
  assert.equal($('progress-dialog').classList['is-processing'],false);
  reply = {ok:true,browser_opened:true};
  await retry.onclick();
  await ui.runAction(browser,'browser');
  const path = '/api/sandboxes/a%2Fb/browser';
  assert.deepEqual(calls.slice(prior),[path+'-google',path+'-google',path]);
  assert.deepEqual(bodies.slice(prior),[{},{},{}]);
  browser.status='stopped';
  await button.click();
  assert.equal(calls.length,prior+3);
  console.log('PASS Google launch requires an explicit current action and uses only the selected sandbox');
}

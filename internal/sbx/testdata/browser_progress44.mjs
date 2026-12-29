// node internal/sbx/testdata/browser_progress44.mjs
// No UI, user profile, timer delays or live fetches. Use the production
// stream parser and detail handlers against deferred local test doubles.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8');
const app = read('web/app.js'), detail = read('web/detail.js');
function section(source, first, last) {
  const start = source.indexOf(first), end = source.indexOf(last, start);
  assert.ok(start >= 0 && end > start, first);
  return source.slice(start, end);
}

const streamSource = section(app, 'const browserLaunchMessages', 'function openProgress(') +
  section(app, 'async function postStream(', 'function appendLog(');
const messages = JSON.parse(read('english/browser-launch.json'));
for (const n of [26,44]) assert.ok(messages['正在通过当前沙箱代理核验 HTTPS 出口，慢速线路最多等待 ' + n + ' 秒…'].includes(n + ' seconds'));
const format = 'sbx: proxy_unavailable: %s（已发起 %d 次检测，用时 %.1f 秒）。未打开新窗口，已有窗口保持不变。请检查当前沙箱的线路和代理后重试';
const probeSource = read('browser_open_probe.go');
assert.ok(probeSource.includes(format));
const reasons = [...probeSource.matchAll(/reason :?= "([^"]+)"/g)].map(m => m[1]);
assert.ok(reasons.length >= 7);
const error = why => format.replace('%s', why).replace('%d', '4').replace('%.1f', '25.7');
const start = '/api/sandboxes/qa/start', browser = '/api/sandboxes/qa/browser';
const lines = [
  '正在通过当前沙箱代理核验 HTTPS 出口，慢速线路最多等待 26 秒…',
  '已通过本沙箱代理核验出口，检测 2 次，用时 1.3 秒。',
  '已在同一指纹配置下打开新窗口',
];
for (const en of [false, true]) {
  const logs = [];
  let response;
  const ctx = {
    TextDecoder, apiHeaders: x => x, appendLog: text => logs.push(text),
    fetch: async () => response,
  };
  const source = en ? streamSource.replace('/*browser-launch-messages*/{}', () => JSON.stringify(messages)) : streamSource;
  runInNewContext(source, ctx);
  for (const reason of reasons) {
    const raw = error(reason), failed = '操作失败：' + raw;
    const log = '浏览器没能打开：' + raw + '（沙箱照常可用，可以稍后单独再打开）';
    response = new Response(JSON.stringify({ log }) + '\n' + JSON.stringify({ ok: true, browser_error: raw }));
    const partial = await ctx.postStream(start);
    assert.equal(partial.ok, true);
    assert.ok(partial.browser_error.includes(en ? messages[reason] : reason));
    assert.ok(partial.browser_error.includes('4') && partial.browser_error.includes('25.7'));
    assert.equal(/\p{Script=Han}/u.test(logs.at(-1)), !en);
    for (const status of [200, 400]) {
      response = new Response(JSON.stringify({ ok: false, error: failed }) + '\n', { status });
      await assert.rejects(ctx.postStream(browser), err =>
        en ? !/\p{Script=Han}/u.test(err.message) && err.message.includes(messages[reason]) : err.message === failed);
    }
  }
  for (const status of [200,400]) {
    const payload={ok:false,error:"Extension update",browser_recovery:"update_extensions"};
    response = new Response(JSON.stringify(payload)+"\n", {status});
    await assert.rejects(ctx.postStream(browser), e=>e.payload?.browser_recovery==="update_extensions");
  }
  // The terminal record is complete. Another read would wait for a deferred EOF.
  const bytes = new TextEncoder().encode([...lines.map(log => ({ log })), { ok: true, browser_opened: true }]
    .map(record => JSON.stringify(record) + '\n').join(''));
  const chunks = [bytes.slice(0, 11), bytes.slice(11)];
  let released = false;
  response = { ok: true, body: { getReader: () => ({
    async read() { assert.ok(chunks.length, 'unexpected wait for EOF'); return { value: chunks.shift() }; },
    releaseLock() { released = true; },
  }) } };
  const progress = [];
  assert.equal((await ctx.postStream(browser, {}, text => progress.push(text))).browser_opened, true);
  assert.ok(released);
  assert.deepEqual(progress, logs.slice(-3));
  assert.equal(/\p{Script=Han}/u.test(progress.join('')), !en);
  for (const num of ['26', '1.3']) assert.ok(progress.join('').includes(num));
  const custom = 'unrelated 出口检测超时 $& <test>';
  assert.equal(ctx.browserLaunchMessage(custom), custom);
  response = new Response(JSON.stringify({ ok: false, error: reasons[0] }) + '\n');
  await assert.rejects(ctx.postStream('/api/sandboxes/qa/stop'), err => err.message === reasons[0]);
}

const turn = () => new Promise(done => setImmediate(done));
const pending = [], timers = new Set(), events = {}, nodes = { 'detail-dialog': {open: true} };
const listener = (event, fn) => { events[event] = fn; };
const ui = {
  document: { hidden: false, addEventListener: listener }, window: { addEventListener: listener },
  detailSeq: 1, detail: { sb: { id: 'qa', status: 'running' }, tab: 'browser' },
  state: { busy: new Map() }, detailActionsPending: new Set(), $: id => nodes[id],
  setTimeout(fn) { timers.add(fn); return fn; }, clearTimeout(fn) { timers.delete(fn); },
  getJSON(url) { return new Promise(resolve => pending.push({url, resolve})); },
};
runInNewContext(section(detail, 'function bindBrowserStatus(', 'function browserLiveStatusSection('), ui);
const flush = () => { for (const fn of [...timers]) { timers.delete(fn); fn(); } };
for (const tab of ['browser', 'overview']) {
  ui.detail.tab = tab;
  const node = { isConnected: true }, seen = [];
  nodes[tab === 'browser' ? 'browser-live-status' : 'dash-cards'] = node;
  ui.bindBrowserStatus(node, 'qa', st => seen.push(st.open), () => seen.push('unknown'));
  const finish = async (open, sandbox_id = 'qa') => {
    const next = pending.shift();
    assert.equal(next.url, browser + '?view=process');
    next.resolve({browser: {sandbox_id, open}});
    await turn();
  };
  ui.document.hidden = true;
  events.focus(); events.visibilitychange(); flush();
  assert.equal(pending.length, 0);
  ui.document.hidden = false;
  events.focus(); events.visibilitychange(); flush();
  assert.equal(pending.length, 1);
  ui.queueBrowserStatusRefresh('qa'); flush();
  assert.equal(pending.length, 1, 'no parallel read');
  await finish(false);
  assert.deepEqual(seen, [], 'suppress pre-launch result');
  await finish(true);
  events.focus(); flush(); await finish(false);
  assert.deepEqual(seen, [true, false]);
  events.focus(); flush(); await finish(true, 'other');
  assert.deepEqual(seen, [true, false, 'unknown']);
  events.focus(); flush(); ui.detailSeq++; await finish(true);
  assert.deepEqual(seen, [true, false, 'unknown'], 'ignore response after switching sandbox');
  assert.equal(pending.length, 0);
}

const displayPosts=[], visible=[];
let displayed, statusPanel, pendingShow;
Object.assign(ui,{
  loadingBox:()=>({replaceWith(next){statusPanel=next}}),section:()=>({}),el:(tag,attrs,...children)=>({tag,...attrs,children}),
  actionButton:(label,click)=>({label,click}),browserStatusNode:()=>({isConnected:true,replaceWith(next){statusPanel=next},append(div){visible.push(div.children);}}),
  syncDetailHeader(){}, toast(){}, browserLaunchMessage:x=>x,runAction(){throw Error('unexpected open')},
  postJSON(url,data){displayPosts.push(url);assert.equal(JSON.stringify(data),'{}');return new Promise(done=>{pendingShow=done})},
});
ui.detail.tab='browser';
ui.state.sandboxes=[ui.detail.sb];
runInNewContext(section(detail,'async function runDetailAction(', 'const DETAIL_GROUPS')+
 section(detail,'function browserLiveStatusSection(', 'function browserStatusNode('),ui);
ui.bindBrowserStatus=(node,id,draw)=>{node.refreshBrowser=()=>{};displayed=draw;};
ui.browserLiveStatusSection();
for (const st of [{unknown:true},{closing:true},{pending:true},{phase:'failed'},{ready:false},{open:false}]) displayed({open:true,ready:true,...st});
assert.equal(visible.length,0);
displayed({open:true,ready:true});
const [reveal,createNew]=visible[0];
assert.equal(reveal.id,'browser-show-window');
assert.equal(createNew.id,'browser-new-window');
const showing=reveal.click();
await reveal.click();
assert.deepEqual(displayPosts,['/api/sandboxes/qa/browser/show']);
pendingShow({shown:true});await showing;
statusPanel.isConnected=false;
await reveal.click();
ui.detail.sb={id:'changed'};
await reveal.click();
assert.equal(displayPosts.length,1);
console.log('PASS show window and new window are distinct, reject stale and uncertain browser states');

// Execute the production check panel in both languages with simulated results.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const read = file => readFileSync(new URL('../' + file, import.meta.url), 'utf8');
const raw = read('web/detail.js');
const start = raw.indexOf('const browserCheckRunning = new Map();');
const end = raw.indexOf('function renderBrowserTab(', start);
assert.ok(start >= 0 && end > start);
const panel = raw.slice(start, end);
const dictionary = JSON.parse(read('english/detail.js.json'));
const keys = Object.keys(dictionary).sort((a, b) => b.length - a.length)
  .map(k => k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
const translated = panel.replace(new RegExp(keys.join('|'), 'g'), k => dictionary[k]);

for (const en of [false, true]) {
  const marker = en ? 'First navigation timed out, retried once' : '首次导航超时，已重试一次';
  const wait = en ? 'Initial wait' : '首次等待';
  const success = {http:200, state:'matched', first_ms:310};
  const retry = {retried:true, first_timeout_ms:17825};
  const timeout = {state:'no_document', phase:'navigation', error_class:'timeout', navigation_ms:11200};
  const calls = [];
  let response;
  const ui = {
    detailSeq:1, detail:{sb:{id:'qa',status:'running'},tab:'browser'},
    el(name, attrs, ...children) {
      return { name, ...attrs, children, isConnected:true, append(...items){this.children.push(...items);},
        replaceChildren(...items){this.children=items;}, addEventListener(key,fn){this[key]=fn;} };
    },
    pair:(key,value) => [key,value], noteBox:(text,type) => ({text,type}),
    section:(name,blurb,buttons,status) => ({name,blurb,buttons,status}),
    postJSON(url,payload) { calls.push({url, payload:{...payload}}); return Promise.resolve(response); },
  };
  runInNewContext(en ? translated : panel, ui);
  const {blurb,buttons,status} = ui.browserCheckSection(ui.detail.sb);
  assert.ok(blurb.text.includes(en ? 'only that test page is retried once' : '单独重试该检测页一次'));
  assert.ok(blurb.text.includes(en ? 'Other test pages are not requested again' : '其他检测页不会重复请求'));
  function readResult(result) {
    const [summary, values] = result.children;
    if (en) assert.doesNotMatch(JSON.stringify([summary,values,blurb]), /\p{Script=Han}/u);
    return {summary, rows:Object.fromEntries(values.children)};
  }
  response = {ok:true,state:'matched',baseline_ok:true,pages:[{...success,...retry},success]};
  buttons.children[0].click();
  await new Promise(resolve=>setImmediate(resolve));
  const two = readResult(status.children[0]);
  assert.equal(two.summary.type,'');
  assert.match(two.summary.text,/2\/2/);
  const first = two.rows['api.ipify.org'];
  assert.ok(first.includes('HTTP 200') && first.includes('310 ms') && first.includes(marker) && first.includes(wait+' 17825 ms'));
  assert.ok(!two.rows['ipinfo.io'].includes(marker));

  response = {ok:false,state:'incomplete',baseline_ok:true,pages:[success,timeout,
    {...timeout,...retry}, {...retry,state:'http_error',http:403}, {...retry,state:'invalid_document',http:200}]};
  buttons.children[1].click();
  await new Promise(resolve=>setImmediate(resolve));
  const five = readResult(status.children[0]);
  assert.equal(five.summary.type,'warn');
  assert.match(five.summary.text,/1\/5/);
  assert.ok(!five.rows['ipinfo.io'].includes(marker));
  assert.ok(five.rows['ifconfig.me'].includes(marker) && five.rows['ifconfig.me'].includes('11200 ms'));
  assert.ok(five.rows['icanhazip.com'].includes(marker) && five.rows['icanhazip.com'].includes('HTTP 403'));
  assert.ok(five.rows['ifconfig.co'].includes(marker) && five.rows['ifconfig.co'].includes(en?'No valid plain text IP address':'页面未返回有效的纯文本地址'));
  assert.deepEqual(calls, [
    {url:'/api/sandboxes/qa/browser/check',payload:{confirm:true}},
    {url:'/api/sandboxes/qa/browser/check',payload:{confirm:true,extended:true}},
  ]);

  // Never infer a retry from a timeout, duration or HTTP status alone.
  for (const page of [timeout, {...timeout,retried:'true',first_timeout_ms:25001},
      {state:'http_error',http:429,retried:false,first_timeout_ms:25001}]) {
    const row = readResult(ui.browserCheckDetails({...response,pages:[page,success]})).rows['api.ipify.org'];
    assert.ok(!row.includes(marker) && !row.includes(wait) && !row.includes('25001'));
  }
  for (const value of [undefined,0,-1,1.5,'secret',Number.MAX_SAFE_INTEGER + 1]) {
    const page = {...success,retried:true,first_timeout_ms:value};
    const row = readResult(ui.browserCheckDetails({...response,pages:[page,success]})).rows['api.ipify.org'];
    assert.ok(row.includes(marker) && !row.includes(wait) && !row.includes('secret'));
  }
  console.log('PASS',en?'en-US':'zh-CN','browser check retry notice, final outcome, first wait and no POST replay');
}

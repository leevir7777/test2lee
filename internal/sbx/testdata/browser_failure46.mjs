// The Go runner passes localized, embedded JS and actual failure envelopes.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const {app, detail, language, failures} = JSON.parse(readFileSync(0, 'utf8'));
const en = language === 'en-US';
function part(raw, begin, next) {
  const i = raw.indexOf(begin), j = raw.indexOf(next,i);
  assert.ok(i >= 0 && j > i,begin);
  return raw.slice(i,j);
}
const requests = [];
const ui = {
  document:{documentElement:{lang:language}},
  detailSeq:1, detail:{sb:{id:'sandbox',status:'running'},tab:'browser'},
  el(name,attrs,...children) {
    return {name,...attrs,children,isConnected:true,append(...items){this.children.push(...items);},
      addEventListener(key,fn){this[key]=fn;},replaceChildren(...items){this.children=items;}};
  },
  section:(name,blurb,buttons,status)=>({buttons,status}),noteBox:(text,type)=>({text,type}),
  apiHeaders:headers=>headers,
  fetch:(url,args)=>new Promise(resolve=>requests.push({url,args,resolve})),
};
runInNewContext(part(app,'async function postJSON(', 'async function postStream(') +
  part(detail,'const browserCheckRunning =','function renderBrowserTab('),ui);
const {buttons,status} = ui.browserCheckSection(ui.detail.sb);
const tick = ()=>new Promise(resolve=>setImmediate(resolve));
async function check(payload, http=400, extended=false) {
  const btn = buttons.children[extended?1:0];
  btn.click(); btn.click();
  assert.equal(requests.length,1);
  const {url,args,resolve} = requests.shift();
  assert.equal(url,'/api/sandboxes/sandbox/browser/check');
  assert.deepEqual(JSON.parse(args.body),extended?{confirm:true,extended:true}:{confirm:true});
  resolve(new Response(JSON.stringify(payload),{status:http}));
  await tick();
  assert.ok(buttons.children.every(b=>!b.disabled));
  assert.equal(status.children[0].type,'error');
  return status.children[0].text;
}
for (const [i,failure] of failures.entries()) {
  const message = await check(failure,400,i%2===1);
  if (en) {
    assert.doesNotMatch(message,/\p{Script=Han}|fixture-sensitive|No complete result|Browser check failed/u);
    assert.ok(message.includes(failure.elapsed_ms+' ms'));
    if (failure.phase==='engine') assert.match(message,/Chromium.*installed version/);
    if (failure.error_class==='timeout') assert.match(message,/timed out.*try again/);
    if (failure.error_class==='access_denied') assert.match(message,/Access denied.*permissions/);
    if (failure.error_class==='document_changed') assert.match(message,/page.*changed.*fresh check/);
  } else assert.equal(message,failure.error);
}
const fallback = await check({...failures[0],phase:'constructor',error_class:'__proto__',
  error:'fixture-sensitive',elapsed_ms:'fixture-sensitive'},200);
if(en) {
  assert.match(fallback,/Browser check failed.*Refresh and try again/);
  assert.doesNotMatch(fallback,/fixture-sensitive|constructor|__proto__/);
} else assert.equal(fallback,'fixture-sensitive');

for(const [key,zh,english] of [
  ['target_missing','丢失','disappeared'],['target_changed','指定网址','expected address'],
  ['duplicate_target','重复','Duplicate'],['target_replaced','替换','replaced'],
  ['error_page_unverified','无法确认','could not be linked'],['error_page','错误页','error page'],
  ['http_status_changed','HTTP 状态','HTTP status'],['document_invalid','文档标记','document identity'],
  ['document_changed','页面内容','page changed'],['navigation_conflict','不一致','conflicts'],
]){
  const sample={error:'fixture-sensitive',error_class:'document_changed',state:'incomplete',phase:'navigation',
    document_reason:key,failed_page:3,elapsed_ms:1789,navigation_error_class:'tls_failed',navigation_ms:1255};
  const message=await check(sample,400,true);
  assert.ok(message.includes('ifconfig.me') && message.includes(en?english:zh) && message.includes('1789 ms'),message);
  assert.doesNotMatch(message,/fixture-sensitive/);
  assert.equal(message.includes('TLS'),key==='error_page');
  assert.equal(message.includes('1255 ms'),key==='error_page');
  if(en)assert.doesNotMatch(message,/\p{Script=Han}/u);
  const wrongSite=await check(sample,400,false);
  assert.doesNotMatch(wrongSite,/ifconfig.me|TLS|fixture-sensitive/);
  for(const invalid of [{failed_page:'1'},{failed_page:-1},{failed_page:6},{document_reason:'constructor'},
      {navigation_error_class:'fixture-sensitive'},{navigation_error_class:'__proto__'},{navigation_error_class:'timeout'},{navigation_error_class:'inspection_failed'},{navigation_ms:-1},{navigation_ms:71000}]){
    const bad=await check({...sample,...invalid},400,true);
    assert.doesNotMatch(bad,/fixture-sensitive|__proto__|constructor|1255 ms|TLS/);
  }
}
console.log('PASS', language, 'ten fixed browser failure reasons, page bounds, timing and redaction');
// The old instance must never paint its failure over a reopened panel.
buttons.children[0].click();
ui.detailSeq++;
requests.shift().resolve(new Response(JSON.stringify(failures[0]),{status:400}));
await tick();
assert.notEqual(status.children[0].type,'error');
console.log('PASS', language, failures.length, 'redacted failures, localized tips, malformed fields, late results');

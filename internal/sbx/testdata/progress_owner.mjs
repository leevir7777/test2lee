// Exercise the production launch handlers without a desktop, credentials or network.
import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
function slice(file, from, to) {
  const source = readFileSync(new URL('../web/' + file + '.js', import.meta.url), 'utf8');
  const start = source.indexOf(from), end = source.indexOf(to, start);
  assert.ok(start >= 0 && end > start);
  return source.slice(start, end);
}
const source = [
  slice('app', 'let progressAutoClose', 'function fmtTime('),
  slice('app', 'async function nativeDialog(', 'async function postJSON('),
  slice('app', 'async function postStream(', 'function appendLog('),
  slice('app', 'async function submitCreate(', '// ---------- egress form'),
  slice('admin', 'async function runStream(', 'async function createWithLocation('),
  slice('detail', 'async function runDetailAction(', 'const DETAIL_GROUPS'),
].join('\n');
function harness() {
  const nodes = {};
  const $ = id => nodes[id] ??= {
    classList: { remove(){}, toggle(){} },
    showModal() { this.open = true; }, close() { this.open = false; },
    replaceChildren() { this.lines = []; }, append(line) { this.lines.push(line.text); },
  };
  $('detail-dialog').open = true;
  const sb = {id:'A', status:'running', name:'same'};
  const c = {
    $, el: (_,attrs) => attrs, apiHeaders: x=>x, TextDecoder, appendLog(){},
    // Emulate a background WebView that is not running timers.
    setTimeout: () => 1, clearTimeout(){}, refresh: async()=>{}, toast(){},
    detail:{sb}, detailSeq:1, state:{busy:new Set(),sandboxes:[sb],selectedId:'A'},
    readDesktopStatus:async()=>({ready:true,package_ready:true,package_version:'20.3155.1.0'}),
    detailActionsPending:new Set(), syncDetailHeader(){},
  };
  runInNewContext(source, c);
  return c;
}
const prefix = '/api/sandboxes/A/';
const restart = prefix + 'browser/restart';
test('native consent fails closed and sensitive input stays out of logs', async () => {
  const ctx = harness(), logs = [];
  ctx.toast = ctx.appendLog = value => logs.push(value);
  for (const answer of [{accepted:false}, {accepted:'yes',value:''}, {accepted:true}, null]) {
    ctx.fetch = async () => Response.json(answer);
    assert.equal(await ctx.nativeConfirm('Test','Test'),false);
  }
  ctx.fetch = async () => { throw Error('private-test'); };
  assert.equal(await ctx.nativeConfirm('Test','Test'),false);
  let request;
  ctx.fetch = async (url,options) => {
    request = {url,...options};
    return Response.json({accepted:true,value:'private-test'});
  };
  assert.equal(await ctx.nativeInput('Test','private-test',true),'private-test');
  assert.equal(request.url,'/api/desktop/dialog');
  assert.equal(request.method,'POST');
  assert.equal(request.cache,'no-store');
  assert.equal(JSON.parse(request.body).kind,'secret');
  assert.equal(JSON.parse(request.body).initial,'');
  assert.ok(!logs.join('').includes('private-test'));
});
test('cancelled native deletion never opens or replaces a progress view', async () => {
  const ctx = harness();
  ctx.fetch = async () => Response.json({cancelled:true},{status:409});
  const deletion = () => ctx.runStream(prefix+'delete-options',{confirm:true},'fixture');
  await assert.rejects(deletion(),e=>e.payload.cancelled===true);
  assert.ok(!ctx.$('progress-dialog').open);
  ctx.openProgress('existing','work');
  await assert.rejects(deletion(),e=>e.payload.cancelled===true);
  assert.equal(ctx.$('progress-title').textContent,'existing');
  assert.ok(ctx.$('progress-dialog').open);
});
test('overview updates on the shared live report, without issuing a competing read',()=>{
  const a={id:'A',status:'running',egress_id:'route',locale:'ja',timezone:'Asia/Tokyo'};
  const b={...a,id:'B'};
  const ok={sandbox_id:'A',egress_id:'route',checked_locale:'ja',checked_timezone:'Asia/Tokyo',
            ok:true,source:'sandbox-strict',ip:'203.0.113.55'};
  const by_sandbox={A:{...ok,ok:false,error:'earlier timeout'},B:{...ok,sandbox_id:'B',ip:'203.0.113.56'}};
  const state={sandboxes:[a,b],liveExit:{by_sandbox},networkChanges:new Map()};
  let seen;
  const ui={state,detail:{tab:'overview',sb:a},exitPairNode:x=>x,
    $:id=>id==='detail-dialog'?{open:true}:{replaceWith:x=>{seen=x;}}};
  runInNewContext(slice('app','function exitForCurrentRoute(','function sandboxExitRow(')+
      slice('detail','function overviewExitSample(', 'function exitGeoText('),ui);
  ui.syncDetailLiveExit();
  assert.equal(seen.error,'earlier timeout');
  by_sandbox.A=ok;ui.syncDetailLiveExit();
  assert.equal(seen.ip,ok.ip);
  for (const diff of [{sandbox_id:'B'},{source:'egress_node'},{source:'direct_unverified'},
      {stale:true},{degraded:true},{ok:false},{egress_id:'old'},{checked_locale:'zh'},
      {checked_timezone:'UTC'}]) {
    by_sandbox.A={...ok,...diff};ui.syncDetailLiveExit();
    assert.ok(!seen?.ip&&!seen?.ok,JSON.stringify(diff));
  }
  by_sandbox.A=ok;
  state.networkChanges.set('A',{pending:true});ui.syncDetailLiveExit();assert.ok(!seen?.ip);
  state.networkChanges.clear();
  ui.detail.sb=b;ui.syncDetailLiveExit();assert.equal(seen.ip,by_sandbox.B.ip);
  state.liveExit.unavailable=true;ui.syncDetailLiveExit();assert.ok(!seen?.ip);
  state.liveExit.unavailable=false;
  ui.detail.tab='browser';seen='untouched';ui.syncDetailLiveExit();assert.equal(seen,'untouched');
  const overview=readFileSync(new URL('../web/detail.js',import.meta.url),'utf8');
  assert.doesNotMatch(overview,/\$\{encodeURIComponent\(id\)\}\/exit-ip/);
  assert.match(slice('app','function renderLiveExitUI(', 'async function loadExitMonitor('),/syncDetailLiveExit\(\)/);
});
for (const mode of ['slow','swapped','proxy','partial','failed']) test('manual single exit '+mode+' isolates pending and old results',async()=>{
  const current={egress_id:'A',ip:'203.0.113.25',ok:true,source:'egress_node'};
  const state={egressExit:{A:current,B:current}};
  const calls=[],notices=[],renders=[];
  let resolve, reject;
  const ctx={
    state,exitSummary:x=>x.ip,toast:(...a)=>notices.push(a),
    renderEgresses:()=>renders.push(state.egressExit.A),
    getJSON:(url,timeout)=>{calls.push([url,timeout]);return new Promise((y,n)=>{resolve=y;reject=n;});},
  };
  runInNewContext(slice('app','const activeExitChecks','// refreshLiveExit'),ctx);
  const task=ctx.checkEgressExit('A');
  await ctx.checkEgressExit('A');
  assert.deepEqual(calls,[['/api/egresses/A/exit-ip?refresh=1',56000]]);
  assert.ok(renders[0]?.checking && !renders[0].ok && !renders[0].ip);
  if(mode==='failed') reject(Error('timeout'));
  else resolve({exit:{...current,...({
    slow:{},swapped:{egress_id:'B'},proxy:{sandbox_id:'box'},partial:{ip:''},
  })[mode]}});
  await task;
  assert.equal(state.egressExit.B,current);
  assert.equal(state.egressExit.A.ok,mode==='slow');
  assert.equal(!state.egressExit.A.checking,true);
  assert.equal(!!notices.at(-1)[1],mode!=='slow');
  if(mode!=='slow') assert.ok(!state.egressExit.A.ip);
  const again=ctx.checkEgressExit('A');
  assert.equal(calls.length,2);
  resolve({exit:{egress_id:'A',source:'egress_node',ok:false,error:'real failure'}});
  await again;
  assert.equal(state.egressExit.A.error,'real failure');
});
for (const path of ['browser/restart', 'claude-desktop']) {
  for (const ok of [true, false]) test(path+' consumes complete terminal record before EOF, success='+ok, async () => {
    const ctx = harness();
    let reads = 0, released = false;
    const payload = new TextEncoder().encode(JSON.stringify({ok, error:'probe failed'})+'\n');
    ctx.fetch = async () => ({ok:true,body:{getReader:()=>({
      async read(){ if (++reads > 2) throw Error('unexpected read after terminal record');
        return {value:reads === 1 ? payload.slice(0,-2) : payload.slice(-2)}; },
      releaseLock(){ released=true; },
    })}});
    const job = path === 'claude-desktop' ? ctx.runDetailAction('A','desktop') : ctx.runStream(restart, {}, 'restart');
    if (!ok && path === 'browser/restart') await assert.rejects(job,/probe failed/); else await job;
    assert.equal(reads,2);
    assert.ok(released);
    assert.equal(ctx.$('progress-dialog').open,!ok);
    if (!ok) assert.equal(ctx.$('progress-sub').textContent,'probe failed');
  });
  for (const ok of [true,false]) test(path+' cannot overwrite newer job with identical title, success='+ok, async () => {
    const ctx = harness(), {$}=ctx;
    let release;
    ctx.fetch = () => new Promise(resolve => { release = resolve; });
    const job = path === 'claude-desktop' ? ctx.runDetailAction('A','desktop') : ctx.runStream(restart, {}, 'restart');
    await new Promise(resolve=>setImmediate(resolve));
    $('progress-dialog').close();
    ctx.openProgress($('progress-title').textContent, 'later');
    release(new Response('{"log":"old"}\n'+JSON.stringify({ok,error:'old failure'})+'\n'));
    if (!ok && path === 'browser/restart') await assert.rejects(job,/old failure/); else await job;
    assert.equal($('progress-sub').textContent,'later');
    assert.equal($('progress-dialog').open,true);
    assert.deepEqual($('progress-log').lines,[]);
  });
}
test('broken stream cannot report a successful restart',async()=>{
  const ctx=harness();
  ctx.fetch=async()=>new Response('{"log":"initial"}\n{"ok":tr');
  await assert.rejects(ctx.runStream(restart,{},'restart'),/连接中断/);
  assert.equal(ctx.$('progress-dialog').open,true);
});
for (const ok of [true, false]) test('old creation cannot change a newer form or progress dialog, success='+ok, async()=>{
  const ctx=harness(), {$}=ctx;
  const noop=()=>{};
  const prior={resolve:async()=>'test'};
  let release,selected;
  Object.assign(ctx,{
    createStorage:prior, document:{querySelector:()=>({value:'existing'})},
    createPage:2, selectedTools:()=>['terminal'], lockWizard:noop,
    installSelectedTools:async (key,features,body)=>{
      assert.equal(key,'create');assert.deepEqual(features,['terminal']);assert.equal(body.name,'old');
    },
    geoPickerValue:()=> 'test', setLogOpen:noop, setBusy:noop, clearBusy:noop,
    selectSandbox:id=>{selected=id;},
    fetch:()=>new Promise(resolve=>{release=resolve;}),
  });
  $('create-dialog').open=true;
  $('create-name').value='old';
  $('create-egress').value='test';
  const job=ctx.submitCreate({preventDefault:noop});
  await new Promise(resolve=>setImmediate(resolve));
  assert.ok(release);
  $('progress-dialog').close();
  ctx.createStorage={};
  $('create-submit').disabled=true;
  ctx.openProgress('new', 'later');
  release(new Response('{"log":"old"}\n'+JSON.stringify({ok,error:'old',sandbox:{id:'created'}})+'\n'));
  await job;
  assert.equal($('progress-title').textContent,'new');
  assert.deepEqual($('progress-log').lines,[]);
  assert.equal($('create-dialog').open,true);
  assert.equal($('create-submit').disabled,true);
  assert.equal($('create-error').hidden,true);
  assert.equal(selected,undefined);
});

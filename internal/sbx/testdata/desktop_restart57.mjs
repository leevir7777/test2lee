// Run through TestDesktopRestart57UI. All POSTs are local test doubles.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';

const assets = JSON.parse(readFileSync(0,'utf8'));
const app = assets['app.js'], detail = assets['detail.js'], html = assets['index.html'];
const en = assets.lang === 'en-US';
const part = (src, a, b) => {
  const start = src.indexOf(a), end = src.indexOf(b, start);
  assert.ok(start >= 0 && end > start, a);
  return src.slice(start,end);
};
const program = [
  part(app,'function cardButton(', 'function statusBadge('),
  part(app,'function hasFeature(', 'function selectedTools('),
  part(app,'function cardClaudeButtons(', 'function renderSandboxes('),
  part(app,'let progressAutoClose','function fmtTime('),
  part(app,'async function postStream(', 'function appendLog('),
  part(app,'const progClose =', 'for (const radio'),
  part(app,'function actionButton(', 'async function startWorkspace('),
  part(detail,'const detailActionsPending =', 'const DETAIL_GROUPS'),
  part(detail,'function desktopLaunchButton(', 'function renderClaudeTab(')
].join('\n');
assert.ok(detail.includes('const openDesktopBtn = desktopLaunchButton(detail.sb)'));
assert.doesNotMatch(html,/progress-desktop-(restart|warning)/);
const tick = () => new Promise(resolve => setImmediate(resolve));
const token = '0123456789abcdef'.repeat(4);
const challenge = {sandbox_id:'A', name:'Test <A>', reason:'settings_changed', token};
const answer = extra => ({ok:true,desktop_restart:{...challenge,...extra}});
const reasons = {settings_changed:['时区','time zone'],route_changed:['代理线路','proxy route'],
  locale_changed:['界面语言','app language'],background:['后台','background']};

function setup() {
  const nodes = {}, calls = [], logs = [], refreshed = [], timers = new Set();
  let now = 1000, focused;
  function el(_, attrs = {}) {
    const listeners = new Map();
    return {textContent:attrs.text || '', isConnected:true, classList:{remove(){},toggle(){}},
      children:[], append(c){this.children.push(c)}, replaceChildren(...cs){this.children=cs},
      setAttribute(key,value){this[key]=value},
      addEventListener(key, fn){listeners.set(key,fn)},
      removeEventListener(key, fn){if(listeners.get(key)===fn)listeners.delete(key)},
      focus(){focused=this},showModal(){this.open=true},
      close(){this.open=false;listeners.get('close')?.()},
      click(){if(!this.disabled&&!this.hidden)return (this.onclick||listeners.get('click'))?.()}
    };
  }
  const $ = id => nodes[id] ??= el();
  $('detail-dialog').open = true;
  const dialog = $('progress-dialog');
  const confirm = {pending:false, click(){ this.onclick(); }};
  let message='';
  const sb = {id:'A',name:challenge.name,status:'running',locale:'ja',timezone:'Asia/Tokyo',egress_id:'node1'};
  const ctx = { window:{leeDiagnostics:true}, $, el, TextDecoder, apiHeaders:x=>x, ICON:{}, svgIcon:el,statusBadge:x=>x,detailSeq:5,
    state:{selectedId:'A', busy:new Set(), sandboxes:[sb]}, detail:{sb,tab:'claude'}, Date:{now:()=>now},
    setTimeout(fn,ms){assert.equal(ms,120000);timers.add(fn);return fn}, clearTimeout(fn){timers.delete(fn)},
    AbortController,
    readDesktopStatus:async()=>({ready:true,package_ready:true,package_version:'20.3155.1.0'}),
    nativeConfirm: (title, text, signal) => new Promise(resolve => {
      assert.equal(confirm.pending,false);
      confirm.pending=true;
      message=title+' '+text;
      const reply = ok => { confirm.pending=false; resolve(ok); };
      signal.addEventListener('abort', () => reply(false));
      confirm.onclick=()=>reply(true);
      confirm.cancel=()=>reply(false);
    }),
    toast:x=>logs.push(x), appendLog:x=>logs.push(x),
    fetch(url,opt){
      assert.equal(url,'/api/sandboxes/A/claude-desktop');assert.equal(opt.method,'POST');
      return new Promise(resolve=>calls.push({body:JSON.parse(opt.body), reply:obj=>{
        resolve(new Response('{"log":"fixture step"}\n'+JSON.stringify(obj)+'\n'));
      }}));
    }
  };
  runInNewContext(program,ctx);
  ctx.renderSandboxes = () => {};
  ctx.selectSandbox = id => {ctx.state.selectedId = id;};
  ctx.refreshAfterDesktopLaunch = id=>refreshed.push(id);
  const config = nodes['claude-open-desktop'] = ctx.desktopLaunchButton(sb);
  const directory = {value:'  /workspace/example folder  '};
  const cli = nodes['claude-open-code'] = ctx.claudeCodeLaunchButton(sb,directory);
  ctx.syncDetailHeader();
  const quick = $('detail-desktop');
  const promptText = () => message;
  const clean = () => {
    assert.equal(quick.disabled,false);assert.equal(config.disabled,false);
    assert.equal(confirm.pending,false);assert.equal(timers.size,0);
    assert.equal(dialog.cancelDesktopPrompt,undefined);
    assert.ok(![...logs,promptText(),...$('progress-log').children.map(n=>n.textContent)].join('').includes(token));
  };
  return {$, ctx, config, quick, calls, dialog, confirm, clean, promptText, timers, refreshed, cli, directory,
    focused:()=>focused, expire:()=>{now+=120001}};
}

async function offered(f, entry='quick', reason='settings_changed') {
  const job = f[entry].click();
  assert.ok(f.config.disabled && f.quick.disabled);
  f.quick.click();f.config.click();
  await tick();
  assert.equal(f.calls.length,1);assert.deepEqual(f.calls[0].body,{});
  f.calls[0].reply(answer({reason}));
  await tick();
  assert.equal(f.calls.length,1);
  assert.ok(f.confirm.pending && f.dialog.open);
  const text = f.promptText();
  for (const sub of [challenge.name,reasons[reason][+en],...(en?['Unsaved','Only Claude Desktop','forced','sign-in']:['未保存','仅重启','强制结束','登录资料'])]) {
    assert.ok(text.includes(sub),sub);
  }
  assert.equal(/\p{Script=Han}/u.test(text),!en);
  return {job};
}

for (const entry of ['quick','config']) {
  const f=setup(), normal=f[entry].click();
  await tick();
  f.calls[0].reply({ok:true});await normal;
  assert.deepEqual(f.refreshed,['A']);
  assert.equal(f.dialog.open,false);assert.equal(f.calls.length,1);f.clean();
  for (const reason of Object.keys(reasons)) {
    const t=setup(), {job}=await offered(t,entry,reason);
    const confirm = t.confirm.onclick;
    confirm();confirm();await tick();
    assert.deepEqual(t.calls.map(x=>x.body),[{}, {restart_token:token}]);
    assert.equal(t.dialog.open,true);assert.equal(t.confirm.pending,false);
    assert.match(t.$('progress-sub').textContent,en?/restarting/:/重启/);
    t.calls[1].reply({ok:true});await job;
    assert.deepEqual(t.refreshed,['A']);
    assert.equal(t.dialog.open,false);
    assert.equal(t.$('progress-log').children.length,2);t.clean();
  }
  for (const cancel of [t=>t.confirm.cancel(),t=>t.$('progress-close').click(),t=>t.dialog.close(),t=>t.ctx.openProgress('other','unrelated')]) {
    const t=setup(), {job}=await offered(t,entry);
    const old = t.confirm.onclick;
    cancel(t);old();await job;
    assert.deepEqual(t.refreshed,[]);
    if (t.dialog.open) assert.equal(t.$('progress-sub').textContent,'unrelated');
    assert.equal(t.calls.length,1);t.clean();
  }
}
for (const change of [{sandbox_id:'B'},{name:'other'},{reason:'unrecognized'},{token:'short'},{token:token.toUpperCase()}]) {
  const f=setup(), job=f.quick.click();
  await tick();
  f.calls[0].reply(answer(change));await job;
  assert.equal(f.calls.length,1);assert.equal(f.dialog.open,true);f.clean();
}
for(const stale of [f=>f.ctx.detailSeq++,f=>f.ctx.state.selectedId='B',
  f=>f.ctx.detail.sb={...f.ctx.detail.sb,id:'B'},f=>f.ctx.detail.sb.timezone='UTC',
  f=>f.ctx.state.sandboxes=[],f=>f.expire(),f=>[...f.timers][0]()]) {
  const f=setup(), {job}=await offered(f);
  const old=f.confirm.onclick;stale(f);old();await job;
  assert.equal(f.calls.length,1);assert.equal(f.confirm.pending,false);
  assert.match(f.$('progress-sub').textContent,en?/no longer valid/:/已失效/);
}
for(const result of [{ok:false,error:'expired'},answer()]) {
  const f=setup(), {job}=await offered(f);
  f.confirm.click();await tick();f.calls[1].reply(result);await job;
  assert.equal(f.calls.length,2);assert.equal(f.dialog.open,true);f.clean();
}
const replaced=setup(), oldJob=replaced.quick.click();
await tick();
replaced.ctx.openProgress('other','unrelated');replaced.calls[0].reply(answer());await oldJob;
assert.equal(replaced.$('progress-sub').textContent,'unrelated');replaced.clean();
console.log('PASS both launch controls, four reasons, consent, cancellation, scope, expiry, single restart, progress ownership');

// Full and legacy sandboxes previously hid Desktop and labelled the CLI
// button "Claude". Exercise the actual card callbacks without a detail view.
const desktopName=en?'Claude Desktop':'Claude 桌面版';
function cards(f, features) {
  f.$('detail-dialog').open=false;
  const sb=f.ctx.state.sandboxes[0];
  sb.features=features;
  return Object.fromEntries(f.ctx.cardClaudeButtons(sb).map(b=>[b.children.at(-1).textContent,b]));
}
assert.ok(app.includes('actions.append(...cardClaudeButtons(sb))'));
assert.ok(!app.includes("runAction(sb, 'claude')"));
for(const [features,labels] of [
  [undefined,[desktopName,'Claude Code']],
  [['desktop','terminal','browser'],[desktopName,'Claude Code']],
  [['desktop'],[desktopName]],[['terminal'],['Claude Code']],[['browser'],[]],
]) {
  const f=setup(),buttons=cards(f,features);
  assert.deepEqual(Object.keys(buttons),labels);
  if(!buttons[desktopName])continue;
  f.ctx.detail.sb=null;f.ctx.state.selectedId='B';
  const job=buttons[desktopName].click();
  buttons[desktopName].click();buttons['Claude Code']?.click();
  await tick();assert.equal(f.calls.length,1);
  f.calls[0].reply(answer({reason:'background'}));await tick();
  f.confirm.click();await tick();
  assert.deepEqual(f.calls.map(c=>c.body),[{}, {restart_token:token}]);
  f.calls[1].reply({ok:true});await job;
  assert.deepEqual(f.refreshed,['A']);assert.equal(f.$('detail-dialog').open,false);
}
for (const stale of [f=>f.ctx.state.selectedId='B', f=>f.ctx.state.sandboxes[0].features=['terminal'],
                     f=>f.ctx.state.sandboxes[0].egress_id='elsewhere',f=>f.$('detail-dialog').open=true]){
  const f=setup(),b=cards(f,undefined)[desktopName],job=b.click();stale(f);await job;
  assert.equal(f.calls.length,0);
}
console.log('PASS card desktop, full and legacy features, isolation, duplicate and stale launch prevention');

// A completed terminal record must not wait for EOF or refresh the form.
assert.ok(detail.includes('const openClaudeBtn = claudeCodeLaunchButton(detail.sb, claudeCwd)'));
function cliFixture() {
  const f = setup();
  f.ctx.fetch = (url,opt) => {
    assert.equal(url,'/api/sandboxes/A/claude-code');
    const call={body:JSON.parse(opt.body),reads:0};f.calls.push(call);
    return new Promise(resolve=>{call.finish=ok=>{
      const chunk=new TextEncoder().encode('{"log":"check CLI"}\n'+JSON.stringify({ok,error:'error'})+'\n');
      resolve({ok:true,body:{getReader:()=>({
        async read(){if(++call.reads>1) throw Error('second read');return {value:chunk}},
        releaseLock(){call.released=true}
      })}});
    }});
  };
  f.ctx.renderDetail = () => assert.fail('launch must not reset the form');
  f.ctx.getJSON = () => assert.fail('launch must not issue additional probes');
  return f;
}
{
  const f=cliFixture(),b=cards(f,undefined)['Claude Code'];
  f.ctx.detail.sb=null;
  const pending=b.click(); b.click();
  assert.equal(f.calls.length,1);assert.deepEqual(f.calls[0].body,{cwd:'/workspace'});
  f.calls[0].finish(false);await pending;
  const retry=f.$('progress-retry').click(); assert.equal(f.calls.length,2);
  f.calls[1].finish(true);await retry;
  assert.equal(f.dialog.open,false);assert.equal(f.$('detail-dialog').open,false);
}
for (const directory of ['  /workspace/example folder  ','  ']) {
  const f=cliFixture();
  f.directory.value=directory;
  const pending=f.cli.click();
  f.cli.click();f.config.click();f.quick.click();
  assert.equal(f.calls.length,1);
  assert.deepEqual(f.calls[0].body,{cwd:directory.trim()||'/workspace'});
  assert.ok(f.dialog.open && f.cli.disabled && f.config.disabled);
  assert.match(f.$('progress-sub').textContent,en?/Opening the Claude Code terminal/:/正在打开沙箱内/);
  f.directory.value='/workspace/new draft';
  f.calls[0].finish(false);await pending;
  assert.equal(f.calls[0].reads,1);assert.ok(f.calls[0].released);
  assert.equal(f.$('progress-sub').textContent,'error');
  const retry=f.$('progress-retry');
  assert.ok(!retry.hidden);assert.equal(retry.textContent,en?'Retry Claude Code':'重试打开 Claude Code');
  const oldRetry=retry.onclick, again=retry.click();
  oldRetry();
  assert.equal(f.calls.length,2);
  assert.deepEqual(f.calls[0].body,f.calls[1].body);
  f.calls[1].finish(true);await again;
  assert.equal(f.calls[1].reads,1);assert.ok(f.calls[1].released);
  assert.equal(f.directory.value,'/workspace/new draft');
  assert.equal(f.dialog.open,false);assert.equal(f.cli.disabled,false);
  assert.deepEqual(f.refreshed,[]);f.clean();
}
for (const ok of [true,false]) {
  const f=cliFixture(), pending=f.cli.click();
  f.dialog.close();f.ctx.detailSeq++;
  f.ctx.detail={sb:{id:'B',status:'running'},tab:'claude',ai:'preserve',aiLaunch:'keep'};
  f.ctx.state.selectedId='B';
  f.ctx.openProgress('different job','protected');
  f.calls[0].finish(ok);await pending;
  f.cli.click();
  assert.equal(f.calls.length,1);assert.equal(f.ctx.detail.ai,'preserve');
  assert.equal(f.ctx.detail.aiLaunch,'keep');
  assert.equal(f.$('progress-sub').textContent,'protected');
  assert.equal(f.$('progress-retry').hidden,true);
}
console.log('PASS CLI directory and retry, deduplication, immediate terminal record, no new probes or stale writes');

// Exercise the production wizard and launch paths with synthetic setup streams.
const pinned = '20.3155.1.0', installURL = '/api/setup/desktop/download';
assert.doesNotMatch(app + detail + html, /claude\.(ai|com)\/download/);
assert.match(html, en ? /Install pinned version/ : /安装指定版/);
const installProgram = [
  part(app,'function desktopPackageHint(', 'function renderComponents('),
  part(app,'function transferClock(', 'async function runEnvInstall('),
  part(app,'async function installDesktopForSandbox(', 'function openFeatureDialog('),
  part(detail,'function fmtBytes(', 'function drawStats(')
].join('\n');
function installFixture() {
  const f=setup(), {ctx,$}=f, posts=[], checks=[];
  const status={package_version:pinned,package_size:318793000,ready:false,package_ready:false};
  const installed={...status,version:'20.3155.1',ready:true,package_ready:true};
  const existing={};
  ctx.state.egresses=[];
  Object.assign(ctx,{
    envItem:()=>({present:true}), renderEnvironment(){}, appendEnvLog(){}, renderEgresses(){},
    document:{querySelector:()=>existing},
    postJSON:async(url,body)=>{posts.push([url,body]);return {id:'imported'}},
    getJSON:async url=>{checks.push(url);return {...status}},
    fetch:async(url,opt)=>{
      posts.push([url,JSON.parse(opt.body)]);
      if(url==='/api/sandboxes/A/claude-desktop')return Response.json({ok:true});
      assert.equal(url,installURL);
      const result = f.fail ? {ok:false,error:'fixture failure'} : {ok:true,desktop:f.invalid ? status : installed};
      if(!f.fail&&!f.invalid)Object.assign(status,installed);
      return new Response('{"progress":{"phase":"downloading","written":1024,"total":2048}}\n'+JSON.stringify(result)+'\n');
    }
  });
  $('create-egress').dataset={};
  runInNewContext(installProgram,ctx);
  return Object.assign(f,{status,installed,posts,checks});
}
{
  const {ctx,posts,checks,status,installed}=installFixture();
  await ctx.installSelectedTools('create',['terminal','browser'],{});
  assert.deepEqual(checks,[]);assert.deepEqual(posts,[]);
  Object.assign(status,installed);
  await ctx.installSelectedTools('feature',['desktop'],{egress_id:'node1'});
  assert.deepEqual(checks,['/api/desktop/status']);assert.deepEqual(posts,[]);
}
{
  const f=installFixture(), body={node_link:'fixture',egress_name:'test'};
  const create=()=>f.ctx.installSelectedTools('create',['browser','desktop'],body);
  f.fail=true;
  await assert.rejects(create(),/Claude-20\.3155\.1\.0-x64\.msix/);
  assert.equal(f.ctx.state.envBusy,false);assert.equal(body.egress_id,'imported');
  assert.ok(!body.node_link);assert.equal(f.$('create-egress').value,'imported');
  f.fail=false;
  await create();
  assert.deepEqual(f.posts.map(x=>x[0]),['/api/egresses',installURL,installURL]);
  for(const [,body] of f.posts.slice(1)) assert.deepEqual(body,{egress_id:'imported'});
  assert.equal(f.ctx.state.desktopStatus.package_ready,true);
  await create();assert.equal(f.posts.length,3);
}
{
  const f=installFixture();
  f.invalid=true;
  const add=()=>f.ctx.installSelectedTools('feature',['desktop'],{egress_id:'node1'});
  await assert.rejects(add(),en?/failed verification/:/未通过验证/);
  assert.equal(f.ctx.state.envBusy,false);
  f.invalid=false;await add();
  assert.deepEqual(f.posts,[[installURL,{egress_id:'node1'}],[installURL,{egress_id:'node1'}]]);
}
for (const legacy of [false,true]) {
  const f=installFixture(), {$}=f;
  if(legacy)Object.assign(f.status,{ready:true,version:'18.1'});
  await f.quick.click();
  assert.deepEqual(f.posts,[]);
  assert.ok($('progress-sub').textContent.includes(pinned));
  assert.match($('progress-retry').textContent,en?/Install pinned version/:/安装指定版/);
  assert.equal($('progress-existing').hidden,!legacy);
  f.fail=true;
  await $('progress-retry').click();
  assert.match($('progress-sub').textContent,/fixture failure/);
  f.fail=false;
  await $('progress-retry').click();
  assert.deepEqual(f.posts,[[installURL,{egress_id:'node1'}],[installURL,{egress_id:'node1'}],['/api/sandboxes/A/claude-desktop',{}]]);
  assert.equal(f.dialog.open,false);
}
{
  const f=installFixture();
  delete f.ctx.detail.sb.egress_id;
  await f.quick.click();
  assert.match(f.$('progress-sub').textContent,en?/local network/:/本机网络/);
  assert.deepEqual(f.posts,[]);
  await f.$('progress-retry').click();
  assert.deepEqual(f.posts[0],[installURL,{egress_id:''}]);
}
console.log('PASS pinned desktop setup, reuse, imported route retry, verification, optional tools and old sandbox launch');

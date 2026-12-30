// Check the actual shared workbench functions without launching an OS VM.
import { readFileSync } from 'node:fs';
import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';

const app = readFileSync(new URL('../../internal/sbx/web/app.js', import.meta.url), 'utf8');
const detailScript = readFileSync(new URL('../../internal/sbx/web/detail.js', import.meta.url), 'utf8');

test('CLI installation is explicit, bound to one sandbox and protected from repeated clicks', async () => {
  const detail = {sb:{id:'first'}, tab:'claude', ai:{sandbox_id:'other', state:'missing', can_install:true}};
  const pending = new Set(), requests = [], launches = [];
  let resolveInstall;
  const ctx = vm.createContext({
    detail, detailSeq:1, detailActionsPending:pending, state:{busy:new Set()},
    actionButton:(name, click) => ({name, click, isConnected:true}),
    openProgress:()=>()=>true, finishProgress:()=>{},
    postJSON: (url, body) => new Promise(resolve => { requests.push([url,body.action]); resolveInstall=resolve; }),
    runDetailAction: (...args) => launches.push(args),
    renderDetail:()=>assert.fail('must not refresh another sandbox')
  });
  vm.runInContext(detailScript.slice(detailScript.indexOf('function canInstallCLI('),detailScript.indexOf('function cliStatusLabel(')),ctx);
  const button = () => ctx.claudeCodeLaunchButton({id:'first', status:'running'},{value:'/workspace'});
  assert.equal(button().name,'打开 Claude Code');
  detail.ai.sandbox_id='first';
  const install=button();
  assert.equal(install.name,'安装 Claude Code');
  const result=install.click();
  install.click();
  assert.deepEqual(requests,[['/api/sandboxes/first/ai-components','install']]);
  detail.sb.id='other';
  resolveInstall();
  await result;
  assert.equal(pending.size,0);
  assert.equal(launches.length,0);
  detail.sb.id='first';
  detail.ai.state='ready';
  button().click();
  assert.deepEqual(launches,[['first','claude-code','/workspace']]);
});
function section(from, to) {
  const start = app.indexOf(from);
  const end = app.indexOf(to, start + from.length);
  assert(start >= 0 && end > start, from);
  return app.slice(start, end);
}

function mount(hostOs) {
  const items = ['rootfs', 'sing_box', 'guest_agent', 'browser_engine'].map(key => ({key, present:true}));
  const state = {env: {ready:true, wsl: {installed:true, usable:true, version:'Lima'}},
                 setup:{items}, egresses:[], sandboxes:[]};
  const nodes = {};
  function el(tag, attrs, ...kids) {
    return {
      tag, ...attrs, kids, addEventListener(){}, querySelector(){return $(tag+'-summary')},
      append(...children){this.kids.push(...children)}, replaceChildren(...children){this.kids=children},
      get childElementCount(){return this.kids.length}
    };
  }
  const $ = id => nodes[id] ??= el(id, {});
  const context = vm.createContext({document: {documentElement: {dataset: {hostOs}}}, state, $,
    el, svgIcon(){}, ICON:{}, renderTransfer(){}, async loadEnvironment(){},
    postStream(){throw new Error('Unexpected component installation')}});
  vm.runInContext([
    section('globalThis.leeOnMac =', '// The native window supplies'),
    section('function envItem(', 'function desktopInstallError('),
    section('function renderComponents(', 'function renderTransfer('),
    section('const sandboxTools =', 'function toolError('),
    section('async function installDesktopForSandbox(', 'function openFeatureDialog('),
  ].join('\n'), context);
  return {context, nodes, state};
}

test('Mac wizard offers a bundled browser and Claude Desktop without Windows installers', async () => {
  const {context, nodes, state} = mount('darwin');
  context.renderEnvironment();
  context.drawTools('create');
  const output = JSON.stringify(nodes);
  assert.match(output, /Ubuntu 24\.04/);
  assert.match(output, /Lima/);
  assert.match(output, /内置 Chromium/);
  assert.match(output, /Claude 桌面版/);
  assert.doesNotMatch(output, /MSIX|WSL2|Windows|rootfs|下载引擎|请先将 Google Chrome/);
  assert.equal(nodes['create-choices'].childElementCount, 3);
  assert.equal(context.hasFeature({}, 'desktop'), true);
  assert.equal(context.hasFeature({features:['terminal']}, 'desktop'), false);
  assert.equal(context.hasFeature({features:['terminal']}, 'browser'), false);
  await context.installSelectedTools('create', ['terminal', 'browser'], {});
  state.setup.items.find(i=>i.key==='browser_engine').present = false;
  await assert.rejects(context.installSelectedTools('create', ['browser'], {}), /内置 Chromium/);
  assert.equal(state.envBusy, undefined);
});

test('Mac with no virtualization can create a browser-only sandbox when both local components are present', async () => {
  const {context:ctx,nodes,state} = mount('darwin');
  state.env={ready:false,wsl:{usable:false}};
  ctx.$('env-wizard').previousElementSibling=ctx.$('view-setup-summary');
  ctx.renderEnvironment();
  ctx.drawTools('create');
  assert.equal(nodes['env-summary'].textContent,'仅浏览器模式可用');
  const create = nodes['env-steps'].kids.at(-1).kids.at(-1).kids[0];
  assert.equal(create.text,'新建沙箱');
  assert.ok(!create.disabled);
  const tools = nodes['create-choices'].kids.map(label=>label.kids.at(-1));
  assert.deepEqual(Array.from(tools.filter(t=>!t.disabled && t.checked),t=>t.value),['browser']);
  assert.ok(tools.filter(t=>t.value!=='browser').every(t=>t.disabled));
  assert.equal(ctx.createsBrowserOnly(['browser','terminal']),false);
  assert.equal(ctx.createsBrowserOnly(['browser']),true);
  await ctx.installSelectedTools('create',['browser'],{});
  await assert.rejects(ctx.installSelectedTools('create',['terminal','browser'],{}),/Lima/);
  state.setup.items.find(i=>i.key==='sing_box').present=false;
  assert.equal(ctx.macBrowserReady(),false);
  await assert.rejects(ctx.installSelectedTools('create',['browser'],{}),/Lima/);
  const win = mount('windows');
  assert.equal(win.context.macBrowserReady(),false);
  assert.equal(win.context.createsBrowserOnly(['browser']),false);
  assert.equal(win.context.hasFeature({web_only:true},'terminal'),true);
});

test('Mac installs the official desktop through the chosen route once and reuses it', async () => {
  const {context, state} = mount('darwin');
  context.drawTools('feature', {features:['terminal']});
  const calls = [];
  context.readDesktopStatus = async () => ({package_ready: calls.length > 0});
  context.installDesktopForSandbox = async route => calls.push(route);
  await assert.rejects(context.installSelectedTools('feature',['desktop'],{}), /出口/);
  assert.equal(state.envBusy, false);
  await context.installSelectedTools('feature',['desktop','browser'],{egress_id:'mac-route'});
  await context.installSelectedTools('feature',['desktop'],{egress_id:'mac-route'});
  assert.deepEqual(calls,['mac-route']);
  assert.equal(state.envBusy, false);
});

test('Mac isolation failure stops the installer before importing a node or fetching files', async () => {
  const {context, nodes, state} = mount('darwin');
  state.desktopStatus={package_ready:false, package_version:'20.3155.1', issue:'isolation_unavailable'};
  context.readDesktopStatus=async()=>state.desktopStatus;
  context.renderEnvironment();
  context.drawTools('create');
  assert.match(JSON.stringify(nodes), /隔离不可用/);
  const request={node_link:'not-a-node'};
  await assert.rejects(context.installSelectedTools('create',['desktop'],request), /网络隔离/);
  assert.equal(request.node_link,'not-a-node');
  assert.equal(state.envBusy,false);
  await context.installSelectedTools('create',['browser'],{});
});

test('Mac can retry a transient isolation check without admitting a launch', async () => {
  const {context, state, posts, blocked, ready} = mountDesktop();
  const st = {...blocked, issue:'isolation_check_failed'};
  context.getJSON=async()=>st;
  assert.equal(context.macDesktopRestriction(st).retry,true);
  await assert.rejects(context.downloadDesktop('unused'), /重新检测/);
  assert.equal(state.desktopStatus.issue, st.issue);
  context.getJSON=async()=>ready;
  assert.equal((await context.downloadDesktop('unused')).desktop, ready);
  assert.equal(posts.length, 0);
});

test('Windows and older fixtures retain three enabled tool choices', () => {
  for (const platform of ['windows', undefined]) {
    const {context, nodes} = mount(platform);
    context.drawTools('create');
    assert.equal(nodes['create-choices'].childElementCount, 3);
    assert.equal(context.hasFeature({}, 'desktop'), true);
  }
});

// Exercise the same status read, action handlers and session menu as the
// workbench. A legacy box can have all features and a cached Desktop window.
function mountDesktop(hostOs = 'darwin') {
  const {context, state, nodes} = mount(hostOs);
  const controls = new Set(), posts = [], progress = [];
  const sb = {id:'existing', name:'Older sandbox', status:'running'};
  const ready = {package_version:'20.3155.1', package_ready:true, ready:true, signature_valid:true};
  const blocked = {...ready, package_ready:false, ready:false, issue:'isolation_unavailable', installed:true};
  Object.assign(state, {sandboxes:[sb], selectedId:sb.id, busy:new Set(),
    clients:{desktop:()=>({kind:'desktop'}),refresh(){}}, desktopStatus:ready});
  context.document.querySelectorAll=()=>[...controls];
  const button = (text, click) => ({
    textContent:text, isConnected:true, click, disabled:false,
    setAttribute(key) { if(key==='data-lee-desktop-control') controls.add(this); }
  });
  Object.assign(context,{
    actionButton:button, cardButton:(name,icon,click)=>button(name,click),
    owner:{busy:false}, job:{id:sb.id}, idle:()=>true, serviceBusy:()=>false,
    detail:{sb,tab:'claude',openTurn:1}, detailSeq:1, detailActionsPending:new Set(),
    getJSON:async url=>{ assert.equal(url,'/api/desktop/status'); return blocked; },
    postStream:async url=>{posts.push(url);return {};},
    openProgress:()=>()=>true,finishProgress:(...args)=>progress.push(args),
    syncDetailHeader(){},renderSandboxes(){},toast(){},progressLog(){},
  });
  nodes['detail-dialog']={open:true};
  const detailPart=(a,b)=>detailScript.slice(detailScript.indexOf(a),detailScript.indexOf(b,detailScript.indexOf(a)));
  vm.runInContext([
    section('function desktopInstallError(', 'async function loadDesktopComponent('),
    section('async function downloadDesktop(', 'async function runEnvInstall('),
    section('function cardClaudeButtons(', 'function renderSandboxes('),
    section('const control = (text, action, w)', 'const row = (...children)'),
    'globalThis.sessionControl = control;',
    detailPart('async function runDetailAction(', 'function offerDesktopAction('),
    detailPart('function desktopLaunchButton(', 'function canInstallCLI(')
  ].join('\n'),context);
  return {context, state, nodes, sb, posts, progress, ready, blocked};
}

function stoppedDesktop(mode='strict') {
  const fixture=mountDesktop();
  const {context:ctx,sb,state,nodes,ready,posts}=fixture;
  Object.assign(sb,{status:'stopped',desktop_mode:mode,created_at:'first',features:['terminal','browser','desktop'],egress_id:'route'});
  const calls=[];
  nodes['progress-dialog']={open:true,close(){this.open=false;},classList:{toggle(){}}};
  Object.assign(ctx,{
    leeOnAppleSilicon:true,
    selectSandbox:id=>{state.selectedId=id;},
    openProgress:()=>()=>nodes['progress-dialog'].open,
    offerDesktopAction(){},
    getJSON:async url=>{
      calls.push(url);
      if(url==='/api/sandboxes') return {sandboxes:state.sandboxes};
      return mode==='strict'?ready:{...ready,desktop_mode:mode,sandbox_id:sb.id};
    },
    postJSON:async (url,body)=>{
      calls.push([url,body.action,...body.ids]);
      return {results:[{id:sb.id,ok:true,status:'running'}]};
    },
    refresh:async ()=>{
      calls.push('refresh');
      ctx.detail.sb={...sb,status:'running'};
      state.sandboxes=[ctx.detail.sb];
    },
    postStream:async url=>{posts.push(url);calls.push(url);return {};}
  });
  return {...fixture,calls};
}

test('Apple Silicon starts only the chosen sandbox, rechecks Desktop, then opens it once', async()=>{
  for(const mode of ['strict','official_proxy']) {
    const {context:ctx,sb,calls,nodes,state,posts}=stoppedDesktop(mode);
    const status='/api/desktop/status'+(mode==='strict'?'':'?sandbox_id=existing');
    await ctx.readDesktopStatus(sb);
    calls.length=0;
    const fromCard=mode==='strict';
    nodes['detail-dialog'].open=!fromCard;
    const [card,cli]=ctx.cardClaudeButtons(sb);
    assert.equal(cli.disabled,true);
    const button=fromCard?card:ctx.desktopLaunchButton(sb);
    assert.equal(button.disabled,false);
    assert.equal(button.textContent,'启动并打开 Claude');
    await Promise.all([button.click(),button.click()]);
    assert.deepEqual(calls,[status,'/api/sandboxes',['/api/sandboxes/batch','start',sb.id],'refresh',
      status,'/api/sandboxes','/api/sandboxes/existing/claude-desktop']);
    assert.equal(state.sandboxes[0].desktop_mode,mode);
    assert.deepEqual(posts,['/api/sandboxes/existing/claude-desktop']);
    assert.equal(ctx.detailActionsPending.size,0);
  }
});

test('A macOS permission wait is visible without diagnostics and cannot rewrite a later dialog',async()=>{
  const {context:ctx,sb,nodes}=stoppedDesktop('official_proxy');
  const updates=[];
  nodes['progress-title']={textContent:''};
  ctx.progressLog=()=>{};
  ctx.postStream=async (_url,_body,onLog)=>{
    for(const line of ['Waiting for the Claude Desktop window. Check for pending macOS permission prompts.',
      'macOS 有待处理的授权窗口，请核对请求来源。']) {
      nodes['progress-title'].textContent='';
      onLog(line);
      updates.push(nodes['progress-title'].textContent);
    }
    nodes['progress-dialog'].close();
    nodes['progress-title'].textContent='other';
    onLog('A macOS authorization dialog is open. Check which app requested it.');
    updates.push(nodes['progress-title'].textContent);
    return {};
  };
  await ctx.readDesktopStatus(sb);
  await ctx.desktopLaunchButton(sb).click();
  assert.equal(updates.length,3);
  assert.match(updates[0],/macOS/);
  assert.equal(updates[0],updates[1]);
  assert.equal(updates[2],'other');
});

test('A stopped Desktop never starts on Intel, incomplete configuration or failed isolation', async()=>{
  for(const change of [{intel:true},{web_only:true},{desktop_mode:''},{egress_id:''},{features:['browser']},{status:'failed'},{blocked:true}]) {
    const {context:ctx,sb,blocked,calls}=stoppedDesktop();
    Object.assign(sb,change);
    if(change.intel) ctx.leeOnAppleSilicon=false;
    if(change.blocked) ctx.rememberDesktopStatus(blocked);
    const button=ctx.desktopLaunchButton(sb);
    assert.equal(button.disabled,true,JSON.stringify(change));
    await button.click();
    assert.deepEqual(calls,[]);
  }
});

test('Apple Silicon quick action requests installation consent before starting a stopped sandbox', async()=>{
  const {context:ctx,state,sb,nodes,calls,ready,posts}=stoppedDesktop();
  delete state.clients;
  ctx.statusBadge=status=>status;
  vm.runInContext(detailScript.slice(detailScript.indexOf('function syncDetailHeader('),detailScript.indexOf('async function runDetailAction(')),ctx);
  vm.runInContext(detailScript.slice(detailScript.indexOf('function offerDesktopAction('),detailScript.indexOf('async function launchClaudeCodeFromDetail(')),ctx);
  const verified={...ready};
  Object.assign(ready,{ready:false,package_ready:false,signature_valid:false,issue:'not_installed'});
  ctx.syncDetailHeader();
  assert.equal(nodes['detail-desktop'].disabled,false);
  assert.equal(nodes['detail-terminal'].disabled,true);
  assert.equal(nodes['detail-browser'].disabled,true);
  await nodes['detail-desktop'].onclick();
  assert.deepEqual(calls,['/api/desktop/status']);
  assert.equal(nodes['progress-retry'].textContent,'安装指定版并打开');
  ctx.installDesktopForSandbox=async(id,box,log,item)=>{
    calls.push(['install',id,item.id]);
    Object.assign(ready,verified,{issue:''});
  };
  ctx.renderEnvironment=()=>{};
  await nodes['progress-retry'].onclick();
  assert.deepEqual(calls.slice(1,6),['/api/desktop/status',['install',sb.egress_id,sb.id],'/api/desktop/status',
    '/api/sandboxes',['/api/sandboxes/batch','start',sb.id]]);
  assert.deepEqual(posts,['/api/sandboxes/existing/claude-desktop']);
  assert.equal(nodes['detail-desktop'].disabled,false);
  assert.equal(nodes['detail-terminal'].disabled,false);
});

test('Apple Silicon never opens Desktop after cancelled, failed, stale or unverified sandbox startup', async()=>{
  for(const issue of ['cancel','foreign','failed','starting','switch','tab','egress','mode','features','identity','signature','late-change','preflight']) {
    const {context:ctx,sb,state,nodes,calls,ready,posts}=stoppedDesktop();
    const start=ctx.postJSON, refresh=ctx.refresh, get=ctx.getJSON;
    ctx.postJSON=async(...args)=>{
      const data=await start(...args),result=data.results[0];
      if(issue==='cancel') nodes['progress-dialog'].close();
      if(issue==='foreign') result.id='elsewhere';
      if(issue==='failed') result.ok=false;
      if(issue==='starting') result.status='starting';
      if(issue==='switch') state.selectedId='other';
      if(issue==='tab') ctx.detail.tab='overview';
      return data;
    };
    ctx.refresh=async()=>{
      await refresh();
      const current=state.sandboxes[0];
      if(issue==='egress') current.egress_id='changed';
      if(issue==='mode') current.desktop_mode='official_proxy';
      if(issue==='features') current.features=['browser'];
      if(issue==='identity') current.created_at='new';
      if(issue==='signature') ready.signature_valid=false;
    };
    ctx.getJSON=async url=>{
      const reply=await get(url);
      if(url==='/api/sandboxes' && (issue==='preflight'||(issue==='late-change' && calls.includes('refresh')))) {
        return {sandboxes:[{...state.sandboxes[0],locale:'changed'}]};
      }
      return reply;
    };
    await ctx.desktopLaunchButton(sb).click();
    assert.deepEqual(posts,[],issue);
    assert.equal(calls.filter(Array.isArray).length,issue==='preflight'?0:1,issue);
    assert.equal(ctx.detailActionsPending.size,0,issue);
  }
});

test('Apple Silicon allows the native audit to finish and reports a local timeout', async()=>{
  for(const [host,arch,ms] of [['darwin','arm64',70000],['darwin','amd64',45000],['windows','arm64',45000]]) {
    const {context:ctx,state,posts,ready}=mountDesktop(host);
    ctx.document.documentElement.dataset.hostArch=arch;
    let budget;
    Object.assign(ctx,{
      AbortController,apiHeaders:()=>({}),clearTimeout(){},
      setTimeout(fn,ms){ budget=ms; fn(); return 1; },
      async fetch(url,init){
        assert.equal(url,'/api/desktop/status');
        assert.equal(init.signal.aborted,true);
        throw Object.assign(new Error(),{name:'AbortError'});
      }
    });
    vm.runInContext([
      section('globalThis.leeOnMac =','// The native window supplies'),
      section('async function getJSON(','async function nativeDialog(')
    ].join('\n'),ctx);
    await assert.rejects(ctx.readDesktopStatus(),ms===70000?/本机应用验证超时/:/出口节点/);
    assert.equal(budget,ms);
    assert.equal(state.desktopChecking,null);
    assert.equal(posts.length,0);
    if(ms===70000) {
      assert.match(ctx.macDesktopRestriction(state.desktopStatus).hint,/本机应用验证超时/);
      for (const issue of ['audit_timeout','audit_cancelled','audit_failed']) {
        const restriction=ctx.macDesktopRestriction({...ready,issue,package_ready:false});
        assert.equal(restriction.retry,true);
        assert.match(restriction.hint,/本机应用验证/);
        assert.doesNotMatch(restriction.hint,/出口|签名/);
      }
      ctx.getJSON=async()=>ready;
      assert.equal(ctx.macDesktopRestriction(await ctx.readDesktopStatus()),null);
    }
  }
});

test('Apple Silicon isolation rejection only explains why Desktop was blocked', async()=>{
  for(const features of [['desktop'],['desktop','browser']]) {
    const {context:ctx,nodes,sb,posts,progress,ready}=mountDesktop();
    sb.features=features;
    ctx.leeOnAppleSilicon=true;
    const actions=[];
    ctx.runAction=async (item,action)=>actions.push([item.id,action]);
    const el=ctx.el;
    ctx.el=(...args)=>Object.assign(el(...args),{setAttribute:ctx.actionButton().setAttribute});
    const box=ctx.desktopIsolationNotice();
    assert.equal(box.hidden,true);
    const desktop=ctx.desktopLaunchButton(sb);
    await desktop.click();
    assert.equal(desktop.disabled,true);
    assert.equal(box.hidden,false);
    assert.equal(box.kids.length,0);
    assert.match(box.textContent,/macOS 拒绝.*网络隔离.*已阻止启动/);
    assert.doesNotMatch(box.textContent,/浏览器|书签|claude\.ai|添加功能/);
    assert.equal(progress[0][1],box.textContent);
    assert.equal(desktop.title,box.textContent);
    assert.equal(nodes['progress-retry'],undefined);
    assert.deepEqual(posts,[]);
    assert.deepEqual(actions,[]);
    if (features.includes('browser')) {
      await ctx.runDetailAction(sb.id,'browser');
      assert.deepEqual(actions,[[sb.id,'browser']]);
    }
    ctx.rememberDesktopStatus(ready);
    assert.equal(box.hidden,true);
    assert.equal(desktop.disabled,false);
  }
});

test('Apple Silicon incomplete isolation checks allow a fresh audit, never a launch',async()=>{
  const {context:ctx,sb,posts,progress,blocked,ready}=mountDesktop();
  ctx.leeOnAppleSilicon=true;
  const transient={...blocked,issue:'isolation_check_failed'};
  ctx.getJSON=async()=>transient;
  const desktop=ctx.desktopLaunchButton(sb);
  await desktop.click();
  assert.equal(desktop.disabled,true);
  assert.equal(ctx.macDesktopRestriction(transient).retry,true);
  assert.match(progress[0][1],/隔离检测未完成.*重新检测/);
  assert.doesNotMatch(progress[0][1],/拒绝|浏览器|claude\.ai/);
  ctx.getJSON=async()=>ready;
  await ctx.readDesktopStatus();
  assert.equal(desktop.disabled,false);
  assert.deepEqual(posts,[]);
});

test('ARM desktop status cannot cross sandbox or mode boundaries', async()=>{
  const {context:ctx,state,sb,blocked,ready,posts}=mountDesktop();
  ctx.leeOnAppleSilicon=true;
  const other={...sb,id:'strict',desktop_mode:'strict'};
  state.sandboxes.push(other);
  sb.desktop_mode='official_proxy';
  const scoped={...ready,sandbox_id:sb.id,desktop_mode:'official_proxy'};
  ctx.rememberDesktopStatus(blocked);
  ctx.getJSON=async url=>{
    assert.equal(url,'/api/desktop/status?sandbox_id=existing');
    return scoped;
  };
  const strictButton=ctx.cardClaudeButtons(other)[0];
  const proxyButton=ctx.desktopLaunchButton(sb);
  assert.equal(proxyButton.disabled,true);
  await ctx.readDesktopStatus(sb);
  assert.equal(proxyButton.disabled,false);
  assert.match(proxyButton.title,/未启用系统层限网/);
  assert.equal(strictButton.disabled,true);
  assert.equal(state.desktopStatus,blocked);
  await proxyButton.click();
  assert.deepEqual(posts,['/api/sandboxes/existing/claude-desktop']);
  for(const patch of [{sandbox_id:other.id},{desktop_mode:'strict'}]) {
    ctx.getJSON=async()=>({...scoped,...patch});
    await assert.rejects(ctx.readDesktopStatus(sb),/重新检测/);
    assert.equal(proxyButton.disabled,true);
  }
  ctx.getJSON=async()=>({...scoped,signature_valid:false});
  await ctx.readDesktopStatus(sb);
  assert.equal(proxyButton.disabled,true);
  assert.match(proxyButton.title,/签名/);
  let complete;
  ctx.getJSON=()=>new Promise(resolve=>complete=resolve);
  const pending=ctx.readDesktopStatus(sb);
  state.sandboxes=[{...sb,desktop_mode:'strict'},other];
  ctx.pruneDesktopAudits();
  complete(scoped);
  await assert.rejects(pending,/重新检测/);
  assert.equal(state.desktopAudits.size,0);
  assert.equal(state.desktopStatus,blocked);
  assert.equal(posts.length,1);
});

test('ARM desktop install uses the selected sandbox only and rechecks existing files',async()=>{
  const {context:ctx,state,sb,blocked,ready}=mountDesktop();
  ctx.leeOnAppleSilicon=true;
  ctx.rememberDesktopStatus(blocked);
  sb.desktop_mode='official_proxy';
  const installed={...ready,sandbox_id:sb.id,desktop_mode:sb.desktop_mode};
  let status={...installed,package_ready:false,ready:false,installed:false,issue:'not_installed'};
  ctx.getJSON=async url=>url.endsWith('?sandbox_id=existing')?status:blocked;
  const calls=[];
  ctx.postStream=async (url,request)=>{
    calls.push([url,JSON.parse(JSON.stringify(request))]);
    status=installed;
    return {desktop:installed};
  };
  await ctx.installSelectedTools('feature',['desktop'],{egress_id:'sandbox-route'},sb);
  await ctx.installSelectedTools('feature',['desktop'],{egress_id:'sandbox-route'},sb);
  assert.deepEqual(calls,[['/api/setup/desktop/download',{egress_id:'sandbox-route',sandbox_id:sb.id}]]);
  await assert.rejects(ctx.downloadDesktop('global'),/网络隔离/);
  assert.equal(state.desktopStatus,blocked);
  assert.equal(calls.length,1);
  status={...installed,ready:false,package_ready:false,issue:'publisher_mismatch'};
  await assert.rejects(ctx.downloadDesktop('sandbox-route',null,null,sb),/签名/);
  assert.equal(calls.length,1);
});

test('Mac legacy Desktop launch and cached wake recheck isolation before offering a download',async()=>{
  const {context:ctx,state,nodes,sb,posts,progress} = mountDesktop();
  const card = ctx.cardClaudeButtons(sb)[0], cli = ctx.desktopLaunchButton(sb);
  const launch = ctx.sessionControl('打开','desktop');
  const wake = ctx.sessionControl('唤醒','window-show',{kind:'desktop'});
  const close = ctx.sessionControl('退出','window-close',{kind:'desktop'});
  const browser = ctx.sessionControl('浏览器','window-show',{kind:'browser'});
  await cli.click();
  for (const b of [card,cli,launch,wake]) {
    assert.equal(b.disabled,true);
    assert.match(b.title,/隔离/);
    assert.doesNotMatch(b.textContent,/唤醒|打开/);
  }
  assert.equal(close.disabled,false);
  assert.equal(browser.disabled,false);
  assert.match(progress[0][1],/网络隔离/);
  assert.equal(progress[0][2],false);
  nodes['detail-dialog'].open=false;
  await ctx.runDetailAction(sb.id,'desktop',undefined,{install:'20.3155.1'},true);
  await assert.rejects(ctx.downloadDesktop('sandbox-route'),/网络隔离/);
  assert.deepEqual(posts,[]);
  assert.equal(state.desktopStatus.issue,'isolation_unavailable');
});

test('Mac failed or superseded status never leaves a stale Desktop action enabled',async()=>{
  const {context:ctx,state,sb,blocked,ready} = mountDesktop();
  const button=ctx.desktopLaunchButton(sb);
  ctx.getJSON=async()=>{throw new Error('offline')};
  await assert.rejects(ctx.readDesktopStatus(),/offline/);
  assert.equal(state.desktopStatus.unavailable,true);
  assert.equal(button.disabled,true);
  let resolve;
  ctx.getJSON=()=>new Promise(done=>{resolve=done});
  const stale=ctx.readDesktopStatus();
  state.desktopChecking=null;
  ctx.rememberDesktopStatus(blocked);
  resolve(ready);
  assert.equal((await stale).issue,'isolation_unavailable');
  assert.equal(button.disabled,true);
  ctx.rememberDesktopStatus({...blocked,issue:'publisher_mismatch'});
  assert.match(button.title,/签名/);
  ctx.rememberDesktopStatus(ready);
  assert.equal(button.disabled,false);
  assert.match(button.textContent,/唤醒/);
});

test('Windows retains the already running Desktop wake path',async()=>{
  const {context:ctx,sb,posts} = mountDesktop('windows');
  let reads=0;
  ctx.getJSON=async()=>{reads++;return {}};
  await ctx.desktopLaunchButton(sb).click();
  assert.equal(reads,0);
  assert.deepEqual(posts,['/api/sandboxes/existing/claude-desktop']);
});

// Render the shared form and invoke its real click handlers. No OS dialog,
// running guest, external DOM package or live HTTP service is needed.
function browserOnlyFixture(status='stopped') {
  const {context:ctx,state,sb,nodes}=mountDesktop();
  Object.assign(sb,{web_only:true,status,features:['desktop','terminal']});
  delete state.clients;
  const nop=()=>{}, calls=[], launches=[];
  Object.assign(ctx,{
    window:{}, state, detailAISeq:0, detailCatalog:null, forgetLogin:nop, statusBadge:s=>s,
    getJSON:async path=>{ calls.push(path); return {settings:{}}; },
    runAction:async (item,action)=>launches.push([item.id,action]),
    renderLogin:nop,renderKeysSection:nop,renderTrafficTab:nop,renderUsageTab:nop,
    renderSessionsTab:nop,renderLinesTab:nop,renderNodesTab:nop,renderEngineTab:nop,
    renderEgressTab:nop,renderClaudeTab:nop,renderBrowserTab:nop,renderEnvironmentTab:nop,
    bindBrowserStatus(node){ nodes['dash-cards']=node; node.refreshBrowser=nop; },
    refreshLiveExit:nop,routeActionScope:nop,routeActionsPending:new Map(),routeNotices:()=>[],
    networkRestartButton:nop,exitPairNode:nop,overviewExitSample:nop,renderExitMonitorSection:nop,
    POLL_MS:1000,clearTimeout:nop,setTimeout:nop,STATUS_LABEL:{stopped:'已停止',running:'运行中'},
    section:(name,...kids)=>ctx.el('section',{name},...kids)
  });
  const build=ctx.el;
  ctx.el=(tag,attrs,...kids)=>Object.assign(build(tag,attrs,...kids),{
    isConnected:true,children:kids,dataset:{},setAttribute:nop,
    append(...more){this.kids.push(...more);}
  });
  const part=(start,end)=>detailScript.slice(detailScript.indexOf(start),detailScript.indexOf(end,detailScript.indexOf(start)));
  vm.runInContext([
    section('function exitForCurrentRoute(', 'function sandboxExitRow('),
    part('const DETAIL_TABS =','const TELEMETRY_LABEL'),
    part('async function openDetail(', 'function overviewExitSample('),
    part('function syncDetailHeader(', 'async function runDetailAction('),
    part('const DETAIL_GROUPS =', 'let saveDetailSeq'),
    part('function pair(', 'function renderVerifySection('),
    part('let statsTimer =', 'function sampleRates('),
    part('function renderMacSandboxMode(', 'function renderEnvironmentTab(')
  ].join('\n'),ctx);
  return {ctx,state,sb,nodes,launches,calls};
}

test('Mac browser-only detail ignores stale guest features, deep links and stats, and opens the browser on demand', async ()=>{
  const {ctx,sb,nodes,launches,calls}=browserOnlyFixture();
  await ctx.openDetail(sb,'claude');
  assert.equal(ctx.detail.tab,'overview');
  assert.deepEqual(Array.from(nodes['detail-tabs'].kids,n=>n.text),['总览','网络线路','浏览器','环境设置']);
  assert.equal(nodes['detail-login'].hidden,true);
  assert.equal(nodes['detail-terminal'].hidden,true);
  assert.equal(nodes['detail-desktop'].hidden,true);
  assert.equal(nodes['detail-browser'].disabled,false);
  assert.equal(nodes['detail-browser'].hidden,false);
  assert.equal(ctx.cardClaudeButtons(sb).length,0);
  assert.doesNotMatch(JSON.stringify(nodes['detail-body']),/SSH|完整沙箱|资源占用/);
  assert.deepEqual(calls,['/api/sandboxes/existing/settings','/api/sandboxes/existing/traffic?days=7']);
  await nodes['detail-browser'].onclick();
  await ctx.runDetailAction(sb.id,'browser-google');
  sb.status='running';
  ctx.syncDetailHeader();
  assert.equal(nodes['detail-add-feature'].disabled,true);
  assert.equal(nodes['detail-power'].disabled,false);
  await ctx.runDetailAction(sb.id,'claude-code');
  await ctx.runDetailAction(sb.id,'terminal');
  await ctx.runDetailAction(sb.id,'desktop');
  await nodes['detail-power'].onclick();
  assert.deepEqual(launches,[['existing','browser'],['existing','browser-google'],['existing','stop']]);
  assert.ok(!calls.some(path=>/claude|stats|ssh|mounts/.test(path)));
});

test('Enabling the full sandbox adds terminal once and reloads its authoritative mode',async()=>{
  const {ctx,sb,nodes,state}=browserOnlyFixture();
  const posts=[];
  const dlg=ctx.$('feature-dialog');
  dlg.showModal=()=>{dlg.open=true;};
  dlg.close=()=>{dlg.open=false;};
  Object.assign(ctx,{
    lockWizard:(id,busy)=>{ctx.$(id+'-submit').disabled=busy;},
    toolError:(_,msg)=>assert.fail(msg),
    postJSON:async (path,body)=>{posts.push([path,JSON.parse(JSON.stringify(body))]);return {};},
    refresh:async()=>{
      posts.push('refresh');
      state.sandboxes=[{...sb,web_only:false,features:['browser','terminal']}];
      ctx.syncDetailHeader();
    }
  });
  vm.runInContext(section('function openFeatureDialog(', 'let createPage ='),ctx);
  ctx.openFeatureDialog(sb);
  nodes['feature-choices'].querySelectorAll=()=>nodes['feature-choices'].kids.map(x=>x.kids.at(-1)).filter(x=>x.checked&&!x.disabled);
  const submit=()=>nodes['feature-form'].onsubmit({preventDefault(){}});
  await Promise.all([submit(),submit()]);
  assert.deepEqual(posts,[['/api/sandboxes/existing/features',{features:['terminal']}],'refresh']);
  assert.equal(ctx.detail.sb.web_only,false);
  assert.equal(nodes['detail-terminal'].hidden,false);
  assert.equal(dlg.open,false);
});

test('Mac browser-only exit samples cannot certify the full sandbox, or vice versa',()=>{
  const {ctx,sb}=browserOnlyFixture('running');
  const web={sandbox_id:sb.id,web_only:true,address_state:'browser_only',ip:'192.0.2.3'};
  const full={...web,web_only:false,address_state:'matched'};
  assert.equal(ctx.monitorAddress(ctx.exitForCurrentRoute(sb,web)),web.ip);
  assert.equal(ctx.exitForCurrentRoute(sb,full),null);
  assert.equal(ctx.monitorAddress({...web,address_state:'matched'}),'');
  sb.web_only=false;
  assert.equal(ctx.exitForCurrentRoute(sb,web),null);
  assert.equal(ctx.monitorAddress({...full,address_state:'browser_only'}),'');
  assert.equal(ctx.monitorAddress(ctx.exitForCurrentRoute(sb,full)),full.ip);
});

test('Mac mode changes require stopped state and recheck selection after confirmation',async()=>{
  const {ctx,sb,nodes}=browserOnlyFixture('running');
  const posts=[];
  Object.assign(sb,{web_only:false,features:['terminal']});
  Object.assign(ctx,{nativeConfirm:async()=>true,refresh:async()=>posts.push('refresh'),
    postJSON:async(url,data)=>posts.push([url,JSON.parse(JSON.stringify(data))]),
    openFeatureDialog:item=>posts.push(item.id)});
  const mode=()=>{
    const body=ctx.el('div',{});
    ctx.renderMacSandboxMode(body);
    return body.kids[0].kids[1].kids[1];
  };
  ctx.detail.tab='environment';
  assert.equal(mode().disabled,true);
  sb.status='stopped';
  const button=mode();
  assert.equal(button.disabled,false);
  const pending=button.click();
  ctx.detailSeq++;
  await pending;
  assert.equal(posts.length,0);
  await mode().click();
  assert.deepEqual(posts,[['/api/sandboxes/existing/features',{browser_only:true}],'refresh']);
  sb.web_only=true;
  await mode().click();
  assert.equal(posts.at(-1),sb.id);
  ctx.drawTools('feature',sb);
  const terminal=nodes['feature-choices'].kids[0].kids.at(-1);
  assert.equal(terminal.checked,true);
  assert.equal(terminal.disabled,false);
});

test('ARM Desktop connection requires explicit choice and confirmed save in the active full sandbox',async()=>{
  const {ctx,state,sb}=browserOnlyFixture('running');
  const draw=()=>{
    const body=ctx.el('div',{});
    ctx.renderDesktopMode(body);
    return body.kids[0];
  };
  ctx.detail.tab='environment';
  ctx.leeOnAppleSilicon=true;
  assert.equal(draw(),undefined);
  Object.assign(sb,{web_only:false,features:['terminal']});
  ctx.leeOnAppleSilicon=false;
  assert.equal(draw(),undefined);
  ctx.leeOnAppleSilicon=true;
  const requests=[],errors=[];
  let approved=false;
  ctx.toast=message=>errors.push(message);
  ctx.postJSON=async(url,payload)=>{
    requests.push([url,JSON.parse(JSON.stringify(payload))]);
    if (!approved) throw new Error('取消');
    return {sandbox_id:sb.id, desktop_mode:payload.mode};
  };
  ctx.refresh=async()=>{sb.desktop_mode=requests.at(-1)[1].mode;};
  ctx.getJSON=async()=>({sandbox_id:sb.id,desktop_mode:sb.desktop_mode,package_version:'20.3155.1',package_ready:false,issue:'not_installed'});
  const strict=draw();
  assert.match(JSON.stringify(strict),/严格隔离（默认）/);
  assert.match(JSON.stringify(strict),/没有系统层限网，辅助进程可能直连/);
  const button=strict.kids[1].kids.at(-1);
  assert.deepEqual(requests,[]);
  state.selectedId='other';
  await button.click();
  assert.deepEqual(requests,[]);
  state.selectedId=sb.id;
  await button.click();
  assert.deepEqual(errors,['取消']);
  assert.equal(ctx.usesDesktopProxy(sb),false);
  approved=true;
  await draw().kids[1].kids.at(-1).click();
  assert.equal(ctx.usesDesktopProxy(sb),true);
  assert.deepEqual(requests.at(-1),['/api/sandboxes/existing/desktop-mode',{mode:'official_proxy',confirm:true}]);
  await draw().kids[1].kids.at(-1).click();
  assert.deepEqual(requests.at(-1),['/api/sandboxes/existing/desktop-mode',{mode:'strict',confirm:true}]);
  assert.equal(ctx.usesDesktopProxy(sb),false);
});

test('ARM failed Desktop addition releases retry and mode controls on a stopped sandbox',async()=>{
  const {ctx,state,sb,nodes}=browserOnlyFixture('stopped');
  ctx.leeOnAppleSilicon=true;
  ctx.detail.tab='environment';
  Object.assign(sb,{web_only:false,features:['terminal'],desktop_mode:'official_proxy'});
  const controls=[];
  const el=ctx.el;
  ctx.el=(...args)=>Object.assign(el(...args),{
    setAttribute(name){ if(name==='data-lee-desktop-control') controls.push(this); }
  });
  ctx.document.querySelectorAll=()=>controls;
  const missing={sandbox_id:sb.id,desktop_mode:sb.desktop_mode,package_version:'20.3155.1',package_ready:false,issue:'not_installed'};
  ctx.getJSON=async()=>missing;
  await ctx.readDesktopStatus(sb);
  const body=ctx.el('div',{});
  ctx.renderDesktopMode(body);
  const [,,check,button]=body.kids[0].kids[1].kids;
  nodes['desktop-mode-switch']=button;
  assert.equal(button.disabled,false);
  ctx.renderEnvironment=()=>{};
  ctx.getJSON=async()=>{throw new Error('audit timed out');};
  await assert.rejects(ctx.installSelectedTools('feature',['desktop'],{egress_id:'test'},sb),/audit timed out/);
  assert.equal(state.envBusy,false);
  assert.equal(button.disabled,false);
  assert.equal(check.hidden,false);
  assert.equal(check.disabled,false);
  ctx.getJSON=async()=>missing;
  await check.click();
  assert.equal(check.hidden,true);
  assert.equal(button.disabled,false);
});

test('ARM native mode confirmation survives a failed list refresh without changing a replacement sandbox', async()=>{
  for(const replaced of [false,true]) {
    const {ctx,state,sb}=browserOnlyFixture('running');
    ctx.leeOnAppleSilicon=true;
    ctx.detail.tab='environment';
    Object.assign(sb,{web_only:false,created_at:'first',features:['terminal'],desktop_mode:'strict'});
    ctx.syncDetailHeader=()=>{};
    ctx.postJSON=async()=>{
      if(replaced) state.sandboxes=[{...sb,created_at:'replacement'}];
      return {sandbox_id:sb.id,desktop_mode:'official_proxy'};
    };
    ctx.refresh=async()=>{ throw new Error('egress list unavailable'); };
    const body=ctx.el('div',{});
    ctx.renderDesktopMode(body);
    await body.kids[0].kids[1].kids.at(-1).click();
    assert.equal(state.sandboxes[0].desktop_mode,replaced?'strict':'official_proxy');
  }
});

function resourcesFixture(status = 'stopped') {
  const {ctx,sb,nodes}=browserOnlyFixture(status);
  const limits={cpus:3,memory_gib:7,max_cpus:8,max_memory_gib:11,editable:true,pending:false,active_cpus:3,active_memory_gib:7};
  const body=ctx.el('div',{}), requests=[];
  sb.web_only=false;
  ctx.detail.tab='environment';
  ctx.AbortController=AbortController;
  ctx.apiHeaders=extra=>({...extra,'X-Lee-Dialog':'required'});
  ctx.getJSON=async path=>{ requests.push(path); return {resources:{...limits}}; };
  ctx.fetch=async(path,options)=>{
    const data=JSON.parse(options.body);
    assert.equal(options.method,'PUT');
    assert.equal(options.headers['X-Lee-Dialog'],'required');
    assert.equal(options.headers['Content-Type'],'application/json');
    requests.push([path,data]);
    return {ok:true,json:async()=>({resources:{...limits,...data,pending:true}})};
  };
  const start=()=>{
    const pending=ctx.renderMacVMResources(body);
    nodes['vm-resources']=body.kids.at(-1);
    return pending;
  };
  const controls=()=>{
    const box=nodes['vm-resources'];
    const [c,m,save,retry,note]=box.kids[1].kids;
    const cpu=c.kids.at(-1),memory=m.kids.at(-1);
    cpu.focus=memory.focus=()=>{};
    return {box,cpu,memory,save,retry,note};
  };
  return {ctx,sb,body,requests,limits,start,controls};
}

test('Only a full Mac sandbox reads VM allocation and persists bounded integer values once',async()=>{
  const {ctx,sb,body,requests,start,controls}=resourcesFixture();
  const path='/api/sandboxes/existing/vm-resources';
  ctx.leeOnMac=false;
  await start();
  ctx.leeOnMac=true;
  sb.web_only=true;
  await start();
  assert.equal(body.kids.length,0);
  assert.equal(requests.length,0);
  sb.web_only=false;
  await start();
  const {cpu,memory,save,note}=controls();
  assert.deepEqual([cpu.value,cpu.max,memory.value,memory.max],['3','8','7','11']);
  assert.ok(!save.disabled && !save.hidden);
  for (const [c,m] of [['0','4'],['1.5','4'],['1','0'],['9','4'],['1','12'],['1e0','4']]) {
    cpu.value=c; memory.value=m;
    await save.click();
    assert.match(note.textContent,/整数/);
  }
  assert.deepEqual(requests,[path]);
  cpu.value='1'; memory.value='11';
  await Promise.all([save.click(),save.click()]);
  assert.deepEqual(requests,[path,[path,{cpus:1,memory_gib:11}]]);
  assert.match(note.textContent,/下次启动生效/);
  assert.equal(ctx.detailActionsPending.size,0);
});

test('Running Mac virtual machines show actual CPU and memory, then reload the saved targets on stop',async()=>{
  const {sb,limits,start,controls,requests}=resourcesFixture('running');
  Object.assign(limits,{pending:true,active_cpus:2,active_memory_gib:5});
  await start();
  const {cpu,memory,save,note,box}=controls();
  assert.deepEqual([cpu.value,memory.value],['2','5']);
  assert.ok(cpu.disabled && memory.disabled && save.disabled && save.hidden);
  assert.match(note.textContent,/3 CPU · 7 GiB/);
  await save.click();
  assert.equal(requests.length,1);
  sb.status='stopped';
  await box.updateStatus();
  assert.deepEqual([cpu.value,memory.value],['3','7']);
  assert.ok(!save.disabled && !save.hidden);
  limits.editable=false;
  sb.status='starting';
  await box.updateStatus();
  sb.status='stopped';
  await box.updateStatus();
  assert.ok(save.disabled && cpu.disabled && memory.disabled);
});

test('VM allocation rejects missing ownership, stale reads and unconfirmed saves',async()=>{
  const {ctx,sb,start,controls,limits}=resourcesFixture();
  let reply;
  ctx.getJSON=()=>new Promise(resolve=>{reply=resolve;});
  const stale=start();
  const {cpu,save,retry,box,note}=controls();
  ctx.getJSON=async()=>({resources:{...limits,active_cpus:0,active_memory_gib:0}});
  sb.status='running';
  await box.updateStatus();
  reply({resources:limits});
  await stale;
  assert.ok(save.disabled && !retry.hidden);
  assert.equal(cpu.value,'');
  sb.status='stopped';
  await box.updateStatus();
  ctx.fetch=async()=>({ok:false,status:409});
  await save.click();
  assert.ok(save.disabled && !retry.hidden);
  assert.match(note.textContent,/未确认保存/);
  await retry.click();
  assert.ok(!save.disabled);
  ctx.state.sandboxes=[];
  ctx.fetch=()=>assert.fail('detached form must not write');
  await save.click();
  assert.equal(ctx.detailActionsPending.size,0);
});

function mountForm(hostOs, status = 'stopped', mounts = [], assets = false) {
  function createElement(tag) {
    return {
      tag, children:[], value:'', isConnected:true, disabled:false, style:{},
      append(...nodes) { this.children.push(...nodes); },
      replaceChildren(...nodes) { this.children=nodes; },
      setAttribute(key, value) { this[key]=value; },
      addEventListener(key, handler) { this[key]=handler; }
    };
  }
  const body=createElement('body'), requests=[], alerts=[];
  const endpoint='/api/sandboxes/alpha/mounts';
  const ctx=vm.createContext({
    window:{}, document:{createElement, documentElement:{dataset:{hostOs}}},
    detail:{sb:{id:'alpha',status},tab:'assets',settings:{}}, renders:0,
    loadingBox:()=>createElement('div'),
    loadFeature:(_, url, draw)=>{ assert.equal(url,endpoint); draw({mounts}); },
    section:(title,...children)=>({title,children}),
    noteBox:textContent=>({textContent,children:[]}),
    toast:(message,warning)=>alerts.push([message,!!warning])
  });
  ctx.renderDetail=()=>{ctx.renders++};
  ctx.postJSON=async (url, data)=>{
    assert.equal(url,endpoint);
    requests.push(JSON.parse(JSON.stringify(data)));
    if (data.action==='pick') return ctx.pick();
    if (data.action==='apply') return {mounts};
    assert.equal(data.action,'save');
    return {mounts:data.mounts};
  };
  const start=detailScript.indexOf('function renderMountsSection(');
  const end=detailScript.indexOf('function patchedRules(',start);
  assert(start>=0 && end>start);
  vm.runInContext([
    section('globalThis.leeOnMac =','// The native window supplies'),
    section('function el(', 'function svgIcon('),
    section('function actionButton(', 'async function startWorkspace('),
    detailScript.slice(start,end)
  ].join('\n'),ctx);
  const flatten=node=>node && typeof node==='object'?[node,...node.children.flatMap(flatten)]:[];
  const nodes=()=>flatten(body);
  if (assets) {
    const admin=readFileSync(new URL('../../internal/sbx/web/admin.js',import.meta.url),'utf8');
    const header={}, noop=()=>{};
    Object.assign(ctx,{
      D:()=>ctx.detail.sb, detailActionsPending:new Set(), state:{sandboxes:[ctx.detail.sb],busy:new Set()},
      $:id=>nodes().find(n=>n.id===id) ?? (header[id]??=createElement(id)),
      ICON:{}, svgIcon:noop, statusBadge:noop, hasFeature:()=>true, bindDesktopLaunch:noop, refreshBrowserCheck:noop,
      input:(value,placeholder)=>ctx.el('input',{value,placeholder}), field:(_,field)=>field,
      note:ctx.noteBox, pill:ctx.noteBox, btn:ctx.actionButton, busyBtn:(_,task)=>task,
      row:(...children)=>ctx.el('row',{},...children), fmtBytes:n=>n+' B',
      reads:[], copied:[], copyText:value=>ctx.copied.push(value),
      jget:async path=>{ctx.reads.push(path);return ctx.response?.(path) ?? {files:[]}},
      transition:status=>{ctx.state.sandboxes=[{...ctx.detail.sb,status}];ctx.syncDetailHeader();}
    });
    ctx.$('detail-dialog').open=true;
    vm.runInContext([
      detailScript.slice(detailScript.indexOf('function syncDetailHeader('),detailScript.indexOf('async function runDetailAction(')),
      admin.slice(admin.indexOf('function renderAssets('),admin.indexOf('window.DETAIL_RENDERERS ='))
    ].join('\n'),ctx);
    ctx.renderAssets(body);
  } else {
    ctx.renderMountsSection(body);
  }
  const button=label=>nodes().find(n=>n.tag==='button'&&n.textContent===label);
  const click=label=>{
    const target=button(label);
    assert(target&&!target.disabled,label);
    return target.click({currentTarget:target});
  };
  const host=nodes().find(n=>n.tag==='input'&&n.placeholder?.endsWith('work'));
  return {body,ctx,requests,alerts,nodes,button,click,host};
}

test('Mac stopped sandbox saves the picked folder and its identity with read-only access', async () => {
  const {ctx,requests,alerts,button,click,host}=mountForm('darwin');
  assert.equal(host.readonly,true);
  const picked={host_path:'/Users/lee/工作 区',source_id:'fixture-origin'};
  ctx.pick=()=>picked;
  await click('选择文件夹');
  assert.equal(button('选择文件夹').disabled,false);
  assert.equal(host.value,picked.host_path);
  await click('保存');
  assert.match(alerts.at(-1)[0],/先添加/);
  assert.deepEqual(requests,[{action:'pick'}]);
  await click('添加映射');
  assert.equal(host.value,'');
  await click('保存');
  assert.deepEqual(requests[1],{action:'save',mounts:[{...picked,guest_path:'/workspace/project',read_only:true}]});
  assert.equal(ctx.renders,1);
});

test('Mac folder selection drops cancellation, missing identity and stale replies',async () => {
  for(const outcome of ['cancel','missing','switch','detach']) {
    const {body,ctx,button,click,host,requests,alerts}=mountForm('darwin');
    let resolve;
    ctx.pick=()=>new Promise(done=>{resolve=done});
    const pending=click('选择文件夹');
    assert.equal(button('选择文件夹').disabled,true);
    if(outcome==='switch')ctx.detail.sb={id:'other',status:'stopped'};
    if(outcome==='detach')body.children[0].isConnected=false;
    resolve({host_path:'/Users/lee/project',cancelled:outcome==='cancel',source_id:outcome==='missing'?'':'fixture-id'});
    await pending;
    assert.equal(host.value,'',outcome);
    assert.equal(button('选择文件夹').disabled,false);
    assert.equal(alerts.length,outcome==='missing'?1:0);
    assert.deepEqual(requests,[{action:'pick'}]);
  }
});

test('Mac running and unknown guests lock edits while only running guests can reconnect',async () => {
  for(const status of ['running','unknown','creating']) {
    const {nodes,button,click,requests,host}=mountForm('darwin',status,[
      {host_path:'/Users/lee/project',guest_path:'/workspace/project',read_only:true,source_id:'fixture-id'}
    ]);
    assert.equal(host,undefined);
    for(const label of ['添加映射','保存','删除','选择文件夹'])assert.equal(button(label),undefined);
    assert.equal(nodes().find(n=>n.type==='checkbox').disabled,true);
    assert(nodes().some(n=>n.textContent?.includes('停止沙箱后')));
    if(status==='running'){
      await click('重新连接目录');
      assert.deepEqual(requests,[{action:'apply'}]);
    }else assert.equal(button('重新连接目录'),undefined);
  }
});

test('Windows retains manual folder entry and editing while running',async () => {
  const {host,button,click,requests}=mountForm('windows','running');
  assert.equal(button('选择文件夹'),undefined);
  assert(!host.readonly);
  host.value='C:\\Projects\\sample';
  await click('添加映射');
  await click('保存');
  assert.deepEqual(requests,[{action:'save',mounts:[
    {host_path:'C:\\Projects\\sample',guest_path:'/workspace/project',read_only:true}
  ]}]);
});

test('Mac assets updates in place, preserving drafts separately from the live mounts and files',async () => {
  const saved={host_path:'/Users/lee/data',source_id:'data',guest_path:'/workspace/data',read_only:true};
  const {ctx,nodes,button,click,requests}=mountForm('darwin','stopped',[saved],true);
  const field=placeholder=>nodes().find(n=>n.placeholder===placeholder);
  const picked={host_path:'/Users/lee/next',source_id:'next'};
  ctx.pick=()=>picked;
  await click('选择文件夹');
  field('/workspace/project').value='/workspace/next';
  await click('添加映射');
  ctx.pick=()=>({host_path:'/Users/lee/extra',source_id:'extra'});
  await click('选择文件夹');
  field('/workspace/project').value='/workspace/extra';
  ctx.transition('starting');
  assert.equal(button('保存'),undefined);
  assert.equal(button('重新连接目录'),undefined);
  ctx.transition('running');
  ctx.transition('running');
  assert.equal(ctx.reads.length,1);
  assert.equal(nodes().filter(n=>n.className==='line-row').length,1);
  assert(button('重新连接目录'));
  assert(!button('选择文件夹')&&!button('删除')&&!button('用 VS Code 打开')&&!button('复制宿主机路径'));
  field('终端工作目录').value='/workspace/cwd';
  field('沙箱内文件路径').value='/workspace/source';
  field('沙箱内目录').value='/workspace/path';
  ctx.response=()=>({host_path:'/workspace/source'});
  await click('复制沙箱路径');
  assert.deepEqual(ctx.copied,['/workspace/source']);
  ctx.transition('stopped');
  assert(!button('浏览')&&!button('重新连接目录'));
  assert.equal(field('/workspace/project').value,'/workspace/extra');
  assert.equal(field('/Users/lee/work').value,'/Users/lee/extra');
  assert.equal(nodes().filter(n=>n.className==='line-row').length,2);
  ctx.transition('running');
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(field('终端工作目录').value,'/workspace/cwd');
  assert.equal(field('沙箱内文件路径').value,'/workspace/source');
  assert.equal(field('沙箱内目录').value,'/workspace/path');
  ctx.transition('stopped');
  await click('添加映射');
  await click('保存');
  assert.deepEqual(requests.map(r=>r.action),['pick','pick','save']);
  assert.deepEqual(requests.at(-1).mounts.map(m=>m.source_id),['data','next','extra']);
});

test('Mac assets drops delayed selection, directory, and mount replies across a stop and restart',async () => {
  const {ctx,nodes,button,click,host}=mountForm('darwin','stopped',[],true);
  let picked, stale, copied;
  const loads=[];
  ctx.pick=()=>new Promise(resolve=>{picked=resolve});
  const picking=click('选择文件夹');
  ctx.loadFeature=(_,url,draw)=>loads.push(draw);
  ctx.response=path=>new Promise(resolve=>{
    if(path.includes('/host-path?')) copied=resolve;
    else stale=resolve;
  });
  ctx.transition('running');
  const copying=click('复制沙箱路径');
  ctx.transition('stopped');
  picked({host_path:'/Users/lee/late',source_id:'late'});
  await picking;
  loads[1]({mounts:[]});
  assert.equal(host.value,'');
  assert(button('保存'));
  ctx.response=()=>({files:[{name:'current.txt',bytes:1}]});
  ctx.transition('running');
  loads[2]({mounts:[]});
  loads[0]({mounts:[{host_path:'/old',guest_path:'/old'}]});
  stale({files:[{name:'stale.txt',bytes:1}]});
  copied({host_path:'/workspace/old'});
  await copying;
  assert.deepEqual(ctx.copied,[]);
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(nodes().filter(n=>n.textContent==='current.txt').length,1);
  assert(!nodes().some(n=>n.textContent?.includes('stale.txt')));
  assert(!button('保存')&&!button('重新连接目录'));
  assert.equal(ctx.renders,0);
});

test('Windows assets retains mount controls alongside the host editor and host path',()=>{
  const {button}=mountForm('windows','running',[],true);
  for(const label of ['保存','添加映射','用 VS Code 打开','复制宿主机路径']) assert(button(label),label);
  assert(!button('复制沙箱路径'));
});

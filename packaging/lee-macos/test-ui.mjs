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
    section('async function installSelectedTools(', 'function openFeatureDialog('),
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

test('Windows and older fixtures retain three enabled tool choices', () => {
  for (const platform of ['windows', undefined]) {
    const {context, nodes} = mount(platform);
    context.drawTools('create');
    assert.equal(nodes['create-choices'].childElementCount, 3);
    assert.equal(context.hasFeature({}, 'desktop'), true);
  }
});

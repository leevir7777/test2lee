// Real dashboard code with in-memory HTTP responses and deterministic timers.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';

const read = file => readFileSync(new URL('../web/' + file, import.meta.url), 'utf8');
const section = (src, first, last) => {
  const start = src.indexOf(first), end = src.indexOf(last, start);
  assert.ok(start >= 0 && end > start, first);
  return src.slice(start, end);
};
const sources = [{'app.js':read('app.js'), 'detail.js':read('detail.js')}];
if (process.argv.includes('--served')) sources.push(JSON.parse(readFileSync(0, 'utf8')));
for (const [en, source] of sources.entries()) {
  const app = source['app.js'], detail = source['detail.js'];
  const sb = {id:'test', status:'running', features:['terminal']};
  const state = {sandboxes:[sb], busy:new Set(), networkChanges:new Map(), selectedId:sb.id};
  const elements = {};
  const $ = id => elements[id] ||= {showModal(){this.open = true;},close(){this.open = false;},
    replaceChildren(...items){this.items = items;},append(...items){this.items.push(...items);}};
  const dialogText = () => $('clients-body').items.map(n => n.text || '').join(' ');
  const allNodes = n => [n, ...(n?.items || []).flatMap(allNodes)];
  const serviceButton = (action, id = 'clients-body') =>
    allNodes($(id)).find(n => n?.['data-cli-service'] === action);
  const settings = 'cli-service-settings';
  const servicePath = '/api/cli-service';
  let status = {supported:true,state:'absent'};
  const timers = [], requests = [];
  const grant = {state:'guest_proxy_unreachable',firewall_scope:'Fixture grant'};
  const fail = {error:'Permission check stopped',detail:'Rollback verified'};
  const timeout = {state:'upstream_unreachable',wsl_proxy_challenge:407,detail:'TLS timeout',
    proxy_reachable:true,proxy_auth_required:true,transport:{phase:'tls_pending'}};
  const ok = {state:'proxy_ok',wsl_proxy_challenge:407,detail:'API HTTP 405',proxy_reachable:true,
    proxy_auth_required:true,proxy_auth_ok:true,api_http_status:405};
  const responses = [{state:'unknown'},grant,fail,grant,timeout,grant,ok];
  const context = {
    state,window:{leeDiagnostics:true},detail:{},$: $,detailActionsPending:new Set(),renderSandboxes(){},selectSandbox(){},
    apiHeaders: h => h,hasFeature: (_, name) => sb.features.includes(name),
    el: (_, opts, ...items) => ({...opts,items,append(...nodes){this.items.push(...nodes);}}),
    actionButton: (text,click) => ({text,click,isConnected:true,setAttribute(k,v){this[k]=v;}}),
    setInterval(){},clearTimeout(){},setTimeout: f => timers.push(f),
    getJSON:async url => url === servicePath ? status : {windows:[]},
    claudeTransportSummary: p => p?.transport ? 'trace' : '',
    fetch:async (url, options) => {
      assert.equal(options.method,'POST');
      assert.equal(options.body,'{}');
      requests.push(url);
      const body = responses.shift();
      return {ok:body !== fail, status:body === fail ? 400 : 200, json:async () => body};
    }
  };
  const clients = runInNewContext(
    section(app, 'async function postJSON(', 'async function postStream(') +
    section(app, 'function workspaceClients()', 'function init()') +
    section(detail, 'function aiComponentSummary(', 'function desktopLaunchButton(') + '\nworkspaceClients()', context);
  clients.sync();
  const job = clients.get(sb.id);
  await job.pending;
  clients.open(sb.id);
  const repair = async () => {
    await clients.check(job,true);
    return clients.repair(job,()=>true);
  };
  const rejected = await repair();
  assert.equal(clients.networkOK(rejected),false);
  assert.equal(timers.length,1);
  // A callback already queued before the repair and repeated window polls
  // must not discard the error or the rollback information.
  timers[0]();
  await clients.refresh(sb.id);
  assert.equal(requests.length,3);
  assert.match(dialogText(),/Permission check stopped.*Rollback verified/);
  assert.equal(job.probe.firewall_scope,undefined);
  const upstream = await repair();
  assert.equal(clients.networkOK(upstream),false);
  assert.equal(upstream.detail,timeout.detail);
  assert.equal(timeout.repair_summary,undefined);
  assert.match(dialogText(),/HTTP 407.*TLS timeout/);
  assert.ok(dialogText().includes(en ? 'Claude Code recheck' : 'Claude Code 复测'));
  assert.match(context.aiComponentSummary({state:'ready',probe:upstream}),/HTTP 407[\s\S]*TLS timeout/);
  const passed = await repair();
  assert.equal(clients.networkOK(passed),true);
  assert.match(dialogText(),/HTTP 407.*API HTTP 405/);
  assert.equal(requests.filter(url=>url.endsWith('/claude-firewall-allow')).length,3);
  assert.equal(responses.length,0);
  context.window.leeDiagnostics=false;
  clients.redraw();
  assert.doesNotMatch(dialogText(),/HTTP 407|API HTTP 405/);

  // Status checks cannot grant consent. Ignore stale controls, double clicks,
  // and installation attempts from a different or inactive sandbox.
  assert.equal(serviceButton('install'),undefined);
  responses.push(grant);
  await clients.check(job,true);
  const install = serviceButton('install');
  assert.match(dialogText(),/Fixture grant/);
  assert.equal(install.text,en ? 'Install service' : '安装服务');
  const before = requests.length;
  await clients.loadService();
  install.isConnected = false;
  await install.click();
  state.selectedId = 'another';
  await serviceButton('install').click();
  state.selectedId = sb.id;
  await serviceButton('install',settings).click();
  state.tab = 'setup';
  await serviceButton('skip',settings).click();
  assert.equal(serviceButton('install',settings),undefined);
  assert.ok(serviceButton('install'));
  await serviceButton('configure',settings).click();
  assert.ok(serviceButton('install',settings));
  state.tab = 'sandboxes';
  assert.equal(requests.length,before);

  // Installing triggers a normal check, never a second elevation request.
  const ready = {supported:true,state:'ready'};
  responses.push(ready,ok);
  const active = serviceButton('install');
  const installing = active.click();
  assert.equal(serviceButton('install').disabled,true);
  await active.click();
  await clients.repair(job,()=>true);
  await installing;
  await job.pending;
  assert.deepEqual(requests.slice(before),[servicePath+'/install','/api/sandboxes/test/claude-network-check?retry=1']);
  assert.doesNotMatch(dialogText(),/HTTP 407|API HTTP 405/);
  context.window.leeDiagnostics=true;
  clients.redraw();
  assert.match(dialogText(),/HTTP 407.*API HTTP 405/);
  assert.equal(serviceButton('install'),undefined);
  assert.equal(serviceButton('remove'),undefined);
  assert.equal(serviceButton('remove',settings).text,en ? 'Remove service' : '移除服务');

  const failedRepair = {state:'guest_proxy_unreachable',repair_error:true,detail:'Auto repair rolled back'};
  context.window.leeDiagnostics=false;
  responses.push(failedRepair);
  await clients.check(job);
  assert.match(dialogText(),/Auto repair rolled back/);
  assert.equal(timers.length,1);
  assert.equal(serviceButton('install'),undefined);
  state.tab = 'setup';
  responses.push(status);
  await serviceButton('remove',settings).click();
  assert.equal(requests.at(-1),servicePath+'/remove');
  assert.ok(serviceButton('install'));
  status = {supported:true,state:'stale'};
  await clients.loadService();
  assert.equal(serviceButton('install',settings).text,en ? 'Update service' : '更新服务');
  assert.ok(serviceButton('remove',settings));
  responses.push(fail);
  await serviceButton('install',settings).click();
  assert.equal(requests.at(-1),servicePath+'/install');
  assert.equal(serviceButton('install'),undefined);
  assert.ok(allNodes($(settings)).some(n => n?.role === 'alert' && n.text === fail.error));
  for (const serviceState of ['other','unavailable']) {
    status = {supported:true,state:serviceState};
    await serviceButton('check',settings).click();
    assert.equal(serviceButton('install',settings),undefined);
    assert.equal(serviceButton('remove',settings),undefined);
    assert.equal(serviceButton('install'),undefined);
  }
  status = {supported:false};
  await clients.loadService();
  assert.equal($(settings).hidden,true);
  assert.equal(responses.length,0);
  assert.equal(timers.length,1);
  assert.equal(requests.filter(url=>url.startsWith(servicePath)).length,3);
}

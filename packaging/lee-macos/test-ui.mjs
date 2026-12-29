// Check the actual shared workbench functions without launching an OS VM.
import { readFileSync } from 'node:fs';
import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';

const app = readFileSync(new URL('../../internal/sbx/web/app.js', import.meta.url), 'utf8');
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

test('Mac wizard uses Lima, native browser, and no Windows component downloads', async () => {
  const {context, nodes, state} = mount('darwin');
  context.renderEnvironment();
  context.drawTools('create');
  const output = JSON.stringify(nodes);
  assert.match(output, /Ubuntu 24\.04/);
  assert.match(output, /Lima/);
  assert.match(output, /Google Chrome/);
  assert.doesNotMatch(output, /MSIX|WSL2|桌面版|Windows|rootfs|下载引擎/);
  assert.equal(nodes['create-choices'].childElementCount, 2);
  assert.equal(context.hasFeature({}, 'desktop'), false);
  assert.equal(context.hasFeature({features:['terminal']}, 'browser'), false);
  await context.installSelectedTools('create', ['terminal', 'browser'], {});
  state.setup.items.find(i=>i.key==='browser_engine').present = false;
  await assert.rejects(context.installSelectedTools('create', ['browser'], {}), /Google Chrome/);
  await assert.rejects(context.installSelectedTools('create', ['desktop'], {}), /Windows/);
});

test('Windows and older fixtures retain three enabled tool choices', () => {
  for (const platform of ['windows', undefined]) {
    const {context, nodes} = mount(platform);
    context.drawTools('create');
    assert.equal(nodes['create-choices'].childElementCount, 3);
    assert.equal(context.hasFeature({}, 'desktop'), true);
  }
});

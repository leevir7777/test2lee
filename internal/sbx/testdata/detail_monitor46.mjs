// Drive production click handlers and controlled request completions offline.
// The Go runner pipes the exact localized assets served by the workbench.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const read = name => readFileSync(new URL('../web/' + name, import.meta.url), 'utf8');
const {app,detail,lang} = process.argv.includes('--served')
  ? JSON.parse(readFileSync(0,'utf8')) : {app:read('app.js'), detail:read('detail.js'), lang:'zh-CN'};
function part(raw,from,to) {
  const i=raw.indexOf(from), j=raw.indexOf(to,i);
  assert.ok(i>=0 && j>i,from);
  return raw.slice(i,j);
}

class Node {
  constructor(tag) { this.tag=tag; this.children=[]; this.disabled=false; this.value=''; }
  setAttribute(k,v) { this[k]=v; }
  get isConnected() { return this.tag==='root' || !!this.parent?.isConnected; }
  get all() { return [this,...this.children.flatMap(n=>n.all)]; }
  get textContent() { return [this.label||'',...this.children.map(n=>n.textContent)].join(''); }
  set textContent(text) { this.replaceChildren(); this.label=String(text); }
  append(...items) {
    for(const n of items) if(n instanceof Node){n.parent=this;this.children.push(n);}
  }
  replaceChildren(...items) {
    for(const c of this.children)c.parent=null;
    this.label='';this.children=[];this.append(...items);
  }
  addEventListener(key,fn) {
    this[key]=()=>fn(Object.freeze({currentTarget:this,target:this}));
  }
  querySelector(selector) {
    return this.all.find(n=>selector==='#'+n.id||selector==='.'+n.className||selector===n.tag);
  }
}
const root=new Node('root'),dialog={open:true}, interval=new Node('select');
interval.value='300'; interval.options=[{value:'300'}];
const $=id=>id==='detail-dialog'?dialog:id==='exit-monitor-interval'?interval:root.querySelector('#'+id);
const A='A/one',B='B';
const box=id=>({id,status:'running',egress_id:'route-'+id,locale:'en-US',timezone:'UTC'});
const fixtures=[box(A),box(B)];
const state={sandboxes:fixtures,exitMonitor:null};
const posts=[],gets=[],toasts=[];
const enqueue=queue=>(url,payload)=>new Promise((resolve,reject)=>queue.push({url,payload,resolve,reject}));
const ctx={$,state,detail:{},detailSeq:0,document:{createElement:tag=>new Node(tag)},
  fmtTime:()=>'',markExitIP(){},monitorFlagInfo:()=>null,renderExitMonitorTop(){},
  getJSON:enqueue(gets),postJSON:enqueue(posts),toast:(text,error)=>toasts.push({text,error:!!error})};
runInNewContext([
  part(app,'function el(','function svgIcon('),
  part(app,'function actionButton(','async function startWorkspace('),
  part(app,'function exitForCurrentRoute(','function sandboxExitRow('),
  part(app,'function rc7MonitorEntries(','function rc7SelectedMonitorReport('),
  part(app,'function exitMonitorNotice(','function renderExitMonitorTop('),
  part(app,'function publishExitMonitor(','function renderHeroAndStatus('),
  part(app,"const intervalSel = $('exit-monitor-interval');","$('new-sandbox').addEventListener"),
  part(detail,'function pair(','function optionList('),
  part(detail,'const detailMonitorReads =','const detailActionsPending ='),
].join('\n'),ctx);

const ip=n=>'192.0.2.'+n;
function row(id,n){return {sandbox_id:id,egress_id:'route-'+id,sample_order:n,status:'healthy',ok:true,address_state:'matched',ip:ip(n)};}
function report(a,b){
  const by_sandbox={};
  if(a)by_sandbox[A]=row(A,a);
  if(b)by_sandbox[B]=row(B,b);
  return {by_sandbox,interval_sec:180};
}
const visible=n=>assert.ok($('exit-monitor-body').textContent.includes(ip(n)),'visible sample '+n);
const saved=(id,n)=>assert.equal(state.exitMonitor.by_sandbox[id]?.sample_order,n);
const tick=()=>new Promise(resolve=>setImmediate(resolve));
function show(id,tab='overview') {
  if(ctx.detail.sb?.id!==id)ctx.detailSeq++;
  ctx.detail={sb:fixtures.find(s=>s.id===id),tab};
  const panel=ctx.renderExitMonitorSection();
  root.replaceChildren(panel);
  assert.equal(panel.all.filter(n=>n.tag==='button').length,1);
  return panel.querySelector('button');
}
const fresh=lang==='en-US'?'Check exit now':'立即检查出口';
const busy=lang==='en-US'?'Checking...':'检查中…';
function progress(button) {
  assert.equal(button.textContent,busy);assert.ok(button.disabled);
  assert.match(root.textContent,lang==='en-US'?/Checking the exit IP, region/:/正在核验出口 IP、地区/);
}
function ready(button) { assert.equal(button.textContent,fresh);assert.equal(button.disabled,false); }

// Click receives an event, not a button. A second tab follows the first request.
let button=show(A);
const initial=gets.shift();
assert.equal(initial.url,'/api/exit-monitor?sandbox=A%2Fone');
for(const word of ['Cloudflare','ipinfo.io','ifconfig.co',lang==='en-US'?'8 seconds':'8 秒'])assert.ok(root.textContent.includes(word));
if(lang==='en-US')assert.doesNotMatch(root.textContent,/\p{Script=Han}/u);
button.click();button.click();
assert.equal(posts.length,1);
assert.equal(posts[0].url,'/api/exit-monitor/check?sandbox=A%2Fone&region=1');
assert.equal(JSON.stringify(posts[0].payload),'{}');
progress(button);
const detached=button;
button=show(A,'claude');progress(button);button.click();detached.click();
assert.equal(posts.length,1);assert.equal(gets.length,0);
// A first background observation can still have no sample.
const emptyRead=ctx.loadExitMonitor();
gets.shift().resolve({by_sandbox:{[A]:{sandbox_id:A,egress_id:'route-'+A,status:'not_verified'}}});
await emptyRead;
posts.shift().resolve(report(10,99));await tick();
ready(button);saved(A,10);visible(10);
assert.equal(state.exitMonitor.by_sandbox[B],undefined);
assert.equal(toasts.length,1);
initial.reject(Error('old read'));await tick();visible(10);

// An old global POST cannot replace a newer manual result. Its peer row is useful.
ctx.checkAllExitNow();
const batch=posts.shift();
assert.equal(batch.url,'/api/exit-monitor/check');
button.click();posts.shift().resolve(report(12,98));await tick();
batch.resolve(report(11,13));await tick();
saved(A,12);saved(B,13);visible(12);ready(button);

// A newer batch wins against both a failed and a successful older single check.
for(const failed of [false,true]){
  button.click();
  const request=posts.shift();
  ctx.checkAllExitNow();
  const n=failed?22:20;
  posts.shift().resolve(report(n,12));await tick();
  const count=toasts.length;
  if(failed)request.reject(Error('obsolete error'));else request.resolve(report(n-1,95));
  await tick();
  assert.equal(toasts.length,count);
  visible(n);saved(A,n);saved(B,13);ready(button);
}

// Late single GETs, partial batches and interval changes must preserve newer samples.
button=show(A);
gets.shift().resolve(report(3,88));await tick();visible(22);saved(B,13);
const readAll=ctx.loadExitMonitor(), oldRead=gets.shift();
interval.change();const config=posts.shift();
assert.equal(config.url,'/api/exit-monitor/config');
button.click();posts.shift().resolve(report(24,1));await tick();
oldRead.resolve(report(17,15));await readAll;
saved(A,24);saved(B,15);
config.resolve({...report(4,10),interval_sec:300});await tick();
assert.equal(state.exitMonitor.interval_sec,300);
saved(A,24);saved(B,15);
ctx.checkAllExitNow();
posts.shift().reject(Object.assign(Error('partial'),{payload:{partial:true,report:report(17,18)}}));
await tick();saved(A,24);saved(B,18);visible(24);

// Leave A while checking. B must stay interactive and own its notifications.
button.click();const a=posts.shift();
button=show(B);
const delayed=gets.shift();
ready(button);button.click();const b=posts.shift();
const count=toasts.length;
a.resolve(report(26,2));await tick();
assert.equal(toasts.length,count);saved(A,26);saved(B,18);progress(button);
b.resolve(report(5,27));await tick();
delayed.resolve(report(2,19));await tick();
saved(A,26);saved(B,27);visible(27);ready(button);
button.click();
posts.shift().resolve({by_sandbox:{[B]:row(A,80)}});await tick();
assert.ok(toasts.at(-1).error);saved(B,27);visible(27);ready(button);
button.click();posts.shift().reject(Error('active failure'));await tick();
assert.deepEqual(toasts.at(-1),{text:'active failure',error:true});
ready(button);

// A new route cannot use the previous route's success, even for the same ID.
button.click();
const changed=posts.shift();
fixtures[1].egress_id='different';
button=show(B);progress(button);
const notices=toasts.length;
changed.resolve(report(32,33));await tick();
assert.equal(toasts.length,notices);
assert.equal(gets.length,1);
gets.shift().resolve({by_sandbox:{[B]:{sandbox_id:B,egress_id:'different',status:'not_verified',ok:false}}});
await tick();
assert.equal(state.exitMonitor.by_sandbox[B].ip,undefined);
assert.ok(!$('exit-monitor-body').textContent.includes(ip(27)));
ready(button);
// A failed old GET on a still-mounted Claude tab must refetch for new settings.
button=show(A,'claude');
fixtures[0].locale='ja-JP';
gets.shift().reject(Error('obsolete settings'));await tick();
assert.equal(gets.length,1);
gets.shift().resolve(report(40,51));await tick();
visible(40);saved(A,40);ready(button);
assert.equal(posts.length+gets.length,0);
console.log('PASS',lang,'single check, tab changes, failures, batch and GET ordering, route invalidation, settings');

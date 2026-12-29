package sbx

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

func TestDetailHeader33(t *testing.T) {
	for _, lang := range []string{"zh-CN", "en-US"} {
		t.Run(lang, func(t *testing.T) {
			read := func(name string) string {
				b, e := workspaceAsset(name, lang)
				if e != nil {
					t.Fatal(e)
				}
				return string(b)
			}
			part := func(s, start, end string) string {
				i := strings.Index(s, start)
				if i < 0 {
					t.Fatal(start)
				}
				code, _, ok := strings.Cut(s[i:], end)
				if !ok {
					t.Fatal(end)
				}
				return code
			}
			html, js, admin := read("index.html"), read("detail.js"), read("admin.js")
			for _, id := range []string{"power", "cleanup", "terminal", "desktop", "browser", "status", "login", "tabs", "subtabs"} {
				if strings.Count(html, `id="detail-`+id+`"`) != 1 {
					t.Fatal("missing control", id)
				}
			}
			login := strings.Index(js, "function renderLogin(")
			if login < 0 {
				t.Fatal("missing SSH login")
			}
			code := part(read("app.js"), "let detailListBusy =", "setInterval(") +
				part(read("app.js"), "function desktopPackageHint(", "async function loadDesktopComponent(") +
				part(read("app.js"), "function exitForCurrentRoute(", "function sandboxExitRow(") +
				part(js, "function overviewExitSample(", "function exitGeoText(") +
				part(js, "const DETAIL_TABS =", "const TELEMETRY_LABEL") +
				part(admin, "const EXTRA_TABS =", "const D = ()") +
				part(js, "const browserCheckRunning = new Map();", "function browserCheckDetails(") +
				part(js, "const detailActionsPending", "let saveDetailSeq") +
				js[login:]
			cmd := exec.Command("node", "-")
			cmd.Stdin = strings.NewReader(fmt.Sprintf("const en=%t;\n", lang == "en-US") + code + `
const assert=require('node:assert/strict'),nop=()=>{},tick=()=>new Promise(r=>setImmediate(r));
function el(tag,attrs,...children) {
  return {tag,...attrs,children,classList:{toggle:nop},isConnected:true,dataset:{},setAttribute(k,v){this[k]=v},append(...a){this.children.push(...a)},replaceChildren(...a){this.children=a}};
}
const ui={}, $=id=>ui[id] ||=el('div',{}), get=k=>$('detail-'+k), click=k=>get(k).onclick();
get('dialog').open=true;
const state={selectedId:'A',sandboxes:[{id:'A',name:'新建沙箱',status:'running'},{id:'B',name:'other',status:'stopped'}],busy:new Map()};
const detail={sb:state.sandboxes[0],tab:'overview',settings:{}},ICON={},svgIcon=nop,statusBadge=x=>x;
const renderKeysSection=nop,renderOverview=nop,renderTrafficTab=nop,renderUsageTab=nop,renderSessionsTab=nop,renderLinesTab=nop,renderNodesTab=nop;
const renderEngineTab=nop,renderEgressTab=nop,renderClaudeTab=nop,renderBrowserTab=nop,renderEnvironmentTab=nop;
const calls=[],toast=nop,openProgress=()=>()=>true,progressLog=nop,finishProgress=nop,runAction=async(s,a)=>calls.push([s.id,a]);
let forgetLogin=nop,detailSeq=1,root=false,hold,seen=[];
const window={DETAIL_RENDERERS:Object.fromEntries(DETAIL_TABS.map(k=>[k,()=>seen.push(k)]))};
async function postJSON(url,body){
  calls.push([url,body]);
  if(hold) await hold;
  return {id:'A',user:body.user,enabled:true,command:'fixture',running:true,root_login:root,password:true};
}
const postStream=postJSON;
let nextList, packageReady=false, desktopChecks=0;
const getJSON=async url=>{
  if(url!=='/api/desktop/status') return nextList;
  desktopChecks++;
  return {package_version:'20.3155.1.0',package_ready:packageReady};
}, refreshLiveExit=async()=>{}, renderSandboxes=nop, renderSidebarSandboxes=nop,renderHeroAndStatus=nop;
(async()=>{
  renderDetail();
  assert.deepEqual(get('tabs').children.map(i=>i.text),en?['Overview','Network routes','Folders and keys','Claude Code CLI','Browser','Environment']:['总览','网络线路','目录与密钥','Claude Code CLI','浏览器','环境设置']);
  assert.equal(get('subtabs').hidden,true);
  assert.deepEqual(DETAIL_GROUPS.flatMap(g=>g[1]).sort(),[...DETAIL_TABS].sort());
  for(const [group,[label,keys]] of DETAIL_GROUPS.entries()){
    get('tabs').children[group].onclick();
    assert.equal(detail.tab,keys[0]);
    if(keys.length>1) for(const [i,k] of keys.entries()){
      get('subtabs').children[i].onclick();
      assert.equal(seen.at(-1),k);
      assert.equal(get('tabs').children[group]['aria-selected'],'true');
    }
  }
  syncDetailHeader();
  assert.equal(get('title').textContent,'新建沙箱');
  assert.equal(get('terminal').children[1].text,en?'Isolated terminal':'隔离终端');
  assert.equal(get('cleanup').hidden,true);
  assert.equal(get('power').children[1].text,en?'Stop':'停止');
  nextList={sandboxes:state.sandboxes.map(s=>({...s,status:'stopped'}))};
  const orig=state.sandboxes;
  await refreshDetailList();
  assert.equal(get('terminal').disabled,true);
  nextList={sandboxes:orig};
  const delayed=refreshDetailList();detailSeq++;await delayed;
  assert.equal(get('terminal').disabled,true);
  await refreshDetailList();
  assert.equal(get('terminal').disabled,false);
  state.liveExit={by_sandbox:{A:{sandbox_id:'A',source:'sandbox-strict',ok:true,ip:'192.0.2.1'}}};
  assert.equal(overviewExitSample(detail.sb)?.ip,'192.0.2.1');
  nextList={sandboxes:orig.map(s=>({...s,egress_id:'new-route'}))};
  await refreshDetailList();
  assert.equal(detail.sb.egress_id,'new-route');
  assert.equal(overviewExitSample(detail.sb),null);
  assert.equal(get('terminal').disabled,false);
  await click('power');await click('browser');await click('desktop');
  assert.equal(desktopChecks,1);
  assert.deepEqual(calls,[['A','stop'],['A','browser']]);
  assert.equal($('progress-retry').textContent,en?'Install pinned version and open':'安装指定版并打开');
  assert.match($('progress-sub').textContent,/20\.3155\.1\.0/);
  packageReady=true;
  await click('desktop');
  assert.equal(desktopChecks,2);
  assert.deepEqual(calls,[['A','stop'],['A','browser'],['/api/sandboxes/A/claude-desktop',{}]]);
  let release;
  hold=new Promise(r=>release=r);
  const pending=click('terminal');await click('terminal');
  assert.equal(calls.length,4);
  assert.deepEqual(calls.at(-1),['/api/sandboxes/A/terminal',{cwd:'/workspace'}]);
  const old=get('browser').onclick;
  detailSeq++;detail.sb=state.sandboxes[1];syncDetailHeader();release();await pending;
  assert.equal(get('title').textContent,'other');
  for(const key of ['browser','terminal','desktop']) {assert.ok(get(key).disabled);await click(key)}
  await old();assert.equal(calls.length,4);
  assert.equal(get('cleanup').hidden,false);
  assert.equal(get('cleanup').children[1].text,en?'Close remaining processes':'关闭残留进程');
  await Promise.all([click('cleanup'),click('cleanup')]);
  assert.equal(calls.length,5);
  assert.deepEqual(calls.at(-1),['B','stop']);
  await click('power');assert.deepEqual(calls.at(-1),['B','start']);
  detail.sb=state.sandboxes[0];detailSeq++;detail.tab='login';
  const entries=n=>[n,...(n?.children||[]).flatMap(entries)];
  for(root of [false,true]){
    renderLogin(get('body'),'root');await tick();
    const open=entries(get('body')).find(n=>n?.text===(en?'Open SSH terminal':'打开 SSH 终端'));
    assert.ok(open);assert.equal(open.disabled,!root);
  }
})().catch(e=>{console.error(e);process.exitCode=1});
`)
			if out, e := cmd.CombinedOutput(); e != nil {
				t.Fatalf("detail header: %v\n%s", e, out)
			}
		})
	}
}

package sbx

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

// Exercise the embedded, translated UI against synthetic local drive and
// registration data. No Windows volumes, browser or WSL instance are used.
func TestStoragePanel33(t *testing.T) {
	for _, lang := range []string{"zh-CN", "en-US"} {
		t.Run(lang, func(t *testing.T) {
			asset := func(file string) string {
				t.Helper()
				b, err := workspaceAsset(file, lang)
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			section := func(src, from, to string) string {
				t.Helper()
				i := strings.Index(src, from)
				if i < 0 {
					t.Fatal("missing", from)
				}
				part, _, ok := strings.Cut(src[i:], to)
				if !ok {
					t.Fatal("missing", to)
				}
				return part
			}
			html, app, admin := asset("index.html"), asset("app.js"), asset("admin.js")
			for _, id := range []string{"storage-settings", "create-storage"} {
				if !strings.Contains(html, `id="`+id+`"`) || !strings.Contains(app, "$('"+id+"').replaceChildren(") {
					t.Fatal("missing location control", id)
				}
			}
			for _, fragment := range []string{"createWithLocation(templateLocation,", "createWithLocation(cloneLocation,", "body.sandbox_id ? runStream(url, body,", " : createWithLocation(backupLocation,"} {
				if !strings.Contains(admin, fragment) {
					t.Fatal("missing installation mode", fragment)
				}
			}
			code := section(app, "const wslStorageMessages =", "// ---------- create dialog") +
				section(asset("detail.js"), "function fmtBytes(", "function drawStats(") +
				section(admin, "async function createWithLocation(", "function pill(") +
				section(app, "function toolError(", "function lockWizard(") +
				section(app, "async function submitCreate(", "// ---------- egress form")
			cmd := exec.Command("node", "-")
			cmd.Stdin = strings.NewReader(fmt.Sprintf("const en=%t;\n", lang == "en-US") + code + `
const assert=require('node:assert/strict');
const tick=()=>new Promise(r=>setImmediate(r));
function el(tag,attrs,...children) {
  return {tag,...attrs,children,isConnected:true,value:attrs?.value||'',
    append(...items){this.children.push(...items)},replaceChildren(...items){this.children=items}};
}
function text(n) {
  if (typeof n==='string') return n;
  return n ? (n.text||'')+n.children.map(text).join(' ') : '';
}
const base='/api/storage/locations', builtin='C:\\Lee\\Runtimes', drive='D:\\LeeSandbox\\WSL', folder='D:\\设置\\test folder';
const low='安装磁盘空间不足，需要至少 1024 MiB，当前可用 42 MiB';
const mismatch='实际注册位置与保存记录不一致，未迁移';
const saved=[],jobs=[],checks=[],notifications=[];
let current=builtin, blocked=false, pending;
const view=()=>({builtin_root:builtin,default_root:current,min_free_bytes:2**30,drives:[
  {root:'C:\\',path:'C:\\LeeSandbox\\WSL',free_bytes:2*2**30,available:true},
  {root:'D:\\',path:drive,free_bytes:7*2**30,available:true},
  {root:'E:\\',path:'E:\\LeeSandbox\\WSL',free_bytes:42*2**20,available:false,reason:low}
],installations:[
  {name:'新建沙箱',path:'C:\\old\\work',registered:true,reason:mismatch},
  {name:'<sandbox>',path:'D:\\保留位置',registered:false}
]});
async function getJSON(url){assert.equal(url,base);return view()}
async function postJSON(url,{wsl_root:root}){
  if(url===base){saved.push(root);current=root||builtin;return view()}
  assert.equal(url,base+'/check');
  checks.push(root);
  if(pending) await pending;
  return blocked ? {available:false,reason:low} : {available:true,path:root||current,free_bytes:7*2**30};
}
const toast=s=>notifications.push(s);
const runStream=async(u,b)=>{jobs.push({u,b});return {}};
const ui={}, $=id=>ui[id] ||= {value:id,open:true,close(){this.open=false},scrollIntoView(options){this.scrolled=options.block}};
const document={querySelector(){return {value:'existing'}}};
const geoPickerValue=n=>n.value, nop=()=>{},refresh=async()=>{}, postStream=runStream;
const appendLog=nop,clearBusy=nop,setBusy=nop,setLogOpen=nop,openProgress=()=>()=>true,finishProgress=nop,progressLog=nop;
const submit=()=>submitCreate({preventDefault:nop});
const createPage=2,selectedTools=()=>['terminal'],lockWizard=nop,installSelectedTools=async()=>{};
let createStorage;
function controls(p) {
  const [row,input,status,list]=p.element.children;
  const [label,reload,verify,save]=row.children;
  const select=label.children[1];
  return {input,status,list,reload,save,select,verify,choose(v){select.value=v;select.onchange()}};
}
(async()=>{
  const settings=wslLocationPicker(true);
  const s=controls(settings);
  assert.ok(s.select.disabled);
  await tick();
  assert.equal(s.select.disabled,false);
  assert.ok(text(s.select).includes(builtin) && text(s.status).includes('2.00 GB'));
  assert.ok(text(s.select).includes('7.00 GB') && text(s.status).includes('1.00 GB'));
  assert.ok(s.select.children.find(o=>o.value.startsWith('E:')).disabled);
  assert.ok(text(s.list).includes('新建沙箱') && text(s.list).includes('C:\\old\\work') && text(s.list).includes('D:\\保留位置'));
  assert.ok(text(s.list).includes(en?'The registered location differs':mismatch));
  assert.ok(text(s.select).includes(en?'At least 1024 MiB is required and 42 MiB':low));
  assert.ok(text(s.select).includes(en?'Current default':'当前默认目录'));
  s.choose(drive);
  assert.ok(text(s.status).includes(drive));
  await s.save.onclick();
  assert.deepEqual(saved,[drive]);
  assert.equal(s.select.value,'default');
  assert.ok(s.save.disabled && text(s.select).includes(drive));
  s.choose('custom');
  assert.equal(s.input.hidden,false);
  const n=checks.length;
  await assert.rejects(settings.resolve(true));
  assert.equal(checks.length,n);
  s.input.value=folder;
  blocked=true;
  await s.save.onclick();
  assert.deepEqual(saved,[drive]);
  assert.ok(text(s.status).includes('1024 MiB') && !s.save.disabled);
  blocked=false;
  await s.save.onclick();
  assert.equal(saved.at(-1),folder);
  assert.ok(text(s.status).includes(folder));
  s.choose('builtin');
  await s.save.onclick();
  assert.equal(checks.at(-1),builtin);
  assert.deepEqual(saved,[drive,folder,'']);
  assert.equal(notifications.length,3);
  createStorage=wslLocationPicker();
  const a=controls(createStorage);
  await tick();
  assert.equal(await createStorage.resolve(),builtin);
  assert.equal(checks.at(-1),'');
  current=folder;
  await assert.rejects(createStorage.resolve());
  await a.reload.onclick();
  assert.equal(await createStorage.resolve(),folder);
  a.choose(drive);
  blocked=true;
  await submit();
  assert.ok(!$('create-error').hidden && !$('create-submit').disabled && jobs.length===0);
  assert.equal($('create-error').scrolled,'nearest');
  assert.match($('create-error').textContent,/1024 MiB/);
  assert.equal($('create-submit').textContent,en?'Retry':'重试');
  blocked=false;
  await submit();
  assert.equal(jobs[0].b.wsl_root,drive);
  assert.deepEqual(jobs[0].b.features,['terminal']);
  assert.equal(jobs[0].b.egress_id,'create-egress');
  assert.equal(current,folder);
  $('create-dialog').open=true;
  let release;
  pending=new Promise(r=>release=r);
  const job=submit();
  await submit();
  assert.ok(a.select.disabled);
  $('create-dialog').open=false;
  release();
  await job;
  assert.equal(jobs.length,1);
  assert.equal(a.select.disabled,false);
  await createWithLocation(createStorage,'/clone',{copy_workspace:true},'');
  assert.deepEqual(jobs[1].b,{copy_workspace:true,wsl_root:drive});
  createStorage.element.isConnected=false;
  await assert.rejects(createWithLocation(createStorage,'/template',{},''));
  assert.equal(jobs.length,2);
  assert.deepEqual(saved,[drive,folder,'']);
  const failed=wslLocationPicker(false,Promise.reject(new Error('unavailable')));
  await tick();
  await assert.rejects(failed.resolve());
  await controls(failed).reload.onclick();
  assert.equal(await failed.resolve(),folder);
})().catch(e=>{console.error(e);process.exitCode=1});
`)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("rendered storage selector: %v\n%s", err, out)
			}
		})
	}
}

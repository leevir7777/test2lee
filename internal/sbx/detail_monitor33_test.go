package sbx

import (
	"os/exec"
	"strings"
	"testing"
)

// The initial GET may arrive after a manual check. Both the single and
// all-sandbox actions publish their results through rc7RenderExitMonitorBody.
func TestDetailMonitor33LateRead(t *testing.T) {
	for _, lang := range []string{"zh-CN", "en-US"} {
		t.Run(lang, func(t *testing.T) {
			raw, err := workspaceAsset("detail.js", lang)
			if err != nil {
				t.Fatal(err)
			}
			_, tail, ok := strings.Cut(string(raw), "function rc7ExitSurfaceRow(")
			if !ok {
				t.Fatal("missing exit section")
			}
			part, _, ok := strings.Cut(tail, "const detailActionsPending =")
			if !ok {
				t.Fatal("missing exit section boundary")
			}
			app, err := workspaceAsset("app.js", lang)
			if err != nil {
				t.Fatal(err)
			}
			_, route, ok := strings.Cut(string(app), "function exitForCurrentRoute(")
			if !ok {
				t.Fatal("missing route guard")
			}
			route, _, ok = strings.Cut(route, "function sandboxExitRow(")
			if !ok {
				t.Fatal("missing route boundary")
			}
			cmd := exec.Command("node", "-")
			cmd.Stdin = strings.NewReader("function exitForCurrentRoute(" + route + "function rc7ExitSurfaceRow(" + part + detailMonitor33Harness)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			t.Log(strings.TrimSpace(string(out)))
		})
	}
}

const detailMonitor33Harness = `
const assert = require('node:assert/strict');
const detail = {sb:{id:'box',status:'running'}};
let detailSeq = 1;
const body = {rows:[],replaceChildren(...items){ this.rows=items; },append(n){ this.rows.push(n); }};
const section = {querySelector(){return body}};
const el = (tag,attrs,...children)=>({children});
const pair = (key,value)=>({value,querySelector:()=>null});
const noteBox = message=>({message});
const fmtTime=()=>'', exitMonitorNotice=()=>'', monitorFlagInfo=()=>null, markExitIP=()=>{};
const pending=[];
const getJSON=()=>new Promise((resolve,reject)=>pending.push({resolve,reject}));
const report = ip=>({by_sandbox:{box:{sandbox_id:'box',address_state:'matched',ok:true,ip}}});
const ip = ()=>body.rows[0]?.children?.[1]?.value;
(async()=>{
  for (const failed of [false,true]) {
    const before = loadDetailExitMonitor(section);
    rc7RenderExitMonitorBody(body,report('192.0.2.2'),'box');
    assert.equal(ip(),'192.0.2.2');
    const req = pending.shift();
    if (failed) req.reject(Error('late failure')); else req.resolve(report('192.0.2.1'));
    await before;
    assert.equal(ip(),'192.0.2.2','late read must not overwrite the completed check');
  }
  const old = loadDetailExitMonitor(section), fresh = loadDetailExitMonitor(section);
  pending.shift().resolve(report('192.0.2.3'));
  await old;
  assert.equal(ip(),'192.0.2.2');
  pending.shift().resolve(report('192.0.2.4'));
  await fresh;
  assert.equal(ip(),'192.0.2.4');
  const closed = loadDetailExitMonitor(section);
  detailSeq++;
  pending.shift().reject(Error('closed'));
  await closed;
  assert.equal(ip(),'192.0.2.4');
  const failure = loadDetailExitMonitor(section);
  pending.shift().reject(Error('current error'));
  await failure;
  assert.match(body.rows[0].message,/current error/);
  detail.sb.egress_id='next';
  rc7RenderExitMonitorBody(body,report('192.0.2.5'),'box');
  assert.equal(ip(),undefined);
  console.log('Late GET success/error, concurrent reads, close and current error passed');
})().catch(err=>{ console.error(err);process.exitCode=1; });
`

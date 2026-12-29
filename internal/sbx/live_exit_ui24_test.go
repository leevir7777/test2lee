package sbx

import (
	"os/exec"
	"strings"
	"testing"
)

func TestLiveExit24UI(t *testing.T) {
	for _, lang := range []string{"zh-CN", "en-US"} {
		t.Run(lang, func(t *testing.T) {
			raw, e := workspaceAsset("app.js", lang)
			if e != nil {
				t.Fatal(e)
			}
			cut := func(start, end string) string {
				_, part, ok := strings.Cut(string(raw), start)
				if !ok {
					t.Fatal(start)
				}
				part, _, ok = strings.Cut(part, end)
				if !ok {
					t.Fatal(end)
				}
				return start + part
			}
			code := cut("function exitForCurrentRoute(", "function sandboxExitRow(") + cut("async function refreshLiveExit(", "function renderLiveExitUI(") + cut("function rc7SelectedMonitorReport(", "function renderExitMonitorTop(")
			code += cut("function pollLiveExit(", "setInterval(pollLiveExit,")
			cmd := exec.Command("node", "-")
			cmd.Stdin = strings.NewReader(code + `
const assert=require("node:assert/strict");
const document={hidden:false};
const s={id:"one",status:"running",egress_id:"a",locale:"en_US",timezone:"Asia/Tokyo"};
const state={sandboxes:[s],selectedId:s.id};
const selectedSandbox=()=>state.sandboxes.find(x=>x.id===state.selectedId);
const ok={sandbox_id:"one",egress_id:"a",ok:true,checked_at:"2026-10-10T00:00:00Z"};
assert.equal(exitForCurrentRoute(s,ok),ok);
for(const override of [{status:"stopped"},{status:"unknown"},{id:"two"},{egress_id:"b"}]){
 assert.equal(exitForCurrentRoute({...s,...override},ok),null);
}
const report={by_sandbox:{one:ok}};
assert.equal(rc7SelectedMonitorReport(report),ok);
state.liveExit={by_sandbox:{one:{...ok,ok:false,checked_at:"2026-10-10T00:00:02Z"}}};
assert.equal(rc7SelectedMonitorReport(report),null);
state.liveExit={unavailable:true};
assert.equal(rc7SelectedMonitorReport(report),null);
const renderLiveExitUI=()=>{},renderSandboxes=()=>{};
let release, calls=0;
let getJSON=url=>{calls++;return new Promise(r=>{release=r})};
(async ()=>{
 state.busy=new Set();
 const slow=refreshLiveExit(true);
 pollLiveExit();pollLiveExit();
 assert.equal(calls,1);
 assert.ok(!state.liveExitAgain);
 release(report);
 await slow;
 assert.equal(state.liveExit,report);
 calls=0;
 const pending=refreshLiveExit(true);
 state.selectedId="two";
 const newer={by_sandbox:{two:{sandbox_id:"two",egress_id:"b"}}};
 getJSON=async url=>{calls++;assert.match(url,/sandbox=two/);return newer};
 await refreshLiveExit(true);
 release(report);
 await pending;
 assert.equal(calls,2);
 assert.equal(state.liveExit,newer);
 getJSON=async()=>{throw Error("offline")};
 await refreshLiveExit(true);
 assert.equal(state.liveExit.unavailable,true);
 assert.equal(Object.keys(state.liveExit.by_sandbox).length,0);
 console.log("same selection retained, switched and stopped suppressed, failed read cleared, overlapping refresh followed new sandbox");
})().catch(e=>{console.error(e);process.exitCode=1});
`)
			out, e := cmd.CombinedOutput()
			if e != nil {
				t.Fatalf("node %s", out)
			}
			t.Log(strings.TrimSpace(string(out)))
		})
	}
}

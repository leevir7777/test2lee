package sbx

import (
	"os/exec"
	"strings"
	"testing"
)

func TestRegion46Display(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js not installed")
	}
	for _, language := range []string{"en-US", "zh-CN"} {
		t.Run(language, func(t *testing.T) {
			part := func(name, start, end string) string {
				data, e := workspaceAsset(name, language)
				if e != nil {
					t.Fatal(e)
				}
				_, tail, ok := strings.Cut(string(data), start)
				if !ok {
					t.Fatal("missing " + start)
				}
				fn, _, ok := strings.Cut(tail, end)
				if !ok {
					t.Fatal("missing " + end)
				}
				return start + fn
			}
			script := part("detail.js", "function appendRegionCheck(", "function rc7RenderExitMonitorBody(") +
				part("app.js", "function verifiedSandboxExit(", "function markExitIP(") +
				part("app.js", "function exitForCurrentRoute(", "function sandboxExitRow(") +
				part("app.js", "function exitGeoText(", "function exitSummary(")
			script += `
const assert=require('node:assert/strict');
const el=(type,opts)=>({type,...opts,children:[],append(...args){this.children.push(...args)}});
const noteBox=text=>({text});
const sb={id:'box',status:'running',egress_id:'line'};
const live={sandbox_id:'box',egress_id:'line',source:'sandbox-strict',ip:'8.8.8.8',country_code:'JP',ok:true};
const region={state:'disputed',late:true};
const browser={...live,diagnostics:{region,sources:[{provider:'test.a',matched:true,result:'ok',country_code:'GB',elapsed_ms:11},{provider:'test.b',result:'http_error',http_status:429,elapsed_ms:100}]}};
const item={...live,surfaces:{browser},address_state:'matched'};
const state={sandboxes:[sb],exitMonitor:{by_sandbox:{box:item}},liveExit:{by_sandbox:{box:live}}};
const view=()=>{let body=el('div');appendRegionCheck(body,browser);return body.children};
let [caption,rows]=view();
assert.match(caption.text,process.argv[2]==='en-US'?/disagree.*21 seconds/:/有分歧.*21 秒/);
assert.equal(rows.open,true);assert.match(rows.children[0].text,/test.a.*GB/);assert.match(rows.children[1].text,/429/);
assert.equal(monitorFlagInfo(item),null);assert.equal(exitGeoText(live),"");
assert.equal(currentExitFlagInfo(sb),null);
region.state='insufficient';assert.equal(currentExitFlagInfo(sb),null);
region.state='confirmed';region.country_code='GB';assert.equal(currentExitFlagInfo(sb),null);
region.country_code='JP';assert.equal(monitorFlagInfo(item),live);assert.equal(exitGeoText(live),'JP');assert.equal(view()[1].open,false);
browser.stale=true;assert.equal(view().length,0);
browser.stale=false;browser.ok=false;assert.doesNotMatch(view()[0].text,/ · JP/);
`
			cmd := exec.CommandContext(t.Context(), node, "-", language)
			cmd.Stdin = strings.NewReader(script)
			if log, e := cmd.CombinedOutput(); e != nil {
				t.Fatalf("%v %.600s", e, log)
			}
		})
	}
}

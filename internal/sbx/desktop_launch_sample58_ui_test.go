package sbx

import (
	"os/exec"
	"strings"
	"testing"
)

// Exercise the served assets. No real desktop, proxy or requests are used.
func TestDesktopLaunchSample58UI(t *testing.T) {
	for _, lang := range []string{"zh-CN", "en-US"} {
		t.Run(lang, func(t *testing.T) {
			src, err := workspaceAsset("detail.js", lang)
			if err != nil {
				t.Fatal(err)
			}
			_, tail, ok := strings.Cut(string(src), "function rc7ExitStatusText(")
			if !ok {
				t.Fatal("missing desktop status")
			}
			part, _, ok := strings.Cut(tail, "const detailActionsPending =")
			if !ok {
				t.Fatal("missing exit section boundary")
			}
			cmd := exec.CommandContext(t.Context(), "node", "-", lang)
			cmd.Stdin = strings.NewReader("function rc7ExitStatusText(" + part + launchSample58UI)
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v: %.1500s", err, output)
			}
		})
	}
}

const launchSample58UI = `
const assert = require("node:assert/strict");
const en = process.argv[2] === "en-US";
const stamp = "2026-01-11T12:34:56Z";
const receipt = {checked_at:stamp, vendor_bytes:15001, matches:7, samples:24};
const status = {id:"claude-desktop", status:"not_verified", launch_sample:receipt,
  error:"CURRENT_CHECK", client_route:{samples:12, vendor_bytes_delta:true, vendor_bytes:0,
    route_epoch:"same-process", vendor_connections:8, route_verified:false}};
function el(tag, attrs, ...children) {
  return {attrs, children, append(node){ this.children.push(node) }};
}
const fmtTime = s=>s, fmtBytes = n=>n+" B", desktopLocaleSummary = ()=>"";
const launch = en ? "Route verified at launch, sign-in page unverified" : "启动时已核对线路，登录页未验证";
const idle = en ? "No new data received during this check" : "本次采样无新回包";
const render = props=>JSON.stringify(rc7ExitSurfaceRow({...status,...props}));
const row = render({});
for (const word of [launch, idle, stamp, "15001 B", "7 ", "24 ", "CURRENT_CHECK", "0/8",
    en ? "Claude Desktop · Unverified" : "Claude Desktop · 未验证"]) {
  assert.ok(row.includes(word), word);
}
assert.ok(!row.includes("is-ok"));
if (en) assert.ok(!/[\u4e00-\u9fff]/.test(row));
assert.equal(status.client_route.vendor_bytes, 0);
const bad = render({degraded:true, status:"degraded", error:"CONFLICT"});
assert.ok(bad.includes("CONFLICT") && bad.includes("is-degraded") && !bad.includes(idle));
for (const invalid of [{stale:true}, {id:"browser"}, {launch_sample:null},
    ...[{matches:0},{vendor_bytes:0},{samples:-1},{checked_at:"bad"}].map(f=>({launch_sample:{...receipt,...f}}))]) {
  assert.ok(!render(invalid).includes(launch));
}
let detailSeq=1;
const detail = {sb:{id:"box",status:"running",egress_id:"route"}};
const section = {isConnected:true, querySelector:()=>({isConnected:true})};
const $ = id=>id==="detail-dialog"?{open:true}:section;
const timers = new Map(), reads=[];
const setTimeout = (fn,ms)=>timers.set(ms,fn);
const getJSON = url=>{reads.push(url);return new Promise(()=>{})};
refreshAfterDesktopLaunch("box");
assert.equal(reads.length,1);
assert.deepEqual([...timers.keys()],[3500,13000]);
for (const tick of timers.values()) tick();
assert.deepEqual(reads, Array(3).fill("/api/exit-monitor?sandbox=box"));
const after = timers.get(13000);
detailMonitorChecks.set("box", {});
after();
detailMonitorChecks.delete("box");
detail.sb.id="other";
after();
detail.sb.id="box";
detail.sb.egress_id="different";
after();
detail.sb.egress_id="route";
detailSeq++;
after();
assert.equal(reads.length,3);
`

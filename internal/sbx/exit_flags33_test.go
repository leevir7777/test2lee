package sbx

import (
	"encoding/json"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"testing"
)

func TestExitFlags33Assets(t *testing.T) {
	base := startTestServer(t, &fakeBackend{})
	for path, mime := range map[string]string{
		"/": "text/html", "/flags.css": "text/css",
		"/flags/us.svg": "image/svg+xml", "/flags/jp.svg": "image/svg+xml",
		"/flags/LICENSE.txt": "text/plain", "/flags/SOURCE.txt": "text/plain",
	} {
		resp, err := http.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), mime) {
			t.Fatalf("%s response %d %s %v", path, resp.StatusCode, resp.Header.Get("Content-Type"), err)
		}
		if path == "/" {
			csp := resp.Header.Get("Content-Security-Policy")
			if !strings.Contains(csp, "img-src 'self'") || !strings.Contains(csp, "style-src 'self'") || !strings.Contains(string(data), "href=\"/flags.css\"") {
				t.Fatalf("flag CSS or self-only policy missing: %s", csp)
			}
		}
		if path == "/flags.css" && !strings.Contains(string(data), ".exit-country-flag") {
			t.Fatal("missing flag style")
		}
		if path == "/flags/LICENSE.txt" && !strings.Contains(string(data), "Panayiotis Lipiridis") {
			t.Fatal("license unavailable")
		}
	}
	t.Log("Embedded CSS, US and JP SVG, license and provenance served over loopback with same-origin CSP")
}

func TestExitFlags33Rendered(t *testing.T) {
	files, err := webFS.ReadDir("web/flags")
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	for _, file := range files {
		name := file.Name()
		if !strings.HasSuffix(name, ".svg") {
			continue
		}
		data, err := webFS.ReadFile("web/flags/" + name)
		if err != nil {
			t.Fatal(err)
		}
		src := strings.ToLower(string(data))
		if len(name) != 6 || !strings.Contains(src, "<svg") || strings.Contains(src, "<script") || strings.Contains(src, "<image") || strings.Contains(src, "<foreignobject") || strings.Contains(src, "javascript:") || strings.Contains(src, "href=\"http") {
			t.Fatalf("unexpected SVG: %s", name)
		}
		codes = append(codes, strings.TrimSuffix(name, ".svg"))
	}
	if len(codes) != 249 {
		t.Fatalf("expected 249 local flags, got %d", len(codes))
	}
	manifest, _ := json.Marshal(codes)
	for _, lang := range []string{"zh-CN", "en-US"} {
		t.Run(lang, func(t *testing.T) {
			asset := func(file string) string {
				b, err := workspaceAsset(file, lang)
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			part := func(src, start, end string) string {
				i := strings.Index(src, start)
				if i < 0 {
					t.Fatal("missing", start)
				}
				s, _, ok := strings.Cut(src[i:], end)
				if !ok {
					t.Fatal("missing", end)
				}
				return s
			}
			app, detail, admin := asset("app.js"), asset("detail.js"), asset("admin.js")
			code := "const expected=" + string(manifest) + ";\n" +
				part(app, "function selectedSandbox(", "function selectSandbox(") +
				part(app, "const exitFlagCodes =", "function renderSandboxes(") +
				part(app, "function renderLiveExitUI(", "async function loadExitMonitor(") +
				part(detail, "function exitPairNode(", "function rc7ExitStatusText(")
			if !strings.Contains(admin, "markExitIP(el('div', { class: 'cell-sub'") {
				t.Fatal("missing node card flag")
			}
			cmd := exec.Command("node", "-")
			cmd.Stdin = strings.NewReader(code + `
const assert=require("node:assert/strict");
assert.deepEqual([...exitFlagCodes].sort(),expected);
const STATUS_LABEL={running:"running",stopped:"stopped"};
const fmtTime=()=>"-",document={documentElement:{lang:"en-US"}};
function el(tag,attrs={},...children){
  const n={tag,attrs,children:[],classList:{add(){},remove(){},toggle(){}},dataset:{box:attrs["data-box"]},
   get textContent(){return this.children.map(c=>typeof c==="string"?c:c.textContent).join("")},
   set textContent(v){this.children=[v]},replaceChildren(...cs){this.children=cs},
   append(...cs){this.children.push(...cs)},addEventListener(){},getAttribute(k){return this.attrs[k]},
   querySelector(q){return this.querySelectorAll(q)[0]},
   querySelectorAll(q){return this.children.flatMap(c=>typeof c==="string"?[]:[
      ...((c.attrs.class||"").split(" ").includes(q.slice(1))?[c]:[]),...c.querySelectorAll(q)])}
  };
  if(attrs.text)n.textContent=attrs.text;
  n.append(...children);
  return n;
}
const nodes={}, $=id=>nodes[id] ||= el("div");
const sb={id:"a",name:"203.0.113.1",egress_id:"us",status:"running"};
const second={id:"b",name:"s",egress_id:"jp",status:"running"};
const info={source:"sandbox-strict",sandbox_id:"a",egress_id:"us",ip:"203.0.113.1",country_code:"US",status:"healthy",ok:true};
const other={...info,sandbox_id:"b",egress_id:"jp",ip:"2001:db8::1",country_code:"jp"};
const state={selectedId:"a",sandboxes:[sb,second],liveExit:{by_sandbox:{a:info,b:other}}};
const detail={sb};
function check(node,code){
 const flags=node.querySelectorAll(".exit-country-flag");
 assert.equal(flags.length,code?1:0);
 if (code) {
    assert.equal(flags[0].attrs.src,"/flags/"+code+".svg");
    const ip=code==="jp"?other.ip:info.ip;
    assert.ok(node.children[node.children.indexOf(flags[0])+1].startsWith(ip));
 }
}
renderSidebarSandboxes();
const sidebar=$("sidebar-sandboxes").querySelectorAll(".sidebar-sandbox-ip");
check(sidebar[0],"us"); check(sidebar[1],"jp");
check(sandboxExitRow(sb).querySelector(".sandbox-exit"),"us");
check(exitPairNode(info).querySelector(".pair-v"),"us");
function checkAll(code){
 renderLiveExitUI();
 for(const id of ["top-exit-ip","hero-exit-text","status-exit-text"])check($(id),code);
}
checkAll("us");
assert.ok($("top-exit-ip").children[0].includes(sb.name));
state.selectedId="b";checkAll("jp");
state.selectedId="a";
for(const diff of [{ok:false},{stale:true},{degraded:true},{source:"egress_node"},{source:"direct_unverified"},{egress_id:"other"},{sandbox_id:"b"},{country_code:"ZZ"},{country_code:"../us"},{country_code:""},{country_code:null},{country_code:0}]){
 state.liveExit.by_sandbox.a={...info,...diff};
 checkAll("");check(sidebar[0],"");check(sidebar[1],"jp");
}
state.liveExit.by_sandbox.a=info;checkAll("us");
const target={...info,address_state:"matched",surfaces:{},geo:"ignored"};
state.exitMonitor={by_sandbox:{a:target}};
checkAll("us");
target.ip=other.ip;checkAll("us");
assert.ok(!$("top-exit-ip").textContent.includes(other.ip));
target.checked_at="2026-12-20T00:00:00Z";info.checked_at="2026-12-20T00:00:01Z";checkAll("us");
target.degraded=true;renderLiveExitUI();
assert.ok(!$("top-exit-ip").textContent.includes(other.ip));
assert.ok($("top-exit-dot").className.includes("warn"));
assert.equal(target.ip,other.ip);
target.ip=info.ip;target.degraded=true;renderLiveExitUI();check($("top-exit-ip"),"");
state.liveExit.unavailable=true;checkAll("");check(sidebar[0],"");
console.log("249 ISO codes match embedded assets; sidebar, main list, details, header, hero, footer and monitor verified. Invalid, stale, mismatched and unavailable data clear flags.");
`)
			b, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("render: %v %.1500s", err, b)
			}
			t.Log(strings.TrimSpace(string(b)))
		})
	}
}

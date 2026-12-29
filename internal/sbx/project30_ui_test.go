package sbx

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Exercise the actual localized renderer against in-memory controls without
// connecting to a backend, a real browser, or an installed editor.
func TestProject30Interface(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js needed for localized renderer test")
	}
	for _, lang := range []string{"zh-CN", "en-US"} {
		t.Run(lang, func(t *testing.T) {
			body, err := workspaceAsset("admin.js", lang)
			if err != nil {
				t.Fatal(err)
			}
			app, err := workspaceAsset("app.js", lang)
			if err != nil {
				t.Fatal(err)
			}
			segment := func(text, start, end string) string {
				a, b := strings.Index(text, start), strings.Index(text, end)
				if a < 0 || b <= a {
					t.Fatal("missing renderer", start)
				}
				return text[a:b]
			}
			src := segment(string(app), "function hasFeature(", "function selectedTools(") +
				segment(string(body), "function projectRebindButton(", "async function projectDeleteConfirm(") +
				segment(string(body), "function renderAssets(", "window.DETAIL_RENDERERS =") + `
const assert = require("node:assert/strict");
const controls=[],actions=[],inputs=[],posts=[];
const sandbox={id:"fake sandbox",status:"running"},D=()=>sandbox,renderMountsSection=()=>{};
let active;
const el=(tag,attrs,...kids)=>{
  const e={attrs,kids,append(...items){this.kids.push(...items)},replaceChildren(...items){this.kids=items;active=items}};
  return e;
};
const btn=(label,fn)=>{const button={label,click(){return fn({currentTarget:button})}};actions.push(button);return button};
const input=(value,label)=>{const field={value,label};inputs.push(field);return field};
const field=(x,y)=>y,section=(...kids)=>kids,note=x=>x,pill=x=>x,fmtBytes=x=>x+" B";
const row=(...kids)=>{controls.push(kids);return kids};
const toast=()=>{},busyBtn=(_,p)=>p;
const jpost=async(url,data)=>{posts.push({url,data});return {message:"ok"}};
const requests=[];
const jget=url=>new Promise(resolve=>requests.push({url,resolve}));
const tick=()=>new Promise(resolve=>setImmediate(resolve));
let nativeInput=async()=>"/workspace/moved";
(async()=>{
  renderAssets(el("div",{}));
  assert.equal(requests.length,1);
  requests.shift().resolve({files:[{name:"folder",is_dir:true,bytes:4096},{name:"empty",is_dir:false,bytes:0},{name:"legacy",dir:false,size:43}]});
  await tick();
  assert.equal(controls.length,3);
  assert.notEqual(controls[0][0],controls[1][0]);
  assert.equal(controls[0][2].attrs.text,"");
  assert.equal(controls[1][2].attrs.text,"0 B");
  assert.equal(controls[2][2].attrs.text,"43 B");
  controls[0][3].click();
  const enter=requests.shift();
  assert.ok(enter.url.endsWith("/files?dir=%2Fworkspace%2Ffolder"));
  enter.resolve({files:[{name:"first",bytes:5},{name:"last",bytes:4}]});
  await tick();
  assert.equal(inputs[2].value,"/workspace/folder");
  controls[3][3].click();
  controls[4][3].click();
  const first=requests.shift(),last=requests.shift();
  assert.ok(last.url.endsWith("/file?path=%2Fworkspace%2Ffolder%2Flast"));
  last.resolve({content:"last"});await tick();
  first.resolve({content:"stale"});await tick();
  assert.equal(active[2].attrs.text,"last");
  assert.equal(inputs[1].value,"/workspace/folder/last");
  await actions.find(b=>b.label.includes("VS Code")).click();
  assert.equal(posts[0].url,"/api/sandboxes/fake%20sandbox/editor");
  assert.equal(posts[0].data.path,"/workspace/folder/last");
  active[0].click();
  assert.equal(requests.shift().url,enter.url);
  let redraw=0;
  const b=projectRebindButton({id:"p 1",guest_path:"/workspace/old"},()=>redraw++);
  await b.click();
  assert.equal(posts[1].url,"/api/projects/p%201/rebind");
  assert.deepEqual(posts[1].data,{expected_path:"/workspace/old",guest_path:"/workspace/moved"});
  assert.equal(redraw,1);
  assert.equal(/[\u4e00-\u9fff]/.test(b.label),process.argv[2]==="zh-CN");
  nativeInput=async()=>null;
  await b.click();
  assert.equal(posts.length,2);
  // A browser-only environment must not expose the terminal shortcut here.
  inputs.length=actions.length=0;
  sandbox.features=["browser"];
  renderAssets(el("div",{}));
  assert.equal(inputs.length,2);
  assert.equal(actions.length,3);
  assert.ok(actions.some(b=>b.label.includes("VS Code")));
})().catch(e=>{console.error(e);process.exitCode=1});
`
			dir := t.TempDir()
			entry := filepath.Join(dir, "project.cjs")
			ui := filepath.Join(dir, "admin.js")
			if err := os.WriteFile(entry, []byte(src), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(ui, body, 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			for _, args := range [][]string{{"--check", ui}, {entry, lang}} {
				c := exec.CommandContext(ctx, node, args...)
				c.Dir = dir
				if out, err := c.CombinedOutput(); err != nil {
					t.Fatalf("%v %.500s", err, out)
				}
			}
		})
	}
}

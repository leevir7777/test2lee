package sbx

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	bookmark46Live   = `{"roots":{"bookmark_bar":{"type":"folder","children":[{"type":"url","name":"old","url":"https://old.example/"}]}}}`
	bookmark46Empty  = `{"roots":{"bookmark_bar":{"type":"folder","children":[]}}}`
	bookmark46Import = `<DL><A HREF="https://new.example/">new</A></DL>`
)

func bookmark46Setup(t *testing.T) (*Service, string, string) {
	t.Helper()
	s := newFeatureService(t)
	s.Paths.Roaming = t.TempDir()
	id := newFeatureSandbox(t, s, "").ID
	return s, id, s.bookmarkFile(id)
}

func bookmark46Write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

func bookmark46Read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestBookmark46Recovery(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct{ name, data string }{
		{"missing", ""}, {"zero bytes", ""}, {"corrupt", "{"}, {"null", "null"},
		{"wrong root", `{"roots":{"bookmark_bar":false}}`},
		{"bad folder", `{"roots":{"bookmark_bar":{"type":"folder","children":"invalid"}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, id, file := bookmark46Setup(t)
			if tc.name != "missing" {
				bookmark46Write(t, file, tc.data)
			}
			report, err := s.GetBookmarks(id)
			if err != nil || report.Available || (tc.name == "missing") != (report.Source == "missing") {
				t.Fatalf("initial source=%q available=%v err=%v", report.Source, report.Available, err)
			}
			bookmark46Write(t, file+".bak", bookmark46Live)
			report, err = s.GetBookmarks(id)
			if err != nil || report.Source != "backup" || !report.Available || report.Count != 1 {
				t.Fatalf("backup unavailable: %+v %v", report, err)
			}
			if _, _, err := s.ExportBookmarks(ctx, id); err == nil {
				t.Fatal("backup exported as a current profile")
			}
			if _, err := s.ImportBookmarks(ctx, id, bookmark46Import); err == nil {
				t.Fatal("import replaced damaged profile")
			}
			if tc.name == "missing" {
				if _, err := os.Stat(file); !os.IsNotExist(err) {
					t.Fatal("missing primary was replaced")
				}
			} else if bookmark46Read(t, file) != tc.data {
				t.Fatal("primary changed")
			}
			if bookmark46Read(t, file+".bak") != bookmark46Live {
				t.Fatal("recovery backup changed")
			}
		})
	}
}

func TestBookmark46PreserveHistory(t *testing.T) {
	s, id, file := bookmark46Setup(t)
	ctx := context.Background()
	bookmark46Write(t, file, bookmark46Live)
	bookmark46Write(t, file+".bak", bookmark46Empty)
	dir := s.bookmarkBackupDir(id)
	legacy := filepath.Join(dir, "Bookmarks-20250101.bak")
	bookmark46Write(t, legacy, "legacy")
	// Exercise the same timestamp deterministically, without a clock race.
	var first string
	for _, text := range []string{"one", "two"} {
		path, err := s.saveBookmarkArchive(id, "Bookmarks-20250101-*.bak", []byte(text))
		if err != nil || path == first || bookmark46Read(t, path) != text {
			t.Fatalf("archive collision: %s %v", path, err)
		}
		if first == "" {
			first = path
		}
	}
	before, path, err := s.ExportBookmarks(ctx, id)
	if err != nil || !strings.Contains(before, "https://old.example/") {
		t.Fatalf("first export: %v", err)
	}
	rep, err := s.ImportBookmarks(ctx, id, bookmark46Import)
	if err != nil || rep.Source != "primary" || rep.Count != 2 || rep.Added != 1 {
		t.Fatalf("merge: %+v %v", rep, err)
	}
	after, path2, err := s.ExportBookmarks(ctx, id)
	if err != nil || path2 == path || !strings.Contains(after, "https://new.example/") || !strings.Contains(after, "https://old.example/") {
		t.Fatalf("second export: %v", err)
	}
	if _, err := s.GeneratedDownloadURL(path2); err != nil {
		t.Fatal(err)
	}
	if bookmark46Read(t, path) != before || bookmark46Read(t, legacy) != "legacy" || bookmark46Read(t, first) != "one" || bookmark46Read(t, file+".bak") != bookmark46Live {
		t.Fatal("old bookmark generation overwritten")
	}
	history := map[string]bool{}
	for _, name := range rep.Backups {
		if filepath.Ext(name) == ".bak" {
			history[bookmark46Read(t, filepath.Join(dir, name))] = true
		}
	}
	if !history[bookmark46Live] || !history[bookmark46Empty] {
		t.Fatal("original main file or previous browser backup not archived")
	}
	current := bookmark46Read(t, file)
	again, err := s.ImportBookmarks(ctx, id, bookmark46Import)
	if err != nil || again.Added != 0 || again.Duplicates != 1 || len(again.Backups) != len(rep.Backups)+1 {
		t.Fatalf("duplicate import altered history: %+v %v", again, err)
	}
	if bookmark46Read(t, file) != current || bookmark46Read(t, file+".bak") != bookmark46Live {
		t.Fatal("duplicate-only import rewrote current data or recovery copy")
	}
}

func TestBookmark46FailedArchive(t *testing.T) {
	s, id, file := bookmark46Setup(t)
	bookmark46Write(t, file, bookmark46Live)
	bookmark46Write(t, file+".bak", bookmark46Empty)
	bookmark46Write(t, s.bookmarkBackupDir(id), "blocked")
	if _, err := s.ImportBookmarks(context.Background(), id, bookmark46Import); err == nil {
		t.Fatal("import ignored backup error")
	}
	if bookmark46Read(t, file) != bookmark46Live || bookmark46Read(t, file+".bak") != bookmark46Empty {
		t.Fatal("changed personal data after archive failure")
	}
}

func TestBookmark46ProfileLock(t *testing.T) {
	s, id, file := bookmark46Setup(t)
	bookmark46Write(t, file, bookmark46Live)
	dir := s.Paths.BrowserDir(id)
	unlock, err := acquireBrowserProfileLock(dir, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	_, _, exportErr := s.ExportBookmarks(context.Background(), id)
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	if exportErr == nil {
		t.Fatal("export ignored profile lock")
	}
	if err := saveBrowserCloseState(dir, &BrowserCloseState{SandboxID: id, OperationID: "qa46", Phase: BrowserPhasePending, Revision: 1}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ExportBookmarks(context.Background(), id); err == nil {
		t.Fatal("export while close unconfirmed")
	}
	if _, err := s.ImportBookmarks(context.Background(), id, bookmark46Import); err == nil {
		t.Fatal("import while close unconfirmed")
	}
	if _, err := os.Stat(s.bookmarkBackupDir(id)); !os.IsNotExist(err) {
		t.Fatal("blocked export created a backup")
	}
}

func TestBookmark46UI(t *testing.T) {
	for _, lang := range []string{"zh-CN", "en-US"} {
		t.Run(lang, func(t *testing.T) {
			raw, err := workspaceAsset("admin.js", lang)
			if err != nil {
				t.Fatal(err)
			}
			js := string(raw)
			start, end := strings.Index(js, "function bookmarkView("), strings.Index(js, "function renderAssets(")
			if start < 0 || end <= start || strings.Count(js, "= bookmarkView(id, bkR, bR)") != 2 {
				t.Fatal("both panels must share bookmark state")
			}
			code := js[start:end] + `
const assert=require("node:assert/strict"), en=process.argv[2]==="en-US"
const st={sandbox_id:"a",open:false,capabilities:{bookmarks_reliable:true,can_mutate_profile:true}}
const bk={sandbox_id:"a",source:"primary",available:true,count:0,bookmarks:[]}
function check(b,s,canImport,canExport,count){
  const v=bookmarkView("a",{bookmarks:{...bk,...b}},{browser:{...st,...s}})
  assert.deepEqual([v.canImport,v.canExport,v.items.length],[canImport,canExport,count])
  if(en)assert.doesNotMatch(v.summary+v.stateText,/[\u3400-\u9fff]/)
  if(!canExport)assert.doesNotMatch(v.summary,/Current bookmarks|当前书签/)
  return v
}
assert.match(check({},{},true,true,0).summary,/0/)
check({count:1,bookmarks:[{}]},{},true,true,1)
check({source:"missing",available:false},{},true,false,0)
check({source:"unreadable",available:false},{},false,false,0)
assert.match(check({source:"backup",count:1,bookmarks:[{}]},{},false,false,1).summary,/Bookmarks\.bak/)
for(const s of [{open:true},{closing:true},{pending:true},{phase:"failed"},{unknown:true},{capabilities:{}},{sandbox_id:"b"},{error:"fail"}]){
 check({count:1,bookmarks:[{}]},s,false,false,0)
}
for(const b of [{error:"io"},{source:undefined},{available:false},{count:7},{sandbox_id:"b"}])check(b,{},false,false,0)

const detail={sb:{id:"a"}},D=()=>detail.sb
let report,status,labels,buttons
const jget=async path=>path.endsWith("/browser")?{browser:status}:{bookmarks:report}
function el(tag,props,...kids){
  if(props?.text)labels.push(props.text)
  return {kids,isConnected:true,append(...more){this.kids.push(...more)},replaceChildren(...next){this.kids=next;this.updated=true}}
}
function btn(label){return buttons[label]={}}
function note(text){labels.push(text)}
function select(){}
function section(){}
function row(){}
function field(){}
function textarea(){return {}}
;(async ()=>{
 for(const panel of [renderBrowserOps,renderBookmarks]){
  const ops=panel===renderBrowserOps
  const save=en?(ops?"Export bookmarks":"Export bookmarks as HTML"):(ops?"导出书签":"导出书签 HTML")
  const load=en?(ops?"Import selected bookmark file":"Import"):(ops?"导入所选书签文件":"导入")
  for(const [b,s,imp,exp] of [
    [{},{},true,true], [{source:"missing",available:false},{},true,false],
    [{source:"unreadable",available:false},{},false,false],
    [{source:"backup",bookmarks:[{name:"backup"}],count:1},{},false,false],
    [{},{open:true},false,false], [{sandbox_id:"b"},{},false,false]
  ]){
   report={...bk,...b};status={...st,...s};labels=[];buttons={}
   const body=el("main")
   panel(body)
   await new Promise(resolve=>setImmediate(resolve))
   assert.equal(body.kids[0].updated,true)
   assert.equal(!buttons[save].disabled,exp)
   assert.equal(!buttons[load].disabled,imp)
   assert.ok(labels.includes(bookmarkView("a",{bookmarks:report},{browser:status}).summary))
  }
  const stale=el("main")
  panel(stale)
  detail.sb.id="b"
  await new Promise(resolve=>setImmediate(resolve))
  assert.equal(stale.kids[0].updated,undefined)
  detail.sb.id="a"
 }
})().catch(err=>{console.error(err);process.exitCode=1})
`
			cmd := exec.Command("node", "-", lang)
			cmd.Stdin = strings.NewReader(code)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
		})
	}
}

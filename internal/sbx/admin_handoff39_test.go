package sbx

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdmin39UpdateHandoff(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("node required")
	}
	for _, lang := range []string{"zh-CN", "en-US"} {
		t.Run(lang, func(t *testing.T) {
			buf, err := workspaceAsset("admin.js", lang)
			if err != nil {
				t.Fatal(err)
			}
			script := string(buf)
			part := func(a, b string) string {
				i := strings.Index(script, a)
				j := strings.Index(script, b)
				if i < 0 || j <= i {
					t.Fatalf("missing UI block %s", a)
				}
				return script[i:j]
			}
			if strings.Contains(script, "已暂存待重启") || strings.Contains(script, "Staged, restart required") || strings.Contains(script, "+ u.db_confirm_token") {
				t.Fatal("premature exit label or confirmation secret exposed")
			}
			js := `const assert=require("node:assert/strict")
   const actions={},toasts=[]
   let finish,abort,refreshed=0
   function jpost(route){return new Promise((a,b)=>{finish=a;abort=b})}
   function busyBtn(b,p){return p}
   function capBtn(l,k,fn){actions[k]=fn}
   function el(){return {append(){}}}
   function toast(...args){toasts.push(args)}
   function renderAdmin(){refreshed++}
   ` + part("const prepareNotice =", "const handoff =") + part("const updateActions =", "const backupRows =") + `
   ;(async ()=>{
      const en=process.argv[2]==="en-US"
      const info={state:"staged",trusted:true}
      assert.match(handoffNotice(info,{can_launch:true}),en?/wait for confirmation/ : /等到确认提示/)
      assert.equal(handoffNotice(info,{can_launch:false}),"")
      assert.equal(handoffNotice({...info,trusted:false},{can_launch:true}),"")
      assert.equal(handoffNotice({...info,error:"failed"},{can_launch:true}),"")
      assert.match(handoffNotice(info,{active_job_id:"one",active_phase:"launching"}),en?/Keep Lee Sandbox open/ : /保持工作台打开/)
      let pending=actions.launch({currentTarget:{}})
      assert.equal(toasts.length,0)
      abort(new Error("early exit"))
      await pending
      assert.deepEqual(toasts,[["early exit",true]])
      assert.equal(refreshed,1)
      pending=actions.launch({currentTarget:{}})
      assert.equal(toasts.length,1)
      finish({message:"ok"})
      await pending
      assert.equal(toasts.length,2)
      assert.match(toasts[1][0],en?/updater is ready/ : /更新程序已确认就绪/)
      assert.equal(refreshed,2)
   })().catch(e=>{console.error(e);process.exitCode=1})
`
			p := filepath.Join(t.TempDir(), "handoff.cjs")
			if err := os.WriteFile(p, []byte(js), 0600); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.CommandContext(t.Context(), node, p, lang).CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
		})
	}
}

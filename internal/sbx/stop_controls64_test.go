package sbx

import (
	"os/exec"
	"strings"
	"testing"
)

func TestStopControls64(t *testing.T) {
	for _, lang := range []string{"zh-CN", "en-US"} {
		t.Run(lang, func(t *testing.T) {
			section := func(name, start, end string) string {
				data, err := workspaceAsset(name, lang)
				if err != nil {
					t.Fatal(err)
				}
				_, body, ok := strings.Cut(string(data), start)
				if !ok {
					t.Fatal(start)
				}
				code, _, ok := strings.Cut(body, end)
				if !ok {
					t.Fatal(end)
				}
				return start + code
			}
			script := section("app.js", "async function runAction(", "function deleteSandbox(") + section("admin.js", "const batch = async", "sbToolbar = el(")
			cmd := exec.Command("node", "-")
			cmd.Stdin = strings.NewReader(script + `
const assert=require('node:assert/strict');
const sb={id:'alpha',status:'stopped',name:'test'},state={busy:new Map(),sandboxes:[sb]},sbSel=new Set(['alpha','beta']),detailActionsPending=new Set();
let progressSequence=0,outcomes=[],posted=0,closed=0;
const ui={},$=key=>ui[key]||={close(){closed++}};
const nop=()=>{},appendLog=nop,progressLog=nop,renderSandboxes=nop,renderSidebarSandboxes=nop,updatePollHint=nop,selectSandbox=nop,toast=nop,refresh=async()=>{};
const setBusy=id=>state.busy.set(id,true),clearBusy=id=>state.busy.delete(id);
function openProgress(title,sub){assert.match(sub,/WSL/);progressSequence++;return ()=>true}
function finishProgress(title,sub,ok){outcomes.push(ok)}
async function postStream(url){
  assert.equal(url,'/api/sandboxes/alpha/stop');
  posted++;
  if(posted===1)throw {payload:{cancelled:true}};
  if(posted===2)throw Error('not verified');
  return {ok:true};
}
async function jpost(url,body){
  posted++;
  assert.deepEqual(body,{action:'stop',ids:['alpha','beta']});
  return {results:[{id:'alpha',ok:true},{id:'beta',ok:false,error:'busy'}]};
}
(async()=>{
  await Promise.all([runAction(sb,'stop'),runAction(sb,'stop')]);
  assert.equal(posted,1);assert.equal(closed,1);assert.deepEqual(outcomes,[]);
  await runAction(sb,'stop');
  assert.deepEqual(outcomes,[false]);
  await $('progress-retry').onclick();
  assert.deepEqual(outcomes,[false,true]);
  await Promise.all([batch('stop','stop'),batch('stop','stop')]);
  assert.equal(posted,4);assert.deepEqual(outcomes,[false,true,false]);
  assert.deepEqual([...sbSel],['beta']);assert.equal(state.busy.size,0);
})().catch(e=>{console.error(e);process.exitCode=1});
`)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v %s", err, out)
			}
		})
	}
}

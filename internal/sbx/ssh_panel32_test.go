package sbx

import (
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"testing"
)

func TestSSHPanel32(t *testing.T) {
	for _, lang := range []string{"zh-CN", "en-US"} {
		t.Run(lang, func(t *testing.T) {
			base := startTestServer(t, &english17Backend{fakeBackend: &fakeBackend{}, prefs: Prefs{Language: lang}})
			res, err := http.Get(base + "/detail.js?lang=" + lang)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			raw, err := io.ReadAll(res.Body)
			if err != nil || res.StatusCode != 200 {
				t.Fatal("script unavailable")
			}
			_, code, ok := strings.Cut(string(raw), "function renderKeysSection(")
			if !ok {
				t.Fatal("missing section")
			}
			code, _, ok = strings.Cut(code, "function loadingBox(")
			if !ok {
				t.Fatal("end of keys section")
			}
			cmd := exec.Command("node", "-")
			cmd.Stdin = strings.NewReader(fmt.Sprintf("const lang=%q;\n", lang) + `
const assert = require("node:assert/strict");
let detailSeq=1, detail={sb:{id:'A',status:'stopped'},tab:'keys'};
let box,cb,saveResolve,sends=0,paint=0,notice='',payload;
function el(name,attrs,...children) {
 return {name,attrs,children,append(...args){this.children.push(...args)},replaceChildren(...args){this.children=args},querySelectorAll(){return []}};
}
const loadingBox=()=>box=el('box',{}), section=(...args)=>el('section',{},...args);
const loadFeature=(node,u,draw)=>{assert.equal(u,"/api/sandboxes/A/keys");cb=draw};
const noteBox=(text)=>el('note',{text}),actionButton=(text,click)=>el('button',{text,click});
const renderDetail=()=>paint++,toast=text=>notice=text;
const postJSON=(u,item)=>{assert.equal(u,"/api/sandboxes/A/keys");sends++;payload=item;return new Promise(r=>saveResolve=r)};
function flatten(n){return n==null?[]:[n,...(n.children||[]).flatMap(flatten)]}
const key={file:'one.pub',name:'one',synced:true}, data={keys:[key],pending:true,missing_count:1,config:{synced:true,exists:false},git:{}};
function load(x){
 renderKeysSection(el('root',{}));cb({keys:x});
 return flatten(box)
}
function renderKeysSection(` + code + `
(async()=>{
 let nodes=load(data);
 const buttons=nodes.filter(n=>n.name==='button');
 assert.equal(buttons[0].attrs.text,lang==='en-US'?'Remove missing selections':'撤回缺失项');
 assert(nodes.some(n=>n.name==='input'&&n.attrs.type==='checkbox'&&n.attrs.disabled));
 assert(nodes.some(n=>n.name==='note'&&n.attrs.text.includes(lang==='en-US'?'Previous access':'原来的访问设置')));
 const first=buttons[0].attrs.click();buttons[0].attrs.click();assert.equal(sends,1);
 assert.deepEqual(payload,{action:'sync',keys:['one.pub'],config:false});
 saveResolve({keys:{pending:true}});await first;
 assert.equal(paint,1);assert(notice.includes(lang==='en-US'?'pending':'尚未生效'));
 detail.sb.status='running';
 nodes=load({...data,config:{exists:true,synced:true},missing_count:0});
 let retry=nodes.find(n=>n.name==='button');
 assert.equal(retry.attrs.text,lang==='en-US'?'Retry SSH changes':'重新应用 SSH 设置');
 let second=retry.attrs.click();assert.equal(payload.config,true);detailSeq++;detail.sb.id="B";
 saveResolve({keys:{pending:false}});await second;assert.equal(paint,1);assert.equal(sends,2);
 retry.attrs.click();assert.equal(sends,2);
})().catch(e=>{console.error(e);process.exitCode=1})`)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("keys panel: %s", out)
			}
		})
	}
}

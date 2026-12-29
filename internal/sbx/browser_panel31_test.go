package sbx

import (
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"testing"
)

func TestBrowserCheck31Panel(t *testing.T) {
	for _, lang := range []string{"zh-CN", "en-US"} {
		t.Run(lang, func(t *testing.T) {
			base := startTestServer(t, &english17Backend{fakeBackend: &fakeBackend{}, prefs: Prefs{Language: lang}})
			res, err := http.Get(base + "/detail.js?lang=" + lang)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			body, e := io.ReadAll(res.Body)
			if e != nil || res.StatusCode != 200 {
				t.Fatal("missing script")
			}
			_, code, ok := strings.Cut(string(body), "const browserCheckRunning = new Map();")
			if !ok {
				t.Fatal("missing section")
			}
			code, _, ok = strings.Cut(code, "function renderBrowserTab(")
			if !ok {
				t.Fatal("missing boundary")
			}
			_, header, ok := strings.Cut(string(body), "const detailActionsPending = new Set();")
			if !ok {
				t.Fatal("missing header")
			}
			header, _, ok = strings.Cut(header, "async function runDetailAction(")
			if !ok {
				t.Fatal("missing end of header")
			}
			checker := exec.Command("node", "-")
			checker.Stdin = strings.NewReader(fmt.Sprintf("const language=%q;\n", lang) + `
const assert=require('node:assert/strict');
function el(name,attrs,...children){
 const node={name,attrs,children,isConnected:true,disabled:!!attrs.disabled,append(...a){this.children.push(...a)},addEventListener(event,fn){this[event]=fn},replaceChildren(...a){this.children=a}};
 return node;
}
let detailSeq=3,detail={sb:{id:'A',status:'running'},tab:'browser'};
const pair=(k,v)=>[k,v],noteBox=(text,type)=>({text,type}),section=(name,blurb,controls,status)=>[name,blurb,controls.children[0],status,controls.children[1]];
const browserCheckRunning = new Map();
` + code + `
(async()=>{
 let calls=0, resolve;
 global.postJSON=(u,o)=>{assert.equal(u,'/api/sandboxes/A/browser/check');assert.deepEqual(o,{confirm:true});calls++;return new Promise(r=>resolve=r)};
 const [head,blurb,b,info]=browserCheckSection(detail.sb);
 if(language==='en-US'){assert.equal(head,"Browser exit check");assert.equal(b.attrs.text,"Check both pages")}else assert.equal(head,"浏览器出口实测");
 assert.equal(b.disabled,false);b.click();b.click();assert.equal(calls,1);assert.ok(b.disabled);
 const [,,again,same]=browserCheckSection(detail.sb);
 assert.equal(again.disabled,true);
 const both={ok:true,state:"matched",baseline_ok:true,pages:[{state:"matched",http:200},{state:"matched",http:200}]};
 resolve(both);await new Promise(r=>setImmediate(r));assert.equal(again.disabled,false);assert.equal(browserCheckRunning.size,0);
 for(const r of [both,{...both,pages:[both.pages[0],{state:"no_document"}]},{...both,baseline_ok:false},{...both,pages:[{state:"matched",http:403},both.pages[1]]}]){
 const result=browserCheckDetails(r);
 assert.equal(result.children[0].type,r===both?'':'warn');
 if(language==='en-US')assert.ok(!/[\u4e00-\u9fff]/.test(JSON.stringify(result)));
 }
 const word=(cn,en)=>language==='en-US'?en:cn;
 const valid=word('有效页面','Pages with a valid IP'),matched=word('基准匹配','Baseline matches');
 const missing={ok:false,state:'incomplete',baseline_ok:false,baseline_error:'timeout',baseline_attempts:3,
   pages:Array(2).fill({state:'no_baseline',http:200,first_ms:123}),elapsed_ms:31415};
 function inspect(data,extended=false){
   const [summary,rows]=browserCheckDetails(data,extended).children;
   assert.equal(summary.type,'warn');
   if(language==='en-US')assert.ok(!/[\u4e00-\u9fff]/.test(JSON.stringify([summary,rows])));
   return {title:summary.text,rows:Object.fromEntries(rows.children)};
 }
 const two=inspect(missing);
 assert.ok(two.title.includes(valid+' 2/2') && two.title.includes(word('暂无法与基准比对','No baseline for comparison')));
 assert.ok(!two.title.includes('0/2') && !two.title.includes(matched));
 const independent=word('独立代理检测','Independent proxy check');
 assert.ok(two.rows[independent].includes(word('基准查询超时','Baseline check timed out')));
 assert.ok(two.rows[independent].includes(word('基准请求次数','Baseline requests')+' 3'));
 assert.equal(two.rows[word('检查总耗时','Total check time')],'31415 ms');
 for(const key of ['api.ipify.org','ipinfo.io']){
   assert.ok(two.rows[key].includes('HTTP 200') && two.rows[key].includes(word('首字节','First byte')+' 123 ms'));
   assert.doesNotMatch(two.rows[key],/超时|time[ d]*out/i);
 }
 const none=inspect({...missing,pages:Array(2).fill({state:'no_document'})});
 assert.ok(none.title.includes(valid+' 0/2'));
 const failures={
   timeout:word('浏览器报告连接超时','Browser reported a connection timeout'),
   observation_timeout:word('核验时间内未收到导航结果','Check ended before navigation completed'),
   empty_response:word('连接已关闭，站点未返回应答','Connection closed without a response'),
   certificate_error:word('站点证书校验失败','Site certificate check failed'),
   proxy_failed:word('代理连接或隧道建立失败','Proxy connection or tunnel failed'),
   document_unavailable:word('已收到导航结果，页面仍不可读','Navigation completed but the page could not be read'),
   inspection_failed:word('无法读取浏览器检查结果','Browser inspection unavailable'),
 };
 for(const [error_class,message] of Object.entries(failures)){
   const failed=inspect({...both,pages:[{state:'no_document',error_class,navigation_ms:18654},{state:'no_document',error_class,http:403}]});
   assert.ok(failed.rows['api.ipify.org'].includes(message) && failed.rows['api.ipify.org'].includes('18654 ms'));
   assert.ok(!failed.rows['ipinfo.io'].includes(message) && failed.rows['ipinfo.io'].includes('HTTP 403'));
   assert.ok(failed.title.includes(valid+' 0/2'));
 }
 const rawError=inspect({...both,pages:[{state:'no_document',error_class:'private-text',phase:'private-text',navigation_ms:'private-text'}]});
 assert.ok(!JSON.stringify(rawError).includes('private-text'));
 const denied=inspect({...both,pages:[{state:'no_document',http:403},{state:'http_error',http:429}]});
 assert.ok(denied.title.includes(valid+' 0/2') && denied.title.includes(matched+' 0/2'));
 assert.ok(denied.rows['api.ipify.org'].includes(word('站点拒绝请求','Site rejected the request')) && denied.rows['api.ipify.org'].includes('HTTP 403'));
 assert.ok(denied.rows['ipinfo.io'].includes(word('站点限流','Site rate limit reached')) && denied.rows['ipinfo.io'].includes('HTTP 429'));
 assert.doesNotMatch(JSON.stringify(denied),/超时|time[ d]*out/i);
 const five=inspect({...both,state:'different',pages:['matched','different','mixed_family','settings_changed','invalid_document'].map(state=>({http:200,state}))},true);
 assert.ok(five.title.includes(valid+' 4/5') && five.title.includes(matched+' 1/5'));
 const partial=inspect({...missing,pages:[both.pages[0],{http:200,state:'invalid_document'}],baseline_error:'local-sensitive-data'});
 assert.ok(partial.title.includes(valid+' 1/2'));
 assert.doesNotMatch(JSON.stringify(partial),/local-sensitive-data|出口、语言和时区均匹配|Exit, language and time zone match/);
 for(const cause of ['protocol_error','auth_failed','auth_required','auth_open','response_mismatch','dns_failed','tls_failed','upstream_unreachable','proxy_absent','proxy_unverified','cancelled','probe_unavailable','origin_rejected']){
   const item=inspect({...missing,baseline_error:cause});
   assert.ok(!item.rows[independent].includes(word('未核实','Unverified')));
   assert.doesNotMatch(JSON.stringify(item),/超时|time[ d]*out/i);
 }
 b.click();assert.equal(calls,2);detailSeq++;detail.sb={id:'B',status:'stopped'};resolve(both);await new Promise(r=>setImmediate(r));
 assert.equal(info.children[0].name,undefined);
 const [,,stopped]=browserCheckSection(detail.sb);assert.equal(stopped.disabled,true);stopped.click();assert.equal(calls,2);
 detailSeq++;detail.sb={id:'A',status:'running'};
 const [,,run,watch]=browserCheckSection(detail.sb);run.click();assert.equal(calls,3);
 detail.sb.status='stopped';resolve(both);await new Promise(r=>setImmediate(r));
 assert.equal(watch.children.length,0);assert.ok(run.disabled);
 detail.sb={id:'A',status:'running'};
 const [,,againA]=browserCheckSection(detail.sb);againA.click();assert.equal(calls,4);
 detailSeq++;detail.sb={id:'A',status:'stopped'};
 const [,,off,offInfo]=browserCheckSection(detail.sb);assert.ok(off.disabled);assert.equal(offInfo.children.length,0);
 detailSeq++;detail.sb={id:'A',status:'running'};
 const [,,restarted,fresh]=browserCheckSection(detail.sb);assert.ok(restarted.disabled);
 resolve(both);await new Promise(r=>setImmediate(r));
 assert.equal(offInfo.children.length,0);assert.equal(fresh.children.length,0);assert.equal(restarted.disabled,false);
 restarted.click();assert.equal(calls,5);resolve(both);await new Promise(r=>setImmediate(r));
 assert.equal(fresh.children[0].name,'div');assert.equal(browserCheckRunning.size,0);
 const [,,small,s5,more]=browserCheckSection(detail.sb);
 global.postJSON=(u,o)=>{assert.equal(u,'/api/sandboxes/A/browser/check');assert.deepEqual(o,{confirm:true,extended:true});return new Promise(r=>resolve=r)};
 more.click();assert.equal(small.disabled,true);assert.equal(more.disabled,true);
 resolve(both);await new Promise(r=>setImmediate(r));
 assert.equal(s5.children[0].children[0].type,'warn');
 more.click();resolve({...both,pages:Array(5).fill(both.pages[0])});await new Promise(r=>setImmediate(r));
 assert.equal(s5.children[0].children[0].type,'');assert.ok(s5.children[0].children[0].text.includes('5/5'));
 if(language==='en-US')assert.ok(!/[\u4e00-\u9fff]/.test(JSON.stringify([blurb,more,s5])));
 const detailActionsPending=new Set();
 ` + header + `
 const state={busy:new Map(),sandboxes:[]}, ICON={},svgIcon=()=>{},statusBadge=()=>{};
 let panel,live=0,detailExitSeq=0;
 global.browserLiveStatusSection=()=>++live;
 global.$=id=>({
   replaceChildren(){},
   replaceWith(next){
     if(id==='browser-check-panel'){
       if(panel)panel[3].isConnected=false;
       panel=next;
     }
   }
 });
 detail.settings={};
 function transition(patch) {
   state.sandboxes=[{...detail.sb,...patch}];
   syncDetailHeader();
 }
 const tick=()=>new Promise(r=>setImmediate(r));
 transition({status:'stopped'});assert.ok(panel[2].disabled && panel[4].disabled);
 transition({status:'running'});assert.ok(!panel[2].disabled && !panel[4].disabled);
 panel[4].click();resolve({...both,pages:Array(5).fill(both.pages[0])});await tick();
 assert.ok(panel[3].children[0].children[0].text.includes('5/5'));
 transition({status:'stopped'});assert.equal(panel[3].children.length,0);
 assert.ok(panel[2].disabled && panel[4].disabled);
 transition({status:'running'});assert.equal(live,4);
 for(const patch of [{egress_id:'second'},{locale:'ja-JP'},{timezone:'Asia/Tokyo'},{status:'stopped'}]){
   const prev=panel;
   panel[4].click();
   transition(patch);
   if(patch.status)transition({status:'running'});
   assert.notEqual(prev,panel);assert.ok(panel[2].disabled && panel[4].disabled);
   if(language==='en-US')assert.ok(!/[\u4e00-\u9fff]/.test(JSON.stringify(panel[3])));
   resolve({...both,pages:Array(5).fill(both.pages[0])});await tick();
   assert.equal(panel[3].children.length,0);assert.ok(!panel[2].disabled && !panel[4].disabled);
 }
 const before=panel;
 transition({name:'renamed'});
 assert.equal(panel,before);
})().catch(err=>{console.error(err);process.exitCode=1});
`)
			if out, e := checker.CombinedOutput(); e != nil {
				t.Fatalf("browser panel contract: %v %.480s", e, out)
			}
		})
	}
}

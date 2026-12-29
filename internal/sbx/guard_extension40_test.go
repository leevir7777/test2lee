package sbx

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Use the complete deployed worker and popup in separate realms. All requests
// are simulated, including the read of the per-profile baseline. The runtime
// has no network transport, no real Chrome storage and no personal profile.
func TestGuardExtension40WorkerPopup(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("node required for the browser extension tests")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-")
	cmd.Dir = "extensions/fingerprint-guard-extension"
	cmd.Stdin = strings.NewReader(guard40Harness)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.HasSuffix(strings.TrimSpace(string(out)), "all checks complete") {
		t.Fatalf("extension test %v\n%s", err, out)
	}
	t.Logf("worker and popup simulation\n%s", out)
}

// Keep the earlier provider denial tests and the popup lifecycle checks
// in the normal package run, not just in one-off manual fixture runs.
func TestGuardExtension42Lifecycle(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("node required for the browser extension tests")
	}
	for _, file := range []string{"guard24.mjs", "guard_extension42.mjs"} {
		t.Run(file, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, node, "testdata/"+file)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("extension test %v\n%s", err, out)
			}
			t.Logf("offline extension test\n%s", out)
		})
	}
}

const guard40Harness = `
const assert = require("node:assert/strict"), fs=require("node:fs"), vm=require("node:vm")
const file=name=>fs.readFileSync(name,"utf8")
const manifest=JSON.parse(file("manifest.json"))
const worker=file(manifest.background.service_worker)
const html=file(manifest.action.default_popup)
assert.match(html, /<script src="popup\.js"><\/script>/)
const popup=file("popup.js")
const a="203.0.113.22", b="203.0.113.51"
const base={generation:"one",socks_port:15001,ips:[a]}
const urls=["https://api.ipify.org","https://ipinfo.io/ip"]
const pending=()=>new Promise(()=>{})
const event=()=>({addListener(f){this.emit=f}})
const tick=()=>new Promise(resolve=>setImmediate(resolve))
const badgeOf={ok:["✓","#2E9E5B"],mismatch:["!","#C7332B"],unreachable:["!","#C7332B"],unknown:["?","#6B7180"],checking:["…","#6B7180"]}
const colors={ok:"dot ok",unknown:"dot",mismatch:"dot bad",unreachable:"dot bad",checking:"dot"}

function fixture() {
    let plan, calls, index, replies, message, clocks, stored, owners
    const node=id=>{
        assert.ok(html.includes('id="'+id+'"'))
        const e={classList:new Set(),textContent:"",hidden:false,addEventListener(k,f){this[k]=f}}
        e.classList.remove=e.classList.delete
        Object.defineProperty(e,"innerHTML",{set(){throw Error("HTML injection")}})
        return e
    }
    const dom={}, element=id=>dom[id]??=node(id)
    const document={getElementById:element,addEventListener(k,f){this[k]=f}}
    const text=element("status-text"),button=element("recheck-btn"),ip=element("ip-value")
    const error=element("error-text"),time=element("timestamp"),dot=element("status-dot")
    const badge={},issues=[], id="test-extension", origin={id}
    let broadcasts, lastSample, delayed
    const page={runtime:{
      id,onMessage:event(),
      sendMessage(data,reply){
        const delayReply=plan.delayReply&&++owners===1
        const active=chrome.runtime.onMessage.emit(data,origin,r=>{
          replies++;message=r
          if(delayReply){delayed=()=>reply(r)}else reply(r)
        })
        if(active!==true)issues.push("missing async response")
      }
    }}
    const chrome={
        alarms:{onAlarm:event(),async get(){return null},create(name,data){assert.equal(name,"egress-probe");assert.equal(data.periodInMinutes,.5)}},
        action:{
          setBadgeText(x){badge.text=x.text},
          setBadgeBackgroundColor(x){badge.color=x.color},
          setTitle(x){badge.title=x.title},
          async setBadgeTextColor(){}
        },
        storage:{local:{
          get(){issues.push("cache read");return Promise.resolve({egressStatus:"ok",egressIp:b})},
          set(data){stored=data;return pending()}
        }},
        runtime:{
          id,onInstalled:event(),onStartup:event(),onMessage:event(),getURL:path=>"local://fixture/"+path,
          async sendMessage(data){
            if(data.type!=="egress-status")issues.push("unexpected broadcast")
            broadcasts.push(data.state)
            if(!page.runtime.onMessage.emit)throw Error("popup is not open yet")
            page.runtime.onMessage.emit(data,origin,()=>{})
          }
        }
    }
    const signals={
      timeout(ms){const ctl=new AbortController();clocks.push({ms,ctl});return ctl.signal},
      any:inputs=>AbortSignal.any(inputs)
    }
    async function fetch(url,opts){
        if(opts.cache!=="no-store"||!opts.signal)issues.push("stale or unbounded request")
        if(opts.signal.aborted)throw Error("aborted")
        if(url.startsWith("local://fixture/expected-egress.json?t=")){
            if(index===plan.delayExpected){index++;clocks[0].ctl.abort();throw Error("deadline")}
            const rec=(index++===0?plan.before:plan.after)
            return {ok:rec!==null,json:async()=>rec??base}
        }
        if(url!==urls[calls]||opts.credentials!=="omit"||opts.redirect!=="manual")issues.push("unsafe echo request")
        const reply=plan.responses[calls++]
        if(reply==="timeout"){
            if(calls===2) {
              clocks[0].ctl.abort()
              if(!opts.signal.aborted)issues.push("timeout not linked to fetch")
            }
            throw Error("aborted")
        }
        if(reply==="offline")throw Error("offline")
        return {status:typeof reply==="number"?reply:200,headers:{get:()=>plan.type||"text/plain"},text:async()=>reply}
    }
    function checking(){
        assert.deepEqual([badge.text,badge.color],badgeOf.checking)
        assert.match(badge.title,/正在核对/)
        assert.equal(text.textContent,"正在检测出口 IP…")
        assert.equal(dot.className,colors.checking)
        assert.ok(button.disabled && ip.hidden && !ip.textContent && time.hidden)
    }
    let first=true
    return async function check(label,p,status,reason,title,visible){
        plan=p;owners=replies=index=calls=0;clocks=[];stored=message=null;broadcasts=[]
        if(first){
            vm.runInNewContext(worker,{chrome,fetch,URL,AbortSignal:signals,setTimeout,clearTimeout})
            vm.runInNewContext(popup,{chrome:page,document,setTimeout:()=>0,clearTimeout:()=>{}})
            chrome.runtime.onStartup.emit()
            chrome.runtime.onInstalled.emit()
            document.DOMContentLoaded()
            first=false
        }else{
            assert.equal(button.disabled,false)
            if(!p.alarmOnly)button.click()
        }
        // Re-enter via the periodic alarm and an independent popup before
        // the first baseline read resolves. Only one sample may run.
        chrome.alarms.onAlarm.emit({name:"egress-probe"})
        let concurrent
        page.runtime.sendMessage({type:"egress-refresh"},x=>concurrent=x)
        checking()
        await tick()
        assert.equal(replies,p.alarmOnly?1:2,label)
        assert.deepEqual(broadcasts.map(x=>x.status),["checking",status],label)
        const [waiting,current]=broadcasts
        assert.ok(Number.isSafeInteger(current.sequence)&&Number.isSafeInteger(waiting.sequence))
        assert.ok(current.sequence>waiting.sequence)
        if(lastSample)assert.ok(waiting.sequence>lastSample.sequence,label)
        // The open popup must not regress when an old green result comes
        // in late or if a message comes from a tab or another extension.
        if(p.alarmOnly){
          assert.equal(typeof delayed,"function")
          delayed()
          const late={type:"egress-status",state:lastSample}
          const unrelated={type:"egress-status",state:{...lastSample,sequence:current.sequence+10000}}
          page.runtime.onMessage.emit(late,origin,()=>{})
          page.runtime.onMessage.emit(unrelated,{id:"other"},()=>{})
          page.runtime.onMessage.emit(unrelated,{id,tab:{id:1}},()=>{})
        }
        lastSample=current
        assert.deepEqual(concurrent,message,label)
        assert.equal(calls,p.responses.length,label)
        assert.equal(index,p.aborted||p.localOnly?1:2,label)
        assert.deepEqual(clocks.map(x=>x.ms),[28000,27000])
        assert.equal(message.status,status,label)
        assert.equal(message.reason,reason,label)
        assert.deepEqual([badge.text,badge.color],badgeOf[status],label)
        assert.equal(stored.egressStatus,status)
        assert.equal(stored.egressIp,message.ip)
        assert.equal(text.textContent,title,label)
        assert.equal(dot.className,colors[status],label)
        assert.equal(ip.hidden,!visible,label)
        assert.equal(ip.textContent,visible||"",label)
        assert.equal(message.ip,visible==="检测失败"?"":visible||"",label)
        assert.equal(error.hidden,status==="ok")
        assert.equal(error.classList.has("error"),status==="unreachable"||status==="mismatch")
        assert.ok(!time.hidden&&time.textContent.startsWith("更新于 "))
        assert.ok(!button.disabled&&button.textContent==="重新检测")
        assert.deepEqual(issues,[])
        console.log(label,status,reason||"-","echoes="+calls)
    }
}

;(async()=>{
    const check=fixture()
    const pass=(label,p,ip=a)=>check(label,p,"ok","","浏览器出口与沙箱一致",ip)
    const bad=(label,p,reason,title="浏览器出口检测失败")=>check(label,p,"unreachable",reason,title,"检测失败")
    await pass("match",{responses:[a],delayReply:true})
    const empty={...base,ips:[]}
    await check("alarm-empty",{alarmOnly:true,before:empty,after:empty,responses:[b]},"unknown","baseline_pending","沙箱出口待核实",b)
    await check("missing",{before:null,localOnly:true,responses:[]},"unknown","baseline_missing","隔离尚未核验")
    await check("lost-during-probe",{after:null,responses:[a]},"unknown","baseline_missing","隔离尚未核验")
    await pass("baseline-restored",{responses:[a]})
    for(const field of [{generation:"two"},{socks_port:15002},{ips:[b]}]){
        await check("change-"+Object.keys(field)[0],{after:{...base,...field},responses:[a]},"unknown","route_change","线路已切换 · 请重新检测")
    }
    await check("mismatch",{responses:[b]},"mismatch","","出口 IP 与预期不符",b)
    await bad("refused",{responses:[403]},"refused","检测服务拒绝了请求")
    await bad("limited",{responses:[429]},"limited","检测服务限制了请求")
    await bad("timeout",{responses:["timeout","timeout"],aborted:true},"timeout","浏览器出口检测超时")
    await bad("initial-baseline-timeout",{responses:[],delayExpected:0,aborted:true},"timeout","浏览器出口检测超时")
    await bad("final-baseline-timeout",{responses:[a],delayExpected:1},"timeout","浏览器出口检测超时")
    await bad("offline",{responses:["offline","offline"]},"no_response")
    await bad("wrong-type",{responses:[a,a],type:"text/html"},"invalid")
    await bad("list",{responses:[a+","+b,'{"ip":"'+a+'","ip":"'+b+'"}']},"invalid")
    await bad("synthetic",{responses:["198.18.0.1","::ffff:198.19.255.255"]},"invalid")
    await bad("local",{responses:["100.64.0.1","fd00::1"]},"invalid")
    await bad("benchmark",{responses:["100::1","2001:2::1"]},"invalid")
    await check("synthetic-baseline",{before:{...base,ips:["198.18.0.2",a]},localOnly:true,responses:[]},"unknown","baseline_missing","隔离尚未核验")
    const conflict={...base,pending_route:"not-yet-complete"}
    await check("pending-and-populated",{before:conflict,after:conflict,localOnly:true,responses:[]},"unknown","baseline_missing","隔离尚未核验")
    const invalid={...base,generation:"  "}
    await check("invalid-generation",{before:invalid,after:invalid,localOnly:true,responses:[]},"unknown","baseline_missing","隔离尚未核验")
    await pass("recovered",{responses:["timeout",a]})
    await pass("mapped",{responses:["::ffff:"+a]})
    const v6="2001:db8::42",record={...base,ips:[v6]}
    await pass("v6",{before:record,after:record,responses:["2001:db8:0000::42"]},v6)
    await pass("json",{type:"application/json",responses:[503,JSON.stringify({ip:a})]})
    console.log("all checks complete")
})().catch(e=>{console.error(e);process.exitCode=1})
`

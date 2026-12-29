// Offline worker + popup contract. All resources, including extension
// package reads, are supplied by the fixture. No browser or sockets.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {runInNewContext} from "node:vm";
const source = (name) => readFileSync(new URL("../extensions/fingerprint-guard-extension/" + name, import.meta.url), "utf8");
const ip = "203.0.113.8", other = "203.0.113.9";
let expected = {generation: "A", socks_port: 8111, ips: [ip]};
let calls = 0, badge = "", change = false;
let response = () => new Response(ip);
let message;
const noOp = () => {};
const hook = {addListener:noOp};
const chrome = {
  runtime: {getURL: () => "fixture:", onInstalled:hook, onStartup:hook, onMessage:{addListener: fn => {message=fn;}}},
  alarms: {get:async()=>null, create:noOp, onAlarm:hook},
  storage: {local:{set:async () => {}, get:() => assert.fail("read a previous route")}},
  action: {setBadgeText: v => {badge=v.text;},setBadgeBackgroundColor:noOp,setBadgeTextColor:async()=>{},setTitle:noOp},
};
const worker = {chrome, URL, AbortSignal, setTimeout, clearTimeout, fetch: async (url, options) => {
  if (url.startsWith("fixture:")) return Response.json(expected);
  calls++;
  assert.equal(options.cache,"no-store");
  assert.equal(options.redirect,"manual");
  assert.equal(options.credentials,"omit");
  if (change) expected = {...expected, generation:"B"};
  return response(url, options.signal);
}};
runInNewContext(source("isolation-indicator.js"),worker);
const ask = () => new Promise(resolve => message({type:"egress-refresh"},{},resolve));
const concurrent = await Promise.all([ask(),ask()]);
assert.equal(calls,1);
assert.ok(concurrent.every(x=>x.status==="ok" && x.ip===ip));
assert.equal(badge,"✓");
console.log("PASS coalesced startup and simultaneous refresh");
change=true;
const stale = await ask();
assert.equal(stale.status,"unknown");
assert.equal(stale.ip,"");
assert.equal(badge,"?");
change=false;
expected.ips=[];
assert.equal((await ask()).status,"unknown");
expected.ips=[other];
assert.equal((await ask()).status,"mismatch");
console.log("PASS late response, unknown and mismatch");
expected.ips=[ip];
for (const body of ["<html> "+ip+" </html>","denied "+ip,ip+" "+other,JSON.stringify({ip,error:"denied"}),"10.0.0.1","::1","::::","fc00::1","::ffff:127.0.0.1"]) {
  response=()=>new Response(body);
  assert.equal((await ask()).status,"unreachable");
}
response=()=>new Response(ip,{headers:{"content-type":"text/html"}});
assert.equal((await ask()).status,"unreachable");
for(const status of [301,401,403,407,429]) {
  calls=0;
  response=()=>new Response(ip,{status});
  assert.equal((await ask()).status,"unreachable");
  assert.equal(calls,1);
}
calls=0;
response=url=>url.includes("ipify") ? new Response("",{status:503}) : new Response(ip);
assert.equal((await ask()).status,"ok");
assert.equal(calls,2);
expected.ips=["2001:db8::1"];
response=()=>new Response("2001:0db8:0:0::1");
assert.equal((await ask()).status,"ok");
console.log("PASS HTML, embedded IP, HTTP denial, fallback and IPv6 normalization");

// Drive the actual worker with a deterministic event loop. Requests get
// independent completion times and the first one stays alive during fallback.
let now = 0, queue = [];
const schedule = (fn, ms) => {
  const task = {at: now + ms, fn};
  queue.push(task);
  return task;
};
worker.setTimeout = schedule;
worker.clearTimeout = task => { if (task) task.removed = true; };
worker.AbortSignal = {
  timeout(ms) {
    const c = new AbortController();
    schedule(() => c.abort(), ms);
    return c.signal;
  },
  any: signals => AbortSignal.any(signals)
};
expected.ips=[ip];
const normalFetch=worker.fetch;
for (const [scenario,entries,status,reason] of [
  ["delayed-baseline",[[40000,ip],[200,ip]],"ok",""],
  ["slow-fallback",[[45000,ip],[18500,ip]],"ok",""],
  ["slow-primary",[[18600,ip],[21000,other]],"ok",""],
  ["both-timeout",[[45000,ip],[22000,ip]],"unreachable","timeout"],
  ["late-denial",[[7000,407]],"unreachable","refused"],
  ["overlap-refusal",[[18000,403],[800,ip]],"unreachable","refused"],
  ["secondary-refusal",[[18100,ip],[10000,407]],"unreachable","refused"],
  ["different-address",[[18600,other],[1400,ip]],"unreachable","conflict"],
  ["slow-agreement",[[18700,ip],[18600,ip]],"ok",""],
  ["fast-success",[[2000,ip]],"ok",""],
  ["late-body",[[27100,ip],[20900,ip]],"unreachable","timeout"],
]) {
  now=0;queue=[];
  const requests=[];
  const initialDelay = scenario==="delayed-baseline" ? 1300 : 0;
  let reads=0;
  worker.fetch=async(url,opts)=>{
    if(initialDelay && url.startsWith("fixture:")) {
      await new Promise(resolve=>schedule(resolve,++reads===1?initialDelay:50));
      if(opts.signal.aborted) throw Error("baseline deadline");
    }
    return normalFetch(url,opts);
  };
  response=(url,signal)=>{
    requests.push([url,now]);
    const [delay,answer]=entries[requests.length-1]||[1,503];
    return new Promise((resolve,reject)=>{
      signal.addEventListener("abort",()=>reject(Error("request expired")),{once:true});
      schedule(()=>resolve(typeof answer==="number" ? new Response("",{status:answer}) : new Response(answer)),delay);
    });
  };
  let finished;
  const sample=ask().then(v=>{finished=v;});
  for(let n=0; n<20; n++) {
    await new Promise(resolve=>setImmediate(resolve));
    if (finished) break;
    queue.sort((a,b)=>a.at-b.at);
    const next=queue.shift();
    assert.ok(next,scenario+" missing clock");
    if(!next.removed){ now=next.at; next.fn(); }
  }
  assert.ok(finished, scenario+" hung");
  await sample;
  assert.ok(now <= 28000,scenario);
  assert.equal(finished.status,status,scenario);
  assert.equal(finished.reason,reason,scenario);
  assert.equal(finished.ip,status==="ok"?ip:"",scenario);
  assert.equal(badge,status==="ok"?"✓":"!",scenario);
  const targets = [["https://api.ipify.org",initialDelay],["https://ipinfo.io/ip",initialDelay+8000]];
  assert.deepEqual(requests,targets.slice(0,entries.length),scenario);
  console.log("PASS",scenario,"virtual_ms="+now,"requests="+requests.length);
}

const nodes = {};
let onReady;
const document = {
  getElementById:id=>(nodes[id]={classList:{remove:noOp,add:noOp},addEventListener:(_,fn)=>{nodes[id].click=fn;}}),
  addEventListener:(event,fn)=>{if(event==="DOMContentLoaded")onReady=fn;},
};
let finish;
chrome.runtime.sendMessage=(_,fn)=>{finish=fn;};
runInNewContext(source("popup.js"),{chrome,document,setTimeout:noOp,clearTimeout:noOp});
onReady();
assert.equal(nodes["ip-value"].textContent,"");
finish({status:"ok",ip,checkedAt:1,sequence:1});
assert.equal(nodes["ip-value"].textContent,ip);
nodes["recheck-btn"].click();
assert.equal(nodes["ip-value"].textContent,"");
finish(null);
assert.equal(nodes["ip-value"].hidden,true);
assert.equal(nodes["status-dot"].className,"dot");
console.log("PASS popup never reuses old successful status");

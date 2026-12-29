// The actual worker and popup in separate, offline realms. The test clock
// drives only the popup. A service worker has no JS timers in this fixture.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {runInNewContext} from "node:vm";
const source = name => readFileSync(new URL("../extensions/fingerprint-guard-extension/"+name, import.meta.url),"utf8");
const event = () => ({addListener(fn) {this.emit = fn;}});
const tick = () => new Promise(resolve => setImmediate(resolve));
const noop = () => {};
const id = "fixture-extension", sender = {id};
const a = "203.0.113.22", b = "203.0.113.51";
const initial = {generation:"one", socks_port:15001, ips:[a]};
let baseline = initial, echoes = 0, reads = 0, creates = 0, gets = 0;
let alarm, badge, duringEcho, slowRead, lateRead, dropped, lateReply;
const elements = {}, status = () => elements["status-dot"].className;
const ip = () => elements["ip-value"].textContent;
const document = {
  hidden:false,
  getElementById(name) {
    const node = {classList:{remove:noop, add:noop}, addEventListener(type, fn) {this[type] = fn;}};
    return elements[name] = node;
  },
  addEventListener(type, fn) {this[type] = fn;}
};
let serial = 0;
const timers = new Map();
const clock = {
  setTimeout(fn, duration) {timers.set(++serial,{fn,duration}); return serial;},
  clearTimeout(timer) {timers.delete(timer);}
};
async function fire(duration) {
  assert.equal(timers.size,1,"one popup timer at most");
  const [timer, {fn, duration:ms}] = [...timers][0];
  assert.equal(ms,duration);
  timers.delete(timer);
  fn();
  await tick();
}
const popup = {runtime:{
  id, onMessage:event(),
  sendMessage(msg, reply) {
    if (dropped === msg.type) {
      lateReply=reply;
      return;
    }
    assert.equal(chrome.runtime.onMessage.emit(msg,sender,reply),true);
  }
}};
const states = [];
const chrome = {
  runtime:{
    id, onInstalled:event(), onStartup:event(), onMessage:event(), getURL:p => "fixture:"+p,
    async sendMessage(msg) {
      states.push(msg.state);
      popup.runtime.onMessage.emit?.(msg,sender);
    }
  },
  action:{setBadgeText:x => {badge=x.text;},setBadgeBackgroundColor:noop,setBadgeTextColor:async()=>{},setTitle:noop},
  alarms:{
    onAlarm:event(), async get(name) {gets++;assert.equal(name,"egress-probe"); return alarm;},
    async create(name, data) {creates++;alarm={name,...data};}
  },
  storage:{local:{set:async()=>{}}}
};
async function fetch(url, options) {
  assert.equal(options.cache,"no-store");
  if (url.startsWith("fixture:expected-egress.json?t=")) {
    reads++;
    const snap = baseline;
    if (slowRead) {
      slowRead = false;
      await new Promise(resolve => {lateRead=resolve;});
    }
    return Response.json(snap);
  }
  assert.equal(url,"https://api.ipify.org");
  assert.equal(options.credentials,"omit");
  echoes++;
  if (duringEcho) {baseline=duringEcho; duringEcho=null;}
  return new Response(a);
}
runInNewContext(source("isolation-indicator.js"), {chrome, URL, AbortSignal, fetch, setTimeout, clearTimeout});
await tick();
assert.equal(creates,1,"a cold start alone repairs a missing alarm");
assert.equal(alarm.periodInMinutes,0.5);
runInNewContext(source("popup.js"),{chrome:popup,document,...clock});
document.DOMContentLoaded();
chrome.runtime.onStartup.emit();
chrome.runtime.onInstalled.emit();
await tick();
assert.equal(creates,1,"do not postpone a valid alarm on startup");
assert.equal(gets,2);
assert.equal(echoes,2);
assert.equal(status(),"dot ok");
assert.equal(ip(),a);
assert.equal(chrome.runtime.onMessage.emit({type:"egress-refresh"},{id:"other"},noop),false);
let count=reads;
for (let i=0;i<40;i++) await fire(3000);
assert.equal(reads,count+40);
assert.equal(echoes,2,"unchanged local state must not make extra public requests");
console.log("PASS cold wake repairs only missing alarm, 40 unchanged popup checks make zero echoes");

baseline={...initial,generation:"two",ips:[]};
await fire(3000);
assert.equal(status(),"dot");
assert.equal(badge,"?");
assert.equal(elements["status-text"].textContent,"沙箱出口待核实");
baseline={...initial,generation:"three",ips:[b]};
await fire(3000);
assert.equal(status(),"dot bad");
assert.equal(badge,"!");
assert.equal(elements["error-text"].hidden,false);
baseline={...initial,generation:"four"};
await fire(3000);
assert.equal(status(),"dot ok");
assert.equal(badge,"✓");
assert.equal(elements["error-text"].hidden,true);
assert.equal(echoes,5);
duringEcho={...baseline,generation:"five"};
elements["recheck-btn"].click();
await tick();
assert.equal(status(),"dot");
assert.equal(ip(),"");
assert.equal(badge,"?");
await fire(3000);
assert.equal(echoes,7);
assert.equal(status(),"dot ok");
console.log("PASS pending, mismatch and recovery, mid-sample generation change even on the same IP");

slowRead=true;
await fire(3000);
baseline={...initial,generation:"six",ips:[b]};
alarm=undefined;
chrome.alarms.onAlarm.emit({name:"egress-probe"});
await tick();
assert.equal(creates,2);
assert.equal(status(),"dot bad");
assert.equal(echoes,8);
lateRead();
await tick();
assert.equal(status(),"dot bad");
assert.equal(echoes,8,"late local read cannot initiate a stale check");
console.log("PASS alarm outruns delayed local read and repairs loss without overlapping checks");

dropped="egress-check-route";
await fire(3000);
await fire(4500);
assert.equal(status(),"dot");
assert.equal(ip(),"");
assert.equal(elements["recheck-btn"].disabled,false);
lateReply({sequence:42});
assert.equal(timers.size,0);
dropped="egress-refresh";
elements["recheck-btn"].click();
assert.equal(elements["recheck-btn"].disabled,true);
await fire(32000);
assert.equal(elements["recheck-btn"].disabled,false);
assert.equal(status(),"dot");
assert.equal(ip(),"");
const late={...states.at(-1),sequence:states.at(-1).sequence+1,status:"ok",ip:a};
lateReply(late);
popup.runtime.onMessage.emit({type:"egress-status",state:late},sender);
assert.equal(status(),"dot");
assert.equal(ip(),"");
dropped=null;
baseline=initial;
// Ensure the real next sample has a later sequence than the synthetic delayed message.
await new Promise(resolve=>setTimeout(resolve,15));
elements["recheck-btn"].click();
await tick();
assert.equal(status(),"dot ok");
assert.equal(ip(),a);
document.hidden=true;
document.visibilitychange();
assert.equal(timers.size,0);
baseline={...initial,generation:"seven",ips:[b]};
document.hidden=false;
document.visibilitychange();
assert.equal(status(),"dot");
assert.equal(ip(),"");
await tick();
assert.equal(status(),"dot bad");
assert.equal(badge,"!");
console.log("PASS expired requests discard late green, retry and visibility restore with a fresh check");

const prior=echoes;
baseline=null;
await fire(3000);
assert.equal(status(),"dot");
assert.equal(ip(),"");
assert.equal(badge,"?");
chrome.alarms.onAlarm.emit({name:"egress-probe"});
await tick();
assert.equal(echoes,prior,"never probe a missing baseline, even on a later alarm");
baseline=initial;
await fire(3000);
assert.equal(echoes,prior+1);
assert.equal(status(),"dot ok");
assert.equal(ip(),a);
console.log("PASS missing host file makes no network requests, restoration triggers a new echo");

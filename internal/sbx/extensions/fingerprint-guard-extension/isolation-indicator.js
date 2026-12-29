// Sandbox Browser 隔离标识 service worker（MV3）。经全局 --proxy-server socks5
// 实测出口 IP（扩展自带 host_permissions，fetch 自动经代理，无需 native messaging），
// 实测 IP ∈ 预期集合 → 绿；IP 不符或探测失败/断网 → 红（断网保护）；
// 无预期集合（未配置出口）→ 灰（unknown 未知，fail-closed，绝不转绿，WR-03）。
// 预期出口 IP 不再写死在扩展里：宿主每次用本沙箱的浏览器代理口实测出口后，
// 写进扩展目录下的 expected-egress.json（{generation, ips:[...], socks_port, updated_at}），
// 每次探测现读，换节点/换线路后无需重启浏览器就跟着变。文件不在或列表为空时
// 按「未配置预期出口」处理：unknown（fail-closed，绝不转绿）。
const EXPECTED_FILE = "expected-egress.json";
const COLOR_OK = "#2E9E5B";
const COLOR_BAD = "#C7332B";
const COLOR_UNKNOWN = "#6B7180";
const BADGE_OK = "✓";
const BADGE_BAD = "!";
const BADGE_UNKNOWN = "?";
const KEY_STATUS = "egressStatus";
const KEY_IP = "egressIp";
const KEY_CHECKED_AT = "egressCheckedAt";
const ALARM_NAME = "egress-probe";
const PROBE_TIMEOUT_MS = 28000;
const ENDPOINTS = Object.freeze(["https://api.ipify.org", "https://ipinfo.io/ip"]);

// Only complete public literals can be compared. URL's IPv6 parser also
// canonicalizes equivalent spellings without issuing a request.
function guardIP(value) {
  if (typeof value !== "string") return "";
  const ip = value.trim();
  if (/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(ip)) {
    const parts = ip.split(".").map(Number);
    const [a, b] = parts;
    if (parts.some(n => n > 255) || a === 0 || a === 10 || a === 127 || a >= 224 ||
        (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) ||
        (a === 198 && (b === 18 || b === 19))) return "";
    return ip;
  }
  if (!/^[0-9a-fA-F.:]+$/.test(ip) || !ip.includes(":")) return "";
  try {
    const v6 = new URL("https://[" + ip + "]/").hostname.slice(1, -1);
    if (v6 === "::" || v6 === "::1" || /^(?:f[cd]|fe[89ab]|ff)/.test(v6)) return "";
    if (/^::ffff:[0-9a-f]{1,4}:[0-9a-f]{1,4}$/.test(v6)) {
      const [hi, lo] = v6.slice(7).split(":").map(x => parseInt(x, 16));
      return guardIP([hi >>> 8, hi & 255, lo >>> 8, lo & 255].join("."));
    }
    const [head, tail] = v6.split("::");
    const left = head ? head.split(":") : [];
    const right = tail ? tail.split(":") : [];
    const words = [...left, ...Array(8-left.length-right.length).fill("0"), ...right].map(n => parseInt(n,16));
    if (words.slice(0,6).every(n => !n) ||
        (words[0] === 0x100 && !words[1] && !words[2] && !words[3]) ||
        (words[0] === 0x2001 && words[1] === 2 && !words[2])) return "";
    return v6;
  } catch (e) { return ""; }
}

function parseEgressIp(text) {
  if (typeof text !== "string" || text.length > 8192) return "";
  const raw = text.trim();
  // These providers return plain text, or a single JSON ip field. Never
  // scan an error page, denial message or list of addresses for a match.
  const json = /^\{\s*"ip"\s*:\s*"([a-fA-F0-9:.]+)"\s*\}$/.exec(raw);
  return guardIP(json ? json[1] : raw);
}

// Preserve a slow valid reply. A second site may start after 8 seconds,
// but a denial or conflicting pair cannot be hidden by the faster reply.
// End both reads before the 28 s limit so we can reread the host baseline.
async function readGuardEcho(url, signal) {
  const failed = reason => ({reachable: false, ip: "", reason});
  try {
    const resp = await fetch(url, {signal, cache: "no-store", credentials: "omit", redirect: "manual"});
    if (resp.status !== 200) {
      if (resp.status === 429) return failed("limited");
      return failed(resp.status < 500 ? "refused" : "no_response");
    }
    const type = (resp.headers.get("Content-Type") || "").split(";")[0].trim().toLowerCase();
    if (type !== "text/plain" && type !== "application/json") return failed("invalid");
    const ip = parseEgressIp(await resp.text());
    if (signal.aborted) return failed("timeout");
    return ip ? {reachable: true, ip} : failed("invalid");
  } catch (e) {
    return failed(signal.aborted ? "timeout" : "no_response");
  }
}

async function probeEgressIp(deadline, echoSignal) {
  const timeout = {reachable: false, ip: "", reason: "timeout"};
  if (echoSignal.aborted) return timeout;
  const refused = r => r.reason === "refused" || r.reason === "limited";
  const first = readGuardEcho(ENDPOINTS[0], echoSignal);
  let timer;
  const delay = new Promise(resolve => { timer = setTimeout(() => resolve(null), 8000); });
  const early = await Promise.race([first, delay]);
  clearTimeout(timer);
  if (deadline.aborted) return timeout;
  if (early && (early.reachable || refused(early))) return early;
  if (echoSignal.aborted) return timeout;
  const [a, b] = await Promise.all([first, readGuardEcho(ENDPOINTS[1], echoSignal)]);
  if (deadline.aborted) return timeout;
  if (refused(a)) return a;
  if (refused(b)) return b;
  if (a.reachable && b.reachable && a.ip !== b.ip) {
    return {reachable: false, ip: "", reason: "conflict"};
  }
  if (a.reachable) return a;
  return b;
}


// A host write always changes generation, even when two lines share an IP.
async function loadExpected(signal) {
  try {
    const url = chrome.runtime.getURL(EXPECTED_FILE) + "?t=" + Date.now();
    const resp = await fetch(url, {cache: "no-store", signal});
    if (!resp.ok) return null;
    const data = await resp.json();
    if (!data || typeof data.generation !== "string" || !data.generation.trim() ||
        !Number.isInteger(data.socks_port) || data.socks_port < 1 || data.socks_port > 65535 ||
        !Array.isArray(data.ips)) return null;
    // A host marks an incomplete measurement with pending_route and an
    // empty list. A contradictory document cannot authorize an address.
    if (data.pending_route !== undefined &&
        (typeof data.pending_route !== "string" || (data.pending_route && data.ips.length))) return null;
    const ips = data.ips.map(guardIP);
    if (ips.some(ip => !ip)) return null;
    return {generation: data.generation, port: data.socks_port, ips};
  } catch (e) {
    return null;
  }
}

// classify 镜像 Go 侧 egressFailureProfile 结构化分类：仅命中预期集合归 ok；
// 可达但 IP 不符归 mismatch；不可达/失败归 unreachable（断网保护 → 红）。
// 预期集合为空 = 无可比对项 = 隔离未被校验 → 中性 unknown（绝不转绿）：安全指示器
// 在「未知/未配置」时必须中性，fail-open 转绿会把未隔离沙箱误报为已隔离（WR-03）。
function classify(ip, reachable, expected) {
  if (!reachable || ip === "") return "unreachable";
  if (!Array.isArray(expected) || expected.length === 0) return "unknown";
  return expected.includes(ip) ? "ok" : "mismatch";
}

// applyBadge 三态着色：ok → 绿（已校验隔离）；unknown → 灰（未配置预期出口，隔离
// 未校验，中性态绝不转绿，WR-03）；其余（mismatch / unreachable）→ 红（出口异常或
// 断网保护）。
function applyBadge(status) {
  let text, color, title;
  if (status === "checking") {
    text = "…";
    color = COLOR_UNKNOWN;
    title = "Lee Sandbox · 正在核对出口";
  } else if (status === "ok") {
    text = BADGE_OK;
    color = COLOR_OK;
    title = "Lee Sandbox · 上次检测出口与沙箱一致，点击复核";
  } else if (status === "unknown") {
    text = BADGE_UNKNOWN;
    color = COLOR_UNKNOWN;
    title = "隔离环境 · 预期出口待核实";
  } else {
    text = BADGE_BAD;
    color = COLOR_BAD;
    title = "隔离环境 · 出口异常，点击查看";
  }
  chrome.action.setBadgeText({text: text});
  chrome.action.setBadgeBackgroundColor({color: color});
  chrome.action.setTitle({title: title});
  try {
    chrome.action.setBadgeTextColor({color: "#FFFFFF"}).catch(() => {});
  } catch (e) {}
}

let sampledBaseline = null;
function sameBaseline(a, b) {
  return a === b || !!(a && b && a.generation === b.generation && a.port === b.port &&
    a.ips.join(",") === b.ips.join(","));
}

async function sampleGuard() {
  const deadline = AbortSignal.timeout(PROBE_TIMEOUT_MS);
  const echoSignal = AbortSignal.any([deadline, AbortSignal.timeout(PROBE_TIMEOUT_MS - 1000)]);
  const before = await loadExpected(deadline);
  // A missing or invalid local record cannot authorize any echo. This
  // includes the temporary diagnostic profile, whose pages already perform
  // the real checks. An explicitly pending route still gets a live sample.
  const result = before ? await probeEgressIp(deadline, echoSignal) : null;
  const after = before ? await loadExpected(deadline) : null;
  // Remember the *starting* baseline. A switch during a slow echo must
  // trigger a fresh sample for the new route on the next popup check.
  sampledBaseline = before;
  const same = !deadline.aborted && before && sameBaseline(before, after);
  const status = deadline.aborted ? "unreachable" : !result ? "unknown" :
    same ? classify(result.ip, result.reachable, after.ips) : (result.reachable ? "unknown" : "unreachable");
  const reason = deadline.aborted ? "timeout" : !result ? "baseline_missing" : !result.reachable ? result.reason : !after ? "baseline_missing" :
    !same ? "route_change" : !after.ips.length ? "baseline_pending" : "";
  const checkedAt = Date.now();
  const ip = same && result.reachable ? result.ip : "";
  try {
    // Badge and popup responses must not wait for a slow local storage write.
    chrome.storage.local.set({
      [KEY_STATUS]: status, [KEY_IP]: ip, [KEY_CHECKED_AT]: checkedAt,
    }).catch(() => {});
  } catch (e) {}
  applyBadge(status);
  return {status, ip, checkedAt, reason};
}

// Worker startup, alarms and a popup can arrive together. Never repaint
// a cached green badge for another route while a new sample is pending.
let inFlight = null;
let lastSequence = 0;
function broadcastGuard(state) {
  lastSequence = Math.max(lastSequence + 1, Date.now());
  const next = {...state, sequence: lastSequence};
  try {
    chrome.runtime.sendMessage({type: "egress-status", state: next}).catch(() => {});
  } catch (e) {} // No popup is normally listening.
  return next;
}
function runProbe() {
  if (inFlight) return inFlight;
  ensureAlarm();
  applyBadge("checking");
  broadcastGuard({status: "checking", ip: "", checkedAt: 0});
  inFlight = sampleGuard().catch(() => {
    applyBadge("unknown");
    return {status: "unknown", reason: "worker_error", ip: "", checkedAt: Date.now()};
  }).then(broadcastGuard).finally(() => { inFlight = null; });
  return inFlight;
}

// MV3 can start without onInstalled/onStartup. Repair a missing periodic
// alarm on wake without ever postponing an existing healthy alarm.
let alarmCheck = null;
function ensureAlarm() {
  if (alarmCheck) return;
  alarmCheck = (async () => {
    const alarm = await chrome.alarms.get(ALARM_NAME);
    if (alarm?.periodInMinutes !== 0.5) {
      await chrome.alarms.create(ALARM_NAME, {periodInMinutes: 0.5});
    }
  })().catch(() => {}).finally(() => { alarmCheck = null; });
}

// Only a visible popup requests this cheap local recheck. Avoid another
// external request on an unchanged route or a late local read after a
// newer alarm/explicit check. Do not send the baseline to the popup.
let localCheck = null;
function checkRoute() {
  if (inFlight) return Promise.resolve();
  if (localCheck) return localCheck;
  const sequence = lastSequence;
  localCheck = loadExpected(AbortSignal.timeout(1600)).then(current => {
    if (!inFlight && lastSequence === sequence && !sameBaseline(current, sampledBaseline)) {
      runProbe();
    }
  }).finally(() => { localCheck = null; });
  return localCheck;
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender?.id !== chrome.runtime.id) return false;
  if (message?.type === "egress-refresh") {
    runProbe().then(sendResponse);
    return true;
  }
  if (message?.type === "egress-check-route") {
    checkRoute().then(() => sendResponse({sequence: lastSequence}));
    return true;
  }
  return false;
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === ALARM_NAME) runProbe();
});
chrome.runtime.onInstalled.addListener(() => { runProbe(); });
chrome.runtime.onStartup.addListener(() => { runProbe(); });

// 冷启动不使用旧线路的缓存。
runProbe();

// Sandbox Browser 隔离标识弹层脚本（MV3）。仅在弹层打开时复核本地线路和等待超时。
// popup 自身不发 fetch，不显示可能属于上一条线路的持久缓存。通过消息触发
// SW 重新探测并接收 {status,ip,checkedAt}，然后渲染。一切取值经 textContent 渲染，
// 绝不做标记拼接，公网来源的 IP 字符串即便被污染也只能显示为文本（XSS 防护）。
"use strict";

const KEY_STATUS = "egressStatus";
const KEY_IP = "egressIp";
const KEY_CHECKED_AT = "egressCheckedAt";

const statusDot = document.getElementById("status-dot");
const statusText = document.getElementById("status-text");
const ipValue = document.getElementById("ip-value");
const timestamp = document.getElementById("timestamp");
const errorText = document.getElementById("error-text");
const recheckBtn = document.getElementById("recheck-btn");

// 最后检测时间戳：HH:MM:SS（24 小时制，本地时区）。
function formatTime(checkedAt) {
  return new Date(checkedAt).toLocaleTimeString("zh-CN", {hour12: false});
}

function render(state) {
  const status = state ? state[KEY_STATUS] : undefined;
  const ip = state ? state[KEY_IP] : undefined;
  const checkedAt = state ? state[KEY_CHECKED_AT] : undefined;
  const reason = state?.reason || "";

  // 复位消息行为默认弱化样式（empty 说明正文用），按需转红/显示。
  errorText.classList.remove("error");
  errorText.hidden = true;
  ipValue.hidden = true;
  ipValue.textContent = "";
  timestamp.hidden = true;

  if (!status) {
    // empty：首次打开、尚无任何检测结果缓存。
    statusDot.className = "dot";
    statusText.textContent = "正在检测出口 IP…";
    errorText.hidden = false;
    errorText.textContent = "正在核对此沙箱的当前线路，请稍候。";
    return;
  }

  if (status === "ok") {
    statusDot.className = "dot ok";
    statusText.textContent = "浏览器出口与沙箱一致";
    ipValue.hidden = false;
    ipValue.textContent = ip || "";
  } else if (status === "unknown") {
    // unknown：可达但无预期出口可比对（未配置）→ 隔离未被校验。中性灰点 + 中性说明，
    // 绝不显示绿色「安全隔离已开启」（fail-closed，WR-03）。复用默认 .dot（弱化灰）；
    // 说明正文用中性色（不加 .error），非错误态。
    statusDot.className = "dot";
    statusText.textContent = reason === "route_change" ? "线路已切换 · 请重新检测" :
      reason === "baseline_pending" ? "沙箱出口待核实" : "隔离尚未核验";
    if (ip && reason === "baseline_pending") {
      ipValue.textContent = ip;
      ipValue.hidden = false;
    }
    errorText.hidden = false;
    errorText.textContent = reason === "route_change" ? "检测期间线路发生变化，请重新检测当前出口。" :
      reason === "baseline_pending" ? "浏览器已联网。请在 Lee 的浏览器页实测出口，再点重新检测。" :
      reason === "baseline_missing" ? "未读到本沙箱的出口记录，请从 Lee Sandbox 重新打开浏览器。" :
      reason === "worker_timeout" ? "检测服务未及时响应，请重新检测。若持续无响应，请从 Lee 重新打开浏览器。" :
      "暂时无法连接隔离检测服务，请重新检测。";
  } else if (status === "mismatch") {
    statusDot.className = "dot bad";
    statusText.textContent = "出口 IP 与预期不符";
    ipValue.hidden = false;
    errorText.hidden = false;
    errorText.classList.add("error");
    errorText.textContent = "请暂停使用当前线路，在 Lee 的浏览器页核对沙箱出口后重新检测。";
    ipValue.textContent = ip || "";
  } else {
    // 无法核实出口时清除旧 IP。
    statusDot.className = "dot bad";
    statusText.textContent = reason === "timeout" ? "浏览器出口检测超时" :
      reason === "conflict" ? "两个检测站点返回了不同出口" :
      reason === "limited" ? "检测服务限制了请求" :
      reason === "refused" ? "检测服务拒绝了请求" : "浏览器出口检测失败";
    ipValue.hidden = false;
    ipValue.textContent = "检测失败";
    errorText.hidden = false;
    errorText.classList.add("error");
    errorText.textContent = reason === "invalid" ? "响应中没有有效的公网地址。" :
      reason === "conflict" ? "请在 Lee 使用五站核验，确认出口一致后再继续。" :
      reason === "limited" || reason === "refused" ? "暂时无法核对出口，请稍后重试或在 Lee 使用五站核验。" :
      "请检查沙箱线路及上游网络，再点「重新检测」。";
  }

  if (checkedAt) {
    timestamp.hidden = false;
    timestamp.textContent = "更新于 " + formatTime(checkedAt);
  }
}

function setLoading(loading) {
  recheckBtn.disabled = loading;
  recheckBtn.textContent = loading ? "检测中…" : "重新检测";
}

// One timer per popup, never in the background worker. A visible panel
// periodically checks the local generation only. Neither a missing reply
// nor an unresponsive worker may leave a green result or a disabled button.
let lastSequence = 0;
let revision = 0;
let request = 0;
let timer;
let awaitNewSample = false;
function cancelTimer() {
  revision++;
  clearTimeout(timer);
}
function unavailable(reason) {
  cancelTimer();
  request++;
  awaitNewSample = true;
  setLoading(false);
  render({[KEY_STATUS]: "unknown", reason});
}
function waiting() {
  cancelTimer();
  setLoading(true);
  render(null);
  timer = setTimeout(() => unavailable("worker_timeout"), 32000);
}
function checkRoute() {
  if (document.hidden) return;
  const view = revision;
  timer = setTimeout(() => unavailable("worker_timeout"), 4500);
  try {
    chrome.runtime.sendMessage({type: "egress-check-route"}, (resp) => {
      const failed = chrome.runtime.lastError;
      if (view !== revision) return;
      if (failed || !Number.isSafeInteger(resp?.sequence)) {
        unavailable("worker_error");
      } else if (resp.sequence !== lastSequence) {
        // A worker woke or a broadcast was missed. Request the current
        // measurement, never render the heartbeat as evidence by itself.
        refresh();
      } else {
        cancelTimer();
        timer = setTimeout(checkRoute, 3000);
      }
    });
  } catch (e) { unavailable("worker_error"); }
}

function applyGuard(state) {
  if (!state || !Number.isSafeInteger(state.sequence) || state.sequence <= lastSequence) return;
  lastSequence = state.sequence;
  if (state.status === "checking") {
    awaitNewSample = false;
    waiting();
    return;
  }
  if (awaitNewSample) return; // Late completion after a timeout/disconnect.
  request++; // The paired callback cannot override a later alarm or check.
  cancelTimer();
  setLoading(false);
  render({
    [KEY_STATUS]: state.status, reason: state.reason,
    [KEY_IP]: state.ip, [KEY_CHECKED_AT]: state.checkedAt
  });
  timer = setTimeout(checkRoute, 3000);
}

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (msg?.type === "egress-status" && sender?.id === chrome.runtime.id && !sender.tab) {
    applyGuard(msg.state);
  }
});

function refresh() {
  const owner = ++request;
  waiting();
  try {
    chrome.runtime.sendMessage({type: "egress-refresh"}, (resp) => {
      const failed = chrome.runtime.lastError;
      if (owner !== request || !recheckBtn.disabled) return;
      if (failed || !resp?.status || !Number.isSafeInteger(resp.sequence)) {
        unavailable("worker_error");
        return;
      }
      applyGuard(resp);
    });
  } catch (e) { unavailable("worker_error"); }
}

recheckBtn.addEventListener("click", refresh);
document.addEventListener("DOMContentLoaded", refresh);
document.addEventListener("visibilitychange", () => {
  if (document.hidden) cancelTimer();
  else refresh();
});

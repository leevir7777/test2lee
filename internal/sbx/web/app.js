'use strict';

// Lee Sandbox 工作台：无构建步骤的单页界面，只与本机 sbx serve 的 API 通信。
// 视觉与交互骨架照 Claude-Cage 工作台：浅色、272px 侧栏、40px 顶栏、欢迎
// hero + 步骤条、卡片化列表、底部状态栏、黑色主按钮。

const $ = (id) => document.getElementById(id);
// The embedded page, not the browser user agent, identifies the native host.
globalThis.leeOnMac = globalThis.document?.documentElement?.dataset?.hostOs === 'darwin';
globalThis.leeOnAppleSilicon = globalThis.leeOnMac && globalThis.document.documentElement.dataset.hostArch === 'arm64';
// The native window supplies the desktop credential in memory only.
const API_TOKEN = (() => {
  if (window.__leeDesktopKey) return window.__leeDesktopKey;
  // Standalone fixture servers have no native host.
  const m = /(?:^|&)token=([^&]+)/.exec(location.hash.replace(/^#/, ''));
  return m ? decodeURIComponent(m[1]) : '';
})();
function apiHeaders(extra) {
  const h = Object.assign({}, extra || {});
  h['X-Lee-Dialog'] = 'required';
  if (API_TOKEN) h['X-Lee-Token'] = API_TOKEN;
  return h;
}
const state = {
  sandboxes: [],
  egresses: [],
  egressesReady: false,
  downloadRoute: null,
  transfer: null,
  setup: null,
  env: null,
  envBusy: false,
  desktopStatus: null,
  desktopChecking: null,
  tab: 'sandboxes',
  busy: new Map(), // key: sandbox id or "new" -> label
  liveExit: null, // GET /api/live-exit：顶栏/底栏/沙箱卡的实时出口 IP
  liveExitBusy: false,
  liveExitAgain: false,
  liveExitAt: 0,
  networkRevision: 0,
  networkChanges: new Map(), // per-sandbox restart boundaries, even when the route ID is unchanged
  exitMonitor: null, // GET /api/exit-monitor：按 surface 的严格探测状态
  exitMonitorBusy: false,
  egressExit: {}, // egress id -> 最近一次手动检测的出口 IP
  selectedId: null, // 当前选中的沙箱：侧栏/卡片/顶栏/底栏都跟着它联动
};

const STATUS_LABEL = { creating: '创建中', starting: '启动中', running: '运行中', stopped: '已停止', error: '出错', unknown: '状态未知' };
const POLL_MS = 3000;
const SETUP_SOURCE = { env: '环境变量', data: '数据目录', bundled: '程序目录' };
const PAGE_TITLES = { sandboxes: '默认工作区', egresses: '出口', setup: '设置' };

// ---------- helpers ----------

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = v;
    else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else if (v === false || v == null) continue; // checked/disabled 传 false 时不要落成属性
    else node.setAttribute(k, v);
  }
  for (const c of children) if (c != null) node.append(c);
  return node;
}

function svgIcon(paths, size) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 20 20');
  svg.setAttribute('width', String(size || 15));
  svg.setAttribute('height', String(size || 15));
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.6');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  for (const d of paths) {
    const p = document.createElementNS(ns, 'path');
    p.setAttribute('d', d);
    svg.append(p);
  }
  return svg;
}

const ICON = {
  play: ['M6.5 4.2v11.6l9-5.8Z'],
  stop: ['M5.5 5.5h9v9h-9Z'],
  browser: ['M3 6.2A1.7 1.7 0 0 1 4.7 4.5h10.6A1.7 1.7 0 0 1 17 6.2v7.6a1.7 1.7 0 0 1-1.7 1.7H4.7A1.7 1.7 0 0 1 3 13.8Z', 'M3 8.2h14'],
  claude: ['M10 3.5 4 6.7v4.2c0 2.9 2.3 4.9 6 6 3.7-1.1 6-3.1 6-6V6.7Z', 'M8.2 10.2 9.6 11.6 12 9'],
  terminal: ['M4 5.5h12v9H4Z', 'm6.5 8.5 2 1.5-2 1.5', 'M10.2 11.6h3'],
  settings: ['M4 6h12M4 10h12M4 14h12', 'M7.5 4.5v3M12.5 8.5v3M8.5 12.5v3'],
  trash: ['M4.5 6h11', 'M6.5 6l.6 9h5.8l.6-9', 'M8.2 6V4.6h3.6V6'],
};

// ---------- 国家 / 时区 / 语言选择器 ----------
// 按国家选时区与语言；时区/语言都提供「自定义」兜底，并附带完整 IANA 时区表。
const GEO_REGIONS = [
  { code: 'US', name: '美国', tz: ['America/Los_Angeles', 'America/Denver', 'America/Phoenix', 'America/Chicago', 'America/New_York', 'America/Anchorage', 'Pacific/Honolulu'], locales: ['en_US.UTF-8', 'es_US.UTF-8'] },
  { code: 'CA', name: '加拿大', tz: ['America/Vancouver', 'America/Edmonton', 'America/Toronto', 'America/Halifax', 'America/St_Johns'], locales: ['en_CA.UTF-8', 'fr_CA.UTF-8'] },
  { code: 'GB', name: '英国', tz: ['Europe/London'], locales: ['en_GB.UTF-8'] },
  { code: 'IE', name: '爱尔兰', tz: ['Europe/Dublin'], locales: ['en_IE.UTF-8'] },
  { code: 'DE', name: '德国', tz: ['Europe/Berlin'], locales: ['de_DE.UTF-8'] },
  { code: 'FR', name: '法国', tz: ['Europe/Paris'], locales: ['fr_FR.UTF-8'] },
  { code: 'NL', name: '荷兰', tz: ['Europe/Amsterdam'], locales: ['nl_NL.UTF-8'] },
  { code: 'BE', name: '比利时', tz: ['Europe/Brussels'], locales: ['nl_BE.UTF-8', 'fr_BE.UTF-8'] },
  { code: 'CH', name: '瑞士', tz: ['Europe/Zurich'], locales: ['de_CH.UTF-8', 'fr_CH.UTF-8'] },
  { code: 'AT', name: '奥地利', tz: ['Europe/Vienna'], locales: ['de_AT.UTF-8'] },
  { code: 'ES', name: '西班牙', tz: ['Europe/Madrid', 'Atlantic/Canary'], locales: ['es_ES.UTF-8'] },
  { code: 'PT', name: '葡萄牙', tz: ['Europe/Lisbon'], locales: ['pt_PT.UTF-8'] },
  { code: 'IT', name: '意大利', tz: ['Europe/Rome'], locales: ['it_IT.UTF-8'] },
  { code: 'PL', name: '波兰', tz: ['Europe/Warsaw'], locales: ['pl_PL.UTF-8'] },
  { code: 'CZ', name: '捷克', tz: ['Europe/Prague'], locales: ['cs_CZ.UTF-8'] },
  { code: 'SE', name: '瑞典', tz: ['Europe/Stockholm'], locales: ['sv_SE.UTF-8'] },
  { code: 'NO', name: '挪威', tz: ['Europe/Oslo'], locales: ['nb_NO.UTF-8'] },
  { code: 'DK', name: '丹麦', tz: ['Europe/Copenhagen'], locales: ['da_DK.UTF-8'] },
  { code: 'FI', name: '芬兰', tz: ['Europe/Helsinki'], locales: ['fi_FI.UTF-8'] },
  { code: 'GR', name: '希腊', tz: ['Europe/Athens'], locales: ['el_GR.UTF-8'] },
  { code: 'TR', name: '土耳其', tz: ['Europe/Istanbul'], locales: ['tr_TR.UTF-8'] },
  { code: 'RU', name: '俄罗斯', tz: ['Europe/Moscow', 'Asia/Yekaterinburg', 'Asia/Novosibirsk', 'Asia/Vladivostok'], locales: ['ru_RU.UTF-8'] },
  { code: 'UA', name: '乌克兰', tz: ['Europe/Kyiv'], locales: ['uk_UA.UTF-8'] },
  { code: 'JP', name: '日本', tz: ['Asia/Tokyo'], locales: ['ja_JP.UTF-8'] },
  { code: 'KR', name: '韩国', tz: ['Asia/Seoul'], locales: ['ko_KR.UTF-8'] },
  { code: 'CN', name: '中国大陆', tz: ['Asia/Shanghai', 'Asia/Urumqi'], locales: ['zh_CN.UTF-8'] },
  { code: 'HK', name: '中国香港', tz: ['Asia/Hong_Kong'], locales: ['zh_HK.UTF-8', 'en_HK.UTF-8'] },
  { code: 'TW', name: '中国台湾', tz: ['Asia/Taipei'], locales: ['zh_TW.UTF-8'] },
  { code: 'SG', name: '新加坡', tz: ['Asia/Singapore'], locales: ['en_SG.UTF-8', 'zh_SG.UTF-8'] },
  { code: 'MY', name: '马来西亚', tz: ['Asia/Kuala_Lumpur'], locales: ['ms_MY.UTF-8', 'en_MY.UTF-8'] },
  { code: 'TH', name: '泰国', tz: ['Asia/Bangkok'], locales: ['th_TH.UTF-8'] },
  { code: 'VN', name: '越南', tz: ['Asia/Ho_Chi_Minh'], locales: ['vi_VN.UTF-8'] },
  { code: 'ID', name: '印度尼西亚', tz: ['Asia/Jakarta', 'Asia/Makassar', 'Asia/Jayapura'], locales: ['id_ID.UTF-8'] },
  { code: 'PH', name: '菲律宾', tz: ['Asia/Manila'], locales: ['en_PH.UTF-8'] },
  { code: 'IN', name: '印度', tz: ['Asia/Kolkata'], locales: ['en_IN.UTF-8', 'hi_IN.UTF-8'] },
  { code: 'AE', name: '阿联酋', tz: ['Asia/Dubai'], locales: ['en_AE.UTF-8', 'ar_AE.UTF-8'] },
  { code: 'SA', name: '沙特阿拉伯', tz: ['Asia/Riyadh'], locales: ['ar_SA.UTF-8'] },
  { code: 'IL', name: '以色列', tz: ['Asia/Jerusalem'], locales: ['he_IL.UTF-8'] },
  { code: 'AU', name: '澳大利亚', tz: ['Australia/Sydney', 'Australia/Melbourne', 'Australia/Brisbane', 'Australia/Adelaide', 'Australia/Perth'], locales: ['en_AU.UTF-8'] },
  { code: 'NZ', name: '新西兰', tz: ['Pacific/Auckland'], locales: ['en_NZ.UTF-8'] },
  { code: 'BR', name: '巴西', tz: ['America/Sao_Paulo', 'America/Manaus'], locales: ['pt_BR.UTF-8'] },
  { code: 'MX', name: '墨西哥', tz: ['America/Mexico_City', 'America/Tijuana'], locales: ['es_MX.UTF-8'] },
  { code: 'AR', name: '阿根廷', tz: ['America/Argentina/Buenos_Aires'], locales: ['es_AR.UTF-8'] },
  { code: 'CL', name: '智利', tz: ['America/Santiago'], locales: ['es_CL.UTF-8'] },
  { code: 'CO', name: '哥伦比亚', tz: ['America/Bogota'], locales: ['es_CO.UTF-8'] },
  { code: 'ZA', name: '南非', tz: ['Africa/Johannesburg'], locales: ['en_ZA.UTF-8'] },
  { code: 'EG', name: '埃及', tz: ['Africa/Cairo'], locales: ['ar_EG.UTF-8'] },
  { code: 'NG', name: '尼日利亚', tz: ['Africa/Lagos'], locales: ['en_NG.UTF-8'] },
];
const GEO_ALL_LOCALES = Array.from(new Set([
  'en_US.UTF-8', 'en_GB.UTF-8', 'de_DE.UTF-8', 'fr_FR.UTF-8', 'ja_JP.UTF-8', 'ko_KR.UTF-8', 'zh_CN.UTF-8', 'zh_TW.UTF-8', 'zh_HK.UTF-8',
  'es_ES.UTF-8', 'pt_BR.UTF-8', 'pt_PT.UTF-8', 'it_IT.UTF-8', 'nl_NL.UTF-8', 'ru_RU.UTF-8', 'uk_UA.UTF-8', 'pl_PL.UTF-8', 'sv_SE.UTF-8',
  'nb_NO.UTF-8', 'da_DK.UTF-8', 'fi_FI.UTF-8', 'cs_CZ.UTF-8', 'tr_TR.UTF-8', 'el_GR.UTF-8', 'he_IL.UTF-8', 'ar_SA.UTF-8', 'th_TH.UTF-8',
  'vi_VN.UTF-8', 'id_ID.UTF-8', 'ms_MY.UTF-8', 'hi_IN.UTF-8', 'en_AU.UTF-8', 'en_CA.UTF-8', 'fr_CA.UTF-8', 'en_IN.UTF-8', 'en_SG.UTF-8',
  ...GEO_REGIONS.flatMap((r) => r.locales),
]));
const GEO_ALL_TIMEZONES = (() => {
  const base = Array.from(new Set(GEO_REGIONS.flatMap((r) => r.tz)));
  try {
    if (Intl.supportedValuesOf) {
      for (const z of Intl.supportedValuesOf('timeZone')) if (!base.includes(z)) base.push(z);
    }
  } catch { /* older Chromium: keep curated list */ }
  return base;
})();

function setupGeoPicker(countrySel, tzSel, locSel, tzCustom, locCustom, curTz, curLoc) {
  if (!countrySel || !tzSel || !locSel) return;
  countrySel.replaceChildren(...GEO_REGIONS.map((r) => el('option', { value: r.code, text: `${r.name}（${r.code}）` })));
  const regionByTz = () => GEO_REGIONS.find((r) => r.tz.includes(curTz)) || GEO_REGIONS.find((r) => r.locales.includes(curLoc)) || GEO_REGIONS[0];
  let region = regionByTz();

  const fillTz = () => {
    tzSel.replaceChildren();
    tzSel.append(el('optgroup', { label: `${region.name} 常用时区` }, ...region.tz.map((z) => el('option', { value: z, text: z }))));
    const rest = GEO_ALL_TIMEZONES.filter((z) => !region.tz.includes(z));
    tzSel.append(el('optgroup', { label: '全部时区' }, ...rest.map((z) => el('option', { value: z, text: z }))));
    tzSel.append(el('option', { value: '__custom', text: '自定义时区…' }));
    if (curTz && tzCustom && !GEO_ALL_TIMEZONES.includes(curTz)) {
      tzSel.value = '__custom';
      tzCustom.value = curTz;
    } else {
      tzSel.value = GEO_ALL_TIMEZONES.includes(curTz) ? curTz : region.tz[0];
    }
  };
  const fillLoc = () => {
    locSel.replaceChildren();
    locSel.append(el('optgroup', { label: `${region.name} 常用语言` }, ...region.locales.map((l) => el('option', { value: l, text: l }))));
    const rest = GEO_ALL_LOCALES.filter((l) => !region.locales.includes(l));
    locSel.append(el('optgroup', { label: '全部语言' }, ...rest.map((l) => el('option', { value: l, text: l }))));
    locSel.append(el('option', { value: '__custom', text: '自定义语言…' }));
    if (curLoc && locCustom && !GEO_ALL_LOCALES.includes(curLoc)) {
      locSel.value = '__custom';
      locCustom.value = curLoc;
    } else {
      locSel.value = GEO_ALL_LOCALES.includes(curLoc) ? curLoc : region.locales[0];
    }
  };
  const syncCustom = () => {
    if (tzCustom) tzCustom.hidden = tzSel.value !== '__custom';
    if (locCustom) locCustom.hidden = locSel.value !== '__custom';
  };
  tzSel.onchange = syncCustom;
  locSel.onchange = syncCustom;
  countrySel.onchange = () => {
    region = GEO_REGIONS.find((r) => r.code === countrySel.value) || GEO_REGIONS[0];
    curTz = region.tz[0];
    curLoc = region.locales[0];
    fillTz();
    fillLoc();
    syncCustom();
  };
  countrySel.value = region.code;
  fillTz();
  fillLoc();
  syncCustom();
}

function geoPickerValue(sel, custom) {
  if (!sel) return '';
  if (sel.value === '__custom') return custom ? custom.value.trim() : '';
  return sel.value;
}

// ---------- 操作进度对话框 ----------
let progressAutoClose = null;
let progressSequence = 0;

// Exact server formats only. Never run the page translation dictionary over
// names, paths, raw server data or application logs.
const browserLaunchMessages = /*browser-launch-messages*/{};
const browserLaunchFormats = Object.entries(browserLaunchMessages)
  .filter(([source]) => source.includes('%'))
  .map(([source, format]) => {
    const pattern = source.split(/(%s|%d|%\.1f)/).map(part => {
      if (part === '%s') return '(.+)';
      if (part === '%d') return '(\\d+)';
      if (part === '%.1f') return '(\\d+\\.\\d)';
      return part.replace(/[.*+?^$(){}|[\]\\]/g, '\\$&');
    }).join('');
    return [new RegExp('^' + pattern + '$'), format];
  });

function browserLaunchMessage(text, depth = 0) {
  if (!text || typeof text !== 'string' || depth > 3) return text;
  if (Object.hasOwn(browserLaunchMessages, text)) return browserLaunchMessages[text];
  for (const [pattern, format] of browserLaunchFormats) {
    const match = pattern.exec(text);
    if (!match) continue;
    let i = 1;
    return format.replace(/%s|%d|%\.1f/g, token => {
      const value = match[i++];
      return token === '%s' ? browserLaunchMessage(value, depth + 1) : value;
    });
  }
  return text;
}

function openProgress(title, sub) {
  const turn = ++progressSequence;
  clearTimeout(progressAutoClose);
  const dlg = $('progress-dialog');
  // A replacement job can reuse an open dialog before its previous close event.
  dlg?.cancelDesktopPrompt?.();
  // A background task may finish after another sandbox reuses this dialog.
  // Titles are not unique, even for two successive operations in the same box.
  const current = () => turn === progressSequence && !!dlg?.open;
  if (!dlg) return current;
  dlg.classList.remove('is-done');
  dlg.classList.toggle('is-processing', true);
  for (const id of ['progress-network','progress-retry','progress-upgrade','progress-show','progress-existing']) { const btn=$(id);btn.hidden=true;btn.disabled=false;btn.onclick=null; }
  $('progress-title').textContent = title;
  $('progress-sub').textContent = sub || '';
  $('progress-log').replaceChildren();
  $('progress-close').textContent = '后台运行';
  if (!dlg.open) dlg.showModal();
  return current;
}

function progressLog(text, kind) {
  if(typeof leeJournal!=='undefined'){
    leeJournal.append(text,kind);
    if(!globalThis.window?.leeDiagnostics)return;
    text=leeJournal.safe(text);
  }
  const box = $('progress-log');
  if (!box) return;
  box.append(el('div', { class: kind || '', text }));
  box.scrollTop = box.scrollHeight;
}

function finishProgress(title, sub, ok, closeNow = false) {
  const dlg = $('progress-dialog');
  if (!dlg || !dlg.open) return;
  $('progress-title').textContent = title;
  $('progress-sub').textContent = sub || '';
  dlg.classList.toggle('is-processing', false);
  dlg.classList.toggle('is-done', !!ok);
  $('progress-close').textContent = '关闭';
  if (ok) {
    clearTimeout(progressAutoClose);
    if (closeNow) dlg.close();
    else {
      const turn = progressSequence;
      progressAutoClose = setTimeout(() => { if (turn === progressSequence && dlg.open) dlg.close(); }, 1400);
    }
  }
}

function fmtTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return isNaN(d) ? iso : d.toLocaleString('zh-CN', { hour12: false });
}

function toast(message, isError) {
  const box = $('toast');
  box.textContent = message;
  box.classList.toggle('is-error', !!isError);
  box.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { box.hidden = true; }, isError ? 6000 : 2500);
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast('已复制');
  } catch {
    const input=el('textarea',{'aria-label':'复制内容'});input.value=text;document.body.append(input);input.select();
    if (document.execCommand('copy')) toast('已复制');
    else toast('复制失败，请手动选择复制', true);
    input.value='';input.remove();
  }
}

// ---------- API ----------

async function getJSON(url, timeoutMs) {
  // Use the same budget for cancellation and its user-visible message.
  const budget = timeoutMs || 45000;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), budget);
  try {
    const res = await fetch(url, { cache: 'no-store', headers: apiHeaders(), signal: ctrl.signal });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.error || `请求失败（HTTP ${res.status}）`);
    return body;
  } catch (err) {
    if (err?.name === 'AbortError' && globalThis.leeOnAppleSilicon && url.split('?')[0] === '/api/desktop/status') {
      throw Object.assign(new Error('本机应用验证超时，请重试。'), {issue:'audit_timeout'});
    }
    if (err && err.name === 'AbortError') throw new Error(`请求超时（${Math.ceil(budget / 1000)} 秒），请检查出口节点或稍后重试`);
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

async function nativeDialog(kind, title, text, initial = '', signal) {
  try {
    const res = await fetch('/api/desktop/dialog', {
      method: 'POST', cache: 'no-store', redirect: 'error', signal,
      headers: apiHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ kind, title, text, initial })
    });
    if (!res.ok) throw new Error();
    const answer = await res.json();
    if (signal?.aborted || answer?.accepted !== true || typeof answer.value !== 'string') return null;
    return answer.value;
  } catch {
    if (!signal?.aborted) toast('无法显示桌面对话框，操作已取消。', true);
    return null;
  }
}
async function nativeConfirm(title, text, signal) {
  return (await nativeDialog('confirm', title, text, '', signal)) !== null;
}
function nativeInput(label, initial = '', secret = false) {
  const long = label.length > 20;
  return nativeDialog(secret ? 'secret' : 'input', long ? 'Lee Sandbox' : label, long ? label : '', secret ? '' : initial);
}

async function postJSON(url, body) {
  const res = await fetch(url, { method: 'POST', headers: apiHeaders({ 'Content-Type': 'application/json' }), body: JSON.stringify(body || {}) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `请求失败（${res.status}）`);
    err.payload = data;
    throw err;
  }
  return data;
}

// POST 一个长操作：逐行读取服务器返回的进度，返回最后一行的结果对象。
// 失败时抛出的 Error 带 payload（可能含 environment），方便调用方刷新环境状态。
async function postStream(url, body, onLog, onProgress) {
  const launch = /^\/api\/sandboxes\/[^/]+\/(?:start|browser(?:\/restart)?|browser-update|browser-google)$/.test(url);
  const finalOnRecord = launch || /\/window-(show|close)$/.test(url) || url.endsWith('/stop') || url.startsWith('/api/setup/') || /^\/api\/sandboxes\/[^/]+\/claude-(?:desktop|code)$/.test(url);
  const message = text => launch ? browserLaunchMessage(text) : text;
  const res = await fetch(url, {
    method: 'POST',
    headers: apiHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(body || {}),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    const failure = new Error(message(err.error) || `请求失败（HTTP ${res.status}）`);
    failure.payload = err;
    throw failure;
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let final = null;
  const isEnvOp = url.startsWith('/api/setup/');
  for (;;) {
    const { value, done } = await reader.read();
    buffer += done ? decoder.decode() + '\n' : decoder.decode(value, { stream: true });
    let nl;
    while ((nl = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, nl).trim();
      buffer = buffer.slice(nl + 1);
      if (!line) continue;
      let obj;
      try { obj = JSON.parse(line); } catch { continue; }
      if (!obj || typeof obj !== 'object') continue;
      if (obj.progress && isEnvOp) {
        if (onProgress) onProgress(obj.progress);
      } else if (obj.log) {
        const text = message(obj.log);
        appendLog(text);
        if (isEnvOp) appendEnvLog(obj.log);
        if (onLog) onLog(text);
      } else if (typeof obj.ok === 'boolean') {
        final = obj;
        break;
      }
    }
    // The final NDJSON record is flushed by the server. A browser may defer
    // the following EOF while its workbench window is in the background.
    if ((finalOnRecord && final) || done) break;
  }
  reader.releaseLock();
  if (!final) throw new Error('连接中断，操作结果未知');
  if (!final.ok) {
    const err = new Error(message(final.error) || '操作失败');
    err.payload = final;
    throw err;
  }
  if (launch && final.browser_error) final.browser_error = message(final.browser_error);
  return final;
}

// ---------- log panel ----------

// Recent activity is session-only. Do not persist content or keys to web storage.
const leeJournal = (() => {
  let records = [], seq = 0, epoch = 0;
  const crypto = globalThis.crypto;
  let key;
  function clear() {
    records = []; seq++; epoch++; key = null;
    $('log-body')?.replaceChildren();
    $('progress-log')?.replaceChildren();
    if($('env-log')) $('env-log').textContent='';
  }
  function safe(value) {
    return String(value || '').slice(0,4096)
      .replace(/\b(?:vless|vmess|trojan|socks5?|ss|hysteria2?):\/\/[^\s]+/gi,'[redacted]')
      .replace(/(https?:\/\/)[^\s\/]+@/gi,'$1[redacted]@')
      .replace(/((?:password|passwd|token|api[_-]?key|secret|authorization|cookie)\s*[=:]\s*)(?:bearer\s+)?[^\s&]+/gi,'$1[redacted]');
  }
  async function show() {
    const id=++seq, body=$('log-body');
    if(!body) return;
    body.replaceChildren();
    if (!window.leeDiagnostics || !key) return;
    try {
      const k=await key;
      const rows=await Promise.all(records.map(async r=>{
        const clear=await crypto.subtle.decrypt({name:'AES-GCM',iv:r.iv},k,await r.data);
        return el('div',{class:r.kind,text:new TextDecoder().decode(clear)});
      }));
      if(id===seq && window.leeDiagnostics){body.replaceChildren(...rows);body.scrollTop=body.scrollHeight;}
    } catch { if(id===seq) body.replaceChildren(); }
  }
  function append(text,kind) {
    if(!crypto?.subtle) return;
    key ||= crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
    const iv=crypto.getRandomValues(new Uint8Array(12)), version=epoch;
    const bytes = new TextEncoder().encode(new Date().toLocaleTimeString([], {hour12:false})+'  '+safe(text));
    const data=key.then(k=>crypto.subtle.encrypt({name:'AES-GCM',iv},k,bytes)).finally(()=>bytes.fill(0));
    data.catch(()=>{if(version===epoch)clear()});
    records.push({iv,data,kind:kind==='err'||kind==='ok'?kind:''});
    if(records.length>240)records.shift();
    if(globalThis.window?.leeDiagnostics){clearTimeout(append.timer);append.timer=setTimeout(show,75);}
  }
  return {show,append,clear,safe};
})();
function appendLog(text, kind) {
  leeJournal.append(text,kind);
}

function setLogOpen(open) {
  open = !!open && globalThis.window?.leeDiagnostics === true;
  const panel = $('log-panel');
  if (!panel) return;
  panel.classList.toggle('is-collapsed', !open);
  $('status-log-toggle').setAttribute('aria-expanded', String(open));
  $('log-toggle').textContent = open ? '收起' : '展开';
}

// ---------- rendering ----------

const TABS = ['sandboxes', 'egresses', 'setup'];
const STEP_ORDER = ['egress', 'env', 'sandbox'];

function renderTabs() {
  const enteringSetup = state.tab === 'setup' && $('view-setup').hidden;
  if ($('view-' + state.tab)?.hidden) $('content').scrollTop = 0;
  for (const name of TABS) {
    const active = state.tab === name;
    $(`view-${name}`).hidden = !active;
    $(`tab-${name}`).classList.toggle('is-active', active);
    $(`tab-${name}`).setAttribute('aria-selected', String(active));
  }
  $('page-title').textContent = PAGE_TITLES[state.tab] || '工作台';
  const sub = {
    sandboxes: state.sandboxes.length ? `${state.sandboxes.length} 个沙箱` : '',
    egresses: state.egresses.length ? `${state.egresses.length} 条出口` : '',
    setup: state.setup && !state.setup.ready ? '有待完成的设置项' : '',
  }[state.tab] || '';
  $('page-sub').textContent = sub;
  if (state.tab === 'setup' && (enteringSetup || !state.desktopStatus)) loadDesktopComponent();
  if (enteringSetup && !globalThis.leeOnMac) {
    $('storage-settings').replaceChildren(wslLocationPicker(true).element);
    state.clients.loadService();
  }
}

function cardButton(label, icon, onClick, opts) {
  const o = opts || {};
  const cls = ['btn', 'btn-small'];
  if (o.primary) cls.push('btn-primary');
  if (o.danger) cls.push('btn-danger');
  if (o.quiet) cls.push('btn-quiet');
  const btn = el('button', { class: cls.join(' '), type: 'button', title: o.title || '' });
  if (icon) btn.append(svgIcon(ICON[icon] || [], 13));
  btn.append(el('span', { text: label }));
  btn.addEventListener('click', onClick);
  return btn;
}

function statusBadge(status) {
  return el('span', { class: `badge badge-${status}`, text: STATUS_LABEL[status] || status });
}

function selectedSandbox() {
  if (!state.selectedId) return null;
  return state.sandboxes.find((s) => s.id === state.selectedId) || null;
}

function selectSandbox(id) {
  const changed = state.selectedId !== (id || null);
  state.selectedId = id || null;
  renderSandboxes();
  renderSidebarSandboxes();
  renderHeroAndStatus();
  renderLiveExitUI();
  if (changed && state.selectedId) refreshLiveExit(true).catch(() => {});
}

// ISO 3166-1 alpha-2 assets packaged in /flags. Never build URLs from a
// country name, a node label, a time zone, or an unvalidated remote string.
const exitFlagCodes = new Set(('ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bl bm bn bo bq br bs bt bv bw by bz ' +
  'ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg eh er es et fi fj fk fm fo fr ' +
  'ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ' +
  'ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mf mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz ' +
  'na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw ' +
  'sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ' +
  'ua ug um us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw').split(' '));

function verifiedExitCountry(info) {
  if (!info?.ok || !info.ip || info.stale || info.degraded || info.error || info.error_class) return '';
  if (info.status && !['healthy', 'ok'].includes(info.status)) return '';
  if (!['sandbox-strict', 'sandbox', 'egress_node', 'egress'].includes(info.source)) return '';
  if (typeof info.country_code !== 'string' || !/^[a-zA-Z]{2}$/.test(info.country_code)) return '';
  const code = info.country_code.toLowerCase();
  return exitFlagCodes.has(code) ? code : '';
}

function verifiedSandboxExit(sb, info) {
  if (state.liveExit?.unavailable || !['sandbox-strict','sandbox'].includes(info?.source)) return null;
  const current = exitForCurrentRoute(sb, info);
  if (!current) return null;
  const observed = exitForCurrentRoute(sb, state.exitMonitor?.by_sandbox?.[sb.id])?.surfaces?.browser;
  const region = observed?.diagnostics?.region;
  if (region && observed.ok && !observed.stale && observed.ip === current.ip &&
      (region.state !== 'confirmed' || region.country_code !== String(current.country_code || '').toUpperCase())) return null;
  return current;
}

function currentExitFlagInfo(sb) {
  return verifiedSandboxExit(sb, state.liveExit?.by_sandbox?.[sb.id]);
}

// Monitor "geo" is a free-form summary. Only trust the structured country
// code of a matching live read on this same route and exact IP.
function monitorFlagInfo(item) {
  const region = item?.surfaces?.browser?.diagnostics?.region;
  if (region && region.state !== 'confirmed') return null;
  if (!item?.sandbox_id || !item.ok || item.degraded || item.stale || item.status === 'partial_unknown' || !monitorAddress(item)) return null;
  const sb = state.sandboxes.find(s => s.id === item.sandbox_id);
  if (!exitForCurrentRoute(sb, item)) return null;
  const live = currentExitFlagInfo(sb);
  return live?.ip === item.ip ? live : null;
}

// Insert the flag immediately before the IP. Preserve the text for copy,
// accessibility and localization, including a sandbox named after its IP.
function markExitIP(node, info, skip = 0) {
  if (!node) return node;
  const text = node.textContent;
  const code = verifiedExitCountry(info);
  const at = code ? text.indexOf(info.ip, skip) : -1;
  const old = node.querySelector('.exit-country-flag');
  if (at < 0) {
    if (old) node.textContent = text;
    return node;
  }
  if (!old || old.getAttribute('src') !== '/flags/' + code + '.svg') {
    const flag = el('img', { class: 'exit-country-flag', src: '/flags/' + code + '.svg',
      width: 16, height: 12, alt: '', 'aria-hidden': 'true', draggable: 'false' });
    node.replaceChildren(text.slice(0, at), flag, text.slice(at));
  }
  return node;
}

// Never substitute a node probe, the selected sandbox, or the last known IP.
function sidebarAddress(sb) {
  if (sb.status !== 'running') return STATUS_LABEL[sb.status] || sb.status;
  if (state.liveExit?.unavailable) return '出口未核实';
  const own = exitForCurrentRoute(sb, state.liveExit?.by_sandbox?.[sb.id]);
  if (!own) return '出口检测中…';
  if (!own.ok || own.degraded || own.stale || !own.ip) return '出口未核实';
  return own.ip;
}

function sidebarRegion(sb) {
  const live = exitForCurrentRoute(sb,state.liveExit?.by_sandbox?.[sb.id]);
  if (!live?.ip || sidebarAddress(sb)!==live.ip) return '';
  if (live.source === 'sandbox-strict' && !currentExitFlagInfo(sb)) return '';
  const code = (live.country_code || '').toUpperCase();
  let country = live.country || code;
  if (/^[A-Z]{2}$/.test(code) && typeof Intl.DisplayNames==='function') {
    try {country=new Intl.DisplayNames([document.documentElement.lang||'zh-CN'],{type:'region'}).of(code) || country;} catch {}
  }
  return [country,live.city || live.region].filter(Boolean).join(' · ');
}

function sidebarTitle(sb, address, region) {
  return [sb.name, STATUS_LABEL[sb.status] || sb.status, region,
    sb.status === 'running' ? address : ''].filter(Boolean).join(' · ');
}

function refreshSidebarAddresses() {
  const list = $('sidebar-sandboxes');
  if (!list) return;
  const boxes = new Map(state.sandboxes.map(sb => [sb.id, sb]));
  for (const row of list.querySelectorAll('.sidebar-sandbox')) {
    const sb = boxes.get(row.dataset.box);
    const value = row.querySelector('.sidebar-sandbox-ip');
    if (!sb || !value) continue;
    const text = sidebarAddress(sb);
    if (value.textContent !== text) value.textContent = text;
    markExitIP(value, currentExitFlagInfo(sb));
    const place = row.querySelector('.sidebar-place'), region = sidebarRegion(sb);
    if (place) place.textContent = region;
    row.title = sidebarTitle(sb, text, region);
  }
}

function renderSidebarSandboxes() {
  const box = $('sidebar-sandboxes');
  if (!box) return;
  box.replaceChildren();
  if (state.sandboxes.length === 0) {
    box.append(el('div', { class: 'sidebar-empty', text: '暂无沙箱，点右上角 + 新建' }));
    return;
  }
  for (const sb of state.sandboxes) {
    const address = sidebarAddress(sb), region = sidebarRegion(sb);
    const row = el('button', { class: 'sidebar-sandbox' + (sb.id === state.selectedId ? ' is-selected' : ''), type: 'button',
      'data-box':sb.id, 'aria-current':sb.id === state.selectedId ? 'true' : 'false',
      title: sidebarTitle(sb, address, region) },
      el('span', { class: `status-dot status-${sb.status}` }),
      el('span', { class: 'sidebar-sandbox-name', text: sb.name }),
      el('span', { class: 'sidebar-place', text: region }),
      markExitIP(el('span', { class: 'sidebar-sandbox-ip', dir:'ltr', text: address }), currentExitFlagInfo(sb)),
    );
    row.addEventListener('click', () => {
      selectSandbox(sb.id);
      openDetail(sb).catch((e) => toast(e.message, true));
    });
    box.append(row);
  }
}

function exitGeoText(info) {
  if (!info) return '';
  if (info.source === 'sandbox-strict' && info.sandbox_id && typeof verifiedSandboxExit === 'function' &&
      !verifiedSandboxExit(state.sandboxes.find(s => s.id === info.sandbox_id), info)) return '';
  const parts = [];
  if (info.city) parts.push(info.city);
  if (info.region && info.region !== info.city) parts.push(info.region);
  if (info.country_code || info.country) parts.push(info.country_code || info.country);
  return parts.join(' · ');
}

function exitSummary(info) {
  if (!info) return '';
  if (info.ok && info.ip) {
    const geo = exitGeoText(info);
    return `${info.ip}${geo ? ' · ' + geo : ''}`;
  }
  if (info.error && !info.error.includes('探测中')) return globalThis.window?.leeDiagnostics === true ? info.error : '出口检测失败';
  return '检测中…';
}

function exitForCurrentRoute(sb, item) {
  if (!sb || sb.status !== 'running' || !item || item.sandbox_id !== sb.id) return null;
  // Monitor results are bound to the sandbox mode. Independent live-IPs
  // have neither surfaces nor address_state.
  if (globalThis.leeOnMac && (item.surfaces || item.address_state || item.web_only) && !!sb.web_only !== !!item.web_only) return null;
  if (!currentNetworkSample(sb.id, item)) return null;
  if ((item.egress_id || '') !== (sb.egress_id || '')) return null;
  if (item.checked_locale && item.checked_locale !== sb.locale) return null;
  if (item.checked_timezone && item.checked_timezone !== sb.timezone) return null;
  return item;
}

function monitorAddress(item) {
  const expected = globalThis.leeOnMac && item?.web_only === true ? 'browser_only' : 'matched';
  return item?.address_state === expected ? item.ip : '';
}

// A restart keeps both sandbox and route IDs. Reject reads in flight across
// either boundary and older server-side snapshots returned by a later GET.
function currentNetworkSample(id, item, revision) {
  const change = typeof state !== 'undefined' && state.networkChanges?.get(id);
  if (!change) return true;
  if (change.pending || revision < change.revision) return false;
  if (!item || (!item.ok && !item.ip && !item.sample_order)) return true;
  if (item.sample_order && item.sample_order <= change.order) return false;
  return Date.parse(item.checked_at) >= change.since;
}

function networkRestartBoundary(id, pending, failed = false) {
  const monitor = state.exitMonitor;
  const order = Math.max(monitor?.by_sandbox?.[id]?.sample_order || 0, state.networkChanges.get(id)?.order || 0);
  // checked_at has whole-second resolution. A failed preflight can leave a
  // cached success from this very second, so require a strictly later sample.
  state.networkChanges.set(id, { pending, order, revision: ++state.networkRevision,
    since: Math.floor(Date.now() / 1000) * 1000 + (failed ? 1000 : 0) });
  for (const name of ['liveExit', 'exitMonitor']) {
    const report = state[name];
    if (!report) continue;
    const next = { ...report, by_sandbox: { ...report.by_sandbox } };
    delete next.by_sandbox[id];
    if (next.exit?.sandbox_id === id) delete next.exit;
    state[name] = next;
  }
  renderLiveExitUI();
  renderSandboxes();
  if (!pending && (!state.selectedId || state.selectedId === id)) {
    state.liveExitAt = 0;
    refreshLiveExit(false).catch(() => {});
  }
}

function sandboxExitRow(sb) {
  const info = exitForCurrentRoute(sb, state.liveExit?.by_sandbox?.[sb.id]);
  const ok = !!(info && info.ok);
  const text = info ? exitSummary(info) : (sb.status === 'running' ? '正在探测实时出口 IP…' : '未运行');
  const title = info && info.checked_at ? `检测于 ${fmtTime(info.checked_at)}${info.label ? ' · ' + info.label : ''}` : '实时出口 IP：经沙箱自己的代理探测';
  return el('div', { class: 'sandbox-meta sandbox-exit-row' },
    el('span', { class: 'meta-k', text: '实时出口' }),
    markExitIP(el('span', { class: 'meta-v sandbox-exit' + (ok ? ' is-ok' : '') + (info && info.error ? ' is-warn' : ''), text, title }), verifiedSandboxExit(sb, info)));
}

function cardClaudeButtons(sb) {
  const buttons = [];
  const add = (feature, action, label, icon, title) => {
    if (!hasFeature(sb, feature)) return;
    const button = cardButton(label, icon, () => {
      if (!button.isConnected || button.disabled || $('detail-dialog').open) return;
      const live = state.sandboxes.find(item => item.id === sb.id);
      if (!live || !hasFeature(live, feature) || (live.status !== 'running' && !(action === 'desktop' && globalThis.leeOnAppleSilicon && desktopColdStart(live))) ||
          state.busy.has(sb.id) || detailActionsPending.has(sb.id)) return;
      selectSandbox(sb.id);
      return runDetailAction(sb.id, action, action === 'claude-code' ? '/workspace' : undefined, undefined, true);
    }, {title});
    button.disabled = (sb.status !== 'running' && !(action === 'desktop' && globalThis.leeOnAppleSilicon && desktopColdStart(sb))) ||
      state.busy.has(sb.id) || detailActionsPending.has(sb.id);
    if (globalThis.leeOnMac && feature === 'desktop') bindDesktopLaunch(button,sb);
    buttons.push(button);
  };
  add('desktop', 'desktop', state.clients?.desktop(sb.id) ? '唤醒 Claude Desktop' : 'Claude 桌面版', 'claude', '使用此沙箱的代理和语言打开已签名的 Claude Desktop');
  add('terminal', 'claude-code', 'Claude Code', 'terminal', '在沙箱终端打开 Claude Code');
  return buttons;
}

function renderSandboxes() {
  state.clients?.sync();
  const box = $('sandbox-cards');
  box.replaceChildren();
  const items = state.sandboxes;
  $('sandbox-empty').hidden = items.length > 0;
  $('sandbox-count').textContent = items.length ? `${items.length} 个` : '';
  for (const sb of items) {
    const isRunning = sb.status === 'running';
    const webOnly = globalThis.leeOnMac && sb.web_only === true;
    const isBusy = sb.status === 'starting' || state.busy.has(sb.id) || detailActionsPending.has(sb.id);
    const actions = el('div', { class: 'sandbox-actions' });

    const stopTitle = webOnly ? '关闭浏览器和代理，保留浏览器资料' : (globalThis.leeOnMac ? '关闭浏览器、桌面版、终端和虚拟机，保留文件' : '关闭此沙箱的浏览器、Claude Desktop、终端和 WSL，保留文件');
    const playBtn = isRunning
      ? cardButton('停止', 'stop', () => runAction(sb, 'stop'), {title:stopTitle})
      : cardButton('启动', 'play', () => runAction(sb, 'start'), {title:webOnly ? '启动浏览器网络' : '启动沙箱：发行版、SSH 访问和宿主代理'});
    playBtn.disabled = isBusy || sb.status === 'creating';

    const browserBtn = cardButton('新开浏览器', 'browser', () => {
      if (!browserBtn.isConnected || browserBtn.disabled || $('detail-dialog').open) return;
      selectSandbox(sb.id);
      return runAction(sb, 'browser');
    }, {
      primary: isRunning, title: '经沙箱代理打开指纹浏览器（同一指纹可开多个窗口）',
    });
    browserBtn.disabled = isBusy || (!isRunning && !(webOnly && sb.status === 'stopped'));

    const sshBtn = cardButton('SSH', 'terminal', (ev) => (ev && ev.shiftKey ? showSSH(sb) : openSSH(sb)), {
      title: '直接在新终端窗口里 SSH 进入沙箱，Shift+点击设置账号、密码与别名',
    });
    sshBtn.disabled = isBusy;

    const detailBtn = cardButton('设置', 'settings', (ev) => { ev && ev.stopPropagation(); selectSandbox(sb.id); openDetail(sb).catch((e) => toast(e.message, true)); }, {
      title: webOnly ? '仅浏览器' : '总览、出口代理、Claude、浏览器和环境设置',
    });
    detailBtn.disabled = isBusy;

    actions.append(playBtn);
    if (!isRunning && sb.status !== 'creating' && sb.status !== 'starting') {
      const cleanup = cardButton('关闭残留进程', 'stop', () => runAction(sb, 'stop'), {title:stopTitle});
      cleanup.disabled = isBusy;
      actions.append(cleanup);
    }
    if (hasFeature(sb,'browser')) actions.append(browserBtn);
    actions.append(...cardClaudeButtons(sb));
    if (hasFeature(sb,'terminal')) {
      const terminal = cardButton('新开终端', 'terminal', () => {
        if (!terminal.isConnected || terminal.disabled || $('detail-dialog').open) return;
        selectSandbox(sb.id);
        return runDetailAction(sb.id, 'terminal', undefined, undefined, true);
      }, {title:'隔离终端'});
      terminal.disabled = isBusy || !isRunning;
      actions.append(terminal, sshBtn);
    }
    actions.append(detailBtn);

    const delBtn = el('button', { class: 'icon-button icon-danger', type: 'button', title: '删除沙箱', 'aria-label': '删除沙箱' }, svgIcon(ICON.trash, 15));
    delBtn.disabled = isBusy;
    delBtn.addEventListener('click', (ev) => { ev.stopPropagation(); deleteSandbox(sb); });

    const card = el('article', { class: `sandbox-card${isRunning ? ' is-running' : ''}${sb.id === state.selectedId ? ' is-selected' : ''}`, title: '点击选中并查看此沙箱' },
      el('div', { class: 'sandbox-head' },
        el('span', { class: 'sandbox-avatar', text: (sb.name || '?').slice(0, 1).toUpperCase() }),
        el('div', { class: 'sandbox-title' },
          el('strong', { class: 'sandbox-name', text: sb.name, title: sb.name }),
          el('span', { class: 'sandbox-id', text: webOnly ? '仅浏览器' + ' · ' + sb.id : sb.id, title:sb.id }),
        ),
        statusBadge(sb.status),
        delBtn,
      ),
      el('div', { class: 'sandbox-meta' },
        el('span', { class: 'meta-k', text: '出口' }),
        el('span', { class: 'meta-v', text: sb.egress || '—', title: sb.egress_id || '' }),
      ),
      sandboxExitRow(sb),
      isRunning ? state.clients?.button(sb) : null,
      sb.last_error ? el('div', { class: 'sandbox-error', text: sb.last_error, title: sb.last_error }) : null,
      actions,
    );
    card.addEventListener('click', (ev) => {
      if (ev.target.closest('button')) return; // 按钮自己处理，不重复触发
      selectSandbox(sb.id);
      openDetail(sb).catch((e) => toast(e.message, true));
    });
    box.append(card);
  }
  if (window.decorateSandboxCards) window.decorateSandboxCards();
}

function renderEgresses() {
  const list = $('egress-list');
  list.replaceChildren();
  const items = state.egresses;
  $('egress-empty').hidden = items.length > 0;
  $('egress-count').textContent = items.length ? `${items.length} 条` : '';
  $('nav-egress-count').textContent = items.length ? String(items.length) : '';
  for (const e of items) {
    const probe = state.egressExit[e.id];
    const verbose = window.leeDiagnostics === true;
    const exitText = probe?.checking ? (verbose ? probe.message : '检测中…') :
      (probe?.ok ? `实时出口 ${exitSummary(probe)}` : !probe ? '未检测' : verbose ? `检测失败：${probe.error || '未响应'}` : '出口检测失败') +
      (verbose ? exitProbeDetail(probe) : '');
    const checkBtn = cardButton(probe?.checking ? '检测中…' : probe ? '重新检测' : '检测出口', 'browser', () => checkEgressExit(e.id), {
      title: '通过这条出口起一个临时代理，查询当前出口 IP 与地区',
    });
    checkBtn.disabled = !!probe?.checking;
    list.append(el('div', { class: 'egress-card' },
      el('span', { class: 'egress-icon' }, svgIcon(ICON.browser, 15)),
      el('div', { class: 'egress-main' },
        el('strong', { class: 'egress-name', text: e.name }),
        el('span', { class: 'cell-sub diagnostic-only', text: e.id }),
        markExitIP(el('span', { class: 'egress-exit' + (probe && probe.ok ? ' is-ok' : ''), text: exitText }),
          probe?.egress_id === e.id && !probe.sandbox_id ? probe : null)),
      el('span', { class: 'egress-time muted small', text: `添加于 ${fmtTime(e.created_at)}` }),
      checkBtn,
    ));
  }
  if (window.renderEgressAdmin) { try { window.renderEgressAdmin(); } catch (e) {} }
  const select = $('create-egress');
  const previous = select.value;
  select.replaceChildren();
  if (items.length === 0) select.append(el('option', { value: '', text: '（尚无出口，请粘贴分享链接）' }));
  for (const e of items) select.append(el('option', { value: e.id, text: e.name }));
  if (items.some((e) => e.id === previous)) select.value = previous;
}

function exitProbeDetail(probe) {
  if (!probe || !Number.isFinite(probe.duration_ms) || probe.duration_ms <= 0) return '';
  const attempts = probe.attempts > 1 ? ' · ' + probe.attempts + ' 次尝试' : '';
  const elapsed = attempts + ' · ' + (probe.duration_ms / 1000).toFixed(1) + ' 秒';
  const diag = probe.diagnostics;
  if (!diag) return elapsed;
  const stages = [];
  if (diag.parallel_reads > 0) stages.push('并行发起 ' + diag.parallel_reads);
  if (diag.retry_reads > 0) stages.push('失败后重试 ' + diag.retry_reads);
  if (diag.failed_reads > 0) stages.push('查询失败 ' + diag.failed_reads);
  if (diag.cancelled_reads > 0) stages.push('查询取消 ' + diag.cancelled_reads);
  const observedAt = ms => Number.isSafeInteger(ms) && ms > 0 ? ' (' + (ms / 1000).toFixed(1) + ' 秒)' : '';
  if (diag.node_tcp_observed) stages.push('节点 TCP 已连接' + observedAt(diag.first_node_tcp_ms));
  if (Number.isSafeInteger(diag.core_dials) && diag.core_dials > 0) {
    stages.push('内核拨号 ' + diag.core_dials);
    if (Number.isSafeInteger(diag.core_redials) && diag.core_redials > 0) {
      stages.push('同一请求重拨 ' + diag.core_redials);
      if (observedAt(diag.first_redial_ms)) stages.push('首次重拨' + observedAt(diag.first_redial_ms));
    }
    if (diag.core_forwards > 0 && Number.isFinite(diag.first_forward_ms) && diag.first_forward_ms >= 0) {
      stages.push('首次记录转发 ' + (diag.first_forward_ms / 1000).toFixed(1) + ' 秒');
    } else if (!probe.ok && !diag.tls_verified && !diag.core_forwards) {
      stages.push('未观察到内核转发记录');
    }
  }
  if (diag.tls_verified) stages.push('查 IP 服务 TLS 已验证');
  else if (diag.tls_started) stages.push('查 IP 服务 TLS 未完成');
  if (!probe.ok && Number.isInteger(diag.http_status) && diag.http_status >= 100 && diag.http_status <= 599) {
    stages.push('查 IP 服务返回 HTTP ' + diag.http_status);
  }
  if (diag.provider_limited && (probe.ok || diag.http_status !== 429)) stages.push('有查 IP 服务限流');
  return stages.length ? elapsed + ' · ' + stages.join(' · ') : elapsed;
}
const activeExitChecks = new Set();
async function checkEgressExit(id) {
  if (activeExitChecks.has(id)) return;
  activeExitChecks.add(id);
  const pending = {checking: true, message: '正在通过临时代理验证出口，慢速线路最长约 52 秒…'};
  state.egressExit[id] = pending;
  try {
    renderEgresses();
    // Manual node checks reserve 8 s for startup plus 44 s on slow VLESS.
    // Do not extend the generic GET deadline or reuse another route's result.
    const data = await getJSON(`/api/egresses/${encodeURIComponent(id)}/exit-ip?refresh=1`, 56000);
    if (state.egressExit[id] !== pending) return;
    const result = data?.exit;
    if (result?.egress_id !== id || result.sandbox_id || result.source !== 'egress_node' ||
        typeof result.ok !== 'boolean' || (result.ok && (!result.ip || result.degraded || result.error))) {
      throw new Error('无法核对本次出口检测结果，请重新检测');
    }
    state.egressExit[id] = result;
    if (!result.ok && result.error) appendLog(result.error, 'err');
    toast(result.ok ? `出口 IP：${exitSummary(result)}` : window.leeDiagnostics === true ? `检测失败：${result.error || '未响应'}` : '出口检测失败', !result.ok);
  } catch (err) {
    if (state.egressExit[id] !== pending) return;
    state.egressExit[id] = {ok: false, error: err.message};
    toast(err.message, true);
  } finally {
    activeExitChecks.delete(id);
    renderEgresses();
  }
}

// refreshLiveExit asks the backend for the live exit IP. Running sandbox
// probes go through that sandbox's own SOCKS port, so the number shown is
// where Claude Code and the browser actually leave — the Cage cue.
async function refreshLiveExit(force) {
  if (state.liveExitBusy) {
    if (force) state.liveExitAgain = true;
    return;
  }
  const now = Date.now();
  if (!force && now - state.liveExitAt < 4500) return;
  state.liveExitBusy = true;
  state.liveExitAt = now;
  const revision = state.networkRevision;
  try {
    const url = state.selectedId ? `/api/live-exit?sandbox=${encodeURIComponent(state.selectedId)}` : '/api/live-exit';
    const next = await getJSON(url);
    for (const id of state.networkChanges?.keys() || []) {
      if (next.by_sandbox?.[id] && !currentNetworkSample(id, next.by_sandbox[id], revision)) delete next.by_sandbox[id];
      if (next.exit?.sandbox_id === id && !currentNetworkSample(id, next.exit, revision)) delete next.exit;
    }
    if (!state.liveExitAgain) state.liveExit = next;
  } catch (err) {
    state.liveExit = { unavailable: true, exit: { ok: false, error: err.message }, by_sandbox: {} };
  } finally {
    state.liveExitBusy = false;
  }
  if (state.liveExitAgain) {
    state.liveExitAgain = false;
    state.liveExit = null;
    renderLiveExitUI();
    renderSandboxes();
    return refreshLiveExit(true);
  }
  renderLiveExitUI();
  renderSandboxes();
}

function renderLiveExitUI() {
  refreshSidebarAddresses();
  if (typeof syncDetailLiveExit === 'function') syncDetailLiveExit();
  const report = state.liveExit;
  const sel = selectedSandbox();
  let info = report && report.exit;
  if (sel) {
    const own = exitForCurrentRoute(sel, report?.by_sandbox?.[sel.id]);
    if (own) info = own;
    else if (sel.status !== 'running') info = { ok: false, error: '沙箱未运行' };
    else if (report?.unavailable) info = report.exit;
    else info = null; // 运行中：等后台探测结果，显示探测中
  } else if (info?.sandbox_id) {
    info = exitForCurrentRoute(state.sandboxes.find(s => s.id === info.sandbox_id), info);
  }
  const scope = sel ? `${sel.name} · ` : '';
  const ok = !!(info && info.ok && info.ip);
  const summary = info ? exitSummary(info) : '正在探测出口 IP…';
  const verbose = globalThis.window?.leeDiagnostics === true;
  const failure = verbose && info?.error ? `出口检测失败：${info.error}` : '出口检测失败';
  const title = !verbose ? scope + (ok ? summary : info?.error ? failure : '出口检测中…') : info && info.checked_at
    ? `${scope}实时出口 IP：${info.ip || '—'}${info.label ? '（' + info.label + '）' : ''}\n检测于 ${fmtTime(info.checked_at)}${info.timezone ? ' · ' + info.timezone : ''}${info.org ? ' · ' + info.org : ''}`
    : `${scope}实时出口 IP：经沙箱代理探测 ip.me / ipify 与 ipinfo`;

  const chipIp = $('top-exit-ip');
  if (chipIp) chipIp.textContent = info ? (ok ? `${sel ? sel.name + ' · ' : ''}出口 ${info.ip}${exitGeoText(info) ? ' · ' + exitGeoText(info) : ''}` : (info.error ? `${sel ? sel.name + ' · ' : ''}出口检测失败` : '出口检测中…')) : '出口检测中…';
  const chip = $('top-exit-chip');
  if (chip) { chip.title = title; chip.classList.toggle('is-ok', ok); chip.classList.toggle('is-warn', !!(info && info.error)); }
  const chipDot = $('top-exit-dot');
  if (chipDot) chipDot.className = 'status-dot ' + (ok ? 'ok' : (info && info.error ? 'warn' : ''));

  if ($('hero-exit-text')) {
    $('hero-exit-text').textContent = state.env?.ready || (globalThis.leeOnMac && macBrowserReady())
      ? (ok ? `实时出口 ${summary}` : (info && info.error ? failure : '正在探测出口 IP…'))
      : (ok ? `实时出口 ${summary}` : '正在探测出口 IP…');
    $('hero-exit-dot').className = 'status-dot ' + (ok ? 'ok' : (info && info.error ? 'warn' : ''));
  }

  const barText = $('status-exit-text');
  if (barText) barText.textContent = info ? (ok ? `实时出口 ${summary}` : (info.error ? failure : '出口 IP 检测中…')) : '出口 IP 检测中…';
  const barItem = $('status-exit');
  if (ok) {
    const box = sel || state.sandboxes.find(s => s.id === info.sandbox_id);
    const current = verifiedSandboxExit(box, info);
    markExitIP(chipIp, current, scope.length);
    markExitIP($('hero-exit-text'), current);
    markExitIP(barText, current);
  }
  if (barItem) barItem.title = info?.error ? scope + barText.textContent : title;
  const barDot = $('status-exit-dot');
  if (barDot) barDot.className = 'status-dot ' + (ok ? 'ok' : (info && info.error ? 'warn' : ''));

  const tzEl = $('status-timezone');
  if (tzEl) {
    const primary = sel || state.sandboxes.find((s) => s.status === 'running') || state.sandboxes[0];
    const tz = (primary && primary.timezone) || 'Asia/Shanghai';
    const loc = (primary && primary.locale) || 'zh_CN.UTF-8';
    tzEl.textContent = `${tz} · ${loc}`;
    tzEl.title = primary ? `当前选中沙箱 ${primary.name} 的时区与语言 · ${tzEl.textContent}` : '尚未选中沙箱';
  }
  renderExitMonitorTop();
}

function rc7MonitorEntries(report) {
  return Object.values((report && report.by_sandbox) || {});
}

function rc7SelectedMonitorReport(report) {
  const active = selectedSandbox() || state.sandboxes.find(s => s.status === 'running');
  if (!active || state.liveExit?.unavailable) return null;
  const saved = exitForCurrentRoute(active, report?.by_sandbox?.[active.id]);
  const live = exitForCurrentRoute(active, state.liveExit?.by_sandbox?.[active.id]);
  // The card, sidebar and status bar all use the live observation. A cached
  // healthy check for a different address must not replace it in the header.
  if (saved && live) {
    if (saved.ok && !live.ok && !(Date.parse(saved.checked_at) > Date.parse(live.checked_at))) return null;
    if (live.ok && live.ip && saved.ip && live.ip !== saved.ip) {
      if (saved.ok && !saved.degraded && !exitMonitorNotice(saved)) return null;
      // Keep the warning and its diagnostic rows, without presenting the
      // previous successful address as the current one.
      return { ...saved, ip: '' };
    }
  }
  return saved;
}

function desktopLocaleSummary(state) {
  switch (state) {
    case 'matched': return '界面语言配置与启动语言匹配';
    case 'mismatch': return '界面语言配置与启动语言不符，请完全退出该客户端后重开';
    case 'missing': return '未保存界面语言，可能跟随系统';
    case 'unreadable': return '无法读取界面语言配置';
    default: return '界面语言配置未核实';
  }
}

function exitMonitorNotice(item) {
  if (item?.error_class === 'exit_mismatch') return '本轮出口地址不一致，请核对三个入口和节点的动态出口设置';
  if (item?.error_class === 'exit_mixed_family') return '本轮同时观察到 IPv4 和 IPv6，无法确认统一出口地址';
  if (item?.recovered_after_retry && item?.ok && !item.degraded) return '重试后连通，线路稳定性待确认';
  return '';
}

function renderExitMonitorTop() {
  const report = state.exitMonitor;
  const chip = $('top-exit-chip');
  const ipEl = $('top-exit-ip');
  const dot = $('top-exit-dot');
  if (!chip || !ipEl || !dot) return;
  if (!report) return;

  const target = rc7SelectedMonitorReport(report);
  if (!target) return;
  const pending = !target || !target.ok || target.status === 'partial_unknown';
  const surfaceRows = target ? Object.values(target.surfaces || {}) : [];
  const failures = surfaceRows.filter(s => s.degraded || s.status === 'degraded');
  const notice = exitMonitorNotice(target);
  const ip = globalThis.leeOnMac ? monitorAddress(target) : target.address_state === 'matched' ? target.ip : '';
  const geo = ip ? target.geo : '';
  const checked = target && target.checked_at;
  const next = target && target.next_check_at;
  const titleLines = [];
  if (notice) titleLines.push(notice);
  titleLines.push(`检查时间：${fmtTime(checked)}`);
  titleLines.push(`下次检查：${fmtTime(next)}（间隔 ${report.interval_sec || 180} 秒）`);
  for (const s of surfaceRows) {
    if (s.id === 'browser' && s.duration_ms) titleLines.push((s.label || s.id) + exitProbeDetail(s));
    const ipText = (s.ip || s.last_ip || '无 IP') + (s.stale ? ' · 上次成功地址' : '');
    if (s.id === 'claude-cli' && s.api_http_status) titleLines.push('Claude CLI · API HTTP ' + s.api_http_status);
    if (s.client_locale) titleLines.push('客户端启动语言 ' + s.client_locale + (s.client_timezone ? ' · 启动时区 ' + s.client_timezone : ' · 启动时区未记录'));
    if (s.client_route) {
      titleLines.push(desktopLocaleSummary(s.client_route.locale_state));
      titleLines.push(`本次有回包的厂商连接 ${s.matched_connections || 0} · ${s.client_route.vendor_bytes || 0} 字节`);
    }
    if (s.attempts > 1 && !(s.id === 'browser' && s.duration_ms)) titleLines.push(`${s.label} 同一代理检测 ${s.attempts} 次`);
    const stateText = s.degraded ? (s.error || '检测失败') : (s.ok ? (s.id === 'claude-desktop' ? '登录页未验证' : '正常') : (s.error || '未验证'));
    const endpoint = s.id === 'claude-desktop' ? (s.client_route?.route_verified === true ? '已核对本机线路' : '待核对') : ipText;
    titleLines.push(`${s.label || s.id} · ${endpoint} · ${stateText}`);
  }
  const verbose = globalThis.window?.leeDiagnostics === true;

  if (target && target.degraded) {
    const wslOnly = failures.length && failures.every(s =>
      (s.id === 'terminal' || s.id === 'claude-cli') &&
      (s.guest_issue === 'guest_proxy_unreachable' || s.guest_issue === 'guest_proxy_unverified'));
    const reason = !wslOnly ? '部分连接异常' :
      failures.some(s => s.guest_issue === 'guest_proxy_unreachable') ? (globalThis.leeOnMac ? '虚拟机代理未连接' : 'WSL 代理未连接') : (globalThis.leeOnMac ? '虚拟机代理待核实' : 'WSL 代理待核实');
    ipEl.textContent = (ip ? ip + ' · ' : '') + (notice || reason);
    chip.classList.add('is-warn');
    chip.classList.remove('is-ok');
    dot.className = 'status-dot warn';
  } else if (notice) {
    ipEl.textContent = (ip ? ip + ' · ' : '') + (target.recovered_after_retry && !verbose ? '线路稳定性待确认' : notice);
    chip.classList.add('is-warn');
    chip.classList.remove('is-ok');
    dot.className = 'status-dot warn';
  } else if (pending) {
    ipEl.textContent = `${ip ? ip + ' · ' : ''}出口待验证`;
    chip.classList.remove('is-ok', 'is-warn');
    dot.className = 'status-dot';
  } else if (ip) {
    ipEl.textContent = `出口 ${ip}${geo ? ' · ' + geo : ''}`;
    chip.classList.add('is-ok');
    chip.classList.remove('is-warn');
    dot.className = 'status-dot ok';
  } else {
    ipEl.textContent = '出口状态未知';
    chip.classList.remove('is-ok', 'is-warn');
    dot.className = 'status-dot';
  }
  if (ip && target.sandbox_id) markExitIP(ipEl, monitorFlagInfo(target));
  chip.title = verbose ? titleLines.join('\n') : ipEl.textContent;
}

// The shared DB allocates sample_order per check before any network I/O.
// A single-sandbox response may also carry unrelated, older rows.
function publishExitMonitor(report, previous, onlyId = '', config = false, revision = state.networkRevision) {
  const current = state.exitMonitor;
  const concurrent = current !== previous;
  const rows = onlyId || concurrent ? { ...current?.by_sandbox } : {};
  const incoming = report?.by_sandbox || {};
  const order = item => Number.isSafeInteger(item?.sample_order) && item.sample_order > 0 ? item.sample_order : 0;
  for (const id of onlyId ? [onlyId] : Object.keys(incoming)) {
    const item = incoming[id], saved = current?.by_sandbox?.[id];
    const before = previous?.by_sandbox?.[id];
    const changed = saved !== before;
    const newer = order(saved) > order(item);
    // A fresh GET can explicitly revoke an old sample after a route or
    // settings change. A late unnumbered response cannot undo a newer row.
    const revoked = !order(item) && item?.status === 'not_verified' && !item.ok && !item.ip;
    const cleared = !saved || (!order(saved) && order(before) > 0);
    if (!item || item.sandbox_id !== id || !currentNetworkSample(id, item, revision) || (newer && !revoked) ||
        (changed && (cleared || order(saved) >= order(item)))) {
      if (saved) rows[id] = saved;
      continue;
    }
    rows[id] = item;
  }
  // A rejected late read must not replace the manual snapshot or import
  // metadata (including its selected sandbox) from the earlier request.
  if (concurrent && !config && current &&
      Object.entries(rows).every(([id, item]) => current.by_sandbox?.[id] === item)) return current;
  const merged = concurrent && !config ? { ...current } :
    onlyId ? { ...report, ...current } : { ...report };
  // The flattened surfaces belong to one request. The shared view always
  // looks up the selected sandbox, including after a partial batch.
  delete merged.surfaces;
  state.exitMonitor = { ...merged, by_sandbox: rows };
  return state.exitMonitor;
}

function refreshExitMonitorPanel(report) {
  const panel = $('exit-monitor-body');
  if (panel && $('detail-dialog')?.open && detail?.sb && ['overview','claude'].includes(detail.tab)) {
    rc7RenderExitMonitorBody(panel, report, detail.sb.id);
  }
}

async function loadExitMonitor() {
  if (state.exitMonitorBusy) return;
  state.exitMonitorBusy = true;
  try {
    const previous = state.exitMonitor, revision = state.networkRevision;
    const loaded = await getJSON('/api/exit-monitor', 15000);
    publishExitMonitor(loaded, previous, '', false, revision);
    const sel = $('exit-monitor-interval');
    if (sel && state.exitMonitor && state.exitMonitor.interval_sec) {
      const val = String(state.exitMonitor.interval_sec);
      if (!Array.from(sel.options).some((o) => o.value === val)) {
        const opt = document.createElement('option');
        opt.value = val;
        opt.textContent = `每 ${Math.round(Number(val) / 60)} 分钟`;
        sel.appendChild(opt);
      }
      sel.value = val;
    }
    renderExitMonitorTop();
  } catch {
    // 监控状态是辅助信息；失败时保留旧状态和实时出口轮询。
  } finally {
    state.exitMonitorBusy = false;
  }
}

async function checkAllExitNow(button) {
  const original = button ? button.textContent : '';
  if (button) {
    button.disabled = true;
    button.textContent = '检查中…';
  }
  const previous = state.exitMonitor, revision = state.networkRevision;
  try {
    const checked = await postJSON('/api/exit-monitor/check', {});
    const report = publishExitMonitor(checked, previous, '', false, revision);
    renderExitMonitorTop();
    if (state.sandboxes?.some(sb => sb.status === 'running' &&
        !currentNetworkSample(sb.id, checked?.by_sandbox?.[sb.id], revision))) {
      refreshExitMonitorPanel(report);
      toast('部分出口未完成检查，请核对各沙箱的检测时间', true);
      return;
    }
    const degraded = rc7MonitorEntries(report).filter((x) => x.degraded || x.status === 'degraded');
    const pending = rc7MonitorEntries(report).filter(x => !x.degraded && (!x.ok || x.status === 'partial_unknown'));
    toast(degraded.length ? `已检查出口，${degraded.length} 个沙箱连接异常` : pending.length ? `已检查出口，${pending.length} 个沙箱有待验证项目` : rc7MonitorEntries(report).some(x => x.recovered_after_retry) ? '重试后连通，线路稳定性待确认' : '活动连接均已验证');
    refreshExitMonitorPanel(report);
  } catch (err) {
    if (err.payload?.partial && err.payload.report?.by_sandbox) {
      publishExitMonitor(err.payload.report, previous, '', false, revision);
      renderExitMonitorTop();
      toast('部分出口未完成检查，请核对各沙箱的检测时间', true);
    } else {
      toast(err.message || '立即检查出口失败', true);
      await loadExitMonitor();
    }
    if (state.exitMonitor) refreshExitMonitorPanel(state.exitMonitor);
  } finally {
    if (button) {
      button.disabled = false;
      button.textContent = original || '立即检查出口';
    }
  }
}

// renderHeroAndStatus 更新欢迎区（hero）与底部状态栏、侧栏环境状态。
function renderHeroAndStatus() {
  const env = state.env;
  const running = state.sandboxes.filter((s) => s.status === 'running').length;
  const browserReady = globalThis.leeOnMac && macBrowserReady();
  const ready = !!env?.ready || browserReady;
  const pending = !!(env && env.restart_pending);

  // 欢迎区三步：配置出口 → 准备环境 → 新建沙箱
  const done = {
    egress: state.egresses.length > 0,
    env: ready,
    sandbox: state.sandboxes.length > 0,
  };
  const current = STEP_ORDER.find((k) => !done[k]);
  for (const li of document.querySelectorAll('#onboarding-steps li')) {
    const key = li.getAttribute('data-step');
    li.classList.toggle('is-done', !!done[key]);
    if (key === current) li.setAttribute('aria-current', 'step');
    else li.removeAttribute('aria-current');
  }

  const runningText = running ? ` · ${running} 个沙箱运行中` : '';
  let heroText = '正在检查环境…';
  let heroCls = '';
  let sideText = '正在检查环境…';
  let sideCls = '';
  if (env) {
    if (!env.ready && browserReady) {
      heroText = '仅浏览器模式可用' + runningText;
      sideText = '仅浏览器模式可用';
      heroCls = sideCls = 'ok';
    } else if (ready) {
      heroText = `环境运行正常${runningText}`;
      heroCls = 'ok';
      sideText = '环境运行正常';
      sideCls = 'ok';
    } else if (pending) {
      heroText = 'WSL2 已安装，等待手动重启 Windows 后生效。';
      heroCls = 'warn';
      sideText = '等待重启';
      sideCls = 'warn';
    } else {
      heroText = '环境尚未就绪：请到「设置」完成环境安装与运行时文件。';
      heroCls = 'warn';
      sideText = '环境未就绪';
      sideCls = 'warn';
    }
  }
  $('welcome-subtitle').textContent = state.sandboxes.length ? heroText : '三个步骤，创建你的第一个沙箱。';
  $('hero-status-text').textContent = heroText;
  $('hero-status-dot').className = `status-dot ${heroCls}`;
  $('side-status-text').textContent = sideText;
  $('side-status-dot').className = `status-dot ${sideCls}`;
  $('hero-new').hidden = !ready;
  $('hero-setup').hidden = ready || !env;
  if (env) {
    $('status-env-text').textContent = ready ? `WSL2 已就绪${env.wsl && env.wsl.version ? ' · ' + env.wsl.version : ''}` : (pending ? 'WSL2 等待重启' : 'WSL2 / 环境未就绪');
    if (globalThis.leeOnMac) $('status-env-text').textContent = env.ready ? 'Lima 已就绪' : browserReady ? '仅浏览器模式可用' : 'Lima 尚未就绪';
    $('status-env-dot').className = `status-dot ${ready ? 'ok' : 'warn'}`;
  }
  $('status-egress').textContent = `指定出口 ${state.egresses.length} 条`;
  const selNow = selectedSandbox();
  const count = $('status-sandboxes'), names = Array.from(selNow?.name || '');
  const selected = names.length > 18 ? names.slice(0, 12).join('') + '…' + names.slice(-5).join('') : selNow?.name;
  count.textContent = `运行中 ${running} / 共 ${state.sandboxes.length}${selNow ? ' · 已选 ' + selected : ''}`;
  count.title = selNow?.name || '';
  renderLiveExitUI();
}

function renderAll() {
  renderSandboxes();
  renderSidebarSandboxes();
  renderEgresses();
  if (state.setup) renderSetup();
  renderHeroAndStatus();
  renderTabs();
  updatePollHint();
}

function updatePollHint() {
  $('poll-hint').hidden = state.busy.size === 0;
}

// ---------- data ----------

async function refresh() {
  const request = refresh.latest = {};
  const [sandboxes, egresses] = await Promise.all([getJSON('/api/sandboxes'), getJSON('/api/egresses')]);
  if (request !== refresh.latest) return;
  state.sandboxes = sandboxes.sandboxes || [];
  if (globalThis.leeOnAppleSilicon) pruneDesktopAudits();
  state.egresses = egresses.egresses || [];
  state.egressesReady = true;
  if (state.selectedId && !state.sandboxes.some((s) => s.id === state.selectedId)) {
    state.selectedId = null;
  }
  renderAll();
  if (typeof syncDetailHeader === 'function' && $('detail-dialog')?.open) syncDetailHeader();
  if (state.env) renderEnvironment();
  refreshLiveExit().catch(() => {});
  loadExitMonitor().catch(() => {});
}

// A detail page stays open across CLI start/stop and external route changes.
// Refresh the surrounding status without replacing open forms or reviving
// a request from another selection.
let detailListBusy = false;
async function refreshDetailList() {
  const dialog=$('detail-dialog'), id=detail.sb?.id, turn=detailSeq, previous=state.sandboxes;
  if (!id || !dialog.open || detailListBusy || state.busy.size || detailActionsPending.size) return;
  detailListBusy=true;
  try {
    const list=await getJSON('/api/sandboxes');
    if (!dialog.open || detailSeq!==turn || detail.sb?.id!==id || previous!==state.sandboxes ||
        state.busy.size || detailActionsPending.size || !Array.isArray(list?.sandboxes)) return;
    const next=list.sandboxes;
    const key=items=>JSON.stringify(items.map(s=>[s.id,s.name,s.status,s.egress_id,s.egress,s.locale,s.timezone,s.features,s.web_only,s.desktop_mode]));
    if (key(previous)===key(next)) return;
    if (typeof refresh === 'function') refresh.latest = null;
    state.sandboxes=next;
    if (globalThis.leeOnAppleSilicon) pruneDesktopAudits();
    state.clients?.sync();
    if(!next.some(s=>s.id===id)){state.selectedId=null;dialog.close();}
    else syncDetailHeader();
    renderSandboxes();
    renderSidebarSandboxes();
    renderHeroAndStatus();
    refreshLiveExit(true).catch(()=>{});
  } finally {detailListBusy=false;}
}

// Do not invalidate an in-flight probe on a timer tick. A slow route can
// take several ticks to return. Manual refreshes and selection changes
// still queue a fresh probe with the requested sandbox.
function pollLiveExit() {
  if (document.hidden || state.busy.size > 0) return;
  refreshLiveExit(false).catch(() => {});
}
setInterval(pollLiveExit, 5000);

setInterval(() => {
  if (document.hidden) return;
  loadExitMonitor().catch(() => {});
}, 15000);

setInterval(() => {
  if (document.hidden) return;
  if (state.busy.size === 0) {
    // 空闲时也定时对齐：命令行 / API / 另一个窗口里改了沙箱，界面不能停在上一次快照
    // （踩过：新增沙箱从 API 建好，窗口还挂着旧列表，只能手动点刷新）。
    const dlg = $('detail-dialog');
    if (dlg && dlg.open) {refreshDetailList().catch(()=>{});return;}
    const active = document.activeElement;
    if (active && /^(INPUT|TEXTAREA|SELECT)$/.test(active.tagName)) return;
  }
  refresh().catch(() => {});
}, POLL_MS);

// ---------- operations ----------

function setBusy(key, label) {
  state.busy.set(key, label);
  renderSandboxes();
  renderSidebarSandboxes();
  updatePollHint();
}

function clearBusy(key) {
  state.busy.delete(key);
  renderSandboxes();
  renderSidebarSandboxes();
  updatePollHint();
}

async function runAction(sb, action, generation = '') {
  // A fixed sandbox destination. No system browser or URL from the user.
  const google = action === 'browser-google';
  if (google && !state.sandboxes.some(item => item.id === sb.id && (item.status === 'running' || (globalThis.leeOnMac && item.web_only && item.status === 'stopped')) && hasFeature(item,'browser'))) return;
  if (google) action = 'browser';
  if (state.busy.has(sb.id) || !['start','stop','browser'].includes(action)) return;
  const validGeneration = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
  const upgrading = action === 'browser' && validGeneration(generation);
  const label = upgrading ? '更新浏览器扩展' : { start: '启动', stop: '停止', browser: '打开浏览器' }[action];
  const webOnly = globalThis.leeOnMac && sb.web_only === true;
  const steps = upgrading ? '正在核验本沙箱的窗口与代理，验证通过后将请求正常关闭旧窗口…' : {
    start: webOnly ? '正在准备浏览器网络…' : '正在启动沙箱（挂载网络、启动代理、启动 guestd、写入语言/时区与 Claude 设置）…',
    stop: webOnly ? '正在关闭浏览器和代理…' : (globalThis.leeOnMac ? '正在停止浏览器、桌面版、终端和虚拟机…' : '正在检查此沙箱的浏览器和 Claude 后台进程、终端、WSL 和代理…'),
    browser: '正在经沙箱代理打开指纹浏览器…',
  }[action] || '';
  appendLog(`▶ ${label}沙箱 ${sb.name}`);
  const current = openProgress(`${label} · ${sb.name}`, steps);
  const turn = progressSequence;
  const previousSelection = state.selectedId;
  const selectIfCurrent = () => {
    if (turn === progressSequence && state.selectedId === previousSelection) selectSandbox(sb.id);
  };
  const showError = (title, reason, retryAction, details) => {
    const recovery = details?.browser_recovery;
    if (!current()) return;
    const update = retryAction === 'browser' && recovery === 'update_extensions';
    if (update) title = sb.name + ' · 浏览器扩展待更新';
    progressLog(`✗ ${reason}`, 'err');
    finishProgress(title, reason, false);
    if (retryAction === 'stop') {
      const retry = $('progress-retry');
      retry.textContent = '重试停止';
      retry.hidden = false;
      retry.onclick = () => {
        const latest = state.sandboxes.find(item => item.id === sb.id);
        if (!current() || !latest || latest.status === 'creating' || latest.status === 'starting' || state.busy.has(sb.id) || detailActionsPending.has(sb.id)) return;
        return runAction(latest, 'stop');
      };
    }
    if (retryAction !== 'browser') return;
    const retry = $('progress-retry'), network = $('progress-network');
    retry.textContent = update ? '已关闭旧窗口，重新打开' : '重试打开浏览器';
    retry.hidden = false;
    network.textContent = '检查线路';
    network.hidden = update || (upgrading && recovery === 'review_windows');
    const upgrade = $('progress-upgrade');
    const token = details?.browser_generation, count = details?.browser_windows;
    if (update && validGeneration(token) && Number.isSafeInteger(count) && count > 0 && count <= 4096) {
      const show = $('progress-show');
      show.hidden = false;
      show.onclick = async () => {
        if (!current() || state.busy.has(sb.id) || show.disabled) return;
        show.disabled = true;
        retry.disabled = upgrade.disabled = true;
        try {
          const result = await postJSON('/api/sandboxes/' + encodeURIComponent(sb.id) + '/browser/show', {});
          if (current() && !result?.shown) {
            $('progress-sub').textContent = '未能确认浏览器窗口已显示，请在任务栏查看。';
            progressLog($('progress-sub').textContent, 'err');
          }
        } catch (err) {
          if (current()) {
            $('progress-sub').textContent = browserLaunchMessage(err.message) || '未能确认浏览器窗口已显示，请在任务栏查看。';
            progressLog($('progress-sub').textContent, 'err');
          }
        } finally {
          if (current()) show.disabled = retry.disabled = upgrade.disabled = false;
        }
      };
      upgrade.hidden = false;
      upgrade.onclick = async () => {
        if (!current() || upgrade.disabled || state.busy.has(sb.id)) return;
        const consent = '请先保存工作。将请求正常关闭以下沙箱的旧浏览器窗口。' + '\n' + sb.name + ' · ' + count + ' ' + '个窗口。退出后会保留浏览器资料、更新扩展并重开一个窗口。未保存的页面内容可能丢失。继续吗？';
        if (!await nativeConfirm('更新浏览器扩展', consent) || !current() || state.busy.has(sb.id)) return;
        $('progress-dialog').close();
        return runAction(sb, 'browser', token);
      };
    }
    retry.onclick = () => {
      if (!current() || retry.disabled || state.busy.has(sb.id)) return;
      $('progress-dialog').close();
      return runAction(sb, google ? 'browser-google' : retryAction);
    };
    network.onclick = network.hidden ? null : () => {
      if (!current()) return;
      $('progress-dialog').close();
      openDetail(sb, 'nodes');
    };
  };
  progressLog(`[${new Date().toLocaleTimeString('zh-CN', { hour12: false })}] 开始${label} ${sb.name}`);
  setBusy(sb.id, label);
  try {
    const endpoint = upgrading ? 'browser-update' : google ? 'browser-google' : action;
    const body = upgrading ? {confirm:true, generation} : {};
    const result = await postStream(`/api/sandboxes/${encodeURIComponent(sb.id)}/${endpoint}`, body, (line) => { if (current()) progressLog(line); });
    if (action === 'start' && typeof result.browser_error === 'string' && result.browser_error.trim()) {
      const title = `${sb.name} · 沙箱已运行，浏览器未打开`;
      const reason = result.browser_error.trim();
      appendLog(`${title}：${reason}`, 'err');
      showError(title, reason, 'browser', result);
      toast(`${title}：${reason}`, true);
      selectIfCurrent();
      return;
    }
    appendLog(`✓ ${sb.name}：${label}完成`, 'ok');
    if (current()) progressLog(`✓ ${label}完成`, 'ok');
    let hint = `${sb.name}：${label}完成`;
    const opened = action === 'browser' || (action === 'start' && result.browser_opened === true);
    if (action === 'start' && opened) hint += ' · 浏览器已打开';
    if (current()) finishProgress(`${label}完成：${sb.name}`, hint, true, true);
    toast(hint);
    if (action === 'start' || action === 'stop') selectIfCurrent();
  } catch (err) {
    if (action === 'stop' && err.payload?.cancelled) {
      if (current()) $('progress-dialog').close();
      appendLog(sb.name + ' · 已取消停止');
      return;
    }
    appendLog(`✗ ${sb.name}：${label}失败：${err.message}`, 'err');
    showError(`${label}失败：${sb.name}`, err.message, action, err.payload);
    toast(`${sb.name}：${label}失败：${err.message}`, true);
  } finally {
    clearBusy(sb.id);
    if (action === 'browser') state.clients?.refresh(sb.id);
    if ((action === 'browser' || action === 'start') && typeof queueBrowserStatusRefresh === 'function') {
      queueBrowserStatusRefresh(sb.id);
    }
    refresh().catch((err) => toast(err.message, true));
  }
}

function deleteSandbox(sb) {
  if (state.busy.has(sb.id)) return;
  const label = '删除';
  setBusy(sb.id, label);
  postStream(`/api/sandboxes/${encodeURIComponent(sb.id)}/delete`)
    .then(() => {
      appendLog(`✓ ${sb.name}：删除完成`, 'ok');
      toast(`${sb.name}：已删除`);
    })
    .catch((err) => {
      if (err.payload?.cancelled) return;
      appendLog(`✗ ${sb.name}：删除失败：${err.message}`, 'err');
      toast(`${sb.name}：删除失败：${err.message}`, true);
    })
    .finally(() => {
      clearBusy(sb.id);
      refresh().catch((err) => toast(err.message, true));
    });
}



async function openSSH(sb) {
  if (state.busy.has(sb.id) || detailActionsPending.has(sb.id)) return;
  setBusy(sb.id, "SSH");
  appendLog(`▶ 打开 SSH 终端：沙箱 ${sb.name}`);
  try {
    const res = await postStream(`/api/sandboxes/${encodeURIComponent(sb.id)}/ssh-open`);
    appendLog(`✓ ${sb.name}：已在新终端窗口打开 SSH（${res.alias || sb.id}）`, 'ok');
    toast(`${sb.name}：已打开 SSH 终端`);
  } catch (err) {
    appendLog(`✗ ${sb.name}：打开 SSH 终端失败：${err.message}`, 'err');
    toast(`打开 SSH 终端失败：${err.message}`, true);
    showSSH(sb);
  } finally {
    clearBusy(sb.id);
    state.clients?.refresh(sb.id);
  }
}

function showSSH(sb) { return openDetail(sb, "login"); }

// ---------- environment wizard ----------

function appendEnvLog(text) {
  if(typeof leeJournal!=='undefined'){
    leeJournal.append(text);
    if(!globalThis.window?.leeDiagnostics)return;
    text=leeJournal.safe(text);
  }
  const box = $('env-log');
  if (!box) return;
  box.hidden = false;
  box.textContent += `${text}\n`;
  box.scrollTop = box.scrollHeight;
}

function absorbEnvironment(env) {
  if (!env) return;
  state.env = env;
  if (env.setup) state.setup = env.setup;
  if (state.transfer?.error && state.transfer.key !== 'desktop' && envItem(state.transfer.key === 'rootfs' ? 'rootfs' : 'browser_engine')?.present) {
    state.transfer = null;
  }
}

async function loadEnvironment() {
  const result = await getJSON('/api/setup/environment');
  absorbEnvironment(result.environment);
  if (state.tab === 'setup') loadDesktopComponent();
  renderEnvironment();
  renderSetup();
  renderHeroAndStatus();
  if (globalThis.leeOnMac && $('detail-dialog')?.open) syncDetailHeader();
  return state.env;
}

function envItem(key) {
  return ((state.setup && state.setup.items) || []).find((it) => it.key === key) || null;
}

function macBrowserReady() {
  return !!(globalThis.leeOnMac && envItem('browser_engine')?.present && envItem('sing_box')?.present);
}

// renderEnvironment draws the first-run wizard: WSL2, rootfs, browser engine
// and the two bundled components, each with its own one-click action.
function renderEnvironment() {
  const env = state.env;
  const stepsBox = $('env-steps');
  if (!env || !stepsBox) return;
  if (!env.ready && $('env-wizard').previousElementSibling !== $('view-setup').querySelector('.content-head')) {
    $('view-setup').querySelector('.content-head').after($('env-wizard'));
  }
  stepsBox.replaceChildren();
  const extra = $('env-extra');
  extra.replaceChildren();
  const wsl = env.wsl || {};
  const rootfs = envItem('rootfs');
  const engine = envItem('browser_engine');
  const sing = envItem('sing_box');
  const guest = envItem('guest_agent');
  const desktop = state.desktopStatus;
  const desktopBlocked = macDesktopRestriction(desktop);
  const desktopDone = !desktopBlocked && !!desktop?.package_ready;
  const desktopFailed = !desktopBlocked && state.transfer?.key === 'desktop' && state.transfer.error;
  renderDownloadRoute(rootfs?.present && engine?.present && (desktopDone || !!desktopBlocked));

  const restartPending = !!env.restart_pending;
  const wslFailed = env.wsl_phase === 'failed';
  const wslDone = !!wsl.installed && !!wsl.usable && !restartPending;
  $('env-restart').hidden = !restartPending;
  $('env-summary').textContent = env.ready
    ? '环境已就绪，可以新建沙箱了'
    : restartPending
      ? 'WSL2 已安装，等待手动重启电脑后生效'
      : wslFailed
        ? '上次 WSL2 安装未完成，请查看日志后重试'
        : '先准备基础环境，再选择沙箱功能。已安装的组件会复用。';

  let wslStatus = '未安装';
  if (restartPending) wslStatus = '等待重启';
  else if (wslFailed) wslStatus = '安装失败';
  else if (wslDone) wslStatus = `已安装${wsl.version ? ' · ' + wsl.version : ''}`;
  else if (wsl.installed) wslStatus = '未生效';

  let wslDesc = '每个沙箱都是一台独立的 WSL2 发行版，拥有独立磁盘、网络命名空间与防火墙。';
  if (wslFailed && env.wsl_last_error) wslDesc = `上次安装失败：${env.wsl_last_error}`;
  else if (restartPending) wslDesc = 'WSL2 安装包与系统组件已就位。请手动重启 Windows，重启后回到这里点「已完成重启，重新检测」。';
  else if (!wslDone) wslDesc = '调用 Windows 自带的 WSL 安装程序，不安装默认 Linux 发行版。请在系统授权窗口核对并确认；如需重启请先保存工作并手动重启。';

  let wslAction = null;
  if (restartPending) {
    wslAction = { label: '重新检测', endpoint: '/api/setup/wsl/verify', disabled: false };
  } else if (!wslDone) {
    wslAction = { label: wslFailed ? '重新安装 WSL2' : '安装 WSL2', endpoint: '/api/setup/wsl/install', disabled: false };
  } else {
    wslAction = { label: '已完成', endpoint: null, disabled: true };
  }

  const steps = [
    {
      key: 'egress',
      title: '配置出口线路',
      done: state.egresses.length > 0,
      state: state.egresses.length > 0 ? 'ok' : 'idle',
      status: state.egresses.length > 0 ? `已有 ${state.egresses.length} 条` : '未配置',
      desc: state.egresses.length > 0
        ? '可用已添加的线路下载组件。'
        : '可先添加线路，也可在创建沙箱时再添加。',
      action: state.egresses.length > 0
        ? { label: '查看出口', onClick: () => { state.tab = 'egresses'; renderTabs(); } }
        : { label: '去配置出口', onClick: () => { state.tab = 'egresses'; renderTabs(); } },
    },
    {
      key: 'wsl',
      title: 'WSL2 运行时',
      done: wslDone,
      state: restartPending ? 'warn' : wslFailed ? 'error' : (wslDone ? 'ok' : 'idle'),
      status: wslStatus,
      desc: wslDesc,
      action: wslAction,
    },
    {
      key: 'rootfs',
      title: 'Linux rootfs',
      done: !!(rootfs && rootfs.present),
      state: rootfs && rootfs.present ? 'ok' : 'idle',
      status: rootfs && rootfs.present ? '已就绪' : '缺失',
      desc: rootfs && rootfs.present
        ? '创建沙箱时复用本机镜像。'
        : '在线下载或在「运行时文件」中导入 .tar.gz。',
      action: { label: rootfs && rootfs.present ? '已完成' : '在线下载 rootfs', endpoint: '/api/setup/rootfs/download', disabled: !!(rootfs && rootfs.present) },
    },
    {
      key: 'browser',
      title: '指纹浏览器引擎',
      done: !!(engine && engine.present),
      state: engine && engine.present ? 'ok' : 'idle',
      status: engine && engine.present ? '已就绪' : '可选',
      desc: '选择浏览器功能时安装，也可以在这里提前安装。',
      action: { label: engine && engine.present ? '已完成' : '在线下载引擎', endpoint: '/api/setup/browser/download', disabled: !!(engine && engine.present) },
    },
    {
      key: 'desktop',
      title: 'Claude 桌面版',
      done: desktopDone,
      state: desktopDone ? 'ok' : desktopFailed ? 'error' : 'idle',
      status: desktopBlocked?.label || (desktopDone ? '已就绪' : '可选'),
      desc: desktopPackageHint(desktop),
      action: desktopBlocked && !desktopBlocked.retry ? null : desktop?.unavailable || desktopBlocked?.retry
        ? {label:'重新检测', onClick:loadDesktopComponent}
        : {label: desktopDone ? '已完成' : desktopFailed ? '重试安装' : '安装指定版',
           endpoint: '/api/setup/desktop/download', disabled: desktopDone || !desktop?.package_version},
    },
    {
      key: 'sing_box',
      title: 'sing-box 代理内核',
      done: !!(sing && sing.present),
      state: sing && sing.present ? 'ok' : 'idle',
      status: sing && sing.present ? '已就绪' : '缺失',
      desc: sing && sing.present ? '' : '安装包已内置 runtime-assets，缺失时可在下方手动指定。',
      action: null,
    },
    {
      key: 'guest_agent',
      title: 'Guest Agent（沙箱内 guestd）',
      done: !!(guest && guest.present),
      state: guest && guest.present ? 'ok' : 'idle',
      status: guest && guest.present ? '已就绪' : '缺失',
      desc: guest && guest.present ? '' : '安装包已内置 runtime-assets，缺失时可在下方手动指定。',
      action: null,
    },
    {
      key: 'sandbox',
      title: '创建沙箱',
      done: state.sandboxes.length > 0,
      state: env.ready ? (state.sandboxes.length > 0 ? 'ok' : 'idle') : 'idle',
      status: state.sandboxes.length > 0 ? `已有 ${state.sandboxes.length} 个` : '未创建',
      desc: '选择终端、浏览器或桌面版，之后可随时添加。',
      action: { label: env.ready ? '新建沙箱' : '尚未就绪', disabled: !env.ready, onClick: () => { state.tab = 'sandboxes'; renderTabs(); openCreate(); } },
    },
  ];

  if (globalThis.leeOnMac) {
    const browserReady = macBrowserReady();
    $('env-summary').textContent = env.ready ? '环境已就绪，可以新建沙箱了' : browserReady ? '仅浏览器模式可用' : '请核对 Lima 与内置组件。';
    $('env-restart').hidden = true;
    $('env-optional').querySelector('summary').textContent = '内置浏览器和 Claude 桌面版';
    const macStep = (key, patch) => Object.assign(steps.find(step => step.key === key), patch);
    if (browserReady) {
      const sandbox = steps.find(s => s.key === 'sandbox');
      Object.assign(sandbox.action, {label:'新建沙箱',disabled:false});
      macStep('sandbox', {state:state.sandboxes.length ? 'ok' : 'idle', desc:'仅选浏览器即可独立使用。停止后可启用完整沙箱。'});
    } else if (desktopBlocked) macStep('sandbox', {desc:'可先选择终端或浏览器，之后再添加功能。'});
    macStep('egress', {desc:'每个沙箱使用所选的出口线路。'});
    macStep('wsl', {title:'Lima', action:null, status:wslDone ? '已就绪' : '未就绪',
      desc:wslDone ? '完整沙箱使用独立的 Linux 虚拟机。' : wsl.message || env.wsl_last_error || '请核对 Lima 与内置组件。'});
    macStep('rootfs', {title:'Ubuntu 24.04', action:null, status:rootfs?.present ? '自动安装' : '未就绪',
      desc:'首次启用完整沙箱时自动准备 Ubuntu 24.04。'});
    macStep('browser', {title:'内置 Chromium', action:null, status:engine?.present ? '已就绪' : '缺失',
      desc:engine?.present ? '每个沙箱使用独立的浏览器资料。' : '未找到内置 Chromium，请重新安装完整应用。'});
    for (const item of [sing,guest]) if (item) macStep(item.key, {desc:item.present?'':'请重新安装完整的应用。'});
  }
  steps.forEach(step => {
    const parent = ['browser','desktop'].includes(step.key) ? extra : stepsBox;
    let actionNode = null;
    const act = step.action;
    if (act) {
      const btn = el('button', {
        class: 'btn' + (!step.done && !act.disabled ? ' btn-primary' : ''),
        type: 'button',
        text: act.label,
      });
      if (act.endpoint) {
        btn.addEventListener('click', () => runEnvInstall(step.key, act.endpoint, act.label));
      } else if (act.onClick && !act.disabled) {
        btn.addEventListener('click', act.onClick);
      }
      btn.disabled = act.disabled || state.envBusy || (act.endpoint?.endsWith('/download') && !state.egressesReady);
      actionNode = btn;
    }
    const cls = `env-step${step.done ? ' is-done' : ''}${step.state === 'warn' ? ' is-warn' : ''}${step.state === 'error' ? ' is-error' : ''}`;
    parent.append(el('li', { class: cls },
      el('span', { class: 'env-step-index', text: step.done ? '✓' : parent === extra ? '+' : String(parent.childElementCount + 1) }),
      el('div', { class: 'env-step-body' },
        el('div', { class: 'env-step-title' },
          el('span', { class: 'env-step-name', text: step.title }),
          el('span', { class: `badge ${step.done ? 'badge-running' : (step.state === 'warn' ? 'badge-warn' : (step.state === 'error' ? 'badge-error' : 'badge-idle'))}`, text: step.status }),
        ),
        step.desc && el('div', { class: 'env-step-desc', text: step.desc }),
        (step.key === 'desktop' || (!globalThis.leeOnMac && ['rootfs','browser'].includes(step.key)))
          ? el('div', { class: 'env-transfer', id: 'env-transfer-' + step.key, hidden: true }) : null,
      ),
      el('div', { class: 'env-step-action' }, actionNode),
    ));
  });
  renderTransfer();
  renderComponents();
}

function desktopPackageHint(st) {
  if (!st) return '正在检测本机版本…';
  const blocked = macDesktopRestriction(st);
  if (blocked) return blocked.hint;
  if (!st.package_version) return '检测失败，请重新检测';
  if (st.package_ready) return st.package_version + ' · ' + '已验证 Anthropic 签名和版本资源';
  const size = st.package_size ? ' · ' + fmtBytes(st.package_size) : '';
  return '指定版 ' + st.package_version + size + ' · ' + '安装到 Lee 专用目录，保留本机客户端和数据。';
}

// Feature selections are persisted independently of host capabilities.
// An older sandbox or a live window must never substitute for a current check.
function macDesktopRestriction(st) {
  if (!globalThis.leeOnMac) return null;
  if (!st) return {label:'检测中…',hint:'正在检测本机版本…'};
  if (st.issue === 'isolation_unavailable') {
    if (globalThis.leeOnAppleSilicon) {
      return {label:'隔离不可用',hint:'macOS 拒绝同时启用桌面版防护和沙箱网络隔离，已阻止启动。可在完整沙箱的「环境设置 → 桌面版连接」中查看模式。'};
    }
    return {label:'隔离不可用',hint:'当前系统无法同时启用桌面版防护和沙箱网络隔离，已阻止启动。'};
  }
  if (globalThis.leeOnAppleSilicon) {
    if (st.desktop_mode === 'official_proxy' && st.package_ready && (st.ready !== true || st.signature_valid !== true)) {
      return {label:'暂不可用',hint:'签名未通过验证',retry:true};
    }
    if (st.issue === 'isolation_check_failed') return {label:'检测失败',hint:'桌面版隔离检测未完成，已阻止启动。请重新检测。',retry:true};
    if (st.issue === 'audit_timeout') return {label:'检测失败',hint:'本机应用验证超时，请重试。',retry:true};
    if (st.issue === 'audit_cancelled') return {label:'检测失败',hint:'已取消本机应用验证。',retry:true};
    if (st.issue === 'audit_failed') return {label:'检测失败',hint:'本机应用验证未完成，请重试。',retry:true};
  }
  if (st.unavailable || st.issue === 'inventory_unavailable' || st.issue === 'isolation_check_failed' || typeof st.package_ready !== 'boolean') {
    return {label:'检测失败',hint:'检测失败，请重新检测',retry:true};
  }
  if (st.issue === 'signature_invalid' || st.issue === 'publisher_mismatch') {
    return {label:'暂不可用',hint:'签名未通过验证',retry:true};
  }
  if (st.issue === 'version_mismatch' || st.issue === 'unsupported_version') {
    return {label:'暂不可用',hint:'本机版本与沙箱不兼容',retry:true};
  }
  if ((st.issue && st.issue !== 'not_installed') || (st.installed && !st.package_ready) ||
      (st.package_ready && (st.ready === false || st.signature_valid === false))) {
    return {label:'暂不可用',hint:'客户端文件不完整或未通过验证',retry:true};
  }
  return null;
}

function usesDesktopProxy(sb) {
  return !!(globalThis.leeOnAppleSilicon && sb?.id && !sb.web_only && sb.desktop_mode === 'official_proxy');
}

function desktopColdStart(sb) {
  return !!(globalThis.leeOnAppleSilicon && sb?.status === 'stopped' && sb.id && sb.created_at && sb.egress_id &&
    !sb.web_only && Array.isArray(sb.features) && sb.features.includes('desktop') &&
    (sb.desktop_mode === 'strict' || usesDesktopProxy(sb)));
}

// Only the strict check is shared. Never let a sandbox-specific result
// authorize a different sandbox, the creation wizard or the global installer.
function desktopAudit(sb) {
  if (!usesDesktopProxy(sb)) return state;
  const audits = state.desktopAudits ||= new Map();
  if (!audits.has(sb.id)) audits.set(sb.id, {id:sb.id,created:sb.created_at});
  return audits.get(sb.id);
}
function pruneDesktopAudits() {
  for (const [id,audit] of state.desktopAudits || []) {
    if (!state.sandboxes.some(sb => sb.id === id && sb.created_at === audit.created && usesDesktopProxy(sb))) {
      state.desktopAudits.delete(id);
    }
  }
}
function validateDesktopAudit(audit, st) {
  if (!globalThis.leeOnAppleSilicon) return;
  if (audit === state ? st?.desktop_mode !== 'official_proxy' && !st?.sandbox_id :
      state.desktopAudits?.get(audit.id) === audit && st?.sandbox_id === audit.id && st.desktop_mode === 'official_proxy' &&
      state.sandboxes.some(sb => sb.id === audit.id && sb.created_at === audit.created && usesDesktopProxy(sb))) return;
  throw new Error('桌面版连接模式已变化，请重新检测。');
}

function bindDesktopStatus(node, paint, sb) {
  node.setAttribute?.('data-lee-desktop-control', '');
  const audit = desktopAudit(sb);
  node.leeDesktopPaint = () => paint(macDesktopRestriction(audit.desktopStatus));
  node.leeDesktopPaint();
  if (audit !== state && !audit.desktopStatus && !audit.desktopChecking) readDesktopStatus(sb).catch(()=>{});
}

function bindDesktopLaunch(button, sb) {
  const label = button.querySelector?.('span') || button;
  const {disabled, title} = button;
  const normal = desktopColdStart(sb) ? '启动并打开 Claude' : label.textContent;
  bindDesktopStatus(button, blocked => {
    button.disabled = !!disabled || !!blocked;
    button.title = blocked?.hint || (usesDesktopProxy(sb) ? '官方客户端代理 · 未启用系统层限网' : title || '');
    label.textContent = blocked ? '桌面版 · ' + blocked.label : normal;
  },sb);
}

function rememberDesktopStatus(st, audit = state) {
  audit.desktopStatus = st;
  const blocked = macDesktopRestriction(st);
  if (audit === state && (st.package_ready || blocked) && state.transfer?.key === 'desktop' && state.transfer.error) state.transfer = null;
  if (!globalThis.leeOnMac) return;
  for (const node of document.querySelectorAll?.('[data-lee-desktop-control]') || []) node.leeDesktopPaint?.();
  if (audit === state && state.tab === 'setup') renderEnvironment();
}

function desktopInstallError(message, st) {
  if (globalThis.leeOnMac || !st?.package_version) return message;
  return message + ' ' + '请检查线路后重试，或将官方离线包放到 ' +
    '%LOCALAPPDATA%\\LeeSandbox\\Claude-' + st.package_version + '-x64.msix' +
    '（使用自定义数据目录时放到 LEE_SANDBOX_LOCAL）再重试。';
}

// The status endpoint audits the installation. Share concurrent reads and
// discard any result that predates the installer's final audit.
function readDesktopStatus(sb) {
  const audit = desktopAudit(sb);
  if (audit.desktopChecking) return audit.desktopChecking;
  const url = '/api/desktop/status' + (audit === state ? '' : '?sandbox_id=' + encodeURIComponent(audit.id));
  // The native Apple Silicon audit allows 60 s for signatures and 4 s for isolation.
  const pending = getJSON(url, globalThis.leeOnAppleSilicon ? 70000 : undefined).then(st => {
    validateDesktopAudit(audit,st);
    if (!st?.package_version || typeof st.package_ready !== 'boolean') throw new Error('检测失败，请重新检测');
    if (audit.desktopChecking === pending) rememberDesktopStatus(st,audit);
    else if (globalThis.leeOnMac) return audit.desktopStatus;
    return st;
  }).catch(err => {
    if (globalThis.leeOnMac && audit.desktopChecking === pending) {
      rememberDesktopStatus(err?.issue === 'audit_timeout' ? {unavailable:true,issue:'audit_timeout'} : {unavailable:true},audit);
    }
    throw err;
  }).finally(() => {
    if (audit.desktopChecking === pending) audit.desktopChecking = null;
  });
  audit.desktopChecking = pending;
  return pending;
}

async function loadDesktopComponent() {
  if (state.envBusy) return;
  try {
    await readDesktopStatus();
  } catch {
    if (!globalThis.leeOnMac) state.desktopStatus = { unavailable: true };
  } finally {
    renderEnvironment();
  }
}

// 设置 → 组件与数据：把工作台依赖的
// 六类组件（Claude 桌面版 / Claude Code / 配套组件 / 浏览器 / 沙箱系统 / 命令行）
// 的版本、路径与用途集中列出，方便确认 Claude 设置写入的是哪一份环境。
function renderComponents() {
  const box = $('component-grid');
  if (!box) return;
  const env = state.env || {};
  const wsl = env.wsl || {};
  const items = (state.setup && state.setup.items) || [];
  const pathOf = (key) => (items.find((it) => it.key === key) || {}).path || '';
  const desktop = state.desktopStatus;
  const restriction = macDesktopRestriction(desktop);
  const desktopName = desktop?.version ? `Claude Desktop ${desktop.version}` : 'Claude Desktop';
  let desktopCheck = '正在检测本机版本…';
  if (desktop) {
    if (desktop.unavailable) desktopCheck = '检测失败，请重新检测';
    else if (restriction) desktopCheck = restriction.label;
    else if (desktop.issue === 'inventory_unavailable') desktopCheck = '无法读取当前用户的安装信息，请重新检测';
    else if (desktop.issue === 'official_files' || desktop.issue === 'upgrade_incomplete') desktopCheck = '客户端文件不完整或未通过验证';
    else if (desktop.issue === 'version_mismatch' || desktop.issue === 'unsupported_version') desktopCheck = '本机版本与沙箱不兼容';
    else if (!desktop.installed) desktopCheck = '未检测到可用安装';
    else if (desktop.ready) desktopCheck = '已验证 Anthropic 签名和版本资源';
    else if (!desktop.signature_valid) desktopCheck = '签名未通过验证';
    else desktopCheck = '版本资源未通过验证';
  }
  const rows = [
    ['Claude 桌面版', desktopName, desktopCheck, restriction?.hint || '每个沙箱使用独立配置。'],
    ['Claude Code', '沙箱内 CLI', '启动沙箱时写入设置', '~/.claude/settings.json 与 /workspace/.claude/settings.json（0600，workspace 所有）'],
    ['配套组件', 'sing-box + Guest Agent', pathOf('sing_box') || '未检测到', '宿主代理内核与沙箱内 guestd；缺失会在上方向导标出'],
    ['指纹浏览器', `ungoogled-chromium ${env.engine_version || ''}`.trim(), pathOf('browser_engine') || '未检测到', '每个沙箱独立指纹档案，出口 IP 每次打开时实测'],
    ['沙箱系统', `WSL2${wsl.version ? ' ' + wsl.version : ''}`, pathOf('rootfs') || 'rootfs 未检测到', '每个沙箱独立发行版、网络命名空间与防火墙'],
    ['命令行', 'SSH / Git', '127.0.0.1 端口映射', '在「目录与密钥」中设置 SSH 登录、公钥和 Git 身份。'],
  ];
  if (globalThis.leeOnMac) {
    rows.splice(3,2, ['浏览器', '内置 Chromium', pathOf('browser_engine') || '未检测到', '每个沙箱使用独立的浏览器资料。'],
      ['沙箱系统', 'Ubuntu 24.04', wsl.version || 'Lima', '首次启用完整沙箱时自动准备 Ubuntu 24.04。']);
  }
  box.replaceChildren(...rows.map(([kind, name, path, hint]) => el('div', { class: 'component-card' },
    el('span', { class: 'component-kind', text: kind }),
    el('strong', { class: 'component-name', text: name }),
    el('span', { class: 'component-path', text: path, title: path }),
    el('span', { class: 'component-hint muted small', text: hint }),
    kind === 'Claude 桌面版' && desktop?.package_version && !desktop.package_ready && !restriction
      ? el('button', {type:'button', class:'btn btn-small', text:'安装指定版' + ' ' + desktop.package_version + '…',
          onclick: () => {
            $('env-optional').open = true;
            const row = $('env-transfer-desktop').closest('li');
            row.scrollIntoView({block:'center'});
            row.querySelector('button').focus({preventScroll:true});
          }}) : null)));
}

function renderDownloadRoute(ready) {
  const select = $('env-route-select');
  if (!select) return;
  $('env-route').hidden = !!ready && !state.envBusy;
  const list = state.egresses;
  if (state.downloadRoute === null && list.length === 1) state.downloadRoute = list[0].id;
  const id = state.downloadRoute ?? (list.length ? null : '');
  const missing = id !== '' && !list.some(e => e.id === id);
  const options = list.map(e => el('option', {value: e.id, text: e.name || e.id}));
  options.push(el('option', {value: '', text: '本机网络（跟随系统代理）'}));
  if (missing) options.unshift(el('option', {value: '-', text: '请选择下载线路', disabled: true}));
  select.replaceChildren(...options);
  select.value = missing ? '-' : id;
  select.disabled = state.envBusy || !state.egressesReady;
  select.onchange = () => { state.downloadRoute = select.value; };
}

function transferClock(seconds) {
  const n = Math.max(0, Math.floor(seconds));
  return Math.floor(n / 60) + ':' + String(n % 60).padStart(2, '0');
}

function renderTransfer(t = state.transfer, target) {
  if (!t) return;
  const box = target || $('env-transfer-' + t.key);
  if (!box) return;
  box.hidden = false;
  const now = t.finished || Date.now();
  const age = Math.floor((now - t.seen) / 1000);
  const stages = { preparing: '正在准备', connecting: '正在连接下载服务器', downloading: '正在下载',
    verifying: '正在校验文件', installing: '正在安装', done: '安装完成', failed: '下载或安装失败' };
  const info = [stages[t.phase], t.route, transferClock((now - t.started) / 1000)];
  if (t.attempt > 1) info.push('重试 ' + t.attempt + '/3');
  const parts = [];
  if (t.phase === 'downloading') {
    const bar = el('progress', { 'aria-label': stages.downloading });
    if (t.total > 0) {
      bar.max = t.total;
      bar.value = t.written;
      info.push(Math.floor(100 * t.written / t.total) + '%');
      info.push(fmtBytes(t.written) + ' / ' + fmtBytes(t.total));
      bar.setAttribute('aria-valuetext', info.slice(-2).join(' '));
    } else {
      info.push(fmtBytes(t.written));
    }
    if (age >= 4) info.push('等待新数据 ' + age + ' s');
    else if (t.speed > 0) {
      info.push(fmtBytes(t.speed) + '/s');
      if (t.total > t.written) info.push('预计剩余 ' + transferClock(Math.ceil((t.total - t.written) / t.speed)));
    }
    parts.push(bar);
  } else if (!t.finished) {
    parts.push(el('progress', { 'aria-label': stages[t.phase] }));
  }
  parts.unshift(el('span', {text: info.join(' · ')}));
  if (t.error) {
    parts.push(el('span', {class: 'failed', text: t.error}));
    if (t.key === 'rootfs' && !state.envBusy) parts.push(el('button', { type: 'button', class: 'btn btn-small',
      text: '指定已下载的 .tar.gz 文件', onclick: () => $('setup-rootfs').focus() }));
  }
  box.replaceChildren(...parts);
}

async function downloadDesktop(route, onProgress, onLog, sb) {
  const audit = desktopAudit(sb);
  const st = globalThis.leeOnMac ? await readDesktopStatus(sb) : state.desktopStatus;
  validateDesktopAudit(audit,st);
  const blocked = macDesktopRestriction(st);
  if (blocked) throw new Error(blocked.hint);
  if (globalThis.leeOnMac && st.package_ready) return {desktop:st};
  try {
    const request = {egress_id:route};
    if (audit !== state) request.sandbox_id = audit.id;
    const result = await postStream('/api/setup/desktop/download', request, onLog, onProgress);
    const installed = result.desktop;
    validateDesktopAudit(audit,installed);
    if (globalThis.leeOnMac && installed && macDesktopRestriction(installed)) {
      audit.desktopChecking = null;
      rememberDesktopStatus(installed,audit);
      throw new Error(desktopPackageHint(installed));
    }
    if (installed?.package_ready !== true || installed.ready !== true || installed.package_version !== st.package_version) {
      throw new Error('指定版未通过验证，无法继续。');
    }
    audit.desktopChecking = null;
    rememberDesktopStatus(installed,audit);
    return result;
  } catch (err) {
    throw new Error(desktopInstallError(err.message, st));
  }
}

async function runEnvInstall(key, endpoint, label) {
  if (state.envBusy) return;
  const blocked = key === 'desktop' && macDesktopRestriction(state.desktopStatus);
  if (blocked) return toast(blocked.hint, true);
  const download = endpoint.endsWith('/download');
  const select = $('env-route-select');
  const route = download ? select.value : '';
  if (download && (!state.egressesReady || select.selectedIndex < 0 || route === '-' ||
      (route && !state.egresses.some(e => e.id === route)))) {
    select.focus();
    toast('请选择下载线路', true);
    return;
  }
  const started = Date.now();
  const transfer = download ? { key, route: select.selectedOptions[0].textContent, started, seen: started,
    phase: 'preparing', attempt: 1 } : null;
  state.transfer = transfer;
  state.envBusy = true;
  renderEnvironment();
  const timer = transfer ? setInterval(renderTransfer, 1000) : null;
  const box = $('env-log');
  box.hidden = false;
  box.textContent = '';
  try {
    const update = p => {
      if (!transfer) return;
      Object.assign(transfer, p, {seen: Date.now()});
      renderTransfer();
    };
    const result = key === 'desktop'
      ? await downloadDesktop(route, update)
      : await postStream(endpoint, download ? {egress_id: route} : {}, null, update);
    if (transfer) Object.assign(transfer, {phase: 'done', finished: Date.now()});
    absorbEnvironment(result.environment);
    let msg;
    if (endpoint.endsWith('/verify')) msg = '已重新检测';
    else if (key === 'wsl') msg = state.env && state.env.restart_pending ? 'WSL2 已安装，请手动重启 Windows' : 'WSL2 已就绪';
    else if (key === 'rootfs') msg = 'rootfs 下载完成';
    else if (key === 'desktop') msg = 'Claude 桌面版已就绪';
    else msg = '浏览器引擎下载完成';
    toast(msg);
  } catch (err) {
    if (transfer) {
      Object.assign(transfer, {phase: 'failed', error: err.message, finished: Date.now()});
      renderTransfer();
    }
    appendEnvLog(`✗ ${err.message}`);
    if (err.payload && err.payload.environment) absorbEnvironment(err.payload.environment);
    toast(err.message, true);
    // 不管有没有附带 environment，都回读一次，保证界面与后端状态一致。
    try { await loadEnvironment(); } catch { /* 下面 finally 也会重画 */ }
  } finally {
    clearInterval(timer);
    state.envBusy = false;
    if (globalThis.leeOnAppleSilicon) $('desktop-mode-switch')?.updateMode?.();
    renderEnvironment();
    renderSetup();
    renderHeroAndStatus();
  }
}

// ---------- setup ----------

// Local paths are proposed only on explicit request.
function localSourcePath(key) {
  const cs = state.setup && state.setup.code_sandbox;
  if (!cs) return '';
  return { rootfs: cs.rootfs, sing_box: cs.sing_box }[key] || '';
}

function renderSetup() {
  const setup = state.setup;
  if (!setup) return;
  const rows = $('setup-rows');
  rows.replaceChildren();
  const missing = (setup.missing || []).filter(key => key!=='browser_engine');
  $('setup-summary').textContent = setup.ready
    ? '所需文件已就绪'
    : `缺少 ${missing.length} 项`;
  if (globalThis.leeOnMac) return;
  for (const item of setup.items || []) {
    const where = item.present
      ? el('div', { class: 'cell-main', text: item.path, title: item.path })
      : el('div', { class: 'muted', text: item.target, title: item.target });
    if (item.present) {
      where.append(el('div', { class: 'cell-sub', text: `来源：${SETUP_SOURCE[item.source] || item.source}` }));
    } else {
      where.prepend(el('div', { class: 'cell-sub', text: '安装到：' }));
      where.append(el('div', { class: 'cell-sub', text: item.help }));
    }
    rows.append(el('tr', {},
      el('td', { class: 'cell-main', text: item.label }),
      el('td', {}, el('span', { class: `badge ${item.present ? 'badge-running' : item.key==='browser_engine' ? 'badge-idle' : 'badge-error'}`, text: item.present ? '已就绪' : item.key==='browser_engine' ? '可选' : '缺失' })),
      el('td', { class: 'cell-path' }, where),
    ));
  }
  const cs = setup.code_sandbox;
  const csBox = $('setup-cs');
  csBox.hidden = !cs;
  if (cs) csBox.textContent = '检测到可导入的本机组件';
  $('setup-use-cs').hidden = !cs;
}

function prefillSetup() {
  const fill = (id, key) => {
    const input = $(id);
    if (input && !envItem(key)?.present && !input.value.trim()) input.value = localSourcePath(key);
  };
  fill('setup-rootfs', 'rootfs');
  fill('setup-sing-box', 'sing_box');
  fill('setup-browser-engine', 'browser_engine');
}

async function submitSetup(event) {
  event.preventDefault();
  const errorBox = $('setup-error');
  errorBox.hidden = true;
  const button = $('setup-apply');
  button.disabled = true;
  const body = {
    rootfs: $('setup-rootfs').value.trim().replace(/^"([^"]+)"$/, '$1'),
    sing_box: $('setup-sing-box').value.trim(),
    guest_agent: $('setup-guest-agent').value.trim(),
    browser_engine: $('setup-browser-engine').value.trim(),
    browser_version: $('setup-browser-version').value.trim(),
  };
  try {
    const result = await postJSON('/api/setup', body);
    state.setup = result.setup;
    appendLog('✓ 设置已应用', 'ok');
    toast('设置已应用');
    await loadEnvironment();
    refresh().catch(() => {});
  } catch (err) {
    appendLog(`✗ 设置失败：${err.message}`, 'err');
    errorBox.textContent = err.message;
    errorBox.hidden = false;
  } finally {
    button.disabled = false;
  }
}

// ---------- WSL installation folders ----------

const wslStorageMessages = /*wsl-storage-messages*/{};
function wslStorageMessage(text) {
  if (!text) return '';
  const key = text.replace(/\d+(?= MiB)/g, '#');
  if (!Object.hasOwn(wslStorageMessages, key)) return text;
  const values = text.match(/\d+(?= MiB)/g) || [];
  return wslStorageMessages[key].replace(/#/g, () => values.shift());
}

function wslLocationPicker(settings = false, firstLoad = null) {
  const route = '/api/storage/locations';
  const select = el('select', { onchange: preview });
  const custom = el('input', { type: 'text', autocomplete: 'off', spellcheck: 'false',
    hidden: true, placeholder: 'D:\\LeeSandbox\\WSL', 'aria-label': '本机完整目录', oninput: preview });
  const status = el('div', { role: 'status', 'aria-live': 'polite' });
  const list = el('div', { class: 'wsl-location-list' });
  const refreshButton = el('button', { type: 'button', class: 'btn btn-small', text: '刷新磁盘', onclick: () => load() });
  const checkButton = el('button', { type: 'button', class: 'btn btn-small', text: '检查位置',
    onclick: () => resolve().catch(() => {}) });
  const saveButton = el('button', { type: 'button', class: 'btn btn-primary btn-small', text: '保存默认目录',
    onclick: () => resolve(true).catch(() => {}) });
  const element = el('div', { class: 'wsl-location' },
    el('div', { class: 'wsl-location-row' },
      el('label', { class: 'field' }, settings ? '默认安装目录' : '新沙箱的 WSL 安装目录', select),
      refreshButton, checkButton, settings ? saveButton : null),
    custom, status, settings ? list : null);
  let data, busy = false;
  const free = (d) => Number.isFinite(d?.free_bytes) ? ' · 剩余空间 ' + fmtBytes(d.free_bytes) : '';
  function show(message, failed = false) {
    status.className = 'wsl-location-path ' + (failed ? 'form-error' : 'muted');
    status.replaceChildren(message);
  }
  function lock(value) {
    busy = value;
    refreshButton.disabled = value;
    select.disabled = custom.disabled = checkButton.disabled = value || !data;
    saveButton.disabled = value || !data || select.value === 'default';
  }
  function preview() {
    if (!data || busy) return;
    const mode = select.value;
    custom.hidden = mode !== 'custom';
    saveButton.disabled = mode === 'default';
    if (!custom.hidden) {
      show('请填写带盘符的本机目录。Lee 会为每个沙箱创建独立子目录。');
      return;
    }
    const path = mode === 'default' ? data.default_root : mode === 'builtin' ? data.builtin_root : mode;
    const disk = data.drives.find(d => d.root && path.toLowerCase().startsWith(d.root.toLowerCase()));
    show(el('span', {}, el('code', { text: path }), free(disk),
      data.min_free_bytes ? ' · 最少需要 ' + fmtBytes(data.min_free_bytes) : ''));
  }
  function render(view) {
    if (!view?.default_root || !view.builtin_root || !Array.isArray(view.drives)) throw new Error('无法读取 WSL 安装目录，请刷新磁盘。');
    data = view;
    select.replaceChildren(el('option', { value: 'default', text: (settings ? '当前默认目录' : '使用默认目录') + ' · ' + view.default_root }));
    if (settings && view.builtin_root !== view.default_root) {
      select.append(el('option', { value: 'builtin', text: '恢复内置目录' + ' · ' + view.builtin_root }));
    }
    for (const disk of view.drives) {
      const blocked = !disk.available || !disk.path;
      select.append(el('option', { value: disk.path, disabled: blocked,
        text: disk.root + free(disk) + (blocked ? ' · ' + (wslStorageMessage(disk.reason) || '无法使用此磁盘') : '') }));
    }
    select.append(el('option', { value: 'custom', text: '自定义本机目录…' }));
    select.value = 'default';
    custom.hidden = true;
    if (settings) {
      list.replaceChildren(el('strong', { text: '已有沙箱的 WSL 安装位置' }));
      if (!view.installations?.length) list.append(el('span', { class: 'muted', text: '暂无沙箱安装记录。' }));
      for (const item of view.installations || []) {
        list.append(el('div', { class: 'wsl-location-item' },
          el('span', { text: item.name || item.id }),
          el('div', {}, el('code', { text: item.path || '未确认安装路径' }),
            item.registered && !item.reason ? null : el('div', { class: item.registered ? 'form-error' : 'muted',
              text: wslStorageMessage(item.reason) || '未注册 WSL 发行版' }))));
      }
    }
  }
  async function load(initial) {
    if (busy) return;
    lock(true);
    show('正在读取磁盘和安装目录…');
    try {
      render(await (initial || getJSON(route)));
    } catch (err) {
      data = null;
      select.replaceChildren();
      list.replaceChildren();
      show(wslStorageMessage(err.message), true);
    } finally { lock(false); }
    if (data) preview();
  }
  async function resolve(save = false) {
    if (busy || !data) throw new Error('请等待磁盘检查完成或刷新磁盘。');
    const mode = select.value;
    const root = mode === 'default' ? '' : mode === 'builtin' ? data.builtin_root : mode === 'custom' ? custom.value : mode;
    lock(true);
    try {
      if (mode !== 'default' && !root.trim()) throw new Error('请填写本机安装目录。');
      show('正在检查安装目录…');
      const result = await postJSON(route + '/check', { wsl_root: root });
      if (!result.available || !result.path) throw new Error(result.reason || '无法使用此安装目录。');
      // Pin the checked path even when the default changes in another window.
      if (mode === 'default' && result.path.toLowerCase() !== data.default_root.toLowerCase()) throw new Error('默认安装目录已更改，请刷新磁盘后重试。');
      if (save) {
        render(await postJSON(route, { wsl_root: mode === 'builtin' ? '' : result.path }));
        toast('已保存默认安装目录。已有沙箱的位置保持不变。');
      }
      show(el('span', {}, '检查通过' + ' · ', el('code', { text: result.path }), free(result)));
      return result.path;
    } catch (err) {
      const message = wslStorageMessage(err.message);
      show(message, true);
      throw new Error(message);
    } finally { lock(false); }
  }
  load(firstLoad);
  return { element, resolve };
}

// ---------- create dialog ----------

let createStorage;
let workspacePrefs = {};
const darkPreference = window.matchMedia?.('(prefers-color-scheme: dark)');
function applyWorkspacePrefs(p) {
  workspacePrefs = p || {};
  const closeBehavior = document.getElementById('close-behavior');
  if (closeBehavior) closeBehavior.value = workspacePrefs.close_behavior || 'ask';
  const dark = workspacePrefs.theme === 'dark' || (workspacePrefs.theme === 'auto' && darkPreference?.matches);
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  document.documentElement.lang = workspacePrefs.language || 'zh-CN';
}
darkPreference?.addEventListener?.('change', () => applyWorkspacePrefs(workspacePrefs));
document.getElementById('close-behavior')?.addEventListener('change', async (event) => {
  const select = event.currentTarget;
  select.disabled = true;
  try {
    const saved = await postJSON('/api/prefs', {close_behavior:select.value});
    applyWorkspacePrefs(saved.prefs);
  } catch (err) {
    select.value = workspacePrefs.close_behavior || 'ask';
    toast(err.message, true);
  } finally { select.disabled = false; }
});
window.addEventListener('focus', () => {
  // A choice remembered by the native close dialog can change while hidden.
  const select = document.getElementById('close-behavior');
  if (!select || select.disabled) return;
  const previous = select.value;
  getJSON('/api/prefs').then(data => {
    if (!select.disabled && select.value === previous && data.prefs) applyWorkspacePrefs(data.prefs);
  }).catch(() => {});
});
// These choices belong to the sandbox. Profiles created before the wizard
// was introduced have all three entry points.
const sandboxTools = [
  {key:'terminal', icon:'terminal', name:'隔离终端', hint:'命令行、SSH 与 Claude Code'},
  {key:'browser', icon:'browser', name:'浏览器', hint:'独立书签和登录状态'},
  {key:'desktop', icon:'claude', name:'Claude 桌面版', hint:'复用指定版，缺少时自动下载并独立安装'},
];
function hasFeature(sb, key) {
  if (globalThis.leeOnMac && sb?.web_only === true) return key === 'browser';
  return !Array.isArray(sb?.features) || sb.features.includes(key);
}
function createsBrowserOnly(features) {
  return globalThis.leeOnMac && features.length === 1 && features[0] === 'browser';
}
function selectedTools(id) {
  return Array.from($(id+'-choices').querySelectorAll('input:checked:not(:disabled)'), n => n.value);
}
function drawTools(id, sb) {
  const choices = $(id+'-choices');
  const webOnly = globalThis.leeOnMac && sb?.web_only === true;
  const fullUnavailable = globalThis.leeOnMac && state.env?.ready === false;
  choices.replaceChildren(...sandboxTools.map(tool => {
    const active = !!sb && hasFeature(sb, tool.key);
    const needsStop = webOnly && sb.status !== 'stopped';
    const locked = tool.key !== 'browser' && (needsStop || fullUnavailable);
    const checked = active || (!locked && (sb ? webOnly && tool.key === 'terminal' : tool.key === (fullUnavailable ? 'browser' : 'terminal')));
    const input = el('input', {type:'checkbox', value:tool.key, disabled:active || locked, checked});
    let hint = tool.hint;
    if (!active && tool.key==='browser') hint = envItem('browser_engine')?.present ? '已安装，可直接使用' : '首次使用前安装引擎';
    if (globalThis.leeOnMac && tool.key === 'browser') hint = '内置 Chromium，独立保存书签和登录状态';
    if (locked) hint = needsStop ? '停止后可切换模式' : '需要可用的 Lima 虚拟机';
    const description = el('small',{text:active?'已添加':hint});
    if (globalThis.leeOnMac && tool.key === 'desktop') bindDesktopStatus(input, blocked => {
      input.disabled = active || locked || !!blocked || !!input.dataset?.locked;
      if ((locked || blocked) && !active) input.checked = false;
      const status = desktopAudit(sb).desktopStatus;
      description.textContent = globalThis.leeOnAppleSilicon && status?.issue === 'isolation_unavailable'
        ? '严格隔离不可用 · 查看环境设置' : blocked?.label || (active ? '已添加' : input.checked ? desktopPackageHint(status) : hint);
      description.title = blocked?.hint || '';
    },sb);
    if (!active && tool.key === 'desktop') input.onchange = () => {
      if (input.checked) showDesktopHint(description,sb);
      else description.textContent = hint;
    };
    return el('label', {class:'feature-card'}, svgIcon(ICON[tool.icon],20),
      el('span', {}, el('strong',{text:webOnly && tool.key === 'terminal' ? '启用完整沙箱' : tool.name}),description), input);
  }));
  $(id+'-error').hidden = true;
  $(id+'-progress').replaceChildren();
}
function toolError(id, message) {
  const box = $(id+'-error');
  box.textContent = message;
  box.hidden = false;
  box.scrollIntoView({block:'nearest'});
}
function lockWizard(id, busy) {
  const dlg = $(id+'-dialog');
  dlg.oncancel = ev => { if (busy) ev.preventDefault(); };
  dlg.querySelectorAll('button,input,select').forEach(n => {
    if (busy && !n.disabled) { n.dataset.locked = '1'; n.disabled = true; }
    else if (!busy && n.dataset.locked) {
      delete n.dataset.locked;
      n.disabled = false;
      if (globalThis.leeOnMac) n.leeDesktopPaint?.();
    }
  });
}
function showDesktopHint(node,sb) {
  const info = el('span', {text:desktopPackageHint(desktopAudit(sb).desktopStatus)});
  node.replaceChildren(info);
  readDesktopStatus(sb).then(st => { info.textContent = desktopPackageHint(st); })
    .catch(() => { info.textContent = '检测失败，请重新检测'; });
}
async function installDesktopForSandbox(egressID, box, onLog, sb) {
  const started = Date.now();
  const transfer = {key:'desktop', route:'Claude Desktop ' + desktopAudit(sb).desktopStatus.package_version,
    started, seen:started, phase:'preparing'};
  renderTransfer(transfer, box);
  await downloadDesktop(egressID, p => {
    Object.assign(transfer, p, {seen:Date.now()});
    renderTransfer(transfer, box);
  }, onLog, sb);
}
async function installSelectedTools(id, features, body, sb) {
  const box = $(id+'-progress');
  box.replaceChildren();
  let browser = features.includes('browser') && !envItem('browser_engine')?.present;
  if (globalThis.leeOnMac && browser) {
    await loadEnvironment();
    if (!envItem('browser_engine')?.present) throw new Error('未找到内置 Chromium，请重新安装完整应用。');
    browser = false;
  }
  if (globalThis.leeOnMac && state.env?.ready === false && (!createsBrowserOnly(features) || !macBrowserReady())) {
    throw new Error('请核对 Lima 与内置组件。');
  }
  if (!features.includes('desktop') && !browser) return;
  if (state.envBusy) throw new Error('请等待组件安装完成');
  state.envBusy = true;
  try {
    let desktop = false;
    if (features.includes('desktop')) {
      box.textContent = '正在检测本机版本…';
      const status = await readDesktopStatus(sb);
      const blocked = macDesktopRestriction(status);
      if (blocked) throw new Error(blocked.hint);
      desktop = !status.package_ready;
    }
    if (!desktop && !browser) return;
    if (body.node_link) {
      // Reuse the imported line on retry, instead of creating a second one.
      const route = await postJSON('/api/egresses', {name:body.egress_name, node_link:body.node_link});
      if (!route.id) throw new Error('未能添加出口');
      state.egresses = [...state.egresses.filter(e => e.id !== route.id),route];
      renderEgresses();
      body.egress_id = route.id;
      delete body.node_link;
      delete body.egress_name;
      $('create-link').value = '';
      document.querySelector('input[name="egress-mode"][value="existing"]').checked = true;
      $('create-link-fields').hidden = true;
      $('create-egress').value = route.id;
      $('create-egress').dataset.locked = '1';
    }
    if (!body.egress_id) throw new Error('请先配置沙箱出口');
    if (desktop) await installDesktopForSandbox(body.egress_id, box, undefined, sb);
    if (!browser) return;
    const bar = el('progress', {'aria-label':'安装浏览器'});
    const label = el('span', {text:'正在安装浏览器…'});
    box.replaceChildren(label,bar);
    const result = await postStream('/api/setup/browser/download', {egress_id:body.egress_id}, null, p => {
      label.textContent = p.phase==='downloading' ? '正在下载浏览器 · '+fmtBytes(p.written||0) : '正在安装浏览器…';
      if (p.total > 0) {bar.max = p.total;bar.value = p.written || 0;}
      else bar.removeAttribute('value');
    });
    absorbEnvironment(result.environment);
    if (!envItem('browser_engine')?.present) throw new Error('浏览器安装未完成，请重新检测');
  } finally {
    box.replaceChildren();
    state.envBusy = false;
    if (globalThis.leeOnAppleSilicon) $('desktop-mode-switch')?.updateMode?.();
    renderEnvironment();
  }
}
function openFeatureDialog(sb) {
  const dlg = $('feature-dialog');
  if (dlg.open) return;
  const webOnly = globalThis.leeOnMac && sb.web_only === true;
  if (webOnly && sb.status !== 'stopped') return toast('停止后可切换模式');
  $('feature-title').textContent = '添加功能 · '+sb.name;
  $('feature-submit').textContent = webOnly ? '启用完整沙箱' : '添加功能';
  drawTools('feature',sb);
  $('feature-cancel').onclick = () => dlg.close();
  $('feature-form').onsubmit = async event => {
    event.preventDefault();
    const features = selectedTools('feature');
    if (!features.length) return toolError('feature','请选择要添加的功能');
    if (webOnly && !features.includes('terminal')) return toolError('feature','请选择隔离终端以启用完整沙箱');
    if ($('feature-submit').disabled) return;
    $('feature-error').hidden = true;
    lockWizard('feature',true);
    try {
      await installSelectedTools('feature',features,{egress_id:sb.egress_id},sb);
      const current = state.sandboxes.find(x=>x.id===sb.id);
      if (globalThis.leeOnAppleSilicon && features.includes('desktop') &&
          (!current || usesDesktopProxy(current) !== usesDesktopProxy(sb))) throw new Error('桌面版连接模式已变化，请重新检测。');
      if (webOnly && (!current?.web_only || current.status!=='stopped')) throw new Error('停止后可切换模式');
      const result = await postJSON('/api/sandboxes/'+encodeURIComponent(sb.id)+'/features',{features});
      if (globalThis.leeOnMac) {
        dlg.close();
        await refresh();
        toast('已添加功能');
        return;
      }
      const item = state.sandboxes.find(x => x.id===sb.id);
      if (item) item.features = result.features;
      dlg.close();
      renderSandboxes();
      if ($('detail-dialog').open && detail.sb?.id===sb.id) { syncDetailHeader(); renderDetail(); }
      toast('已添加功能');
    } catch (err) {
      if (!dlg.open) return toast(err.message,true);
      toolError('feature',err.message);
      $('feature-submit').textContent = '重试';
    } finally {
      lockWizard('feature',false);
    }
  };
  dlg.showModal();
}
let createPage = 0;
function setCreatePage(n) {
  createPage = n;
  $('create-error').hidden = true;
  $('create-progress').replaceChildren();
  document.querySelectorAll('#create-form .create-page').forEach((el,i) => { el.hidden = i !== n; });
  document.querySelectorAll('#create-steps li').forEach((li,i) => {
    li.classList.toggle('done', i < n);
    if (i===n) li.setAttribute('aria-current','step'); else li.removeAttribute('aria-current');
  });
  $('create-back').hidden = n===0;
  $('create-submit').textContent = n===2 ? '创建沙箱' : '下一步';
  if (n===2) {
    const tools = selectedTools('create');
    $('create-review').replaceChildren(el('strong',{text:$('create-name').value.trim()}),
      el('span',{text:createsBrowserOnly(tools) ? '仅浏览器' : sandboxTools.filter(t=>tools.includes(t.key)).map(t=>t.name).join(' · ')}));
    if (tools.includes('desktop')) {
      const info = el('span', {class:'small'});
      $('create-review').append(info);
      showDesktopHint(info);
    }
  }
  $('create-dialog').scrollTop = 0;
  if ($('create-dialog').open) $('create-form').querySelector('.create-page:not([hidden]) :is(input,select):not([disabled])')?.focus();
}

async function openCreate() {
  if (state.busy.has('new') || state.envBusy) return toast('请等待当前安装或创建完成');
  if (globalThis.leeOnMac && !state.env) {
    try { await loadEnvironment(); }
    catch (err) { return toast(err.message,true); }
  }
  if (state.env?.ready === false && !macBrowserReady()) {
    state.tab = 'setup';
    renderTabs();
    $('env-wizard').scrollIntoView({block:'start'});
    return toast('请先完成基础环境安装');
  }
  try { applyWorkspacePrefs((await getJSON('/api/prefs')).prefs); }
  catch (err) { toast('无法读取创建偏好：' + err.message, true); return; }
  if ($('create-dialog').open) return;
  const form = $('create-form');
  form.reset();
  drawTools('create');
  setCreatePage(0);
  $('create-back').onclick = () => setCreatePage(Math.max(0,createPage-1));
  createStorage = globalThis.leeOnMac ? {} : wslLocationPicker();
  if (!globalThis.leeOnMac) $('create-storage').replaceChildren(createStorage.element);
  $('create-submit').disabled = false;
  $('create-error').hidden = true;
  $('create-link-fields').hidden = true;
  renderEgresses();
  const noEgress = state.egresses.length === 0;
  document.querySelector('input[name="egress-mode"][value="link"]').checked = noEgress;
  document.querySelector('input[name="egress-mode"][value="existing"]').checked = !noEgress;
  $('create-link-fields').hidden = noEgress ? false : true;
  $('create-egress').disabled = noEgress;
  setupGeoPicker($('create-country'), $('create-timezone'), $('create-locale'), $('create-timezone-custom'), $('create-locale-custom'), workspacePrefs.default_timezone || 'Asia/Shanghai', workspacePrefs.default_locale || 'zh_CN.UTF-8');
  $('create-dialog').showModal();
  $('create-name').focus();
}

async function submitCreate(event) {
  event.preventDefault();
  const name = $('create-name').value.trim();
  const mode = document.querySelector('input[name="egress-mode"]:checked').value;
  const errorBox = $('create-error');
  errorBox.hidden = true;
  const submit = $('create-submit');
  if (submit.disabled) return;
  const features = selectedTools('create');
  if (!name) return toolError('create','请填写沙箱名称');
  if (!features.length) return toolError('create','请选择要添加的功能');
  if (createPage===0) return setCreatePage(1);
  if (createPage===1) {
    if (mode==='existing' && !$('create-egress').value) return toolError('create','请选择一个已有出口，或改为粘贴分享链接。');
    if (mode==='link' && !$('create-link').value.trim()) return toolError('create','请粘贴分享链接');
    return setCreatePage(2);
  }
  submit.disabled = true;
  const body = { name, features };
  body.timezone = geoPickerValue($('create-timezone'), $('create-timezone-custom'));
  body.locale = geoPickerValue($('create-locale'), $('create-locale-custom'));
  if (!body.timezone || !body.locale) {
    errorBox.textContent = '请选择时区和语言；选择「自定义」时请填写完整值（时区如 Europe/Warsaw，语言如 pl_PL.UTF-8）。';
    errorBox.hidden = false;
    submit.disabled = false;
    return;
  }
  if (mode === 'existing') {
    if (!$('create-egress').value) {
      errorBox.textContent = '请选择一个已有出口，或改为粘贴分享链接。';
      errorBox.hidden = false;
      submit.disabled = false;
      return;
    }
    body.egress_id = $('create-egress').value;
  } else {
    body.node_link = $('create-link').value.trim();
    body.egress_name = $('create-link-name').value.trim();
    if (!body.node_link) {
      errorBox.textContent = '请粘贴 vless:// 分享链接。';
      errorBox.hidden = false;
      submit.disabled = false;
      return;
    }
  }
  const picker = createStorage;
  lockWizard('create',true);
  try {
    if (!globalThis.leeOnMac) body.wsl_root = await picker.resolve();
    if (picker !== createStorage || !$('create-dialog').open) return;
    await installSelectedTools('create',features,body);
  } catch (err) {
    if (picker === createStorage) {
      lockWizard('create',false);
      toolError('create',err.message);
      submit.textContent = '重试';
      submit.disabled = false;
    }
    return;
  }
  appendLog(`▶ 创建沙箱 ${name}`);
  setBusy('new', '创建');
  setLogOpen(true);
  const current = openProgress(`创建沙箱：${name}`, globalThis.leeOnMac ? (createsBrowserOnly(features) ? '正在准备浏览器网络…' : '正在准备 Ubuntu 24.04 虚拟机…') : `时区 ${body.timezone} · 语言 ${body.locale} · 正在导入 rootfs 并初始化（可能需要几分钟）…`);
  progressLog(`[${new Date().toLocaleTimeString('zh-CN', { hour12: false })}] 开始创建 ${name}（${body.timezone} · ${body.locale}）`);
  try {
    const result = await postStream('/api/sandboxes', body, (line) => { if (current()) progressLog(line); });
    appendLog(`✓ 沙箱 ${name} 已创建（${result.sandbox ? result.sandbox.id : ''}）`, 'ok');
    if (current()) {
      progressLog('✓ 创建完成', 'ok');
      if (picker === createStorage && result.sandbox?.id) selectSandbox(result.sandbox.id);
      finishProgress(`创建完成：${name}`, '点击「启动」开始使用沙箱。', true);
    }
    toast(`沙箱 ${name} 创建完成，请点「启动」`);
    if (picker === createStorage) $('create-dialog').close();
  } catch (err) {
    appendLog(`✗ 创建沙箱 ${name} 失败：${err.message}`, 'err');
    if (current()) {
      progressLog(`✗ ${err.message}`, 'err');
      finishProgress(`创建失败：${name}`, err.message, false);
    }
    if (picker === createStorage) {
      errorBox.textContent = err.message;
      errorBox.hidden = false;
    }
  } finally {
    if (picker === createStorage) { lockWizard('create',false); submit.disabled = false; }
    clearBusy('new');
    refresh().catch((err) => toast(err.message, true));
  }
}

// ---------- egress form ----------

async function submitEgress(event) {
  event.preventDefault();
  const button = $('egress-add');
  button.disabled = true;
  try {
    const body = await postJSON('/api/egresses', { name: $('egress-name').value.trim(), node_link: $('egress-link').value.trim() });
    appendLog(`✓ 已添加出口 ${body.name}（${body.id}）`, 'ok');
    toast(`已添加出口 ${body.name}，可点「检测出口」确认节点可用`);
    $('egress-form').reset();
    refresh().catch((err) => toast(err.message, true));
    // 新加的线路马上探一次真实出口，失败立刻给出中文原因（节点失效/握手被断开等）。
    if (body.id) checkEgressExit(body.id);
  } catch (err) {
    appendLog(`✗ 添加出口失败：${err.message}`, 'err');
    toast(err.message, true);
  } finally {
    button.disabled = false;
  }
}

// ---------- wiring ----------

function workspaceClients() {
  // One job per running sandbox and route, independent of the active tab.
  const sessions = new Map();
  const dialog = $('clients-dialog');
  let panel;
  const base = id => '/api/sandboxes/' + encodeURIComponent(id);
  const scope = sb => JSON.stringify([sb.status, sb.name, sb.egress_id, sb.egress, sb.features, sb.web_only, state.networkChanges.get(sb.id)?.revision]);
  const current = job => job && sessions.get(job.id) === job && state.sandboxes.some(sb =>
    sb.id === job.id && scope(sb) === job.scope && !state.networkChanges.get(job.id)?.pending);
  const desktop = id => sessions.get(id)?.windows?.find(w => w.kind === 'desktop');
  const networkOK = probe => probe?.state === 'proxy_ok' && probe.proxy_auth_required && probe.proxy_auth_ok && probe.api_http_status > 0;
  const localRepair = '修复时 WSL 已连上本机代理，收到认证要求（HTTP 407）。';
  const retestLabel = 'Claude Code 复测 · ';
  const diagnostics = () => window.leeDiagnostics === true;
  const networkLabel = job => job.pending ? '正在检测 CLI 网络…' : networkOK(job.probe) ? '上次 CLI 网络检测通过' :
    job.probe?.repair_error ? 'CLI 修复未完成' : diagnostics() && job.probe?.wsl_proxy_challenge === 407 ? (globalThis.leeOnMac ? '虚拟机已连通 · CLI 复测未通过' : 'WSL 已连通 · CLI 复测未通过') :
    !globalThis.leeOnMac && job.probe?.firewall_scope ? 'CLI 网络需要授权' : 'CLI 网络未通过';
  const caption = job => '窗口与会话' + (job?.windows ? ' · ' + job.windows.length : '') +
    (job?.cli && (diagnostics() || (!job.pending && !networkOK(job.probe))) ? '  /  ' + networkLabel(job) : '');
  const idle = id => !state.busy.has(id) && !detailActionsPending.has(id);

  function paint(job) {
    if (!current(job)) return;
    renderSandboxes();
    if (detail.sb?.id === job.id && $('detail-dialog').open) syncDetailHeader();
    if (panel?.job === job && dialog.open) draw();
  }

  function check(job, retry = false, allow = false) {
    if (!current(job) || !job.cli) return;
    if (job.pending) return job.pending;
    clearTimeout(job.timer);
    const url = base(job.id) + (allow ? '/claude-firewall-allow' : '/claude-network-check' + (retry ? '?retry=1' : ''));
    job.pending = postJSON(url, {}).catch(err => {
      if (!allow) return {state:'unknown', detail:err.message};
      // Do not reuse an expired authorization or treat a failed HTTP response
      // as a fresh network probe. Keep the full error through window polls.
      const extra = err.payload?.detail;
      const message = typeof extra === 'string' && extra && !err.message.includes(extra) ? err.message + '\n' + extra : err.message;
      return {state:'unknown', detail:message, repair_error:true, repair_summary:message};
    }).then(probe => {
      if (!current(job)) return;
      job.pending = null;
      if (!globalThis.leeOnMac && probe?.wsl_proxy_challenge === 407) {
        probe = {...probe, repair_summary:localRepair + '\n' + retestLabel + (probe.detail || probe.state)};
      } else if (probe?.repair_error && probe.detail) {
        probe = {...probe, repair_summary:probe.detail};
      }
      job.probe = probe;
      job.checkedAt = Date.now();
      if (detail.sb?.id === job.id && detail.ai && probe?.state) {
        detail.ai = {...detail.ai, probe};
        renderCLIStatus();
      }
      if (!networkOK(probe) && !retry && !allow && !probe?.firewall_scope && !probe?.repair_error &&
          !probe?.wsl_proxy_challenge && probe?.state !== 'origin_rejected') {
        job.timer = setTimeout(() => {
          if (job.probe === probe && !job.pending) check(job, true);
        }, 30000);
      }
      paint(job);
      return probe;
    });
    if (retry || allow) paint(job);
    return job.pending;
  }

  // The host expires repair grants after 320s. Renew conservatively and
  // never submit a different rule under the previous button.
  const freshGrant = job => !globalThis.leeOnMac && job.probe?.firewall_scope && !job.pending &&
    Date.now() >= job.checkedAt && Date.now() - job.checkedAt < 240000;
  async function repair(job, valid) {
    const scope = job.probe?.firewall_scope;
    if (!scope || !valid() || serviceBusy()) return;
    if (!freshGrant(job)) {
      const probe = await check(job, true);
      if (!valid() || probe?.firewall_scope !== scope || !freshGrant(job)) return probe;
    }
    return check(job, true, true);
  }

  // The service is optional. Loading its status must never trigger an
  // elevation prompt. Only an explicit, still-visible control can install,
  // update or remove it. A one-off repair remains a separate user choice.
  const serviceLabels = {absent:'未安装', ready:'已启用', stale:'需要更新', other:'由其他账户或安装管理', unavailable:'暂不可用'};
  const servicePath = '/api/cli-service';
  let service, serviceTask = '', serviceError = '', serviceSkipped = false;
  const serviceBusy = () => serviceTask === 'install' || serviceTask === 'remove';
  const needsRepair = job => job?.cli && !job.pending && (job.probe?.firewall_scope || job.probe?.repair_error);
  function serviceCard(owner) {
    if (globalThis.leeOnMac) return null;
    if (!service && !serviceError && !serviceTask) return null;
    const status = service?.state;
    const ready = status === 'ready';
    const canInstall = status === 'absent' || status === 'stale';
    const manual = !owner && canInstall && serviceSkipped;
    const caption = serviceBusy() ? '正在等待 Windows 授权或处理服务…' :
      serviceTask ? '正在检测…' : manual ? '手动修复' : serviceLabels[status] || serviceLabels.unavailable;
    const badge = serviceTask ? 'creating' : ready ? 'running' : canInstall ? 'idle' : 'warn';
    const info = el('div', {class:'cli-service-info'},
      el('h3', {}, 'WSL 网络修复服务', el('span',{class:'badge badge-'+badge, role:'status', text:caption})));
    if (canInstall && !manual) {
      if (!owner) info.append(el('p',{class:'muted',text:'自动修复需要此服务。跳过后仍可手动修复。'}));
      info.append(el('p',{class:'muted',text:'当前账户需通过 Windows 管理员确认。授权仅限这套工作台，升级后需重新授权。'}));
    }
    if ((canInstall && !manual) || ready) {
      info.append(el('p',{class:'muted',text:'服务随 Windows 启动。仅为 WSL 放行本机代理的指定 TCP 端口，必要时从该代理的公用网络阻止规则中排除此端口。复测失败时尝试还原。'}));
    }
    if (serviceError) info.append(el('p',{role:'alert',text:serviceError}));
    else if (service?.detail && !serviceTask && !ready && !manual && status !== 'absent') {
      info.append(el('p',{class:'muted',text:service.detail}));
    }
    const actions = el('div',{class:'cli-service-actions'});
    const add = (action, label, options) => {
      const btn = actionButton(label, () => {
        if (!btn.isConnected || btn.disabled || serviceTask) return;
        if (owner ? !valid(owner) || owner.busy || !idle(owner.job.id) || !needsRepair(owner.job) : state.tab !== 'setup') return;
        // Skipping only folds the optional setup card. It never grants
        // permissions or sends a service-management request.
        if (action === 'skip' || action === 'configure') {
          serviceSkipped = action === 'skip';
          paintService();
          return;
        }
        return manageService(action);
      },options);
      btn.setAttribute('data-cli-service',action);
      btn.disabled = !!serviceTask || !!owner && (owner.busy || !idle(owner.job.id));
      actions.append(btn);
    };
    if (manual) add('configure','设置自动修复');
    else if (canInstall) {
      add('install', status === 'stale' ? '更新服务' : '安装服务', {primary:true});
      if (!owner) add('skip','跳过，手动修复');
    }
    if (!owner && (ready || status === 'stale')) add('remove','移除服务',{danger:true});
    if (!owner || serviceError || status === 'unavailable') add('check','重新检测');
    return el('div',{class:'cli-service'}, info, actions);
  }
  function paintService() {
    const box = $('cli-service-settings');
    const card = serviceCard();
    box.hidden = !card;
    box.replaceChildren(...(card ? [card] : []));
    if (panel && valid(panel) && needsRepair(panel.job)) draw();
  }
  async function manageService(action) {
    if (globalThis.leeOnMac) return;
    if (serviceTask) return;
    serviceTask = action;
    serviceError = '';
    paintService();
    try {
      const result = action === 'check' ? await getJSON(servicePath,12000) : await postJSON(servicePath+'/'+action,{});
      service = result?.supported === true && Object.hasOwn(serviceLabels,result.state) ? result : null;
      if (service?.state === 'ready') serviceSkipped = false;
      if (action !== 'check' && !service) throw new Error('检测失败，请重新检测');
    } catch (err) {
      service = null;
      serviceError = err.message;
    } finally {
      serviceTask = '';
      paintService();
    }
    // Re-run the ordinary check, never replay an earlier authorization.
    if (action === 'install' && service?.state === 'ready') {
      for (const job of sessions.values()) {
        if (current(job) && needsRepair(job) && idle(job.id)) check(job,true);
      }
    }
  }

  async function read(job, force = false) {
    if (!current(job) || (!force && (job.reading || !idle(job.id)))) return;
    const ticket = job.reading = {};
    const data = await getJSON(base(job.id) + '/windows', 12000).catch(() => null);
    if (!current(job) || job.reading !== ticket) return;
    job.reading = null;
    const windows = Array.isArray(data?.windows) ? data.windows : null;
    if (JSON.stringify(job.windows) !== JSON.stringify(windows)) {
      job.windows = windows;
      paint(job);
    }
  }

  function sync() {
    for (const [id, job] of sessions) {
      if (current(job)) continue;
      clearTimeout(job.timer);
      sessions.delete(id);
      if (panel?.job === job) dialog.close();
    }
    for (const sb of state.sandboxes) {
      if (sb.status !== 'running' || state.networkChanges.get(sb.id)?.pending || sessions.has(sb.id)) continue;
      const job = {id:sb.id, scope:scope(sb), cli:hasFeature(sb,'terminal')};
      sessions.set(sb.id, job);
      read(job);
      if (job.cli) check(job);
    }
  }
  setInterval(() => {
    if (!document.hidden) for (const job of sessions.values()) read(job);
  }, 5000);

  function button(sb) {
    const job = sessions.get(sb.id);
    const btn = actionButton(caption(job), () => {
      if (btn.isConnected && current(job)) open(sb.id);
    });
    btn.classList.add('client-count');
    if (job?.cli && !job.pending && !networkOK(job.probe)) btn.classList.add('client-warning');
    btn.disabled = !job || !idle(sb.id);
    return btn;
  }

  function open(id) {
    const sb = state.sandboxes.find(item => item.id === id);
    const job = sessions.get(id);
    if (!current(job) || !idle(sb.id)) return;
    const fromCard = !$('detail-dialog').open;
    if (fromCard) selectSandbox(sb.id);
    if (state.selectedId !== sb.id || (!fromCard && detail.sb?.id !== sb.id)) return;
    panel = {job, fromCard, name:sb.name};
    draw();
    dialog.showModal();
    if (job.cli) manageService('check');
    read(job, true);
  }

  const kinds = {desktop:'Claude Desktop', browser:'浏览器窗口', terminal:'终端会话'};
  const states = {visible:'可见', minimized:'已最小化', hidden:'已隐藏', background:'后台运行', running:'运行中'};
  const label = w => kinds[w.kind] + (w.kind === 'desktop' ? '' : ' #' + w.number);
  const valid = owner => owner === panel && dialog.open && current(owner.job) &&
    state.selectedId === owner.job.id && (owner.fromCard ? !$('detail-dialog').open : detail.sb?.id === owner.job.id);
  async function act(owner, action, w) {
    const {job, name, fromCard} = owner;
    const {id} = job;
    if (!valid(owner) || owner.busy || !idle(id) || (w && !job.windows?.includes(w)) || serviceBusy() && ['allow','check'].includes(action)) return;
    if (['desktop','browser','terminal'].includes(action)) {
      dialog.close();
      return runDetailAction(id, action, undefined, undefined, fromCard);
    }
    owner.busy = true;
    owner.message = '正在处理…';
    detailActionsPending.add(id);
    paint(job);
    try {
      if (action === 'window-close') {
        const warning = w.kind === 'desktop' ? '将完全退出此沙箱的 Claude Desktop，包括后台进程。' :
          w.kind === 'terminal' ? '将结束这个终端会话及其中的任务。' : '将关闭这个浏览器窗口及其中的标签页。';
        if (!await nativeConfirm(name + ' · ' + label(w), warning + ' 未保存的内容可能丢失，继续吗？')) return;
      }
      if (!valid(owner)) return;
      if (globalThis.leeOnMac && action === 'window-show' && w?.kind === 'desktop') {
        const sb = state.sandboxes.find(item=>item.id===id);
        const blocked = macDesktopRestriction(await readDesktopStatus(sb));
        if (!valid(owner) || !job.windows?.includes(w)) return;
        if (blocked) throw new Error(blocked.hint);
      }
      if (action === 'allow') {
        const probe = job.probe;
        if (!probe?.firewall_scope || job.pending) return;
        await repair(job, () => valid(owner));
      } else if (action === 'check') await check(job, true);
      else if (action === 'firewall') await postJSON(base(id) + '/claude-firewall', {});
      else {
        const result = await postStream(base(id) + '/' + action, {token:w.token});
        owner.message = result.message || '';
        if (valid(owner) && action === 'window-show') dialog.close();
      }
    } catch (err) {
      owner.message = err.message;
    } finally {
      if (owner.message === '正在处理…') owner.message = '';
      owner.busy = false;
      detailActionsPending.delete(id);
      paint(job);
      read(job, true);
      if (w?.kind === 'browser') queueBrowserStatusRefresh(id);
    }
  }

  function draw() {
    const owner = panel, {job, name} = owner;
    const sb = state.sandboxes.find(item => item.id === job.id);
    const body = $('clients-body');
    const control = (text, action, w) => {
      const btn = actionButton(text, () => btn.isConnected && act(owner, action, w));
      btn.disabled = owner.busy || !idle(job.id) || serviceBusy() && ['allow','check'].includes(action);
      if (globalThis.leeOnMac && (action === 'desktop' || (action === 'window-show' && w?.kind === 'desktop'))) bindDesktopLaunch(btn, state.sandboxes.find(item=>item.id===job.id));
      return btn;
    };
    const row = (...children) => el('div', {class:'client-row'}, ...children);
    $('clients-title').textContent = name + ' · ' + '窗口与会话';
    const launch = row();
    if (hasFeature(sb,'browser')) launch.append(control('新开浏览器','browser'));
    if (hasFeature(sb,'terminal')) launch.append(control('新开终端','terminal'));
    if (hasFeature(sb,'desktop') && !desktop(sb.id)) launch.append(control('打开 Claude 桌面版','desktop'));
    body.replaceChildren(launch);
    for (const w of job.windows || []) {
      if (!Object.hasOwn(kinds,w.kind) || !w.token) continue;
      const line = row(el('span',{text:label(w) + ' · ' + (states[w.state] || states.running)}));
      if (w.kind !== 'terminal') line.append(control('唤醒','window-show',w));
      line.append(control(w.kind === 'desktop' ? '完全退出' : '关闭','window-close',w));
      body.append(line);
    }
    if (!job.windows?.length) body.append(el('p',{class:'muted',text:job.windows === null ?
      '暂时无法读取窗口列表' : job.windows ? '暂无运行中的窗口或会话' : '正在读取窗口…'}));
    if (job.cli && (diagnostics() || (!job.pending && !networkOK(job.probe)))) {
      const probe = job.probe;
      const when = diagnostics() && !job.pending && job.checkedAt ? ' · ' + new Date(job.checkedAt).toLocaleTimeString() : '';
      body.append(row(el('strong',{text:networkLabel(job) + when}),job.pending ? null : control('重新检测','check')));
      if (!job.pending && (!networkOK(probe) || probe?.repair_summary)) {
        // Keep repair consent and rollback failures visible in both modes.
        if (probe?.repair_summary && (diagnostics() || probe.repair_error)) {
          for (const text of probe.repair_summary.split('\n')) body.append(el('p',{text}));
        } else if (diagnostics() && probe?.detail) body.append(el('p',{text:probe.detail}));
        if (!globalThis.leeOnMac && probe?.firewall_scope) body.append(el('p',{text:probe.firewall_scope}), row(control('修复沙箱网络','allow')));
        if (!globalThis.leeOnMac && probe?.open_firewall) body.append(row(control('打开 Windows 防火墙','firewall')));
        if (needsRepair(job)) {
          const card = serviceCard(owner);
          if (card) body.append(card);
        }
      }
    }
    $('clients-message').textContent = owner.message || '';
  }

  return {open, sync, button, desktop, freshGrant, repair, refresh:id => read(sessions.get(id),true), get:id => sessions.get(id), check, current, networkOK,
    redraw:() => { if (panel && valid(panel)) draw(); }, loadService:() => manageService('check')};
}

function init() {
  if (globalThis.leeOnMac) {
    $('create-steps').lastElementChild.textContent = '语言与时区';
    $('empty-create-hint').textContent = '仅选浏览器即可独立使用。停止后可启用完整沙箱。';
    $('guide-browser-start').textContent = '仅浏览器模式下，点击「浏览器」会自动启动代理。再次点击可打开新窗口，同一沙箱共享书签和登录状态。停止后可在「环境设置」切换模式。';
    $('close-behavior').querySelector('[value="tray"]').textContent = '隐藏窗口';
  }
  state.clients = workspaceClients();
  for (const name of TABS) {
    $(`tab-${name}`).addEventListener('click', () => { state.tab = name; renderTabs(); });
  }
  $('refresh').addEventListener('click', () => refresh().then(loadEnvironment).then(() => refreshLiveExit(true)).catch((err) => toast(err.message, true)));
  const topCheck = $('top-exit-check');
  if (topCheck) topCheck.addEventListener('click', () => checkAllExitNow(topCheck));
  const intervalSel = $('exit-monitor-interval');
  if (intervalSel) intervalSel.addEventListener('change', async () => {
    try {
      const previous = state.exitMonitor, revision = state.networkRevision;
      const report = await postJSON('/api/exit-monitor/config', { interval_sec: Number(intervalSel.value) });
      publishExitMonitor(report, previous, '', true, revision);
      renderExitMonitorTop();
      toast(`出口自动检查已设为每 ${Math.round(Number(intervalSel.value) / 60)} 分钟`);
    } catch (err) {
      toast(err.message || '保存检查周期失败', true);
      loadExitMonitor();
    }
  });
  $('new-sandbox').addEventListener('click', openCreate);
  $('sidebar-new').addEventListener('click', openCreate);
  $('quick-guide-open').addEventListener('click', () => {
    if (globalThis.leeOnMac) $('guide-ssh').hidden = !hasFeature(selectedSandbox(),'terminal');
    $('quick-guide').showModal();
  });
  $('hero-new').addEventListener('click', openCreate);
  $('hero-setup').addEventListener('click', () => { state.tab = 'setup'; renderTabs(); });
  $('create-form').addEventListener('submit', submitCreate);
  $('create-cancel').addEventListener('click', () => $('create-dialog').close());
  const progClose = $('progress-close');
  if (progClose) progClose.addEventListener('click', () => $('progress-dialog').close());
  for (const radio of document.querySelectorAll('input[name="egress-mode"]')) {
    radio.addEventListener('change', () => {
      const link = document.querySelector('input[name="egress-mode"]:checked').value === 'link';
      $('create-link-fields').hidden = !link;
      $('create-egress').disabled = link;
    });
  }
  $('egress-form').addEventListener('submit', submitEgress);
  $('setup-form').addEventListener('submit', submitSetup);
  $('setup-use-cs').addEventListener('click', prefillSetup);
  $('setup-skip').addEventListener('click', () => { state.tab = 'sandboxes'; renderTabs(); });
  $('detail-login').addEventListener('click',()=>{ if(detail.settings){detail.tab='login';renderDetail();} });
  $('log-toggle').addEventListener('click', () => setLogOpen($('log-panel').classList.contains('is-collapsed')));
  $('status-log-toggle').addEventListener('click', () => setLogOpen($('log-panel').classList.contains('is-collapsed')));
  $('log-clear').addEventListener('click', () => leeJournal.clear());

  const envRefresh = $('env-refresh');
  if (envRefresh) envRefresh.addEventListener('click', () => {
    if (state.envBusy) return;
    state.clients.loadService();
    loadDesktopComponent();
    loadEnvironment().then(() => toast('已重新检测')).catch((err) => toast(err.message, true));
  });
  const envVerify = $('env-verify');
  if (envVerify) envVerify.addEventListener('click', () => runEnvInstall('wsl', '/api/setup/wsl/verify', '重新检测'));

  // 深链：#tab=<分页> / #sandbox=<id 或名字>&tab=<分页>。先解析 hash，
  // 只有「环境未就绪且没有显式深链」时才自动切到设置页，避免互相覆盖。
  const hash = location.hash || '';
  const tabMatch = /(?:^#|&)tab=([a-z]+)(?:&|$)/.exec(hash);
  const sandboxMatch = /^#sandbox=([^&]+)(?:&tab=([a-z]+))?/.exec(hash);
  let explicitTab = null;
  if (!sandboxMatch && tabMatch && TABS.includes(tabMatch[1])) {
    explicitTab = tabMatch[1];
    state.tab = explicitTab;
  }
  renderTabs();

  if (globalThis.leeOnMac && !state.desktopStatus) loadDesktopComponent();
  loadEnvironment()
    .then((env) => {
      if (!env.ready && !macBrowserReady() && !explicitTab && !sandboxMatch) {
        state.tab = 'setup';
      }
      renderSetup();
      renderHeroAndStatus();
      renderTabs();
    })
    .catch((err) => appendLog(`✗ 无法读取设置状态：${err.message}`, 'err'));

  refresh().then(() => {
    renderHeroAndStatus();
    if (sandboxMatch && typeof openDetail === 'function') {
      const sb = state.sandboxes.find((x) => x.id === sandboxMatch[1] || x.name === sandboxMatch[1]);
      if (sb) openDetail(sb, sandboxMatch[2]).catch((err) => toast(err.message, true));
    }
  }).catch((err) => {
    toast(err.message, true);
    appendLog(`✗ 无法读取列表：${err.message}`, 'err');
  });
}

// actionButton 是 detail.js 使用的全局小按钮工厂（label, onclick, {danger}）。
function actionButton(name, onclick, opts) {
  const o = opts || {};
  const cls = ['btn', 'btn-small'];
  if (o.danger) cls.push('btn-danger');
  if (o.primary) cls.push('btn-primary');
  const btn = el('button', { type: 'button', class: cls.join(' '), text: name });
  btn.addEventListener('click', onclick);
  return btn;
}

async function startWorkspace() {
  const recovery = await getJSON('/api/recovery');
  if (recovery.recovery_required) {
    const box = el('main', {class:'recovery-page'},
      el('h1', {text:'工作区暂时只读'}),
      el('p', {text:'无法确认当前数据库。已暂停更新和业务操作，未切换到空数据库。'}),
      el('p', {text:'原因 ' + recovery.reason + (recovery.generation_id ? ' · ' + recovery.generation_id : '')}),
      el('p', {text:globalThis.leeOnMac ? '请先关闭工作台，在应用包的 Contents/MacOS 目录运行 ./sandbox recover 检查状态。' : '请先关闭工作台，在安装目录运行 sandbox.exe recover 查看状态。确认目标后可用 sandbox.exe recover --repair-active 备份并恢复当前代次。'}),
      actionButton('重新检查', () => location.reload()));
    document.body.replaceChildren(box);
    return;
  }
  init();
  getJSON('/api/prefs').then(d => applyWorkspacePrefs(d.prefs)).catch(() => {});
  return true;
}
// All three scripts are deferred. The admin tab must be registered before
// init() resolves the hash, even when the recovery request returns immediately.
const workspaceReady = new Promise(resolve => {
  document.addEventListener('DOMContentLoaded', resolve, { once: true });
}).then(startWorkspace).catch(e => {
  document.body.replaceChildren(el('main', {class:'recovery-page'}, el('h1', {text:'工作台连接失败'}), el('p', {text:e.message}), actionButton('重试', () => location.reload())));
});

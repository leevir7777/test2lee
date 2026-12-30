'use strict';

// 顶层按使用场景分组，保留各个功能原有的深链接。
const DETAIL_TABS = ['overview','login','keys', 'traffic', 'usage', 'sessions', 'lines', 'nodes', 'engine', 'egress', 'claude', 'browser', 'environment'];
const DETAIL_TAB_LABEL = {
  login:'SSH 登录',keys:'公钥与 Git',overview: '总览', traffic: '流量统计', usage: '用量', sessions: '会话', lines: '线路', nodes: '节点',
  engine: '内核', egress: '出口代理', claude: 'Claude', browser: '浏览器', environment: '环境设置',
};
const TELEMETRY_LABEL = {
  'statsig.anthropic.com': 'Anthropic 实验平台（Statsig）遥测', 'sentry.io': 'Sentry 错误上报',
  'growthbook.io': 'GrowthBook 功能开关（影响 Claude Code 网页版设置与新模型列表）', 'datadoghq.com': 'Datadog 指标上报',
};
const DEFAULT_MODES = ['default', 'acceptEdits', 'plan', 'bypassPermissions', 'dontAsk'];
const BROWSER_LABEL = {
  engine: '内核', version: '版本', fingerprint_platform: '平台', fingerprint_seed: '随机种子', language: '语言', locale: '语言区域', timezone: '时区',
  proxy: '代理', webrtc_policy: 'WebRTC', country: '出口国家', region: '地区', city: '城市', ip: '出口 IP', checked_at: '检测时间',
  user_agent: 'User-Agent', platform: '平台', hardware_concurrency: 'CPU / 内存', device_memory: '内存', languages: '语言列表',
  screen_width: '屏幕', screen_height: '屏幕高', timezone_name: '时区', ipv4: '出口 IP', ipv6: '出口 IPv6', asn: 'ASN', org: '运营商',
};

let detailCatalog = null;
let detailSeq = 0;
let detailAISeq = 0;
const detail = { sb: null, settings: null, tab: 'overview', claude: null, ai: null };
const claudeUI = { category: 'common', search: '', raw: false, jsonText: '' };

// 关闭要立刻响应：直接 close()，释放重 DOM 放到下一帧做，并让所有在途请求作废。
$('detail-close').addEventListener('click', () => {
  const dlg = $('detail-dialog');
  if (dlg.open) dlg.close();
});
// 非模态面板：点侧栏或其它卡片直接切沙箱；点面板外空白或按 Esc 关闭。
document.addEventListener('mousedown', (ev) => {
  const dlg = $('detail-dialog');
  if (!dlg || !dlg.open || dlg.contains(ev.target)) return;
  if (ev.target.closest('.sidebar-sandbox, .sandbox-card, dialog[open], .status-bar, .log-panel')) return;
  dlg.close();
});
document.addEventListener('keydown', (ev) => {
  if (ev.key !== 'Escape') return;
  const dlg = $('detail-dialog');
  if (dlg && dlg.open && !document.querySelector('dialog:modal')) dlg.close();
});
$('detail-dialog').addEventListener('close', () => {
  // A queued close event may arrive after the next openDetail call.
  if ($('detail-dialog').open) return;
  detailSeq++;
  forgetLogin();
  clearTimeout(statsTimer);
  statsSample = null;
  detail.tab = '';
  requestAnimationFrame(() => {
    if ($('detail-dialog').open) return;
    $('detail-tabs').replaceChildren(); $('detail-subtabs').replaceChildren();
    $('detail-body').replaceChildren();
  });
});

// openDetail 先弹出骨架再异步取数：切换沙箱或后端稍慢时界面也立即有反馈。
async function openDetail(sb, tab) {
  if (globalThis.leeOnMac) sb = state.sandboxes.find(x => x.id === sb.id) || sb;
  const webOnly = globalThis.leeOnMac && sb.web_only === true;
  if (typeof selectSandbox === 'function') selectSandbox(sb.id);
  const dlg = $('detail-dialog');
  const seq = ++detailSeq;
  detail.openTurn = seq;
  detail.sb = sb;
  detail.settings = null;
  detail.localeNotice = '';
  detail.claude = null;
  detail.ai = null;
  detail.fullCheck = false;
  detailAISeq++;
  detail.tab = DETAIL_TABS.includes(tab) ? tab : 'overview';
  forgetLogin();
  syncDetailHeader();
  $('detail-tabs').replaceChildren(); $('detail-subtabs').replaceChildren();
  $('detail-body').replaceChildren(el('div', { class: 'loading small muted', text: '正在读取沙箱设置…' }));
  if (!dlg.open) dlg.show();
  try {
    const [catalog, data, claudeView] = await Promise.all([
      webOnly ? null : detailCatalog ? Promise.resolve(detailCatalog) : getJSON('/claude-catalog.json').then((c) => { detailCatalog = c; return c; }),
      getJSON(`/api/sandboxes/${encodeURIComponent(sb.id)}/settings`),
      webOnly ? null : getJSON(`/api/sandboxes/${encodeURIComponent(sb.id)}/claude`).catch(() => null),
    ]);
    if (seq !== detailSeq || !dlg.open) return;
    detail.sb = state.sandboxes.find((x) => x.id === sb.id) || sb;
    detail.settings = data.settings;
    detail.claude = claudeView;
    detail.tab = DETAIL_TABS.includes(tab) ? tab : 'overview';
    syncDetailHeader();
    renderDetail();
  } catch (err) {
    if (seq !== detailSeq || !dlg.open) return;
    $('detail-body').replaceChildren(el('div', { class: 'note note-warn', text: '读取沙箱设置失败：' + err.message }));
  }
}

// The sidebar and overview show the same live SOCKS measurement. A second
// independent /exit-ip read could race the poll and leave a stale error in
// the overview indefinitely. Never substitute the selected node or a guest.
function overviewExitSample(sb) {
  if (!sb || sb.status !== 'running') return {error:'沙箱未运行'};
  const report = state.liveExit;
  if (report?.unavailable) return {error:'未验证'};
  const item = exitForCurrentRoute(sb, report?.by_sandbox?.[sb.id]);
  if (!item) return null;
  if (!item.ok || !item.ip || item.degraded || item.stale ||
      !['sandbox-strict','sandbox'].includes(item.source)) {
    return {error:item.error || '未验证'};
  }
  return item;
}

function syncDetailLiveExit() {
  if (detail.tab !== 'overview' || !$('detail-dialog')?.open) return;
  const target = $('detail-exit-pair');
  if (!target) return;
  const sb = state.sandboxes.find(s => s.id === detail.sb?.id);
  target.replaceWith(exitPairNode(overviewExitSample(sb)));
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

function exitPairNode(info) {
  const box = el('div', { class: 'pair', id: 'detail-exit-pair' },
    el('span', { class: 'pair-k', text: '实时出口 IP' }),
    el('span', { class: 'pair-v' + (info && info.ok ? ' ok' : '') },
      info && info.ip ? `${info.ip}${exitGeoText(info) ? ' · ' + exitGeoText(info) : ''}` :
        info?.error ? (globalThis.window?.leeDiagnostics === true ? info.error : '未验证') : '检测中…'));
  const sb = state.sandboxes.find(s => s.id === detail.sb?.id);
  markExitIP(box.querySelector('.pair-v'), verifiedSandboxExit(sb, info));
  return box;
}

function rc7ExitStatusText(s) {
  if (!s) return '未验证';
  if (s.id === 'claude-desktop' && s.ok) return s.client_route?.route_verified === true ? '线路已核对，登录页未验证' : '未验证';
  if (s.ok) return '正常';
  if (s.guest_issue === 'guest_proxy_unreachable') return (globalThis.leeOnMac ? '虚拟机代理未连接' : 'WSL 代理未连接');
  if (s.guest_issue === 'guest_proxy_unverified') return (globalThis.leeOnMac ? '虚拟机代理待核实' : 'WSL 代理待核实');
  if (s.degraded || s.status === 'degraded') return '连接异常';
  if (s.status === 'not_verified') return '未验证';
  return s.status || '未知';
}

function clientRouteSummary(s) {
  const c = s.client_route;
  if (!c) return '';
  const state = {
    visible: '主窗口可见',
    minimized: '主窗口已最小化',
    hidden: '主窗口已隐藏，可从托盘打开',
    none: '进程在后台，未找到主窗口',
    multiple: '有多个主窗口，请从任务栏选择',
    unknown: '未能核实窗口状态',
  }[c.window_state] || '';
  const idle = c.vendor_bytes_delta === true && c.samples > 0 && c.vendor_bytes === 0 &&
    c.route_epoch && !s.degraded && s.status === 'not_verified';
  const label = c.route_verified === true ? '已确认所选线路' : idle ? '本次采样无新回包' : '线路待核对';
  const flows = `${s.matched_connections || 0}/${c.vendor_connections || 0} 条厂商连接在本次采样收到回包`;
  return [state, label, flows, fmtBytes(c.vendor_bytes || 0),
    `${c.samples} 次采样`, `${c.processes} 个进程`,
    `非本地 TCP ${c.nonlocal_tcp}`, `其他本机 TCP ${c.other_local_tcp}`,
    `IPv6 套接字 ${c.ipv6_sockets}`, `UDP 绑定 ${c.udp_bound}（仅统计绑定）`
  ].filter(Boolean).join(' · ');
}

function claudeTransportSummary(s) {
  const t = s?.transport;
  if (!t) return '';
  const phases = {
    proxy_tcp: '未建立代理 TCP 连接',
    connect_pending: '已连接代理，CONNECT 未完成',
    connect_rejected: '代理未接受 CONNECT',
    tls_pending: 'CONNECT 已完成，TLS 未完成',
    tls_complete: 'TLS 已完成，未收到 HTTP 状态',
    response_incomplete: '已收到 HTTP 状态，传输未完成',
    response: '已收到 HTTP 应答'
  };
  const phase = phases[t.phase];
  if (!phase) return '';
  const history = Array.isArray(t.previous) ? t.previous.slice(0,3).map((r,i) =>
    '#' + (i+1) + ' ' + phases[r.phase] + ' · RC=' + r.rc + ' · CONNECT ' + r.connect + ' · HTTP ' + r.http + ' · ' + r.total_ms + ' ms / ' + r.limit_s + ' s').join(' / ') : '';
  return [phase, 'curl RC=' + t.rc, 'CONNECT ' + String(t.connect).padStart(3, '0'),
    t.http && !s.api_http_status ? 'HTTP ' + t.http : '',
    t.tcp_ms ? 'TCP ' + t.tcp_ms + ' ms' : '', t.tls_ms ? 'TLS ' + t.tls_ms + ' ms' : '',
    t.first_ms ? '首字节 ' + t.first_ms + ' ms' : '', '末次总耗时 ' + t.total_ms + ' ms',
    history ? '此前请求 ' + history : '',
    s.ip_error_class ? '出口 IP 未核实 · ' + s.ip_error_class : ''].filter(Boolean).join(' · ');
}

function rc7ExitSurfaceRow(s, verified) {
  const ip = s.ip || s.last_ip || '—';
  const geo = s.geo || s.last_geo || '';
  const meta = [
    s.source ? `来源：${s.source}` : '',
    s.id === 'claude-cli' && s.api_http_status ? 'Claude API · HTTP ' + s.api_http_status : '',
    s.id === 'claude-cli' ? claudeTransportSummary(s) : '',
    s.ip_attempts > 1 ? '出口地址查询次数 ' + s.ip_attempts : '',
    s.id === 'browser' && s.duration_ms ? exitProbeDetail(s).replace(/^ · /, '') : '',
    s.client_locale ? '客户端启动语言 '+s.client_locale : '',
    s.client_route ? desktopLocaleSummary(s.client_route.locale_state) : '',
    s.client_locale ? (s.client_timezone ? '启动时区 '+s.client_timezone : '启动时区未记录') : '',
    s.attempts > 1 && !(s.id === 'browser' && s.duration_ms) ? `同一代理检测 ${s.attempts} 次` : '',
    clientRouteSummary(s),
    s.proxy_kind ? `代理：${s.proxy_kind}` : '',
    s.endpoint ? `端点：${s.endpoint}` : '',
    s.egress_label || s.egress_id ? `线路：${s.egress_label || s.egress_id}` : '',
    s.checked_at ? `检查：${fmtTime(s.checked_at)}` : '',
    s.next_check_at ? `下次：${fmtTime(s.next_check_at)}` : '',
  ].filter(Boolean).join('　');
  const children = [
    el('div', { class: 'session-main' },
      el('div', { class: 'cell-main', text: s.id === 'claude-desktop' ? `Claude Desktop · ${rc7ExitStatusText(s)}` : `${s.label || s.id} · ${ip}${geo ? ' · ' + geo : ''}${s.stale ? '（上次成功地址）' : ''}` }),
      el('div', { class: 'muted small', text: meta || '暂无探测元数据' }),
    ),
  ];
  if (verified && s.ok && !s.degraded && !s.stale && s.ip === verified.ip && s.egress_id === verified.egress_id && s.id !== 'claude-desktop') {
    markExitIP(children[0].querySelector('.cell-main'), verified, (s.label || s.id).length);
  }
  // A launch receipt documents an earlier observation only. Leave the
  // current check, warnings and login state independent of that receipt.
  const launch = s.id === 'claude-desktop' && !s.stale && s.launch_sample;
  if (launch && typeof launch.checked_at === 'string' && Number.isFinite(Date.parse(launch.checked_at)) &&
      [launch.matches, launch.vendor_bytes, launch.samples].every(n => Number.isSafeInteger(n) && n > 0)) {
    const text = ['启动时已核对线路，登录页未验证', fmtTime(launch.checked_at),
      `${launch.matches} 条厂商连接收到回包`, fmtBytes(launch.vendor_bytes), `${launch.samples} 次采样`].join(' · ');
    children[0].append(el('div', { class: 'small', text }));
  }
  if (Array.isArray(s.ip_reads) && s.ip_reads.length) {
    const reads = el('details', { class: 'muted small', style: 'overflow-wrap:anywhere' },
      el('summary', { text: '出口地址查询明细', style:'cursor:pointer' }));
    for (const [i, r] of s.ip_reads.slice(0, 3).entries()) {
      const stage = r.transport ? claudeTransportSummary({transport:r.transport}) : '';
      const time = r.duration_ms + ' ms / ' + r.limit_s + ' s';
      const text = ['#' + (i+1), r.provider, stage, r.error_class, time].filter(Boolean).join(' · ');
      reads.append(el('div', { text }));
    }
    children[0].append(reads);
  }
  if (s.error || s.error_class) {
    children.push(el('div', { class: 'muted small warn-text', text: `原因：${s.error || s.error_class}${s.consecutive_failures ? `（连续 ${s.consecutive_failures} 次）` : ''}` }));
  }
  if (s.remediation) {
    children.push(el('div', { class: 'muted small', text: `恢复建议：${s.remediation}` }));
  }
  return el('div', { class: 'line-row exit-surface-row' + (s.degraded ? ' is-degraded' : (s.ok ? ' is-ok' : '')), title: s.error || s.remediation || '' },
    el('span', { class: 'dot', style: `background:${s.ok ? 'var(--ok)' : (s.degraded ? 'var(--danger)' : 'var(--warn)')}` }),
    ...children);
}

// A manual check (single or all) can publish while this panel's initial
// GET is still in flight. Invalidate its success and error paths together.
const detailMonitorReads = new WeakMap();

function appendRegionCheck(body, surface) {
  const diag = surface?.diagnostics;
  const region = diag?.region;
  if (!region || surface.stale) return;
  const state = !surface.ok && region.state !== 'address_conflict' ? 'unverified' : region.state;
  const code = /^[A-Z]{2}$/.test(region.country_code) ? region.country_code : '';
  const message = state === 'confirmed' && code ? '同一出口 IP 的地区记录一致' + ' · ' + code :
    state === 'disputed' ? '同一出口 IP 的地区记录有分歧，暂不显示国旗' :
    state === 'insufficient' ? '出口 IP 已核实，地区证据不足' :
    state === 'address_conflict' ? '同一地址类型返回不同出口 IP，请核对线路' :
    '未能核实出口 IP 和地区';
  const heading = ['出口地区复核', message, region.late ? '用时超过 21 秒' : ''].filter(Boolean).join(' · ');
  body.append(noteBox(heading, state === 'confirmed' ? '' : 'warn'));
  if (!Array.isArray(diag.sources) || !diag.sources.length) return;
  const rows = el('details', {class:'muted small', style:'overflow-wrap:anywhere'},
    el('summary', {text:'站点明细', style:'cursor:pointer'}));
  rows.open = state !== 'confirmed';
  for (const item of diag.sources.slice(0,5)) {
    const result = item.result === 'ok' ? (item.matched ? '地址相同' : '其他地址或未确认') :
      item.result === 'timeout' ? '查询超时' : item.result === 'invalid_response' ? '响应无效' :
      item.result === 'cancelled' ? '已取消查询' : item.result;
    const text = [item.provider, item.country_code, result,
      item.http_status ? 'HTTP ' + item.http_status : '', item.elapsed_ms + ' ms'].filter(Boolean).join(' · ');
    rows.append(el('div', {text}));
  }
  body.append(rows);
}

function rc7RenderExitMonitorBody(body, report, sandboxId) {
  detailMonitorReads.delete(body);
  body.replaceChildren();
  const item = detail.sb?.id === sandboxId
    ? exitForCurrentRoute(detail.sb, report?.by_sandbox?.[sandboxId]) : null;
  if (!item) {
    body.append(noteBox('暂无出口监控状态；点击“立即检查出口”开始严格探测。'));
    return;
  }
  const ip = monitorAddress(item);
  const geo = ip ? item.geo : '';
  const notice = exitMonitorNotice(item);
  const verified = item.sandbox_id === sandboxId ? monitorFlagInfo(item) : null;
  const address = pair('出口 IP', ip ? `${ip}${geo ? ' · ' + geo : ''}` : '未验证');
  markExitIP(address.querySelector('.pair-v'), verified);
  const head = el('div', { class: 'pairs' },
    pair('整体状态', item.degraded ? '连接异常' : item.status === 'partial_unknown' ? '部分待验证' : item.ok && notice ? '重试后连通' : item.ok ? '正常' : '待验证'),
    address,
    pair('线路', item.egress_label || item.egress_id || '—'),
    pair('来源', item.source || '—'),
    pair('代理端点', item.endpoint || '—'),
    pair('最近检查', fmtTime(item.checked_at)),
    pair('下次检查', fmtTime(item.next_check_at)),
  );
  body.append(head);
  appendRegionCheck(body, item.surfaces?.browser);
  if (notice) {
    body.append(noteBox(notice, item.degraded ? 'error' : 'warn'));
  } else if (item.error || item.remediation) {
    body.append(noteBox(`${item.error || '出口数据面未通过'}${item.remediation ? '。恢复建议：' + item.remediation : ''}`, item.degraded ? 'error' : 'warn'));
  }
  const surfaces = Object.values(item.surfaces || {});
  if (!surfaces.length) {
    body.append(noteBox('该沙箱还没有分项检查结果。'));
  } else {
    const list = el('div', { class: 'rows' });
    for (const s of surfaces) list.append(rc7ExitSurfaceRow(s, verified));
    body.append(list);
  }
}

const detailMonitorChecks = new Map();
function detailMonitorScope(sb) {
  const revision = typeof state !== 'undefined' && state.networkChanges?.get(sb?.id)?.revision;
  return JSON.stringify([sb?.status, sb?.egress_id, sb?.egress, sb?.locale, sb?.timezone, sb?.web_only, revision]);
}

function renderExitMonitorSection() {
  const webOnly = globalThis.leeOnMac && detail.sb.web_only === true;
  const id = detail.sb.id, seq = detailSeq;
  const body = el('div', { id: 'exit-monitor-body' }, noteBox('正在读取出口监控状态…'));
  const progress = el('span', { class: 'muted small', role: 'status', 'aria-live': 'polite' });
  const current = () => seq === detailSeq && detail.sb?.id === id &&
    $('detail-dialog')?.open && body === $('exit-monitor-body') && body.isConnected;
  const button = actionButton('立即检查出口', ev => {
    const btn = ev.currentTarget;
    if (!current() || btn.disabled || detailMonitorChecks.has(id)) return;
    const job = { scope: detailMonitorScope(detail.sb), previous: state.exitMonitor };
    detailMonitorChecks.set(id, job);
    job.pending = postJSON(`/api/exit-monitor/check?sandbox=${encodeURIComponent(id)}&region=1`, {})
      .then(report => {
        const sb = detail.sb?.id === id ? detail.sb : state.sandboxes?.find(s => s.id === id);
        if (!sb || detailMonitorScope(sb) !== job.scope) return null;
        const item = report?.by_sandbox?.[id];
        if (item?.sandbox_id !== id) throw new Error('未取得当前沙箱的出口检查结果，请重试。');
        if (sb.status === 'running' && !exitForCurrentRoute(sb, item)) return null;
        publishExitMonitor(report, job.previous, id);
        if (typeof renderLiveExitUI === 'function') renderLiveExitUI();
        renderExitMonitorTop();
        return item;
      }).finally(() => detailMonitorChecks.delete(id));
    return follow(job, btn);
  });
  const sectionEl = el('section', { class: 'detail-section diagnostic-only', id: 'exit-monitor-section' },
    el('h3', { text: webOnly ? '浏览器出口' : '出口与客户端连接' }),
    el('div', { class: 'detail-actions' }, button, progress),
    el('div', { class: 'muted small', text: '仅在手动检查时通过沙箱访问 Cloudflare、ipinfo.io 和 ifconfig.co 复核地区。' +
      (webOnly ? '' : ' 还会查询出口 IP 并观察 8 秒客户端流量，可在此期间刷新 Claude 登录页。') }),
    body);

  // The check belongs to its sandbox. Each mounted tab follows the same
  // promise, but only the current one can paint a result or raise a toast.
  async function follow(job, btn) {
    detailMonitorReads.delete(body);
    if (state.exitMonitor?.by_sandbox?.[id]) rc7RenderExitMonitorBody(body, state.exitMonitor, id);
    else body.replaceChildren();
    btn.disabled = true;
    btn.textContent = '检查中…';
    progress.textContent = (webOnly ? '正在核验浏览器出口…' : '正在核验出口 IP、地区和客户端连接…') + ' 慢速线路可能需要约 2 分钟。' +
      (state.exitMonitor?.by_sandbox?.[id] ? ' 检查完成前，下方显示上次结果。' : '');
    try {
      const item = await job.pending;
      if (!current()) return;
      if (!item || detailMonitorScope(detail.sb) !== job.scope) {
        loadDetailExitMonitor(sectionEl);
        return;
      }
      rc7RenderExitMonitorBody(body, state.exitMonitor, id);
      if (state.exitMonitor?.by_sandbox?.[id] !== item || !exitForCurrentRoute(detail.sb, item)) return;
      toast(exitMonitorNotice(item) || (item.degraded ? '检测到连接异常，请查看详情' : item.status === 'healthy' ? '出口检查通过' : '部分连接待验证'));
    } catch (err) {
      if (!current()) return;
      if (detailMonitorScope(detail.sb) !== job.scope) {
        loadDetailExitMonitor(sectionEl);
        return;
      }
      const latest = state.exitMonitor?.by_sandbox?.[id];
      if (latest) {
        rc7RenderExitMonitorBody(body, state.exitMonitor, id);
        if ((latest.sample_order || 0) > (job.previous?.by_sandbox?.[id]?.sample_order || 0)) return;
      }
      const message = err.message || '立即检查出口失败';
      if (!latest) body.replaceChildren(noteBox(message, 'error'));
      toast(message, true);
    } finally {
      if (current()) {
        progress.textContent = '';
        btn.disabled = false;
        btn.textContent = '立即检查出口';
      }
    }
  }
  if (state.networkChanges?.get(id)?.pending) {
    button.disabled = true;
    body.replaceChildren(noteBox('重启中…'));
    if (detail.tab === 'claude') routeActionsPending.get(id)?.done.then(() => {
      if (current()) sectionEl.replaceWith(renderExitMonitorSection());
    });
    return sectionEl;
  }
  const active = detailMonitorChecks.get(id);
  if (active) follow(active, button);
  else loadDetailExitMonitor(sectionEl);
  return sectionEl;
}

// A launch invalidates the old "not running" observation. Re-read the
// local monitor receipt without issuing a second public network probe.
function refreshAfterDesktopLaunch(id) {
  if (detail.sb?.id !== id || !$('detail-dialog')?.open) return;
  const seq = detailSeq, scope = detailMonitorScope(detail.sb);
  const refresh = () => {
    if (detailSeq !== seq || detail.sb?.id !== id || !$('detail-dialog')?.open ||
        detailMonitorScope(detail.sb) !== scope || detailMonitorChecks.has(id)) return;
    const section = $('exit-monitor-section');
    if (section?.isConnected) loadDetailExitMonitor(section);
  };
  refresh();
  // The process may be registered before Windows creates its first window.
  setTimeout(refresh, 3500);
  // Read the completed launch sample without starting a new check.
  setTimeout(refresh, 13000);
}

async function loadDetailExitMonitor(sectionEl) {
  if (!sectionEl) return;
  const body = sectionEl.querySelector('#exit-monitor-body');
  const seq = detailSeq, id = detail.sb?.id, request = {};
  if (!body || !id || detailMonitorChecks.has(id)) return;
  const scope = detailMonitorScope(detail.sb);
  const previous = typeof state === 'undefined' ? null : state.exitMonitor;
  detailMonitorReads.set(body, request);
  const current = () => {
    if (detailMonitorReads.get(body) !== request || seq !== detailSeq || detail.sb?.id !== id || body.isConnected === false) return false;
    if (scope === detailMonitorScope(detail.sb)) return true;
    // The Claude tab can stay mounted during a settings change.
    loadDetailExitMonitor(sectionEl);
    return false;
  };
  try {
    const report = await getJSON(`/api/exit-monitor?sandbox=${encodeURIComponent(id)}`, 15000);
    if (!current()) return;
    const latest = typeof publishExitMonitor === 'function' ? publishExitMonitor(report, previous, id) : report;
    rc7RenderExitMonitorBody(body, latest, id);
  } catch (err) {
    if (!current()) return;
    detailMonitorReads.delete(body);
    const latest = typeof state === 'undefined' ? null : state.exitMonitor;
    if (latest?.by_sandbox?.[id] && latest.by_sandbox[id] !== previous?.by_sandbox?.[id]) {
      rc7RenderExitMonitorBody(body, latest, id);
      return;
    }
    body.replaceChildren(noteBox(`出口监控状态读取失败：${err.message || err}`, 'error'));
  }
}

const detailActionsPending = new Set();

function syncDetailHeader() {
  if (!detail.sb) return;
  const id = detail.sb.id;
  const sb = state.sandboxes.find(item => item.id === id);
  // Rebuild the sheet on a mode transition, invalidating any open VM reads.
  if (globalThis.leeOnMac && sb && $('detail-dialog').open &&
      (!!sb.web_only !== !!detail.sb.web_only || JSON.stringify(sb.features) !== JSON.stringify(detail.sb.features) ||
       globalThis.leeOnAppleSilicon && sb.desktop_mode !== detail.sb.desktop_mode)) {
    openDetail(sb,detail.tab);
    return;
  }
  const webOnly = globalThis.leeOnMac && sb?.web_only === true;
  const changed = sb && ['status','egress_id','egress','locale','timezone'].some(k => detail.sb[k] !== sb[k]);
  if (sb) detail.sb = sb;
  const running = sb?.status === 'running';
  const busy = !sb || sb.status === 'creating' || sb.status === 'starting' || state.busy.has(id) || detailActionsPending.has(id);
  $('detail-title').textContent = detail.sb.name;
  $('detail-title').title = detail.sb.name;
  $('detail-status').replaceChildren(statusBadge(sb?.status || 'unknown'));
  const quick = (key, icon, label, title, action, disabled) => {
    const btn = $('detail-' + key);
    btn.replaceChildren(svgIcon(ICON[icon], 15), el('span', { text: label }));
    btn.disabled = disabled;
    btn.title = title;
    btn.onclick = () => runDetailAction(id, action);
  };
  const stopTitle = webOnly ? '关闭浏览器和代理，保留浏览器资料' : (globalThis.leeOnMac ? '关闭浏览器、桌面版、终端和虚拟机，保留文件' : '关闭此沙箱的浏览器、Claude Desktop、终端和 WSL，保留文件');
  quick('power', running ? 'stop' : 'play', running ? '停止' : '启动',
    running ? stopTitle : webOnly ? '启动浏览器网络' : '启动沙箱', running ? 'stop' : 'start', busy);
  quick('cleanup', 'stop', '关闭残留进程', stopTitle, 'stop', busy || running);
  $('detail-cleanup').hidden = running || !sb || sb.status === 'creating' || sb.status === 'starting';
  const browserAvailable = running || (webOnly && sb.status === 'stopped');
  quick('browser', 'browser', '浏览器', '打开沙箱浏览器，已运行时新开同指纹窗口', 'browser', busy || !browserAvailable);
  quick('terminal', 'terminal', '隔离终端', '通过 Lee Sandbox 进入工作区', 'terminal', busy || !running);
  const wake = state.clients?.desktop(id);
  const desktopAvailable = running || (globalThis.leeOnAppleSilicon && desktopColdStart(sb));
  if (state.clients) $('detail-clients').replaceChildren(...(running ? [state.clients.button(sb)] : []));
  quick('desktop', 'claude', wake ? '唤醒 Claude Desktop' : 'Claude 桌面版', '使用此沙箱的代理和语言打开已签名的 Claude Desktop', 'desktop', busy || !desktopAvailable);
  if (globalThis.leeOnMac) bindDesktopLaunch($('detail-desktop'),sb);
  const desktop = $('claude-open-desktop');
  if (desktop) {
    desktop.disabled = busy || !desktopAvailable;
    desktop.textContent = wake ? '唤醒 Claude Desktop' : '打开 Claude 桌面版';
    if (globalThis.leeOnMac) { desktop.title = ''; bindDesktopLaunch(desktop,sb); }
  }
  const cli = $('claude-open-code');
  if (cli) cli.disabled = busy || !running;
  $('detail-login').replaceChildren(svgIcon(ICON.settings, 15));
  $('detail-login').disabled = !detail.settings || !sb;
  const allowed = key => globalThis.leeOnMac ? hasFeature(detail.sb,key) : !Array.isArray(detail.sb.features) || detail.sb.features.includes(key);
  const google = $('browser-google');
  if (google) google.disabled = busy || !browserAvailable || !allowed('browser');
  $('detail-browser').hidden = !allowed('browser');
  $('detail-terminal').hidden = $('detail-login').hidden = !allowed('terminal');
  const group = $('detail-terminal').parentElement;
  if (group) group.hidden = !allowed('terminal');
  $('detail-desktop').hidden = !allowed('desktop');
  const add = $('detail-add-feature');
  add.hidden = allowed('terminal') && allowed('browser') && allowed('desktop');
  add.disabled = busy || !detail.settings || (webOnly && (sb.status !== 'stopped' || !state.env?.ready));
  if (globalThis.leeOnMac) {
    add.textContent = webOnly ? '启用完整沙箱' : '＋ 添加功能';
    add.title = !webOnly ? '' : sb.status !== 'stopped' ? '停止后可切换模式' : !state.env?.ready ? '需要可用的 Lima 虚拟机' : '';
    $('detail-mode-switch')?.updateMode?.();
    if (globalThis.leeOnAppleSilicon) $('desktop-mode-switch')?.updateMode?.();
    $('vm-resources')?.updateStatus?.();
    if (detail.tab === 'assets') $('detail-assets')?.updateStatus?.(sb?.status || 'unknown');
  }
  add.onclick = () => openFeatureDialog(detail.sb);
  if (changed && detail.settings) {
    refreshBrowserCheck(sb);
    if (detail.tab === 'overview' || detail.tab === 'login') renderDetail();
  }
}

async function runDetailAction(id, action, cwd, desktopChoice, fromCard = false) {
  const sb = state.sandboxes.find(item => item.id === id);
  // A queued close event from the previous sheet must not cancel a card action.
  const turn = fromCard ? detail.openTurn : detailSeq;
  const feature = action === 'desktop' ? 'desktop' : action === 'claude-code' || action === 'terminal' ? 'terminal'
    : action === 'browser' || action === 'browser-google' ? 'browser' : '';
  const eligible = item => item && (!feature || (globalThis.leeOnMac ? hasFeature(item,feature) :
    !Array.isArray(item.features) || item.features.includes(feature)));
  const current = () => (fromCard ? detail.openTurn : detailSeq) === turn && (fromCard
    ? !!feature && state.selectedId === id && !$('detail-dialog').open
    : detail.sb?.id === id && $('detail-dialog').open);
  if (!current() || !eligible(sb) || sb.status === 'creating' || sb.status === 'starting' || state.busy.has(id) || detailActionsPending.has(id)) return;
  const startOnDemand = globalThis.leeOnMac && sb.web_only === true && sb.status === 'stopped' && feature === 'browser';
  const coldDesktop = action === 'desktop' && globalThis.leeOnAppleSilicon && desktopColdStart(sb);
  if (action === 'start' ? sb.status === 'running' : action !== 'stop' && sb.status !== 'running' && !startOnDemand && !coldDesktop) return;
  const base = '/api/sandboxes/' + encodeURIComponent(id);
  const desktopTitle = 'Claude 桌面版 · ' + sb.name;
  let desktopProgress;
  let desktopCurrent;
  detailActionsPending.add(id);
  if (fromCard) renderSandboxes();
  else syncDetailHeader();
  try {
    if (action === 'browser-show') {
      const result = await postJSON(base + '/browser/show', {});
      if (current() && !result?.shown) toast('未能确认浏览器窗口已显示，请在任务栏查看。', true);
    } else if (action === 'terminal') {
      const opened = await postJSON(base + '/terminal', {cwd:'/workspace'});
      if (current()) toast(!globalThis.leeOnMac && opened?.suggest_terminal ? '已用系统终端打开。可在环境设置中安装 Windows Terminal。' : '已打开隔离终端');
    } else if (action === 'claude-code') {
      await launchClaudeCodeFromDetail(sb, base, cwd, current, fromCard);
    } else if (action === 'desktop') {
      const scope = box => eligible(box) && JSON.stringify([box.id,box.name,box.locale,box.timezone,box.egress_id,box.egress,box.desktop_mode,
        coldDesktop && [box.created_at,!!box.web_only,box.features]]);
      const original = scope(sb), selected = state.selectedId, tab = detail.tab;
      let expectedStatus = sb.status;
      const matches = box => box?.status === expectedStatus && scope(box) === original;
      desktopProgress = openProgress(desktopTitle, '正在检查签名和沙箱代理…');
      if (coldDesktop) $('progress-close').textContent = '取消打开桌面版';
      desktopCurrent = () => desktopProgress() && current() && selected === id && state.selectedId === id &&
        !state.busy.has(id) && (fromCard || (matches(detail.sb) && (!coldDesktop || detail.tab === tab))) &&
        matches(state.sandboxes.find(item => item.id === id));
      let st = !globalThis.leeOnMac && state.clients?.desktop(id) ? {package_ready:true} : await readDesktopStatus(sb);
      if (!desktopCurrent()) {
        if (desktopProgress()) $('progress-dialog').close();
        return;
      }
      const blocked = globalThis.leeOnMac && macDesktopRestriction(st);
      if (blocked) {
        finishProgress(desktopTitle, blocked.hint, false);
        return;
      }
      if (!st.package_ready && !(st.ready && desktopChoice?.existing === st.version && st.version)) {
        if (desktopChoice?.install !== st.package_version) {
          const routeHint = sb.egress_id ? '将通过此沙箱的出口下载并验证官方安装包。'
            : '未配置出口。下载将使用本机网络，跟随系统代理。也可在设置中另选线路安装。';
          // Installation consent is a decision, not background progress.
          $('progress-dialog').classList.toggle('is-processing', false);
          $('progress-sub').textContent = desktopPackageHint(st) + ' ' + routeHint;
          $('progress-close').textContent = '取消';
          offerDesktopAction('progress-retry', sb.egress_id ? '安装指定版并打开' : '用本机网络安装指定版并打开',
            id, desktopCurrent, {install:st.package_version}, fromCard);
          if (st.ready && st.version) {
            offerDesktopAction('progress-existing', '打开已验证的本机版 ' + st.version, id, desktopCurrent, {existing:st.version}, fromCard);
          }
          return;
        }
        if (state.envBusy) throw new Error('请等待组件安装完成');
        state.envBusy = true;
        const box = el('span', {class:'env-transfer', role:'status'});
        $('progress-dialog').classList.toggle('is-processing', false);
        $('progress-sub').replaceChildren(box);
        try {
          await installDesktopForSandbox(sb.egress_id || '', box, line => { if (desktopProgress()) progressLog(line); },sb);
        } finally {
          state.envBusy = false;
          if (globalThis.leeOnAppleSilicon) $('desktop-mode-switch')?.updateMode?.();
          renderEnvironment();
        }
        if (!desktopCurrent()) {
          if (desktopProgress()) $('progress-dialog').close();
          return;
        }
        $('progress-dialog').classList.toggle('is-processing', true);
        $('progress-sub').textContent = '正在检查签名和沙箱代理…';
        if (coldDesktop) st = await readDesktopStatus(sb);
      }
      if (coldDesktop) {
        const verify = async status => {
          const restriction = macDesktopRestriction(status);
          if (restriction || status?.package_ready !== true || status.ready !== true || status.signature_valid !== true) {
            throw new Error(restriction?.hint || '指定版未通过验证，无法继续。');
          }
          const list = await getJSON('/api/sandboxes');
          if (!desktopCurrent() || !matches(list?.sandboxes?.find(item => item.id === id))) {
            throw new Error('沙箱状态或设置已变化，未打开 Claude Desktop。请重新检查。');
          }
        };
        await verify(st);
        if (!desktopCurrent()) return;
        $('progress-sub').textContent = '正在启动沙箱…';
        // A normal Start may also launch the browser. Batch Start runs just the sandbox.
        let reply;
        try {
          reply = await postJSON('/api/sandboxes/batch', {action:'start',ids:[id]});
        } finally {
          await refresh();
        }
        if (!desktopProgress()) return;
        const result = Array.isArray(reply?.results) && reply.results.length === 1 && reply.results[0];
        if (!result || result.id !== id || result.ok !== true || result.status !== 'running') {
          throw new Error(result?.id === id && result.error || '未确认沙箱启动成功，未打开 Claude Desktop。');
        }
        expectedStatus = 'running';
        if (!desktopCurrent()) throw new Error('沙箱状态或设置已变化，未打开 Claude Desktop。请重新检查。');
        $('progress-sub').textContent = '正在检查签名和沙箱代理…';
        await verify(await readDesktopStatus(sb));
        if (!desktopCurrent()) return;
        $('progress-close').textContent = '后台运行';
      }
      const send = body => postStream(base + '/claude-desktop', body, line => {
        if (!desktopProgress()) return;
        if (globalThis.leeOnAppleSilicon && /^(等待 Claude Desktop 显示窗口|Waiting for the Claude Desktop window|macOS 有待处理的授权窗口|A macOS authorization dialog is open)/.test(line)) {
          // Compact mode hides the progress log and subtitle. Use the visible
          // title, which openProgress and finishProgress both reset.
          $('progress-title').textContent = desktopTitle + ' · ' + '如 macOS 请求授权，请核对来源';
        }
        progressLog(line);
      });
      let result = await send({});
      if (Object.hasOwn(result, 'desktop_restart')) {
        const request = result.desktop_restart;
        const stale = '本次重启请求已失效。请在目标沙箱中重新打开 Claude 桌面版。';
        const valid = desktopCurrent;
        if (!valid() || request?.sandbox_id !== id || request.name !== sb.name ||
            typeof request.token !== 'string' || !/^[0-9a-f]{64}$/.test(request.token)) throw new Error(stale);
        const reason = desktopRestartReason(request.reason);
        if (!reason) throw new Error(stale);
        const consent = await confirmDesktopRestart(sb.name, reason);
        if (consent === 'cancelled') {
          if (desktopProgress()) $('progress-dialog').close();
          return;
        }
        if (consent !== 'confirmed' || !valid()) throw new Error(stale);
        $('progress-title').textContent = desktopTitle;
        $('progress-sub').textContent = '正在重新核对沙箱与客户端，并重启此沙箱的 Claude 桌面版…';
        result = await send({restart_token:request.token});
        if (Object.hasOwn(result, 'desktop_restart')) throw new Error(stale);
      }
      if (desktopProgress()) finishProgress(desktopTitle, result.message || '已请求打开 Claude Desktop', true, true);
      if (typeof refreshAfterDesktopLaunch === 'function') refreshAfterDesktopLaunch(id);
    } else {
      await runAction(sb, action);
    }
  } catch (err) {
    if (coldDesktop && desktopProgress && !desktopProgress()) return;
    if (desktopProgress?.()) {
      finishProgress(desktopTitle, err.message, false);
      if (desktopCurrent?.() && !(globalThis.leeOnMac && macDesktopRestriction(desktopAudit(sb).desktopStatus))) {
        offerDesktopAction('progress-retry', '重试', id, desktopCurrent, desktopChoice, fromCard);
      }
    }
    if (current()) toast(action === 'browser-show' ? browserLaunchMessage(err.message) : err.message, true);
  } finally {
    detailActionsPending.delete(id);
    state.clients?.refresh(id);
    if (fromCard || coldDesktop) renderSandboxes();
    if (action === 'browser-show' && current()) queueBrowserStatusRefresh(id);
    if (detail.sb?.id === id && $('detail-dialog').open) {
      syncDetailHeader();
    }
  }
}

function desktopIsolationNotice() {
  if (usesDesktopProxy(detail.sb)) return noteBox(desktopProxyWarning(),'warn');
  const box = el('div', {class:'note note-warn',role:'status'});
  bindDesktopStatus(box, blocked => {
    box.hidden = !['isolation_unavailable','isolation_check_failed'].includes(state.desktopStatus?.issue);
    box.textContent = box.hidden ? '' : blocked.hint;
  });
  return box;
}

function offerDesktopAction(buttonID, label, id, current, choice, fromCard) {
  const button = $(buttonID);
  button.textContent = label;
  button.hidden = false;
  button.onclick = () => {
    if (!current() || button.disabled || detailActionsPending.has(id)) return;
    button.disabled = true;
    return runDetailAction(id, 'desktop', undefined, choice, fromCard);
  };
}

// Keep the draft and the requested directory intact. A terminal launch is
// not a settings save, and must not redraw the tab or start another probe.
async function launchClaudeCodeFromDetail(sb, base, cwd, current, fromCard) {
  const id = sb.id, title = '打开 Claude Code' + ' · ' + sb.name;
  const progress = openProgress(title, '正在打开沙箱内的 Claude Code 终端…');
  const job = state.clients?.get(id);
  const valid = () => progress() && current() && (!job || state.clients.current(job));
  let latestFailure;
  try {
    if (job?.pending) progressLog('正在等待沙箱网络检测…');
    const launch = () => postStream(base + '/claude-code', {cwd}, line => { if (progress()) progressLog(line); });
    let result;
    try {
      result = await launch();
    } catch (err) {
      if (!job || !valid() || err.payload?.cli_preflight !== 'guest_proxy_unreachable') throw err;
      if (state.clients.freshGrant(job)) {
        latestFailure = job.probe;
        throw err;
      }
      progressLog('终端尚未启动，正在重新检测连接…');
      const probe = await state.clients.check(job,true);
      if (!valid()) throw err;
      if (!state.clients.networkOK(probe)) {
        latestFailure = probe;
        throw err;
      }
      result = await launch();
    }
    if (progress()) finishProgress(title, result.message || '已请求打开 Claude Code 终端', true, true);
  } catch (err) {
    if (!progress()) {
      if (current()) toast(err.message, true);
      return;
    }
    const latest = valid() && job && latestFailure === job.probe && !job.pending ? latestFailure : null;
    const report = latest?.repair_summary || latest?.detail || err.message;
    const blocked = err.payload?.cli_preflight === 'guest_proxy_unreachable';
    appendLog(report, 'err');
    finishProgress(title, blocked && window.leeDiagnostics !== true && !latest?.repair_error
      ? '终端无法连接沙箱代理，请查看 CLI 网络。' : report, false);
    const retry = $('progress-retry');
    retry.textContent = '重试打开 Claude Code';
    retry.hidden = false;
    retry.onclick = () => {
      if (!valid() || retry.disabled || (!fromCard && detail.tab !== 'claude') || state.selectedId !== id ||
          state.busy.has(id) || detailActionsPending.has(id) ||
          !state.sandboxes.some(item => item.id === id && item.status === 'running')) return;
      retry.disabled = true;
      return runDetailAction(id, 'claude-code', cwd, undefined, fromCard);
    };
    if (valid() && job?.cli) {
      const probe = latest;
      if (!globalThis.leeOnMac && err.payload?.cli_preflight === 'guest_proxy_unreachable' && probe?.firewall_scope) {
        $('progress-sub').textContent += '\n' + probe.firewall_scope;
        const repair = $('progress-existing');
        repair.textContent = '授权修复并启动 Claude Code';
        repair.hidden = false;
        repair.onclick = async () => {
          if (repair.disabled || !valid() || job.probe !== probe || job.pending || state.busy.has(id) || detailActionsPending.has(id)) return;
          repair.disabled = retry.disabled = true;
          detailActionsPending.add(id);
          try {
            const checked = await state.clients.repair(job, valid);
            if (!valid()) return;
            repair.hidden = true;
            if (!state.clients.networkOK(checked)) {
              const message = checked?.repair_summary || checked?.detail;
              if (message) appendLog(message, 'err');
              finishProgress(title, message && (window.leeDiagnostics === true || checked?.repair_error)
                ? message : '未能确认连接，请查看 CLI 网络。', false);
              return;
            }
          } finally {
            detailActionsPending.delete(id);
            if (progress()) retry.disabled = false;
            if (fromCard) renderSandboxes();
            else if (current()) syncDetailHeader();
          }
          if (valid()) return retry.onclick();
        };
      }
      const network = $('progress-network');
      network.hidden = false;
      network.textContent = '查看 CLI 网络';
      network.onclick = () => {
        if (!valid() || detailActionsPending.has(id)) return;
        $('progress-dialog').close();
        state.clients.open(id);
      };
    } else if (fromCard && current()) {
      const network = $('progress-network');
      network.hidden = false;
      network.onclick = () => {
        if (!progress() || !current()) return;
        $('progress-dialog').close();
        return openDetail(sb, 'overview');
      };
    }
  }
}

function desktopRestartReason(reason) {
  switch (reason) {
    case 'settings_changed': return '本沙箱的启动语言、时区或代理端口已更改。';
    case 'route_changed': return '本沙箱的代理线路已更改。';
    case 'locale_changed': return '客户端保存的界面语言与本沙箱的语言不同。';
    case 'background': return '客户端仍在后台运行，未找到可恢复的主窗口。';
    default: return '';
  }
}

// Consent applies only to this progress turn. Never copy a restart token to
// a DOM attribute, the progress log, or a reusable retry callback.
async function confirmDesktopRestart(name, reason) {
  const dialog = $('progress-dialog');
  const controller = new AbortController();
  const until = Date.now() + 120000;
  let expired = false;
  const cancel = () => controller.abort();
  const closed = () => { if (!dialog.open) cancel(); };
  dialog.cancelDesktopPrompt = cancel;
  dialog.addEventListener('close', closed);
  const timer = setTimeout(() => { expired = true; cancel(); }, 120000);
  try {
    const accepted = await nativeConfirm('要重启此沙箱的 Claude 桌面版吗？', [
      name + ' · ' + reason,
      '请先保存工作。未保存的内容可能丢失。',
      '仅重启此沙箱的 Claude 桌面版。若无法正常退出，将强制结束该客户端。登录资料会保留。'
    ].join('\n\n'), controller.signal);
    if (expired || Date.now() >= until) return 'expired';
    return accepted && !controller.signal.aborted ? 'confirmed' : 'cancelled';
  } finally {
    clearTimeout(timer);
    dialog.removeEventListener('close', closed);
    if (dialog.cancelDesktopPrompt === cancel) delete dialog.cancelDesktopPrompt;
  }
}

const DETAIL_GROUPS = [
  ['总览', ['overview']],
  ['网络线路', ['lines','nodes','egress','traffic']],
  ['目录与密钥', ['assets','login','keys']],
  ['Claude Code CLI', ['claude','ai','sessions','tasks','usage']],
  ['浏览器', ['browser','browserops','bookmarks']],
  ['环境设置', ['environment','engine','lifecycle']],
];

function renderDetail() {
  forgetLogin();
  const tabs = $('detail-tabs'), sub = $('detail-subtabs');
  tabs.replaceChildren(); sub.replaceChildren();
  sub.hidden = true;
  const go = key => {detail.tab=key;renderDetail();};
  const available = key => {
    if (globalThis.leeOnMac && detail.sb?.web_only === true) {
      return ['overview','lines','nodes','egress','traffic','browser','browserops','bookmarks','environment','engine'].includes(key);
    }
    if (!Array.isArray(detail.sb?.features)) return true;
    if (['browser','browserops','bookmarks'].includes(key)) return hasFeature(detail.sb,'browser');
    if (['login','keys','claude','ai','sessions','tasks','usage'].includes(key)) return hasFeature(detail.sb,'terminal');
    return true;
  };
  if (!available(detail.tab)) detail.tab = 'overview';
  const tab = (label,active,key) => el('button', {type:'button',role:'tab','aria-selected':String(active), class:'tab'+(active?' is-active':''), text:label, onclick:()=>go(key)});
  for (const [title, group] of DETAIL_GROUPS) {
    const items = group.filter(k => DETAIL_TABS.includes(k) && available(k));
    if (!items.length) continue;
    const chosen=items.includes(detail.tab);
    tabs.append(tab(title,chosen,items[0]));
    if(chosen && items.length > 1) {
      sub.hidden = false;
      for(const k of items) sub.append(tab(DETAIL_TAB_LABEL[k], k===detail.tab,k));
    }
  }
  const body = $('detail-body');
  body.replaceChildren();
  body.scrollTop=0;
  if (globalThis.leeOnAppleSilicon && hasFeature(detail.sb,'desktop') && ['overview','claude'].includes(detail.tab)) {
    body.append(desktopIsolationNotice());
  }
  const map = { login:renderLogin, keys:renderKeysSection, overview: renderOverview, traffic: renderTrafficTab, usage: renderUsageTab, sessions: renderSessionsTab, lines: renderLinesTab, nodes: renderNodesTab, engine: renderEngineTab, egress: renderEgressTab, claude: renderClaudeTab, browser: renderBrowserTab, environment: renderEnvironmentTab };
  const fn = (window.DETAIL_RENDERERS && window.DETAIL_RENDERERS[detail.tab]) || map[detail.tab];
  if (fn) fn(body);
}

let saveDetailSeq = 0;
function localeSaveNotice(settings) {
  if (globalThis.leeOnMac && detail.sb?.web_only === true) {
    if (settings.locale_application === 'reopened') return '语言和时区已应用，浏览器已重新打开。';
    return '语言和时区已保存。下次打开浏览器时生效。';
  }
  const state = {
    deferred: '语言和时区已保存，下次启动沙箱时生效。',
    reopened: '语言和时区已应用到 WSL，浏览器已重新打开。',
    next_open: '语言和时区已应用到 WSL，浏览器下次打开时生效。',
    reopen_required: '语言和时区已应用到 WSL。当前浏览器窗口已保留，请保存工作，关闭此沙箱的全部浏览器窗口后再从 Lee Sandbox 打开。',
    retry: '语言和时区已应用到 WSL。无法确认浏览器状态，请检查后手动重开此沙箱的浏览器。',
  }[settings.locale_application] || '语言和时区已保存。';
  if (globalThis.leeOnMac) return state.replace('WSL', 'Lima');
  return state + ' ' + '若 Claude Desktop 正在运行，请保存工作，再点「Claude 桌面版」。需要重启时会请你确认。';
}

async function saveDetail(patch, message) {
  const sbId = detail && detail.sb ? detail.sb.id : '';
  const viewSeq = detailSeq;
  const reqSeq = ++saveDetailSeq;
  let data;
  try {
    data = await postJSON(`/api/sandboxes/${sbId}/settings`, patch);
  } catch (err) {
    if (reqSeq === saveDetailSeq && detail && detail.sb && detail.sb.id === sbId) throw err;
    return;
  }
  // 用户已经切走/关闭详情，或又发起了更新的保存：丢掉过期响应，避免串台或旧值覆盖新值。
  if (!detail || !detail.sb || detail.sb.id !== sbId || viewSeq !== detailSeq || reqSeq !== saveDetailSeq) return;
  detail.settings = data.settings;
  if (patch.timezone || patch.locale) {
    // 同步本地的沙箱列表，底栏的时区/语言与选中联动立即刷新，不等下一次轮询。
    for (const sb of [detail.sb, state.sandboxes.find((s) => s.id === sbId)]) {
      if (!sb) continue;
      sb.timezone = data.settings.timezone;
      sb.locale = data.settings.locale;
    }
    detail.localeNotice = localeSaveNotice(data.settings);
    message = detail.localeNotice;
    if (typeof selectSandbox === 'function') selectSandbox(detail.sb.id);
  }
  toast(message || data.message || '已保存');
  renderDetail();
}

function pair(label, value, title) {
  return el('div', { class: 'pair', title: title || '' }, el('span', { class: 'pair-k', text: label }), el('span', { class: 'pair-v', text: value == null || value === '' ? '—' : String(value) }));
}

function noteBox(text, kind) {
  return el('div', { class: 'note' + (kind ? ' note-' + kind : ''), text });
}

function optionList(id, values, current) {
  const items = values.includes(current) ? values : [current, ...values];
  return el('select', { id }, ...items.map((v) => el('option', { value: v, text: v })));
}

function section(title, ...children) {
  return el('section', { class: 'detail-section' }, el('h3', { text: title }), ...children);
}

// ---------- 总览 ----------
function renderOverview(body) {
  const sb = detail.sb, id = sb.id;
  const webOnly = globalThis.leeOnMac && sb.web_only === true;
  const line = (label,key)=> el('div',{class:'dash-metric'},el('span',{text:label}),el('strong',{id:key,text:'—'}));
  const cards=el('div',{class:webOnly?'dash-cards web-only':'dash-cards'},line(webOnly?'浏览器网络':'网络组件','dash-network'),line('浏览器','dash-browser'));
  if(!webOnly) cards.append(line('完整沙箱','dash-guest'),line('活跃连接','dash-active'));
  const chart=el('div',{class:'dash-chart'}), ranges=el('div',{class:'dash-ranges'});
  const bucket=el('div',{class:'dash-block'},el('div',{class:'dash-heading'},el('h3',{text:'流量统计'}),ranges),chart);
  const meters=el('div',{class:'dash-meters',id:'dash-meters'});
  const more=el('div',{class:'dash-more'}, el('h3',{text:'资源占用'}),meters);
  if (hasFeature(sb,'terminal')) more.append(
    el('h3',{text:'SSH 终端入口'}), el('div',{class:'detail-actions'},
      el('button',{class:'btn',type:'button',text:'打开 SSH 终端',disabled:sb.status!=='running',onclick:()=>{if(detail.sb?.id===id)openSSH(sb);}}),
      el('button',{class:'btn btn-small',type:'button',text:'SSH 登录',onclick:()=>{if(detail.sb?.id===id){detail.tab='login';renderDetail();}}})));
  let days=7, request=0, updated=0;
  const traffic=async n=>{
    days=n;
    const rev=++request;
    for(const b of ranges.children)b.setAttribute('aria-pressed',String(Number(b.dataset.days)===days));
    const active=()=>rev===request && chart.isConnected && detail.sb?.id===id && detail.tab==='overview';
    try {
      const data=await getJSON('/api/sandboxes/'+encodeURIComponent(id)+'/traffic?days='+n);
      if(!active())return;
      const t=data.traffic;
      if(t?.sandbox_id!==id||t.days?.length!==days)throw Error();
      const down=t.days.reduce((a,d)=>a+d.down_bytes,0),up=t.days.reduce((a,d)=>a+d.up_bytes,0);
      const max=Math.max(...t.days.flatMap(d=>[d.down_bytes,d.up_bytes]),1);
      const stat=(name,value)=>el('div',{},el('span',{text:name}),el('strong',{text:fmtBytes(value)}));
      const graph=el('div',{class:'dash-bars'});
      for(const d of t.days){
        const title=d.day+'  ↓ '+fmtBytes(d.down_bytes)+'  ↑ '+fmtBytes(d.up_bytes);
        graph.append(el('div',{class:'dash-bar',title,'aria-label':title,role:'img'},
          ...[d.down_bytes,d.up_bytes].map(x=>{const bar=el('i');bar.style.height=Math.max(0,x/max*100)+'%';return bar;})));
      }
      chart.replaceChildren(el('div',{class:'dash-numbers'},stat('总消耗',down+up),stat('↓ 下行累计',down),stat('↑ 上行累计',up)),graph,
        el('div',{class:'dash-axis'},el('span',{text:t.days[0].day}),el('span',{text:'按沙箱本地日期汇总'}),el('span',{text:t.days.at(-1).day})));
      updated=Date.now();
    } catch {if(active()) chart.replaceChildren(noteBox('读取失败，等待重试','warn'));}
  };
  for(const n of [1,7,15,30]) ranges.append(el('button',{type:'button','data-days':n,text:n===1?'今天':n+' 天',onclick:()=>{chart.replaceChildren();traffic(n);}}));
  bindBrowserStatus(cards, id, st => {
    $('dash-browser').textContent=!st||st.unknown||st.pending||st.phase==='failed'?'待确认':st.closing?'关闭中':st.open?'运行中':'未启动';
  }, () => { $('dash-browser').textContent='—'; });
  cards.refresh=(force=false)=>{
    if(force||Date.now()-updated>30000)traffic(days);
    return cards.refreshBrowser(force);
  };
  cards.id='dash-cards';
  const header=el('div',{class:'dash-heading'},el('h3',{text:'实时概览'}));
  const actions=routeActionScope(header,'lines','overview');
  const pending=routeActionsPending.get(id);
  header.append(el('div',{class:'dash-ranges'},networkRestartButton(actions,sb.egress_id),
    el('button',{class:'btn btn-small',type:'button',text:'刷新实时数据',disabled:!!pending?.restarting,onclick:()=>{if(cards.isConnected&&detail.sb?.id===id&&!routeActionsPending.get(id)?.restarting){cards.refresh(true);refreshLiveExit(true);pollStats();}}})));
  if(pending){
    header.append(pending.progress);
    pending.done.then(()=>{if(actions.current())renderDetail();});
  }
  body.append(header,...routeNotices(id),cards,
    webOnly ? bucket : el('div',{class:'dash-grid'},bucket,more),
    el('div',{class:'pairs'},pair('出口',sb.egress),exitPairNode(overviewExitSample(sb))),
    el('div',{class:'pairs',id:'stats-pairs'}));
  if (!pending?.restarting && sb.status === 'running' && !state.liveExitBusy) refreshLiveExit(false);
  body.append(renderExitMonitorSection());
  if (!webOnly) body.append(el('div',{class:'diagnostic-only'},renderVerifySection()));
  pollStats();
}

// renderVerifySection 是「代理自检」：逐项现查现测（内核、节点、guest 代理、
// guest 到代理口、端口映射、目录映射、浏览器），绿=这一项实测通过。
function renderVerifySection() {
  const out = el('div', { class: 'rows' }, el('p', { class: 'muted small', text: '点「运行自检」实测一遍代理链路。' }));
  const btn = actionButton('运行自检', async () => {
    out.replaceChildren(el('p', { class: 'muted small', text: '自检中…' }));
    try {
      const data = await getJSON(`/api/sandboxes/${detail.sb.id}/verify`);
      const v = data.verify;
      out.replaceChildren(
        el('p', { class: v.ok ? 'ok small' : 'warn small', text: v.ok ? '全部通过：代理链路实测正常' : '有项目没通过，见下面标红的行' }),
        ...v.checks.map((c) => el('div', { class: 'line-row' },
          el('span', { class: 'dot', style: `background:${c.ok ? 'var(--ok)' : 'var(--danger)'}` }),
          el('div', { class: 'session-main' },
            el('div', { class: 'cell-main', text: c.name }),
            el('div', { class: 'cell-sub', text: c.detail || '' })))),
      );
    } catch (err) { out.replaceChildren(el('p', { class: 'warn small', text: '自检失败：' + err.message })); }
  });
  return section('代理自检', out, el('div', { class: 'detail-actions' }, btn));
}

// pollStats refreshes the resource panel while the overview is showing.
let statsTimer = null;
let statsSample = null;
let statsRevision = 0;
async function pollStats() {
  clearTimeout(statsTimer);
  if (!$('detail-dialog').open || detail.tab !== 'overview' || !detail.sb) return;
  const id = detail.sb.id;
  const panel = $('stats-pairs');
  const rev=++statsRevision;
  const active = () => rev===statsRevision && $('detail-dialog').open && detail.tab === 'overview' && detail.sb?.id === id && panel === $('stats-pairs');
  if (!panel) return;
  $('dash-cards')?.refresh();
  if (globalThis.leeOnMac && detail.sb.web_only === true) {
    statsSample = null;
    $('dash-network').textContent = state.networkChanges?.get(id)?.pending ? '重启中…' : STATUS_LABEL[detail.sb.status] || '待确认';
    if (active()) statsTimer = setTimeout(pollStats, POLL_MS);
    return;
  }
  try {
    const data = await getJSON(`/api/sandboxes/${encodeURIComponent(id)}/stats`);
    if (!active()) return;
    drawStats(data.stats, id);
  } catch (e) {
    if (active()) drawStats(null, id);
  }
  if (active()) statsTimer = setTimeout(pollStats, POLL_MS);
}

function sampleRates(st, id, time) {
  const prev = statsSample;
  statsSample = { id, time, rx: st.guest_rx_bytes, tx: st.guest_tx_bytes };
  const elapsed = prev ? (time - prev.time) / 1000 : 0;
  if (!prev || prev.id !== id || elapsed <= 0 || elapsed > 30) return ['—', '—'];
  return ['rx', 'tx'].map(key => {
    const delta = statsSample[key] - prev[key];
    return Number.isFinite(delta) && delta >= 0 ? fmtBytes(delta / elapsed) + '/s' : '—';
  });
}

function fmtBytes(n) {
  if (n < 1024) return `${Math.round(n)} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1073741824) return `${(n / 1048576).toFixed(1)} MB`;
  return `${(n / 1073741824).toFixed(2)} GB`;
}

function drawStats(st, id) {
  const pairs = $('stats-pairs');
  if (!pairs) return;
  const diskLabel = ['wsl_shared','lima_vm'].includes(st?.resource_scope) ? '工作区文件系统' : '磁盘';
  const meters = $('dash-meters');
  if (meters) {
    $('dash-guest').textContent = !st?'—':st.running?'运行中':'已停止';
    const restarting = state.networkChanges?.get(id)?.pending;
    $('dash-network').textContent = restarting?'重启中…':!st?'—':!st.running?'已停止':st.proxy_sampled?'运行中':'待确认';
    $('dash-active').textContent = !restarting && st?.proxy_sampled && Number.isInteger(st.active_connections)?String(st.active_connections):'—';
    const meter=(label,value,max,cpu=false)=>{
      const ok=Number.isFinite(value)&&value>=0&&max>0;
      const pct=ok?Math.min(100,100*value/max):0;
      const desc=!ok?'—':cpu?pct.toFixed(1)+'%':fmtBytes(value*1048576)+' / '+fmtBytes(max*1048576);
      const fill=el('i');
      fill.style.width=pct+'%';
      return el('div',{},pair(label,desc),el('div',{class:'dash-track'},fill));
    };
    const shared = st?.resource_scope === 'wsl_shared';
    const live = st?.running ? st : null;
    meters.replaceChildren(meter(shared?'WSL 共享 CPU':'CPU',live?.cpu,100,true),
      meter(shared?'WSL 共享内存':'内存',live?.mem_used_mb,live?.mem_total_mb),
      meter(diskLabel,live?.disk_used_mb,live?.disk_total_mb));
  }
  if (!st || !st.running) {
    statsSample = null;
    pairs.replaceChildren(pair('资源状态', st ? '沙箱已停止' : '读取失败，等待重试'));
    return;
  }
  const [rx, tx] = sampleRates(st, id, performance.now());
  const total = st.proxy_sampled ? `↓ ${fmtBytes(st.proxy_down_bytes)}  ↑ ${fmtBytes(st.proxy_up_bytes)}` : '暂未取得';
  pairs.replaceChildren(
    pair(st.resource_scope === 'wsl_shared'?'WSL 共享 CPU':'CPU', Number.isFinite(st.cpu)?st.cpu.toFixed(1)+'%':'—'),
    pair(st.resource_scope === 'wsl_shared'?'WSL 共享内存':'内存', st.mem_total_mb ? st.mem_used_mb+' / '+st.mem_total_mb+' MiB':'—'),
    pair(diskLabel, st.disk_total_mb?fmtBytes(st.disk_used_mb*1048576)+' / '+fmtBytes(st.disk_total_mb*1048576):'—'),
    pair('实时下行', rx, '沙箱网卡接收速率'), pair('实时上行', tx, '沙箱网卡发送速率'),
    pair('代理累计', total, '当前宿主代理进程启动以来的上行与下行总量'),
  );
}

// ---------- 出口代理 ----------
function renderEgressTab(body) {
  const s = detail.settings;
  const mode = s.bypass_mode || 'inherit';
  body.append(section('分流规则',
    el('div', { class: 'choices' },
      el('label', { class: 'choice' + (mode === 'inherit' ? ' is-on' : '') }, el('input', { type: 'radio', name: 'bypass-mode', checked: mode === 'inherit', onchange: () => saveDetail({ bypass_mode: 'inherit' }) }), '跟随全局：使用系统设置中的规则'),
      el('label', { class: 'choice' + (mode === 'custom' ? ' is-on' : '') }, el('input', { type: 'radio', name: 'bypass-mode', checked: mode === 'custom', onchange: () => saveDetail({ bypass_mode: 'custom' }) }), '自定义'),
    ),
    noteBox('Claude 服务保持代理出口：anthropic.com、claude.ai、claude.com、claudeusercontent.com 及其子域已锁定。直连流量或使用本地 DNS 可能暴露真实网络位置。', 'warn'),
    el('p', { class: 'muted small', text: '以下域名不走代理，直接连接。官方域名已锁定；其余规则请精确到实际使用的域名。' }),
  ));
  if (mode === 'custom') {
    const rules = s.bypass_rules.map((r) => el('div', { class: 'rule' },
      el('input', { type: 'checkbox', checked: r.enabled, onchange: (e) => saveDetail({ bypass_rules: patchedRules(r.id, { enabled: e.target.checked }) }) }),
      el('code', { text: r.value }),
      el('button', { type: 'button', class: 'btn btn-small', text: '删除', onclick: () => saveDetail({ bypass_rules: s.bypass_rules.filter((x) => x.id !== r.id) }) }),
    ));
    const input = el('input', { type: 'text', placeholder: 'example.com 或 *.example.com', id: 'bypass-new' });
    rules.push(el('div', { class: 'rule' }, input, actionButton('添加规则', () => {
      const value = input.value.trim();
      if (value) saveDetail({ bypass_rules: [...s.bypass_rules, { value, enabled: true }] });
      input.value = '';
    })));
    body.append(el('div', { class: 'rules' }, ...(rules.length ? rules : [el('p', { class: 'muted', text: '还没有分流规则' })])));
  }
  const telemetry = s.telemetry_rules.map((r) => el('div', { class: 'rule' },
    el('input', { type: 'checkbox', checked: r.enabled, title: '拦截该域名的遥测请求', onchange: () => saveDetail({ telemetry_rules: s.telemetry_rules.map((x) => x.domain === r.domain ? { ...x, enabled: !x.enabled } : x) }) }),
    el('code', { text: r.domain }), el('span', { class: 'muted', text: TELEMETRY_LABEL[r.domain] || '自定义遥测域名' }),
    r.built_in ? '' : el('button', { type: 'button', class: 'btn btn-small', text: '删除', onclick: () => saveDetail({ telemetry_rules: s.telemetry_rules.filter((x) => x.domain !== r.domain) }) }),
  ));
  const telInput = el('input', { type: 'text', placeholder: 'telemetry.example.com', id: 'telemetry-new' });
  telemetry.push(el('div', { class: 'rule' }, telInput, actionButton('添加规则', () => {
    const domain = telInput.value.trim().toLowerCase();
    if (domain) saveDetail({ telemetry_rules: [...s.telemetry_rules, { domain, enabled: true }] });
    telInput.value = '';
  })));
  body.append(section('隐私遥测拦截', noteBox('被拦截域名的请求在宿主代理处直接拒绝，不会到达出口。'), el('div', { class: 'rules' }, ...telemetry)));
  if (!globalThis.leeOnMac || !detail.sb.web_only) renderPortMapSection(body);
}

// ---------- 端口映射 ----------
// 宿主 127.0.0.1:<宿主端口> 转到沙箱里的 <沙箱端口>，用于把沙箱里跑的服务
// 拿到本机浏览器里看。跟随沙箱启动生效，停止沙箱时监听一起关掉。
function renderPortMapSection(body) {
  const box = loadingBox();
  body.append(box);
  loadFeature(box, `/api/sandboxes/${detail.sb.id}/ports`, (data) => {
    const id = detail.sb.id;
    let ports = data.ports.slice();
    let guestPorts = [];
    const rows = el('div', { class: 'rows' });
    const draw = () => {
      rows.replaceChildren();
      if (!ports.length) rows.append(noteBox('还没有端口映射：加一条，就能在本机打开沙箱里的服务。'));
      ports.forEach((p, i) => {
        const state = p.status === 'listening' ? '监听中' : p.status === 'failed' ? '没起来' : '下次启动生效';
        rows.append(el('div', { class: 'line-row' },
          el('div', { class: 'session-main' },
            el('div', { class: 'cell-main', text: `127.0.0.1:${p.host_port} → 沙箱 ${p.guest_port}` }),
            el('div', { class: 'cell-sub', text: state + (p.detail ? ' · ' + p.detail : '') })),
          el('button', { type: 'button', class: 'btn btn-small', text: '删除', onclick: () => { ports.splice(i, 1); draw(); } })));
      });
    };
    draw();
    const hostInput = el('input', { type: 'text', inputmode: 'numeric', placeholder: '宿主端口，例如 3000' });
    const guestInput = el('input', { type: 'text', inputmode: 'numeric', placeholder: '沙箱端口，例如 3000' });
    const hint = el('span', { class: 'muted small', text: '' });
    const refresh = async () => {
      try {
        const r = await postJSON(`/api/sandboxes/${id}/ports`, { action: 'refresh' });
        guestPorts = r.guest_ports || [];
        hint.textContent = guestPorts.length ? '沙箱在监听：' + guestPorts.join(', ') : '沙箱里没有在监听的端口';
      } catch (err) { toast(err.message, true); }
    };
    box.replaceChildren(section('端口映射',
      rows,
      noteBox('映射在宿主 127.0.0.1 上监听，只对这台机器开放；改完保存后立刻生效。'),
      el('div', { class: 'fields' },
        el('label', { class: 'grow' }, '宿主端口', hostInput),
        el('label', { class: 'grow' }, '沙箱端口', guestInput)),
      el('div', { class: 'detail-actions' },
        actionButton('添加映射', () => {
          const h = Number(hostInput.value), g = Number(guestInput.value);
          if (!h || !g) { toast('宿主端口和沙箱端口都要填', true); return; }
          if (ports.some((p) => p.host_port === h)) { toast('宿主端口重复了', true); return; }
          ports.push({ host_port: h, guest_port: g, proto: 'tcp' });
          hostInput.value = ''; guestInput.value = '';
          draw();
        }),
        actionButton('刷新状态', refresh),
        actionButton('保存', async () => {
          try {
            const r = await postJSON(`/api/sandboxes/${id}/ports`, { action: 'save', ports });
            ports = r.ports;
            toast('端口映射已保存');
            renderDetail();
          } catch (err) { toast(err.message, true); }
        })),
      hint));
  });
}

// ---------- 目录映射 ----------
// 宿主目录 bind 到沙箱路径；沙箱里看到的就是这份文件，不复制。
function renderMountsSection(body) {
  window.renderLeeMCP?.(body);
  const id = detail.sb.id;
  const mac = !!globalThis.leeOnMac;
  const panel = el('div');
  body.append(panel);
  const endpoint = `/api/sandboxes/${encodeURIComponent(id)}/mounts`;
  const hostInput = el('input', { type: 'text', readonly: mac, placeholder: mac ? '/Users/lee/work' : 'C:\\Users\\lee\\work' });
  const guestInput = el('input', { type: 'text', placeholder: '/workspace/project' });
  const roInput = el('input', { type: 'checkbox', checked:true });
  let selectedIdentity = '', draft, initialized = false, displayed, revision = 0;
  // While locked show the actual shares, never the uncommitted editor rows.
  // Each load gets its own node so even a late error cannot replace a newer view.
  function update(status) {
    if (displayed === status) return;
    displayed = status;
    const turn = ++revision;
    const current = () => turn === revision && panel.isConnected && detail.sb?.id === id &&
      (!mac || (!detail.sb.web_only && detail.sb.status === status));
    const box = loadingBox();
    panel.replaceChildren(box);
    loadFeature(box, endpoint, data => show(data, box, status, current));
  }
  function show(data, box, status, current) {
    if (!current()) return;
    const locked = mac && status !== 'stopped';
    const mounts = !locked && draft ? draft : data.mounts.map(m => ({...m}));
    const edited = () => { if (mac) draft = mounts; };
    const rows = el('div', { class: 'rows' });
    const draw = () => {
      rows.replaceChildren();
      if (!mounts.length) rows.append(noteBox('暂未映射目录'));
      mounts.forEach((m, i) => {
        const state = m.status === 'mounted' ? '已挂载' : m.status === 'failed' ? '挂载失败' : '下次启动生效';
        rows.append(el('div', { class: 'line-row' },
          el('div', { class: 'session-main' },
            el('div', { class: 'cell-main', text: `${m.host_path} → ${m.guest_path}` }),
            el('div', { class: 'cell-sub', text: state + (m.detail ? ' · ' + m.detail : '') })),
          el('label', { class: 'muted small' },
            el('input', { type: 'checkbox', disabled: locked, checked: m.read_only, onchange: (e) => {
              if (!current() || locked) return;
              mounts[i].read_only = e.target.checked; edited();
            } }), ' 只读'),
          locked ? null : el('button', { type: 'button', class: 'btn btn-small', text: '删除', onclick: () => {
            if (!current()) return;
            mounts.splice(i, 1); edited(); draw();
          } })));
      });
    };
    draw();
    const chooseFolder = mac ? actionButton('选择文件夹', async ev => {
      if (!current() || locked) return;
      const button = ev.currentTarget;
      button.disabled = true;
      try {
        const picked = await postJSON(endpoint, { action: 'pick' });
        if (picked.cancelled || !current()) return;
        if (!picked.host_path || !picked.source_id) throw new Error('请重新选择项目文件夹');
        hostInput.value = hostInput.title = picked.host_path;
        selectedIdentity = picked.source_id;
      } catch (err) { if (current()) toast(err.message, true); }
      finally { button.disabled = false; }
    }) : null;
    if (!initialized && !locked) {
      guestInput.value = mounts.length ? '' : '/workspace/project';
      initialized = true;
    }
    box.replaceChildren(section('目录映射',
      rows,
      ...(status==='running' && mounts.length ? [actionButton('重新连接目录', async ev=>{
        if (!current()) return;
        const button=ev.currentTarget;button.disabled=true;
        try{
          const result=await postJSON(endpoint,{action:'apply'});
          if(!current())return;
          for(const m of mounts){const applied=result.mounts.find(x=>x.guest_path===m.guest_path&&x.host_path===m.host_path&&x.read_only===m.read_only);if(applied)Object.assign(m,applied)}
          draw();
        }catch(e){if(current())toast(e.message,true)}finally{button.disabled=false}
      })]:[]),
      ...(locked ? [noteBox('停止沙箱后可修改共享目录')] : [
      noteBox('非只读目录的更改会同步到本机。每 30 秒检查并尝试恢复断开的映射。'),
      el('div', { class: 'fields' },
        el('label', { class: 'grow' }, '宿主机目录', hostInput),
        chooseFolder,
        el('label', { class: 'grow' }, '沙箱路径', guestInput),
        el('label', {}, '只读', roInput)),
      el('div', { class: 'detail-actions' },
        actionButton('添加映射', () => {
          if (!current()) return;
          const h = hostInput.value.trim(), g = guestInput.value.trim();
          if (!h || !g) { toast('宿主机目录和沙箱路径都要填', true); return; }
          if (mac && !selectedIdentity) { toast('请重新选择项目文件夹', true); return; }
          mounts.push({ host_path: h, guest_path: g, read_only: roInput.checked, ...(mac ? { source_id: selectedIdentity } : {}) });
          edited();
          selectedIdentity = ''; hostInput.title = '';
          hostInput.value = ''; guestInput.value = ''; roInput.checked = true;
          draw();
        }),
        actionButton('保存', async ev => {
          if (!current()) return;
          if (mac && selectedIdentity) { toast('请先添加已选择的映射', true); return; }
          const button = ev.currentTarget;
          button.disabled = true;
          try {
            const saved=await postJSON(endpoint, { action: 'save', mounts });
            if (!current()) return;
            const failed = saved?.mounts?.some(m=>m.status==='failed');
            toast(failed?'部分目录未挂载，请查看映射状态':'目录映射已保存',!!failed);
            renderDetail();
          } catch (err) { if (current()) toast(err.message, true); }
          finally { button.disabled = false; }
        })),
      ]),
    ));
  }
  update(detail.sb.status);
  return update;
}

function patchedRules(id, change) {
  return detail.settings.bypass_rules.map((r) => r.id === id ? { ...r, ...change } : r);
}

// ---------- Claude ----------
// 0.4.14 的完整设置树（510 项 / 10 类 + 常用 21 项 + model/effortLevel 两个特殊项），
// 每项直接改沙箱 settings.json 的对应叶子（POST /claude），不再用旧的扁平开关表。

let claudeRedrawList = null;

function claudeCatalogEntries() {
  const catalog = detailCatalog;
  const list = (catalog.items || []).slice();
  for (const sp of catalog.specials || []) list.push(sp);
  return list;
}

function claudeEntryMap() {
  const map = new Map();
  for (const entry of claudeCatalogEntries()) map.set(entry.path, entry);
  return map;
}

function claudeProtectedSet() {
  const catalog = detailCatalog;
  const set = new Set();
  for (const it of catalog.items || []) if (it.protected) set.add(it.path);
  for (const p of catalog.protected_top || []) set.add(p);
  for (const p of catalog.protected_env || []) set.add('env.' + p);
  return set;
}

function claudeApplyView(view) {
  detail.claude = view;
  if (detail.settings) {
    detail.settings.claude_settings = view.settings || {};
    detail.settings.claude_items = view.items || {};
    detail.settings.claude_settings_json = view.settings_json || '';
  }
}

async function claudeSave(payload, fallbackMessage) {
  const sbId = detail && detail.sb ? detail.sb.id : '';
  const viewSeq = detailSeq;
  try {
    const view = await postJSON(`/api/sandboxes/${sbId}/claude`, payload);
    if (!detail || !detail.sb || detail.sb.id !== sbId || viewSeq !== detailSeq) return view;
    claudeApplyView(view);
    toast(view.message || fallbackMessage || '已保存');
    if (claudeUI.raw) {
      claudeUI.jsonText = view.settings_json || '';
      if (typeof claudeRedrawList === 'function') claudeRedrawList();
    } else if (typeof claudeRedrawList === 'function') {
      claudeRedrawList();
    }
    return view;
  } catch (err) {
    toast(err.message, true);
    return null;
  }
}

function aiComponentSummary(c) {
  if (!c) return 'Claude Code CLI 检测结果不可用';
  const deps = Array.isArray(c.dependencies) ? c.dependencies : [];
  const ready = deps.length ? deps.map((d) => `${d.name}${d.installed ? '✓' : '✗'}`).join(' ') : '';
  const probe = c.probe;
  const trace = claudeTransportSummary(probe);
  const attempts = probe?.attempts > 1 ? ' · 同一节点检测 ' + probe.attempts + ' 次' : '';
  const auth = probe?.proxy_auth_ok ? '通过' : (['proxy_auth_failed', 'proxy_auth_open'].includes(probe?.state) ? '未通过' : '未核实');
  const net = probe ? ` · 代理通路：${probe.proxy_reachable ? '端口可达' : '不可达'}${probe.proxy_auth_required ? '（需认证）' : ''}/认证${auth}/网络${probe.state === 'proxy_ok' ? 'API 可达' : '异常（' + (probe.error_class || probe.state || '未知') + '）'}${probe.egress_ip ? ' · 出口 ' + probe.egress_ip : ''}${probe.api_http_status ? ' · API HTTP ' + probe.api_http_status : ''}${attempts}${trace ? ' · ' + trace : ''}` : '';
  const login = c.login_state ? ` · 账号本地记录：${c.login_state === 'logged_in' ? '已登录（以实际请求为准）' : '未登录，启动后需交互登录'}` : '';
  const launch = detail.aiLaunch && detail.aiLaunch.state ? ` · 上次启动：${({ launched: '终端已打开，未确认服务连接', login_required: '终端已打开，未确认登录页', failed: '失败' })[detail.aiLaunch.state] || detail.aiLaunch.state}${detail.aiLaunch.error ? '（' + detail.aiLaunch.error + '）' : ''}` : '';
  if (c.state === 'ready') {
    const report = probe?.repair_summary ? ' · ' + probe.repair_summary + login :
      net + login + launch + (!trace && probe?.detail && probe.state !== 'proxy_ok' ? ` · ${probe.detail}` : '');
    return `Claude Code CLI 组件已安装 ${c.version || '（版本未知）'}` +
      (ready ? ` · 依赖 ${ready}` : '') + ` · 启动时使用本沙箱代理（${c.binary_path || '/workspace/.local/bin/claude'}）` + report;
  }
  if (c.state === 'missing') return '请在「Claude CLI / 项目」中安装 Claude Code 后重新检测。';
  if (c.state === 'broken') {
    const missing = deps.filter((d) => d.required && !d.installed).map((d) => d.name);
    return 'Claude Code CLI 检测异常：' +
      (missing.length ? `缺少必需依赖 ${missing.join('、')}` : (c.error || '可执行文件或依赖不可用')) +
      '。请在「Claude CLI / 项目」中修复或重新安装。';
  }
  return 'Claude Code CLI 状态：' + (c.error || '未知（' + (c.state || '未检测') + '）');
}

function desktopLaunchButton(sb) {
  const id = sb.id, turn = detailSeq;
  const button = actionButton(state.clients?.desktop(sb.id) ? '唤醒 Claude Desktop' : '打开 Claude 桌面版', () => {
    if (!button.isConnected || button.disabled || detailSeq !== turn || detail.tab !== 'claude') return;
    return runDetailAction(id, 'desktop');
  });
  button.id = 'claude-open-desktop';
  button.disabled = (sb.status !== 'running' && !(globalThis.leeOnAppleSilicon && desktopColdStart(sb))) ||
    state.busy.has(id) || detailActionsPending.has(id);
  if (globalThis.leeOnMac) bindDesktopLaunch(button,sb);
  return button;
}

function canInstallCLI(id) {
  const info = detail.ai;
  return info?.sandbox_id === id && info.state === 'missing' && info.can_install === true;
}

async function installMissingCLI(id) {
  if (!canInstallCLI(id) || detailActionsPending.has(id)) return;
  detailActionsPending.add(id);
  const current = openProgress('安装 Claude Code', '正在沙箱内安装官方组件…');
  try {
    await postJSON('/api/sandboxes/' + encodeURIComponent(id) + '/ai-components', {action:'install'});
    if (current()) finishProgress('Claude Code 已安装', '', true, true);
  } catch (err) {
    if (current()) finishProgress('Claude Code 安装失败', err.message, false);
  } finally {
    detailActionsPending.delete(id);
    if (detail.sb?.id === id) {
      detail.ai = null;
      if (detail.tab === 'claude') renderDetail();
    }
  }
}

function claudeCodeLaunchButton(sb, directory) {
  const id = sb.id, turn = detailSeq;
  const install = canInstallCLI(id);
  const button = actionButton(install ? '安装 Claude Code' : '打开 Claude Code', () => {
    if (!button.isConnected || button.disabled || detailSeq !== turn || detail.tab !== 'claude') return;
    if (install) return installMissingCLI(id);
    return runDetailAction(id, 'claude-code', directory.value.trim() || '/workspace');
  }, { primary: true });
  button.id = 'claude-open-code';
  button.disabled = sb.status !== 'running' || state.busy.has(id) || detailActionsPending.has(id);
  return button;
}

function cliStatusLabel(c) {
  if (!c) return '正在检测…';
  if (c.state === 'missing') return '未安装';
  if (c.state !== 'ready') return '需要检查';
  if (!c.probe) return '组件已安装';
  return c.probe.state !== 'proxy_ok' || c.probe.ip_error_class ? 'CLI 网络未通过' : '已就绪';
}

function renderCLIStatus() {
  const node = $('claude-cli-status'), summary = $('claude-cli-summary');
  if (!node || !summary || !detail.ai) return;
  summary.textContent = cliStatusLabel(detail.ai);
  const start = $('claude-open-code'), cwd = $('claude-cwd');
  if (start && cwd && detail.sb) start.replaceWith(claudeCodeLaunchButton(detail.sb, cwd));
  node.textContent = aiComponentSummary(detail.ai);
  const probe = detail.ai.probe;
  const bad = detail.ai.state !== 'ready' || (probe && (probe.state !== 'proxy_ok' || probe.ip_error_class));
  node.className = 'note' + (bad ? ' note-warn' : '');
}

function renderClaudeTab(body) {
  const catalog = detailCatalog;
  if (!detail.claude) {
    const box = loadingBox('读取 Claude 设置…');
    body.append(box);
    const id = detail.sb.id, turn = detailSeq;
    getJSON(`/api/sandboxes/${encodeURIComponent(id)}/claude`).then((view) => {
      if (detail.tab !== 'claude' || detail.sb?.id !== id || detailSeq !== turn || !box.isConnected) return;
      claudeApplyView(view);
      renderDetail();
    }).catch((err) => box.replaceChildren(noteBox('读取 Claude 设置失败：' + err.message, 'warn')));
    return;
  }
  const view = detail.claude;
  const desktopBox=noteBox('正在检查本机 Claude Desktop…');
  const showDesktop = hasFeature(detail.sb,'desktop');
  if (showDesktop) readDesktopStatus(detail.sb).then(st=>{
    if(desktopBox.isConnected)desktopBox.replaceWith(noteBox(desktopPackageHint(st),st.package_ready?'':'warn'));
  }).catch(()=>{if(desktopBox.isConnected)desktopBox.textContent='暂时无法检查本机 Claude Desktop。';});
  const entries = claudeEntryMap();
  const protectedSet = claudeProtectedSet();
  const forcedEnv = catalog.forced_env || {};

  // Keep the full diagnostics available without displacing launch controls.
  const summary = el('span',{id:'claude-cli-summary',class:'badge',role:'status',text:cliStatusLabel(detail.ai)});
  const aiBox = el('div', {
    class: 'note' + (detail.ai && detail.ai.state !== 'ready' ? ' note-warn' : ''),
    id: 'claude-cli-status',
    text: detail.ai ? aiComponentSummary(detail.ai) : '正在检测沙箱内 Claude Code CLI（版本、安装路径与依赖）…',
  });
  if (!detail.ai) {
    const sbId = detail.sb.id;
    const aiSeq = ++detailAISeq;
    const initial = state.clients?.get(sbId)?.probe;
    const full = detail.fullCheck;
    detail.fullCheck = false;
    const applyAI = (res) => {
      if (!detail.sb || detail.sb.id !== sbId || aiSeq !== detailAISeq) return;
      const component = (res && res.component) || res || {};
      const latest = state.clients?.get(sbId)?.probe;
      detail.ai = latest?.state && (!full || latest !== initial) ? {...component, probe:latest} : component;
      detail.aiLaunch = res && res.launch;
      renderCLIStatus();
    };
    getJSON(`/api/sandboxes/${encodeURIComponent(sbId)}/ai-components` + (full ? '' : '?network=skip'), 80000).then((res) => {
      applyAI(res || { component: { state: 'unknown', error: '服务端未返回检测结果' } });
    }).catch((err) => {
      applyAI({ component: { state: 'unknown', error: err.message } });
    });
  }

  const configDiagnostics = Array.isArray(view.diagnostics) ? view.diagnostics.filter(Boolean) : [];
  if (view.config_error && !configDiagnostics.includes(view.config_error)) configDiagnostics.unshift(view.config_error);
  if (configDiagnostics.length) {
    body.append(noteBox('Claude 历史配置存在错误，当前不会静默回退到默认目录或注入无效环境变量：\n' + configDiagnostics.map((x) => '• ' + x).join('\n'), 'warn'));
  }
  const policyPathText = view.path
    ? `按官方 settings.json 结构保存到 ${view.path}`
    : '配置目录无效：当前不会使用默认目录写入；请先在下方修复 CLAUDE_CONFIG_DIR 或 settings.json';
  const policyNote = noteBox(policyPathText+' · '+(view.running ? '保存后新会话生效' : '下次启动时生效'));
  const claudeCwd = el('input', { id: 'claude-cwd', type: 'text', value: '/workspace', placeholder: '/workspace 下的项目目录', autocomplete: 'off', spellcheck: 'false' });

  const rawBtn = actionButton(claudeUI.raw ? '返回分类视图' : '查看 JSON', () => {
    if (!claudeUI.raw) claudeUI.jsonText = view.settings_json || '';
    claudeUI.raw = !claudeUI.raw;
    renderDetail();
  });
  const resetAllBtn = actionButton('恢复默认设置', async () => {
    if (!await nativeConfirm('恢复默认设置', '恢复 Claude Code 默认设置？将清空自定义项，保留受保护的设置。')) return;
    if (!resetAllBtn.isConnected) return;
    await claudeSave({ action: 'reset' }, '已恢复默认设置');
  }, { danger: false });
  const openClaudeBtn = claudeCodeLaunchButton(detail.sb, claudeCwd);
  const openDesktopBtn = desktopLaunchButton(detail.sb);
  const retestBtn = actionButton('重新检测 Claude', () => {
    detail.ai = null;
    detail.aiLaunch = null;
    detail.fullCheck = true;
    renderDetail();
  });
  const fold = (title,...children) => el('details',{class:'cli-fold'},el('summary',{},title),...children);
  body.append(el('div',{class:'cli-tools'},
    el('div',{class:'cli-launch'},
      el('strong',{text:'Claude Code'}),summary,
      el('label',{class:'cli-folder'},'工作目录',claudeCwd),
      openClaudeBtn,showDesktop ? openDesktopBtn : null),
    el('div',{class:'diagnostic-only'},
      fold('检测结果与出口',el('div',{class:'detail-actions'},retestBtn),aiBox,showDesktop ? desktopBox : null,renderExitMonitorSection()))));

  window.renderLeeMCP?.(body);
  const envArea = el('textarea', { class: 'claude-json-editor', spellcheck: 'false', rows: 5, placeholder: 'KEY=VALUE，每行一个；例如 CLAUDE_CONFIG_DIR=/workspace/.claude-custom' });
  envArea.value = (view.env_vars || []).map((e) => `${e.key}=${e.value}`).join('\n');
  const saveEnvBtn = actionButton('保存沙箱环境变量', async () => {
    const envVars = [];
    for (const raw of envArea.value.split(/\r?\n/)) {
      const line = raw.trim();
      if (!line || line.startsWith('#')) continue;
      const cut = line.indexOf('=');
      if (cut <= 0) { toast('环境变量格式应为 KEY=VALUE：' + line, true); return; }
      envVars.push({ key: line.slice(0, cut).trim(), value: line.slice(cut + 1) });
    }
    const saved = await claudeSave({ action: 'env_vars', env_vars: envVars }, '已保存沙箱环境变量');
    if (saved) { detail.claude = saved; renderDetail(); }
  });
  body.append(fold('沙箱环境变量',policyNote,
    noteBox('仅作用于此沙箱。CLAUDE_CONFIG_DIR 请在此设置。密钥和接口地址不能写入 settings.json。此处的值会保存在本机数据库和沙箱内的私有文件中。'),
    envArea,
    el('div', { class: 'detail-actions' }, saveEnvBtn)));
  body.append(el('div',{class:'detail-actions claude-toolbar'},
    el('strong',{text:'Claude Code 配置'}),rawBtn,resetAllBtn));

  if (claudeUI.raw) {
    const area = el('textarea', { class: 'claude-json-editor', spellcheck: 'false', rows: 22 });
    area.value = claudeUI.jsonText || view.settings_json || '';
    area.addEventListener('input', () => { claudeUI.jsonText = area.value; });
    const saveBtn = actionButton('保存 JSON', async () => {
      let parsed;
      try {
        parsed = JSON.parse(area.value);
      } catch (err) {
        toast('JSON 格式错误：' + err.message, true);
        return;
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        toast('settings.json 必须是一个 JSON 对象', true);
        return;
      }
      await claudeSave({ action: 'save', settings: parsed }, 'settings.json 已保存');
    });
    const reloadBtn = actionButton('重新读取', () => {
      claudeUI.jsonText = view.settings_json || '';
      area.value = claudeUI.jsonText;
    });
    body.append(el('div', { class: 'claude-raw' },
      noteBox('凭据和代理设置受保护，不支持 permissions.defaultMode=auto。'),
      area,
      el('div', { class: 'detail-actions' }, saveBtn, reloadBtn)));
    claudeRedrawList = () => {
      const current = detail.claude;
      if (detail.tab === 'claude' && claudeUI.raw && current && current.settings_json) {
        claudeUI.jsonText = current.settings_json;
        area.value = current.settings_json;
      }
    };
    return;
  }

  const pane = el('div', { class: 'catalog-pane' });
  const nav = el('nav', { class: 'catalog-nav' });
  // The catalog is a separate JSON asset, outside the workspace script translation.
  const englishCategories = document.documentElement.lang === 'en-US' ? {
    permissions: 'Permissions and rules', sandbox: 'Command sandbox', env: 'Environment variables',
    model: 'Models and reasoning', sessions: 'Sessions and memory', tools: 'Tools, agents and MCP',
    privacy: 'Privacy and telemetry', interface: 'Interface', updates: 'Updates and plugins',
    advanced: 'Other official settings',
  } : {};
  const categoryTitle = key => key === 'common' ? '常用配置' : englishCategories[key] || catalog.categories[key] || key;
  const list = el('div', { class: 'catalog-list' });
  const searchInput = el('input', {
    type: 'text', id: 'catalog-search', placeholder: '搜索 key、名称或说明（跨全部分类）',
    value: claudeUI.search,
    oninput: (e) => { claudeUI.search = e.target.value; drawList(); },
  });
  const listHead = el('div', { class: 'catalog-list-head' });

  const items = () => (detail.claude && detail.claude.items) || {};

  const drawList = () => {
    const query = claudeUI.search.trim().toLowerCase();
    const current = detail.claude || {};
    const values = current.items || {};
    const scrollTop = list.scrollTop;
    list.replaceChildren();
    let entriesToDraw;
    let titleText;
    if (query) {
      entriesToDraw = claudeCatalogEntries().filter((entry) => {
        const hay = `${entry.path} ${entry.label || ''} ${entry.description || ''}`.toLowerCase();
        return hay.includes(query);
      });
      titleText = `搜索「${claudeUI.search.trim()}」：${entriesToDraw.length} 项`;
    } else {
      const category = claudeUI.category;
      if (category === 'common') {
        entriesToDraw = (catalog.common || []).map((p) => entries.get(p)).filter(Boolean);
      } else {
        entriesToDraw = claudeCatalogEntries().filter((e) => e.category === category);
        if (category === 'model') {
          entriesToDraw = [
            ...(catalog.specials || []).filter((e) => e.category === 'model'),
            ...(catalog.items || []).filter((e) => e.category === 'model'),
          ];
        }
      }
      titleText = `${categoryTitle(category)} · ${entriesToDraw.length} 项`;
    }
    listHead.textContent = titleText;
    if (!entriesToDraw.length) {
      list.append(el('p', { class: 'muted', text: '没有匹配的配置项' }));
    }
    for (const entry of entriesToDraw) {
      list.append(renderClaudeItem(entry, values, {
        protectedItem: protectedSet.has(entry.path),
      }));
    }
    list.scrollTop = scrollTop;
  };

  const drawNav = () => {
    nav.replaceChildren();
    const addEntry = (id, label, count) => {
      const active = claudeUI.category === id && !claudeUI.search.trim();
      nav.append(el('button', {
        type: 'button',
        class: 'catalog-cat' + (active ? ' is-active' : ''),
        onclick: () => {
          claudeUI.category = id;
          claudeUI.search = '';
          searchInput.value = '';
          drawNav();
          drawList();
        },
      }, el('span', { text: label }), el('span', { class: 'catalog-cat-count', text: String(count) })));
    };
    addEntry('common', categoryTitle('common'), (catalog.common || []).length);
    for (const c of catalog.order || []) {
      const count = (catalog.counts && catalog.counts[c] != null)
        ? catalog.counts[c]
        : (catalog.items || []).filter((e) => e.category === c).length;
      addEntry(c, categoryTitle(c), count);
    }
  };

  pane.append(nav, el('div', { class: 'catalog-main' },
    el('div', { class: 'catalog-search-row' }, searchInput, listHead),
    list));
  body.append(pane);

  claudeRedrawList = () => {
    if (detail.tab !== 'claude' || claudeUI.raw) return;
    drawList();
  };

  drawNav();
  drawList();
}

// renderClaudeItem draws one catalog entry as a card like 0.4.14: title, raw
// key, 已配置/未设置 badge, description, reset and the value editor.
function renderClaudeItem(entry, values, opts) {
  const catalog = detailCatalog;
  const path = entry.path;
  const o = opts || {};
  const has = Object.prototype.hasOwnProperty.call(values, path);
  const value = values[path];
  const forcedEnv = catalog.forced_env || {};
  const envName = path.startsWith('env.') && !path.slice(4).includes('.') ? path.slice(4) : '';
  const forcedValue = entry.forced_value !== undefined ? entry.forced_value : (envName && Object.prototype.hasOwnProperty.call(forcedEnv, envName) ? forcedEnv[envName] : undefined);
  const forced = entry.forced === true || forcedValue !== undefined;
  const protectedItem = !!o.protectedItem;
  const locked = forced || protectedItem;
  const enumValues = entry.enum || [];
  const isAutoMode = path === 'permissions.defaultMode';

  const change = (payload, okMsg) => {
    if (locked) return;
    return claudeSave(payload, okMsg);
  };
  const setValue = (v) => change({ action: 'set', path, value: v }, '已保存 ' + path);
  const resetValue = () => {
    if (locked) return;
    change({ action: 'delete', path }, '已重置 ' + path);
  };

  let control;
  if (entry.type === 'boolean') {
    const input = el('input', { type: 'checkbox', checked: !!value, disabled: locked });
    input.addEventListener('change', () => setValue(input.checked));
    control = el('label', { class: 'switch' }, input, el('span', { class: 'switch-track' }),
      el('span', { class: 'muted small', text: locked ? '已锁定' : (has ? (value ? '已启用' : '已关闭') : '未设置（默认关闭）') }));
  } else if (enumValues.length) {
    const select = el('select', { disabled: locked });
    if (!forced) select.append(el('option', { value: '', text: '未设置' }));
    for (const v of enumValues) {
      if (isAutoMode && v === 'auto') {
        select.append(el('option', { value: v, text: 'auto（沙箱模式不支持）', disabled: true }));
      } else {
        select.append(el('option', { value: v, text: v }));
      }
    }
    select.value = has ? String(value) : '';
    if (forced) select.value = String(forcedValue != null ? forcedValue : (has ? value : ''));
    select.addEventListener('change', () => {
      if (select.value === '') resetValue();
      else setValue(select.value);
    });
    control = select;
  } else if (entry.type === 'array') {
    const area = el('textarea', { rows: 3, disabled: locked, spellcheck: 'false', placeholder: '每行一条规则，或粘贴 JSON 数组' });
    if (has) {
      const arr = Array.isArray(value) ? value : [];
      area.value = arr.every((x) => typeof x === 'string') ? arr.join('\n') : JSON.stringify(value, null, 2);
    }
    area.addEventListener('change', () => {
      const text = area.value.trim();
      if (!text) { setValue([]); return; }
      if (text.startsWith('[')) {
        try {
          const parsed = JSON.parse(text);
          if (!Array.isArray(parsed)) throw new Error('不是数组');
          setValue(parsed);
          return;
        } catch (err) {
          toast('列表格式错误：' + err.message, true);
          return;
        }
      }
      setValue(area.value);
    });
    control = area;
  } else if (entry.type === 'object') {
    const area = el('textarea', { rows: 3, disabled: locked, spellcheck: 'false', placeholder: 'JSON 对象，例如 {"key": "value"}' });
    const initial = has ? value : (entry.suggested && typeof entry.suggested === 'object' ? entry.suggested : {});
    area.value = JSON.stringify(initial, null, 2);
    area.addEventListener('change', () => {
      try {
        const parsed = JSON.parse(area.value || '{}');
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('必须是 JSON 对象');
        setValue(parsed);
      } catch (err) {
        toast('对象格式错误：' + err.message, true);
      }
    });
    control = area;
  } else if (entry.type === 'integer' || entry.type === 'number') {
    const input = el('input', { type: 'number', step: entry.type === 'integer' ? '1' : 'any', disabled: locked, placeholder: entry.suggested == null ? '' : String(entry.suggested) });
    if (has && value != null && value !== '') input.value = String(value);
    input.addEventListener('change', () => {
      const raw = input.value.trim();
      if (raw === '') { resetValue(); return; }
      const num = Number(raw);
      if (!Number.isFinite(num) || (entry.type === 'integer' && !Number.isInteger(num))) {
        toast('请输入有效的' + (entry.type === 'integer' ? '整数' : '数字'), true);
        return;
      }
      setValue(num);
    });
    control = input;
  } else {
    const input = el('input', { type: 'text', disabled: locked, spellcheck: 'false', placeholder: entry.suggested == null ? '' : String(entry.suggested) });
    if (forced) input.value = String(forcedValue != null ? forcedValue : '');
    else if (has && value != null) input.value = typeof value === 'object' ? JSON.stringify(value) : String(value);
    input.addEventListener('change', () => setValue(input.value));
    control = input;
  }

  const badges = [];
  if (has) badges.push(el('span', { class: 'catalog-badge is-set', text: '已配置' }));
  else badges.push(el('span', { class: 'catalog-badge', text: '未设置' }));
  if (forced) badges.push(el('span', { class: 'catalog-badge is-forced', text: '只读' }));
  if (protectedItem) badges.push(el('span', { class: 'catalog-badge is-protected', text: '受保护' }));

  const head = el('div', { class: 'catalog-item-head' },
    el('div', { class: 'catalog-title' },
      el('strong', { class: 'catalog-label', text: entry.label || path }),
      el('code', { class: 'catalog-key', text: path }),
      ...badges),
    el('div', { class: 'catalog-item-actions' },
      has && !locked ? el('button', { type: 'button', class: 'btn btn-small', text: '重置', title: '从 settings.json 删除该项', onclick: resetValue }) : null));

  let hint = '';
  if (forced) hint = `固定值 · ${JSON.stringify(forcedValue)}`;
  else if (protectedItem) hint = '凭据或接口地址类设置，禁止写入沙箱 settings.json。';
  else if (isAutoMode) hint = 'auto 会把所有命令发到 Claude 服务器审核，沙箱模式不支持启用。';

  return el('div', { class: 'catalog-item' + (has ? ' is-set' : '') + (locked ? ' is-locked' : '') + (protectedItem ? ' is-forbidden' : '') + (forced ? ' is-forced' : '') },
    head,
    entry.description ? el('p', { class: 'catalog-desc', text: entry.description }) : null,
    hint ? el('p', { class: 'catalog-hint muted small', text: hint }) : null,
    el('div', { class: 'catalog-control' }, control));
}

// ---------- 浏览器 ----------
// Re-read only the local process state. Never open a window or start a public
// exit check on focus. A pre-launch read must not overwrite a newer result.
function bindBrowserStatus(node, id, draw, failed) {
  const turn = detailSeq, tab = detail.tab;
  const active = () => node.isConnected && $('detail-dialog').open && detailSeq === turn &&
    detail.tab === tab && detail.sb?.id === id && !document.hidden;
  let checking = false, repeat = false;
  node.refreshBrowser = async (fresh = false) => {
    if (document.hidden) return;
    if (checking) { if (fresh) repeat = true; return; }
    checking = true;
    try {
      do {
        repeat = false;
        try {
          const data = await getJSON('/api/sandboxes/' + encodeURIComponent(id) + '/browser?view=process');
          if (data?.browser?.sandbox_id !== id || typeof data.browser.open !== 'boolean') {
            throw new Error('无法核对当前沙箱的浏览器状态，请刷新后重试');
          }
          if (active() && !repeat) draw(data.browser);
        } catch (e) {
          if (active() && !repeat) failed(e);
        }
      } while (repeat && active());
    } finally { checking = false; }
  };
}

let browserStatusTimer = null;
function queueBrowserStatusRefresh(id = detail.sb?.id) {
  if (!id || document.hidden || !$('detail-dialog').open || detail.sb?.id !== id) return;
  const node = detail.tab === 'browser' ? $('browser-live-status') : detail.tab === 'overview' ? $('dash-cards') : null;
  if (!node?.refreshBrowser) return;
  const turn = detailSeq;
  clearTimeout(browserStatusTimer);
  browserStatusTimer = setTimeout(() => {
    if (node.isConnected && turn === detailSeq && detail.sb?.id === id && $('detail-dialog').open &&
        !document.hidden && !state.busy.has(id) && !detailActionsPending.has(id)) node.refreshBrowser(true);
  }, 60);
}
window.addEventListener('focus', () => queueBrowserStatusRefresh());
document.addEventListener('visibilitychange', () => queueBrowserStatusRefresh());

// browserLiveStatusSection 拉取 /browser 状态，展示 Open/Ready/Unknown/
// Pending(ClosePending)/Closing 与人工处理提示。仅追加展示，不改变既有字段。
function browserLiveStatusSection() {
  const id = detail.sb.id;
  let box = loadingBox('正在读取浏览器进程状态…');
  let previous;
  const sectionEl = section('实时进程状态', box);
  sectionEl.id = 'browser-live-status';
  bindBrowserStatus(sectionEl, id, st => {
    const snapshot = JSON.stringify([detail.sb.status, st.open, st.ready, st.unknown, st.pending, st.closing,
      st.phase, st.pid, st.operation_id, st.revision, st.state_updated_at, st.close_reason, st.state_persist_error]);
    if (snapshot === previous) return;
    const panel = browserStatusNode(st);
    const ready = st.open && st.ready && !st.closing && !st.pending && !st.unknown && st.phase !== 'failed';
    if (detail.sb.status === 'running' && ready) {
      const show = actionButton('显示浏览器', async () => {
        if (detail.sb?.id !== id || !panel.isConnected || show.disabled) return;
        show.disabled = true;
        try { await runDetailAction(id, 'browser-show'); }
        finally { show.disabled = false; }
      });
      show.id = 'browser-show-window';
      show.title = '显示已有窗口，不会新开或关闭窗口。';
      const open = actionButton('新开同指纹窗口', async () => {
        if (detail.sb?.id !== id || !panel.isConnected) return;
        await runDetailAction(id, 'browser');
      });
      open.id = 'browser-new-window';
      panel.append(el('div', {class:'detail-actions'}, show, open),
        el('p', {class:'muted small',text:'同一沙箱的窗口共享指纹、线路、书签和登录状态。不同沙箱使用独立资料。'}));
    }
    box.replaceWith(panel);
    box = panel;
    previous = snapshot;
  }, err => {
    previous = undefined;
    const warning = noteBox(err.message, 'warn');
    box.replaceWith(warning);
    box = warning;
  });
  sectionEl.refreshBrowser();
  return sectionEl;
}

function browserStatusNode(st) {
  const phase = st.phase || '';
  let label, color, hint;
  if (phase === 'failed') {
    label = '关闭失败 / 进程仍在（Failed）';
    color = '#dc2626';
    hint = '强制结束后仍无法确认退出，或结束操作失败。PID 与关闭状态已跨进程保留，清理数据、导入书签等操作仍被阻止。请在任务管理器核对该 PID 的可执行路径与命令行，确认后手动结束进程，或点击「重试关闭」。';
  } else if (st.closing || phase === 'closing') {
    label = '关闭中（Closing）';
    color = '#d97706';
    hint = '正在等待浏览器进程退出；若长时间未结束，请稍后刷新状态或人工核对 PID。';
  } else if (st.pending || phase === 'pending') {
    label = '关闭结果待确认（Pending）';
    color = '#dc2626';
    hint = '关闭等待期间无法确认进程退出或身份查询失败，PID 记录与关闭状态已持久化（重启程序/换进程仍可见）。为避免误杀或破坏资料，清理数据、导入书签等操作已被阻止。请在任务管理器核对该 PID 的可执行路径与命令行，确认后手动结束进程或点击「重试关闭」。';
  } else if (st.unknown) {
    label = '身份未知（Unknown）';
    color = '#dc2626';
    hint = '无法确认浏览器进程归属或退出状态，已阻止可能破坏正在使用资料的操作。请在任务管理器核对 PID/可执行路径；确认是残留记录后再手动处理。';
  } else if (st.closed) {
    label = '已关闭（Closed，关闭记录已清理）';
    color = '#16a34a';
  } else if (st.open && st.ready) {
    label = '运行中 · 工作台已连接';
    color = '#16a34a';
  } else if (st.open) {
    label = '运行中 · 工作台未连接';
    color = '#d97706';
  } else {
    label = '未运行（Closed）';
    color = '#6b7280';
  }
  const dot = el('span', {
    style: `display:inline-block;width:8px;height:8px;border-radius:50%;background:${color};margin-right:6px;vertical-align:middle`,
  });
  const wrap = el('div', { class: 'browser-status' });
  const row = el('div', { class: 'pair' },
    el('span', { class: 'pair-k', text: '进程状态' }),
    el('span', { class: 'pair-v' }, dot, el('span', { text: label })));
  wrap.append(el('div', { class: 'pairs' }, row));
  if (st.pid) {
    wrap.append(el('p', { class: 'muted small' + (hint ? '' : ' diagnostic-only'), text: `PID：${st.pid}` }));
  }
  if (st.operation_id || st.revision || st.state_updated_at || st.close_reason) {
    const meta = [];
    if (st.operation_id) meta.push(`关闭操作 ${String(st.operation_id).slice(0, 8)}`);
    if (st.revision) meta.push(`记录版本 r${st.revision}`);
    if (st.state_updated_at) meta.push(`更新于 ${st.state_updated_at}`);
    if (st.close_reason) meta.push(`原因：${st.close_reason}`);
    wrap.append(el('p', { class: 'muted small diagnostic-only', text: meta.join(' · ') }));
  }
  if (st.state_persist_error) {
    wrap.append(noteBox(
      '关闭状态未能持久化：' + st.state_persist_error +
      '。本次关闭结果可能无法跨进程/重启保留，PID 与资料保护仍可能生效；请检查浏览器目录的磁盘空间与写入权限后重试关闭。',
      'error'));
  }
  if (hint) {
    wrap.append(noteBox(hint, (st.pending || st.unknown || phase === 'failed') ? 'error' : 'warn'));
  }
  if (st.pending || phase === 'failed') {
    const retry = el('button', {
      type: 'button', class: 'btn btn-small', text: '重试关闭',
      title: '重新执行经身份校验的关闭流程；若进程仍存活或查询仍失败，状态会继续保留为 Pending/Failed'
    });
    retry.addEventListener('click', async () => {
      retry.disabled = true;
      const old = retry.textContent;
      retry.textContent = '正在关闭…';
      try {
        await postJSON(`/api/sandboxes/${encodeURIComponent(detail.sb.id)}/browser/close`, {});
        toast('关闭请求已完成，正在刷新状态');
      } catch (err) {
        toast('关闭仍未确认：' + ((err && err.message) || err), true);
      } finally {
        retry.disabled = false;
        retry.textContent = old;
        renderDetail();
      }
    });
    wrap.append(el('div', { class: 'detail-actions' }, retry));
  }
  return wrap;
}

const browserCheckRunning = new Map();

function browserCheckScope(sb) {
  return JSON.stringify([sb.status, sb.egress_id, sb.egress, sb.locale, sb.timezone]);
}

function refreshBrowserCheck(sb) {
  const active = browserCheckRunning.get(sb.id);
  if (active) active.invalid = true;
  if (detail.tab !== 'browser' || detail.sb?.id !== sb.id) return;
  $('browser-check-panel')?.replaceWith(browserCheckSection(sb));
  $('browser-live-status')?.replaceWith(browserLiveStatusSection());
}

function browserPageReasons() {
  return {
    empty_response: '连接已关闭，站点未返回应答', timeout: '浏览器报告连接超时',
    observation_timeout: '核验时间内未收到导航结果', document_unavailable: '已收到导航结果，页面仍不可读',
    certificate_error: '站点证书校验失败', tls_failed: 'TLS 握手失败',
    proxy_failed: '代理连接或隧道建立失败', auth_failed: '代理认证失败',
    dns_failed: 'DNS 解析失败', connection_failed: '连接失败或中断',
    blocked: '浏览器报告请求被拦截', cancelled: '导航已取消',
    http_error: '页面请求未成功', navigation_failed: '浏览器导航失败',
    inspection_failed: '无法读取浏览器检查结果',
  };
}

function browserCheckDetails(data, extended = false) {
  const labels = {
    matched: '出口、语言和时区均匹配',
    mixed_family: 'IP 地址类型不同，无法比较',
    different: '出口地址不一致',
    no_document: '未取得页面应答',
    invalid_document: '页面未返回有效的纯文本地址',
    http_error: '页面请求未成功',
    no_baseline: '页面有效，缺少独立出口结果',
    settings_changed: '语言或时区与沙箱不同',
  };
  const refused = {401:'站点要求认证', 403:'站点拒绝请求', 407:'代理要求认证', 429:'站点限流'};
  const pageReasons = browserPageReasons();
  const reasons = {
    timeout: '基准查询超时', cancelled: '已取消', probe_unavailable: '基准查询不可用',
    proxy_absent: '代理端口不可用', protocol_error: '代理协议异常',
    proxy_unverified: '无法确认代理归属或所选线路',
    auth_failed: '代理认证失败', auth_required: '代理要求认证', auth_open: '代理未强制认证',
    dns_failed: 'DNS 解析失败', tls_failed: 'TLS 握手或证书校验失败',
    upstream_unreachable: '上游未返回可用结果', response_mismatch: '基准响应不符合要求',
    origin_rejected: '站点拒绝请求',
  };
  const wrap = el('div', { class: 'pairs' });
  const names = ['api.ipify.org', 'ipinfo.io'];
  if (extended) names.push('ifconfig.me', 'icanhazip.com', 'ifconfig.co');
  const pages = Array.isArray(data.pages) ? data.pages : [];
  const baseline = data.baseline_ok === true;
  // The backend validates a plain-text public IP before comparing locale, zone and exit.
  const hasIP = new Set(['matched','different','mixed_family','settings_changed','no_baseline']);
  const valid = names.filter((_,i) => pages[i]?.http === 200 && hasIP.has(pages[i].state)).length;
  const matched = names.filter((_,i) => pages[i]?.http === 200 && pages[i].state === 'matched').length;
  const complete = data.ok === true && baseline && data.state === 'matched' &&
    pages.length === names.length && matched === names.length;
  const header = complete ? (extended ? '五页均通过，出口与沙箱一致' : '两页均通过，出口与沙箱一致') :
    (data.state === 'different' || data.state === 'mixed_family') ? labels[data.state] : '未能核实全部页面';
  const summary = [header, '有效页面' + ' ' + valid + '/' + names.length,
    baseline ? '基准匹配' + ' ' + matched + '/' + names.length : '暂无法与基准比对'];
  const reason = Object.hasOwn(reasons, data.baseline_error) ? reasons[data.baseline_error] : '未核实';
  const info = [baseline ? '已核实' : reason];
  if (Number.isInteger(data.baseline_attempts) && data.baseline_attempts >= 0)
    info.push('基准请求次数' + ' ' + data.baseline_attempts);
  wrap.append(pair('独立代理检测', info.join(' · ')));
  names.forEach((name, i) => {
    const item = pages[i] || {};
    const http = Number.isInteger(item.http) && item.http >= 100 && item.http <= 599 ? item.http : 0;
    let label = Object.hasOwn(labels, item.state) ? labels[item.state] : '未核实';
    if (http && http !== 200) label = refused[http] || labels.http_error;
    else if (item.state === 'no_document' && Object.hasOwn(pageReasons, item.error_class)) label = pageReasons[item.error_class];
    else if (!http && hasIP.has(item.state)) label = '未核实';
    else if (!baseline && item.state === 'matched') label = labels.no_baseline;
    const meta = [label];
    if (http) meta.push('HTTP ' + http);
    if (Number.isInteger(item.first_ms) && item.first_ms > 0) meta.push('首字节' + ' ' + item.first_ms + ' ms');
    else if (Number.isInteger(item.navigation_ms) && item.navigation_ms > 0) meta.push('导航耗时' + ' ' + item.navigation_ms + ' ms');
    if (item.retried === true) {
      meta.push('首次导航超时，已重试一次');
      if (Number.isSafeInteger(item.first_timeout_ms) && item.first_timeout_ms > 0)
        meta.push('首次等待' + ' ' + item.first_timeout_ms + ' ms');
    }
    wrap.append(pair(name, meta.join(' · ')));
  });
  const when = data.checked_at ? new Date(data.checked_at).toLocaleTimeString() : '';
  wrap.append(pair('检测时间', [when, data.engine ? 'Chromium ' + data.engine : ''].filter(Boolean).join(' · ')));
  if (Number.isInteger(data.elapsed_ms) && data.elapsed_ms >= 0)
    wrap.append(pair('检查总耗时', data.elapsed_ms + ' ms'));
  return el('div', {class:'browser-check-result'}, noteBox(summary.join(' · '), complete ? '' : 'warn'), wrap);
}

// The API supplies a redacted message in Chinese. Translate structured
// failures by code only, without copying arbitrary transport text to English.
function browserCheckFailureMessage(data, fallback = '', extended = false) {
  // Only the check's fixed targets and locally known reason codes may be
  // rendered here. A Chromium error page cannot supply a URL or a result.
  if (data?.error_class === 'document_changed' && (data.document_reason || data.failed_page != null)) {
    const sites = ['api.ipify.org','ipinfo.io','ifconfig.me','icanhazip.com','ifconfig.co'];
    const reasons = {
      target_missing: '检测标签已关闭或丢失，请重新检测。',
      target_changed: '检测标签离开了指定网址，请重新检测。',
      duplicate_target: '出现了重复的检测标签，请重新检测。',
      target_replaced: '检测标签已被替换，请重新检测。',
      error_page_unverified: '无法确认浏览器错误页对应的请求，请重新检测。',
      error_page: '浏览器显示了错误页，未核实出口。',
      http_status_changed: '检测页的 HTTP 状态已变化，请重新检测。',
      document_invalid: '检测页缺少有效的文档标记，请重新检测。',
      document_changed: '检测过程中页面内容发生变化，请重新检测。',
      navigation_conflict: '页面与导航结果不一致，请重新检测。',
    };
    const cause = data.document_reason;
    const known = typeof cause === 'string' && Object.hasOwn(reasons, cause);
    const page = data.failed_page;
    const validSite = known && Number.isInteger(page) && page >= 1 && page <= (extended ? 5 : 2);
    const parts = [];
    if (validSite) parts.push(sites[page - 1]);
    if (validSite && cause === 'error_page' && typeof data.navigation_error_class === 'string' &&
        ['empty_response','certificate_error','tls_failed','proxy_failed','auth_failed','dns_failed',
         'connection_failed','blocked','cancelled','http_error'].includes(data.navigation_error_class) &&
        Number.isSafeInteger(data.navigation_ms) && data.navigation_ms > 0 && data.navigation_ms <= 70000) {
      parts.push(browserPageReasons()[data.navigation_error_class], '导航耗时' + ' ' + data.navigation_ms + ' ms');
    }
    parts.push(known ? reasons[cause] : '检测中止，未核实全部页面。');
    if (Number.isSafeInteger(data.elapsed_ms) && data.elapsed_ms >= 0) parts.push('检查总耗时' + ' ' + data.elapsed_ms + ' ms');
    return parts.join(' · ');
  }
  const english = /^en(?:-|$)/i.test(globalThis.document?.documentElement?.lang || '');
  if (!english && typeof data?.error === 'string' && data.error) return data.error;
  if (!english && fallback) return fallback;
  const phases = {
    check: '浏览器检查',
    platform: '系统支持',
    sandbox: '读取沙箱',
    busy: '检查队列',
    ports: '读取端口',
    settings: '沙箱运行状态',
    engine: '核对 Chromium 内核',
    route: '核对当前代理',
    egress: '读取所选出口',
    relay: '核对转发进程',
    profile: '临时资料目录',
    extensions: '初始化临时扩展',
    preferences: '初始化浏览器偏好',
    launch_settings: '检查启动参数',
    before_launch: '启动前复核线路',
    launch: '启动临时浏览器',
    ownership: '核对浏览器归属',
    after_launch: '启动后复核线路',
    navigation: '检测页导航',
    retry: '检测页复测',
    baseline: '独立代理检测',
    after_navigation: '导航后复核线路',
    locale: '语言和时区服务',
    snapshot: '读取最终页面',
    before_report: '生成报告前复核线路',
    report: '检查报告',
  };
  const reasons = {
    unsupported: '此项检查仅适用于 Windows。',
    sandbox_unavailable: '无法读取沙箱，请重新选择沙箱。',
    busy: '检查仍在进行，请等待本次检查结束。',
    ports_unavailable: '无法读取代理端口，请检查沙箱是否已启动。',
    not_running: '请选择出口并启动沙箱。',
    engine_unavailable: '无法确认浏览器内核，请在环境设置中核对已安装的版本。',
    proxy_unverified: '无法确认代理归属，请核对所选线路并在总览中重启网络组件。',
    probe_unavailable: '未取得检测结果，请核对出口线路后重试。',
    profile_failed: '无法初始化临时资料，请检查磁盘剩余空间和临时目录权限。',
    port_unavailable: '无法分配本地端口，请稍后重试。',
    settings_invalid: '启动参数无效，请检查沙箱语言、时区和代理。',
    binding_changed: '无法复核沙箱设置或线路，请在设置稳定后重新检查。',
    launch_failed: '临时浏览器未能启动，请检查 Chromium 安装和沙箱设置。',
    owner_unverified: '无法确认浏览器归属，请重新发起检查。',
    endpoint_unavailable: '临时浏览器尚未就绪，请稍后重试。',
    connection_failed: '无法连接临时浏览器，请重新发起检查。',
    navigation_failed: '检测页未能加载，请检查线路后重试。',
    locale_unavailable: '无法核实语言和时区服务，请检查沙箱语言和时区。',
    inspection_failed: '未能读取检测页，请重新发起检查。',
    invalid_report: '检测结果不完整，请重新发起检查。',
    timeout: '检测超时，请确认线路可用后重试。',
    cancelled: '检测已取消，需要时可重新检查。',
    document_changed: '检测页已关闭或发生跳转，请重新发起检查。',
    browser_exited: '临时浏览器提前退出，请检查内核后重试。',
    access_denied: '访问被拒绝，请检查当前账户的文件和目录权限。',
  };
  const pick = (table, key, other) => typeof key === 'string' && Object.hasOwn(table, key) ? table[key] : other;
  const parts = [pick(phases, data?.phase, '浏览器检测失败')];
  if (Number.isSafeInteger(data?.elapsed_ms) && data.elapsed_ms >= 0) parts.push(data.elapsed_ms + ' ms');
  parts.push(pick(reasons, data?.error_class, '未取得完整结果，请刷新后重试。'));
  return parts.join(' · ');
}

function browserCheckSection(sb) {
  const id = sb.id, seq = detailSeq;
  const status = el('div', {role:'status','aria-live':'polite'});
  const button = el('button', {type:'button',class:'btn btn-small',text:'实测两个页面',disabled:sb.status !== 'running'});
  const more = el('button', {type:'button',class:'btn btn-small',text:'五站交叉核验',disabled:sb.status !== 'running'});
  async function show(check) {
    button.disabled = more.disabled = true;
    status.replaceChildren(noteBox(check.invalid ? '沙箱状态或设置已更改，等待上次检查结束后可重新检查。' : '正在核对真实页面和沙箱代理，请稍候…'));
    const current = () => detailSeq === seq && detail.sb?.id === id && detail.tab === 'browser' && status.isConnected;
    const canDisplay = () => current() && detail.sb.status === 'running' && !check.invalid && check.scope === browserCheckScope(detail.sb);
    try {
      const data = await check.pending;
      if (canDisplay()) {
        const failed = data?.state === 'incomplete' && !data.pages?.length;
        status.replaceChildren(failed ? noteBox(browserCheckFailureMessage(data,'',check.extended), 'error') : browserCheckDetails(data, check.extended));
      }
    } catch (err) {
      if (canDisplay()) status.replaceChildren(noteBox(browserCheckFailureMessage(err.payload, err.message, check.extended), 'error'));
    } finally {
      if (browserCheckRunning.get(id) === check) browserCheckRunning.delete(id);
      if (current()) {
        if (!canDisplay()) status.replaceChildren();
        button.disabled = more.disabled = detail.sb.status !== 'running';
      }
    }
  }
  function start(extended) {
    if (!status.isConnected || detail.sb?.id !== id || detailSeq !== seq || detail.sb.status !== 'running' || browserCheckRunning.has(id)) return;
    const payload = extended ? {confirm:true,extended:true} : {confirm:true};
    const check = {pending:postJSON('/api/sandboxes/' + encodeURIComponent(id) + '/browser/check', payload), invalid:false, extended, scope:browserCheckScope(detail.sb)};
    browserCheckRunning.set(id, check);
    show(check);
  }
  button.addEventListener('click', () => start(false));
  more.addEventListener('click', () => start(true));
  const active = browserCheckRunning.get(id);
  if (active) {
    // A new run of this sandbox cannot inherit a result from before it stopped.
    if (active.scope !== browserCheckScope(sb)) active.invalid = true;
    if (sb.status !== 'running') active.invalid = true;
    else show(active);
  }
  const panel = section('浏览器出口实测',noteBox(sb.status === 'running' ?
    '使用独立的临时资料，经过本沙箱代理访问 api.ipify.org 和 ipinfo.io 并与独立查询对照。不会读取现有标签、登录状态或历史记录。' +
    ' 五站核验额外访问 ifconfig.me、icanhazip.com 和 ifconfig.co。' +
    ' 仅当首次导航超时且未收到页面时，才会单独重试该检测页一次。其他检测页不会重复请求。' :
    '请先启动沙箱再实测浏览器。'),el('div',{class:'detail-actions'},button,more),status);
  panel.id = 'browser-check-panel';
  return panel;
}

function renderBrowserTab(body) {
  const id = detail.sb.id, turn = detailSeq;
  const google = actionButton('登录 Google 账号', () => {
    if (!google.isConnected || google.disabled || detailSeq !== turn || detail.sb?.id !== id || detail.tab !== 'browser') return;
    return runDetailAction(id,'browser-google');
  });
  google.id = 'browser-google';
  google.title = '在沙箱浏览器中打开 Google 账号网页，不开启 Chrome 同步。';
  const startOnDemand = globalThis.leeOnMac && detail.sb.web_only === true && detail.sb.status === 'stopped';
  google.disabled = (!startOnDemand && detail.sb.status !== 'running') || state.busy.has(id) || detailActionsPending.has(id);
  body.append(browserLiveStatusSection(), el('div',{class:'detail-actions'},google),
    el('div',{class:'diagnostic-only'},browserCheckSection(detail.sb)));
  if (globalThis.leeOnMac) {
    body.append(noteBox('默认使用内置 Chromium，书签和登录状态按沙箱分开保存。'));
    return;
  }
  const b = detail.settings.browser;
  if (!b) {
    body.append(el('div',{class:'diagnostic-only'},noteBox('尚未生成指纹档案：首次打开浏览器时按出口检测结果生成。')));
    return;
  }
  const profile = b.profile || b;
  const identity = profile.identity || {};
  const pairs = el('div', { class: 'pairs' });
  const walk = (obj, prefix) => {
    for (const [k, v] of Object.entries(obj)) {
      if (v && typeof v === 'object' && !Array.isArray(v)) { walk(v, prefix + k + '.'); continue; }
      if (v === undefined || v === null || v === '') continue;
      const value = Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : v;
      pairs.append(pair(BROWSER_LABEL[k] || k, value, prefix + k));
    }
  };
  walk({
    fingerprint_platform: identity.platform,
    fingerprint_seed: identity.fingerprint_seed,
    language: identity.language,
    locale: identity.locale,
    timezone: identity.timezone,
    webrtc_policy: b.webrtc_policy || (profile.network && profile.network.disable_webrtc_non_proxy ? 'disable_non_proxied_udp' : ''),
  }, '');
  for (const [title, part] of [['身份', profile.identity], ['出口', profile.egress], ['设备', profile.device], ['网络', profile.network], ['指纹面', profile.fingerprint_surfaces], ['内核', profile.engine]]) {
    if (part) { pairs.append(el('div', { class: 'pair-sep', text: title })); walk(part, ''); }
  }
  body.append(el('div',{class:'diagnostic-only'},section('指纹摘要', pairs)));
  const rotate = el('button', { type: 'button', class: 'btn btn-small', text: '轮换指纹并重置资料', title: '生成新的随机种子并重置该沙箱浏览器资料（需先关闭浏览器）' });
  rotate.addEventListener('click', async () => {
    if (!await nativeConfirm('轮换指纹并重置资料', '轮换指纹将生成新的随机设备指纹，并清空该沙箱浏览器的登录状态、缓存与站点数据（书签保留）。继续？')) return;
    if (!rotate.isConnected) return;
    rotate.disabled = true;
    const old = rotate.textContent;
    rotate.textContent = '正在轮换…';
    try {
      const res = await postJSON(`/api/sandboxes/${encodeURIComponent(detail.sb.id)}/browser/fingerprint/rotate`, { confirm: true, keep_bookmarks: true });
      toast((res && res.message) || '已轮换浏览器指纹');
      const data = await getJSON(`/api/sandboxes/${encodeURIComponent(detail.sb.id)}/settings`);
      if (detail.sb && data && data.settings) detail.settings = data.settings;
      renderDetail();
    } catch (err) {
      toast('轮换失败：' + ((err && err.message) || err), true);
    } finally {
      rotate.disabled = false;
      rotate.textContent = old;
    }
  });
  body.append(el('div', { class: 'detail-actions' }, rotate));
}

// ---------- 环境设置 ----------
function renderMacSandboxMode(body) {
  const {id,web_only:webOnly} = detail.sb;
  const turn = detailSeq;
  const hint = el('span',{class:'muted small'});
  const live = () => state.sandboxes.find(item=>item.id===id);
  const blocked = () => {
    const sb = live();
    if (!sb || !!sb.web_only !== !!webOnly || sb.status !== 'stopped') return '停止后可切换模式';
    if (webOnly && !state.env?.ready) return '需要可用的 Lima 虚拟机';
    if (!webOnly && !macBrowserReady()) return '请核对 Lima 与内置组件。';
    return '';
  };
  const current = () => button.isConnected && detailSeq===turn && detail.sb?.id===id && detail.tab==='environment' &&
    !state.busy.has(id) && !detailActionsPending.has(id) && !blocked();
  const button = actionButton(webOnly ? '启用完整沙箱' : '切换为仅浏览器', async () => {
    if (!current()) return;
    if (webOnly) return openFeatureDialog(live());
    if (!await nativeConfirm('切换为仅浏览器', '切换后只启动浏览器网络，终端和目录映射将停用。继续吗？') || !current()) return;
    detailActionsPending.add(id);
    syncDetailHeader();
    renderSandboxes();
    try {
      await postJSON('/api/sandboxes/'+encodeURIComponent(id)+'/features',{browser_only:true});
      await refresh();
      toast('已切换为仅浏览器');
    } catch (err) { toast(err.message,true); }
    finally {
      detailActionsPending.delete(id);
      renderSandboxes();
      if (detail.sb?.id===id && $('detail-dialog').open) syncDetailHeader();
    }
  });
  button.id = 'detail-mode-switch';
  button.updateMode = () => {
    const reason = blocked();
    button.disabled = !!reason || state.busy.has(id) || detailActionsPending.has(id);
    hint.textContent = reason || '';
  };
  button.updateMode();
  body.append(section('运行模式', el('div',{class:'detail-actions'},
    el('strong',{text:webOnly ? '仅浏览器' : '完整沙箱'}),button,hint)));
}

// Lima VM allocations are independent of the startup checks in Lifecycle.
function renderMacVMResources(body) {
  if (!globalThis.leeOnMac || detail.sb.web_only) return;
  const id = detail.sb.id, turn = detailSeq;
  const url = '/api/sandboxes/' + encodeURIComponent(id) + '/vm-resources';
  const number = () => el('input',{type:'number',min:1,step:1,disabled:true,inputmode:'numeric'});
  const cpu = number(), memory = number();
  const note = el('span',{class:'small muted',role:'status','aria-live':'polite'});
  const save = actionButton('保存分配',submit,{primary:true});
  const retry = actionButton('重新读取',load);
  const box = section('虚拟机资源',el('div',{class:'fields vm-limits'},
    el('label',{},'CPU 核数',cpu),el('label',{},'内存（GiB）',memory),save,retry,note));
  box.id = 'vm-resources';
  body.append(box);
  let data, status, request = 0, saving = false;
  const live = () => state.sandboxes.find(item=>item.id===id);
  const current = seq => {
    const sb = live();
    return seq===request && turn===detailSeq && box.isConnected && $('detail-dialog').open &&
      detail.sb?.id===id && detail.tab==='environment' && sb && !sb.web_only && status===sb.status;
  };
  const editable = () => data?.editable === true && status==='stopped' && !saving &&
    !state.busy.has(id) && !detailActionsPending.has(id);
  const positive = n => Number.isSafeInteger(n) && n>=1;
  function controls() {
    save.hidden = status!=='stopped' || !data?.editable;
    save.disabled = cpu.disabled = memory.disabled = !editable();
  }
  function draw(vm) {
    const running = status==='running';
    const cpus = running ? vm?.active_cpus : vm?.cpus;
    const gib = running ? vm?.active_memory_gib : vm?.memory_gib;
    if (![cpus,gib,vm?.cpus,vm?.memory_gib,vm?.max_cpus,vm?.max_memory_gib].every(positive)) {
      throw new Error('无法确认虚拟机资源，请重新读取。');
    }
    data = vm;
    cpu.value = String(cpus); memory.value = String(gib);
    cpu.max = String(vm.max_cpus); memory.max = String(vm.max_memory_gib);
    const unconfirmed = status==='stopped' && vm.editable!==true;
    note.textContent = unconfirmed ? '尚未确认虚拟机已停止' :
      vm.pending ? '下次启动生效' + (running ? ' · ' + vm.cpus + ' CPU · ' + vm.memory_gib + ' GiB' : '') :
      status==='stopped' ? '下次启动生效' : '停止后可调整资源';
    retry.hidden = !unconfirmed;
    controls();
  }
  async function load() {
    if (saving) return;
    const seq = ++request;
    status = live()?.status;
    data = null;
    cpu.value = memory.value = '';
    retry.hidden = true;
    note.textContent = '正在读取虚拟机资源…';
    controls();
    try {
      const response = await getJSON(url,15000);
      if (current(seq)) draw(response.resources);
    } catch {
      if (current(seq)) { retry.hidden=false; note.textContent='无法确认虚拟机资源，请重新读取。'; }
    }
  }
  async function submit() {
    if (!current(request) || !editable()) return;
    for (const field of [cpu,memory]) {
      const val = Number(field.value);
      if (!/^[0-9]+$/.test(field.value) || !positive(val) || val>Number(field.max)) {
        note.textContent = '请输入范围内的整数' + ' · 1–' + field.max;
        field.focus();
        return;
      }
    }
    const seq = ++request;
    const payload = {cpus:Number(cpu.value), memory_gib:Number(memory.value)};
    saving = true;
    detailActionsPending.add(id);
    controls();
    syncDetailHeader();
    renderSandboxes();
    note.textContent = '正在保存…';
    const abort = new AbortController(), timer=setTimeout(()=>abort.abort(),15000);
    try {
      const result = await fetch(url,{method:'PUT',headers:apiHeaders({'Content-Type':'application/json'}),
        body:JSON.stringify(payload),signal:abort.signal});
      if (!result.ok) throw new Error();
      const {resources} = await result.json();
      if (!current(seq)) return;
      if (resources?.cpus!==payload.cpus || resources?.memory_gib!==payload.memory_gib) throw new Error();
      draw(resources);
      note.textContent = resources.pending ? '已保存，下次启动生效' : '已保存';
    } catch {
      if (current(seq)) { data=null; retry.hidden=false; note.textContent='未确认保存结果，请重新读取。'; }
    } finally {
      clearTimeout(timer);
      saving = false;
      detailActionsPending.delete(id);
      renderSandboxes();
      if (detail.sb?.id===id && $('detail-dialog').open) syncDetailHeader();
    }
  }
  box.updateStatus = () => status!==live()?.status ? load() : controls();
  return load();
}

function desktopProxyWarning() {
  return '官方客户端代理使用当前沙箱的线路。没有系统层限网，辅助进程可能直连。客户端仍可使用本机应用目录和钥匙串。';
}

function renderDesktopMode(body) {
  if (!globalThis.leeOnAppleSilicon || detail.sb.web_only) return;
  const sb = detail.sb, id = sb.id, turn = detailSeq;
  const proxy = usesDesktopProxy(sb);
  const mode = proxy ? 'strict' : 'official_proxy';
  const status = el('span',{class:'muted small',role:'status'});
  const current = () => detailSeq === turn && detail.tab === 'environment' && detail.sb?.id === id &&
    state.selectedId === id && $('detail-dialog').open && state.sandboxes.some(live =>
      live.id === id && live.created_at === sb.created_at && !live.web_only && usesDesktopProxy(live) === proxy);
  const busy = () => state.busy.has(id) || detailActionsPending.has(id) || state.envBusy;
  // Enabling proxy mode requires the native confirmation in the server.
  // No optimistic mode change, client restart, installation or profile reset.
  const button = actionButton(proxy ? '恢复严格隔离' : '启用官方客户端代理…',async()=>{
    if (!button.isConnected || button.disabled || !current() || busy()) return;
    detailActionsPending.add(id);
    button.disabled = true;
    syncDetailHeader();
    renderSandboxes();
    try {
      const result = await postJSON('/api/sandboxes/'+encodeURIComponent(id)+'/desktop-mode',{mode,confirm:true});
      if (result?.sandbox_id !== id || result.desktop_mode !== mode) throw new Error('未确认连接模式，请刷新后重试。');
      // A separate egress-list read can fail after native confirmation.
      // Preserve the server's choice only for the original sandbox generation.
      state.sandboxes = state.sandboxes.map(live =>
        live.id === id && live.created_at === sb.created_at && !live.web_only && usesDesktopProxy(live) === proxy
          ? {...live,desktop_mode:mode} : live);
      state.desktopAudits?.delete(id);
      try { await refresh(); }
      catch { if (state.selectedId === id) toast('连接模式已保存，请刷新列表。',true); }
    } catch (err) {
      if (current()) toast(err.message,true);
    } finally {
      detailActionsPending.delete(id);
      renderSandboxes();
      if (detail.sb?.id === id && $('detail-dialog').open) syncDetailHeader();
    }
  });
  button.id = 'desktop-mode-switch';
  let checking = false;
  const check = actionButton('重新检测',async()=>{
    if (!check.isConnected || check.disabled || !current() || busy()) return;
    checking = check.disabled = true;
    try { await readDesktopStatus(sb); }
    catch (err) { if (current()) toast(err.message,true); }
    finally { checking = false; if (current()) button.updateMode(); }
  });
  button.updateMode = () => {
    button.disabled = check.disabled = !!busy() || checking;
  };
  bindDesktopStatus(status,blocked=>{
    status.textContent = blocked?.label || (proxy && !hasFeature(sb,'desktop') ? '在「添加功能」中启用桌面版' : '');
    status.title = blocked?.hint || '';
    check.hidden = !blocked?.retry;
    button.updateMode();
  },sb);
  body.append(section('桌面版连接',
    el('div',{class:'client-row'},el('strong',{text:proxy ? '官方客户端代理' : '严格隔离（默认）'}),status,check,button),
    noteBox(proxy ? desktopProxyWarning() : '严格隔离要求系统限制网络连接。切换前请完全退出此沙箱的 Claude Desktop。',proxy?'warn':''),
    !proxy ? noteBox(desktopProxyWarning(),'warn') : null));
}

function renderEnvironmentTab(body) {
  const s = detail.settings;
  if (globalThis.leeOnMac) {
    renderDesktopMode(body);
    renderMacSandboxMode(body);
    renderMacVMResources(body);
  }
  const country = el('select', { id: 'env-country' });
  const timezone = el('select', { id: 'env-timezone' });
  const locale = el('select', { id: 'env-locale' });
  const tzCustom = el('input', { type: 'text', id: 'env-timezone-custom', hidden: '', placeholder: '自定义 IANA 时区，如 Europe/Warsaw', autocomplete: 'off', spellcheck: 'false' });
  const locCustom = el('input', { type: 'text', id: 'env-locale-custom', hidden: '', placeholder: '自定义 locale，如 pl_PL.UTF-8', autocomplete: 'off', spellcheck: 'false' });
  setupGeoPicker(country, timezone, locale, tzCustom, locCustom, s.timezone, s.locale);
  const status = el('span', { class: 'muted small', role: 'status', text: detail.localeNotice || '' });
  body.append(section('语言与时区',
    noteBox(globalThis.leeOnMac && detail.sb.web_only ? '按国家选择时区和语言，也可以选「自定义」手动填写。' : '按国家选择时区和语言，也可以选「自定义」手动填写。已打开的 SSH 终端请重新连接。'),
    el('div', { class: 'fields' },
      el('label', {}, '国家/地区', country),
      el('label', {}, '时区', timezone),
      tzCustom,
      el('label', {}, '语言', locale),
      locCustom),
    el('div', { class: 'detail-actions' },
      actionButton('保存并立即应用', async () => {
        const tz = geoPickerValue(timezone, tzCustom);
        const loc = geoPickerValue(locale, locCustom);
        if (!tz || !loc) { toast('请填写自定义时区和语言，或改选下拉项', true); return; }
        status.textContent = '正在应用…';
        try {
          await saveDetail({ locale: loc, timezone: tz });
        } catch (err) {
          status.textContent = '';
          toast('保存失败：' + err.message, true);
        }
      }),
      status)));
  if (!globalThis.leeOnMac && hasFeature(detail.sb,'terminal')) renderTerminalPreferences(body);
}

function renderTerminalPreferences(body) {
  const box = loadingBox();
  const url = '/api/sandboxes/' + encodeURIComponent(detail.sb.id) + '/terminal/preferences';
  body.append(box);
  const refresh = () => loadFeature(box, url, (prefs) => {
    const select = el('select', {id:'terminal-host'},
      el('option', {value:'auto'}, '自动（优先 Windows Terminal）'),
      el('option', {value:'powershell'}, 'Windows PowerShell'),
      el('option', {value:'cmd'}, 'CMD'));
    select.value = prefs.mode;
    select.addEventListener('change', async () => {
      select.disabled = true;
      try {
        const saved = await postJSON(url, {mode:select.value});
        prefs.mode = saved.mode;
        if (box.isConnected) toast('已保存，下次打开终端时生效。');
      } catch (err) {
        select.value = prefs.mode;
        if (box.isConnected) toast(err.message, true);
      } finally { select.disabled = false; }
    });
    const row = el('div', {class:'detail-actions'}, el('label', {for:'terminal-host'}, '打开方式'), select);
    const card = section('隔离终端', row);
    if (!prefs.windows_terminal) {
      card.append(noteBox('未检测到 Windows Terminal，自动模式将优先使用系统自带的 PowerShell。'),
        el('div', {class:'detail-actions'},
          actionButton('安装 Windows Terminal', async () => {
            try { await postJSON(url, {install:true}); }
            catch (err) { toast(err.message, true); }
          }),
          actionButton('重新检测终端', refresh)));
    }
    box.replaceChildren(card);
  });
  refresh();
}

// renderKeysSection: synchronize selected host public keys to this sandbox.
// authorized_keys（宿主就能用私钥 ssh 进沙箱）、宿主 SSH config 同步、Git 全局身份。
function renderKeysSection(body) {
  const id = detail.sb.id, seq = detailSeq, tab = detail.tab;
  const current = () => detailSeq === seq && detail.sb?.id === id && detail.tab === tab;
  const box = loadingBox();
  body.append(box);
  loadFeature(box, `/api/sandboxes/${id}/keys`, (data) => {
    if (!current()) return;
    const report = data.keys || { keys: [], config: {}, git: {} };
    const keys = report.keys || [];
    let selected = keys.filter((k) => k.synced).map((k) => k.file);
    let configOn = !!(report.config && report.config.synced);

    const missing = (report.missing_count || 0) + (configOn && !report.config?.exists ? 1 : 0);
    let saving = false;
    const save = async (payload, message) => {
      if (saving || !current()) return;
      saving = true;
      for (const c of box.querySelectorAll('button,input')) c.disabled = true;
      try {
        const result = await postJSON(`/api/sandboxes/${id}/keys`, payload);
        if (current()) toast(payload.action === 'sync' && result?.keys?.pending ? '选择已保存，SSH 更改尚未生效' : message);
      } catch (err) {
        if (current()) toast(err.message, true);
      } finally {
        if (current()) renderDetail();
      }
    };
    const toggle = (on, onChange) => el('label', { class: 'switch' },
      el('input', { type: 'checkbox', checked: on, disabled: missing>0, onchange: (e) => onChange(e.target.checked) }),
      el('span', { class: 'switch-track' }));

    const keyRows = el('div', { class: 'rows' });
    if (report.pending) keyRows.append(noteBox('SSH 更改待应用。请在下次启动后核对，原来的访问设置可能仍然有效。', 'warn'));
    if (missing) {
      keyRows.append(noteBox('找不到已选择的宿主文件。请还原文件，或只撤回这些缺失项。' + ' (' + missing + ')','warn'),
        actionButton('撤回缺失项', () => save({ action:'sync', keys:selected, config:configOn && !!report.config?.exists }, '已撤回缺失项')));
    } else if (report.pending && detail.sb.status === 'running') {
      keyRows.append(actionButton('重新应用 SSH 设置', () => save({ action:'sync', keys:selected, config:configOn }, 'SSH 设置已应用')));
    }
    const status = (on,active) => active ? '已同步（已写入沙箱）' : on ? '已选择，尚未核实' : '未选择';
    if (!keys.length) keyRows.append(noteBox('宿主机 ~/.ssh 下没有找到 *.pub 公钥。'));
    for (const k of keys) {
      const on = selected.includes(k.file);
      const state = status(on,k.active);
      keyRows.append(el('div', { class: 'line-row key-row' },
        el('div', { class: 'key-main' },
          el('div', { class: 'cell-main' }, k.name + ' ', el('span', { class: 'key-tag', text: k.source })),
          el('div', { class: 'cell-sub', text: `${k.type} · ${k.fingerprint}` })),
        el('div', { class: 'key-state' },
          el('span', { class: 'muted small', text: state }),
          toggle(on, (v) => {
            selected = v ? [...selected, k.file] : selected.filter((f) => f !== k.file);
            save({ action: 'sync', keys: selected, config: configOn }, v ? `已同步 ${k.name}` : `已取消同步 ${k.name}`);
          }))));
    }
    const cfg = report.config || {};
    const cfgRows = el('div', { class: 'rows' },
      el('div', { class: 'line-row key-row' },
        el('div', { class: 'key-main' },
          el('div', { class: 'cell-main', text: globalThis.leeOnMac ? 'macOS' : 'Windows 宿主机' }),
          el('div', { class: 'cell-sub', text: cfg.path || '' })),
        el('div', { class: 'key-state' },
          el('span', { class: 'muted small', text: cfg.exists ? status(configOn,cfg.active) : '没有 config 文件' }),
          cfg.exists ? toggle(configOn, (v) => {
            configOn = v;
            save({ action: 'sync', keys: selected, config: configOn }, v ? 'SSH config 已同步' : '已取消同步 SSH config');
          }) : null)));

    const git = report.git || {};
    const nameInput = el('input', { type: 'text', placeholder: '例如 Chen Wei', value: git.user_name || '' });
    const emailInput = el('input', { type: 'text', placeholder: '例如 chen.wei@example.com', value: git.user_email || '' });

    box.replaceChildren(
      section('SSH 密钥', el('div', { class: 'section-meta' }, `已选择 ${report.synced_count || 0} / ${keys.length}`), keyRows,
        noteBox('同步的公钥写进沙箱 workspace 的 authorized_keys，宿主机就能用对应私钥直接 ssh -p <沙箱 SSH 端口> workspace@127.0.0.1 进沙箱。')),
      section('本机 SSH config', el('div', { class: 'section-meta' }, `已选择 ${cfg.synced && cfg.exists ? 1 : 0} / ${cfg.exists ? 1 : 0}`), cfgRows),
      section('Git 全局身份', el('div', { class: 'fields' },
        el('label', { class: 'grow' }, 'user.name', nameInput),
        el('label', { class: 'grow' }, 'user.email', emailInput)),
        el('div', { class: 'detail-actions' }, actionButton('保存', () =>
          save({ action: 'git', user_name: nameInput.value, user_email: emailInput.value }, 'Git 全局身份已保存')))));
  });
}

// ---------- 新增分页的公共件 ----------
function loadingBox(text) {
  return el('div', { class: 'note', text: text || '读取中…' });
}

// loadFeature 拉一次接口再画；分页被切走之后不再往拆掉的节点上画。
async function loadFeature(node, url, draw) {
  const tab = detail.tab;
  try {
    const data = await getJSON(url);
    if (detail.tab !== tab) return;
    draw(data);
  } catch (e) {
    if (detail.tab === tab) node.replaceChildren(noteBox(e.message, 'warn'));
  }
}

// bars 是七天的柱状图：每天一根，高度按最大值取比例。
function bars(days, value, format) {
  const max = Math.max(1, ...days.map(value));
  return el('div', { class: 'bars' }, ...days.map((d) => el('div', { class: 'bar', title: `${d.day}：${format(value(d))}` },
    el('div', { class: 'bar-track' }, el('div', { class: 'bar-fill', style: `height:${Math.max(2, Math.round((value(d) / max) * 100))}%` })),
    el('span', { class: 'bar-day', text: d.day.slice(5) }))));
}

async function runSessionAction(payload) {
  try {
    const data = await postJSON(`/api/sandboxes/${detail.sb.id}/sessions`, payload);
    toast(data.message);
    renderDetail();
    return data;
  } catch (e) {
    toast(e.message, true);
    return null;
  }
}

// Both tabs edit the same selector. A newly opened view waits for the old
// operation, then reads its own data instead of consuming the old response.
const routeActionsPending = new Map();
// A failed restoration cannot be dismissed by a subsequent read of saved
// settings, even when the user has moved between the two route panels.
const routeActionErrors = new Map();
const lineSwitchMessages = /*line-switch-messages*/{};
const lineSwitchFormats = Object.entries(lineSwitchMessages)
  .filter(([source]) => source.includes('%'))
  .map(([source, format]) => {
    const pattern = source.split(/(%s|%d)/).map(part => {
      if (part === '%s') return '(.+)';
      if (part === '%d') return '(\\d+)';
      return part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    }).join('');
    return [new RegExp('^' + pattern + '$', 's'), format];
  });

function lineSwitchMessage(text, depth = 0) {
  if (!text || typeof text !== 'string' || depth > 7) return text;
  if (Object.hasOwn(lineSwitchMessages, text)) return lineSwitchMessages[text];
  for (const [pattern, format] of lineSwitchFormats) {
    const match = pattern.exec(text);
    if (!match) continue;
    let i = 1;
    return format.replace(/%s|%d/g, token => {
      const value = match[i++];
      return token === '%s' ? lineSwitchMessage(value, depth + 1) : value;
    });
  }
  if (text.includes('\n')) return text.split('\n').map(part => lineSwitchMessage(part, depth + 1)).join('\n');
  return text;
}

function validLineEvidence(verification) {
  if (!verification) return false;
  const {attempts, valid, duration_ms, tls_timeouts} = verification;
  return [attempts, valid, duration_ms, tls_timeouts].every(n => Number.isSafeInteger(n) && n >= 0)
    && attempts > 0 && valid + tls_timeouts <= attempts;
}

function lineSwitchSummary(message, verification) {
  const label = lineSwitchMessage(message);
  if (window.leeDiagnostics !== true || !validLineEvidence(verification)) return label;
  const { attempts, valid, duration_ms, tls_timeouts } = verification;
  const duration = duration_ms < 1000 ? duration_ms + ' ms' : (duration_ms / 1000).toFixed(1) + ' s';
  const parts = [label, '有效回复 ' + valid + '/' + attempts, '检测耗时 ' + duration];
  if (tls_timeouts) parts.push('TLS 握手超时 ' + tls_timeouts);
  return parts.join(' · ');
}

function routeState(report) {
  if (report.route_state === 'verified' || report.route_state === 'stopped') return report.route_state;
  if (!report.route_state && (report.running === false || detail.sb?.status === 'stopped')) return 'stopped';
  return 'unverified';
}

function routeBadge(state) {
  return state === 'verified' ? el('span', { class: 'badge badge-running', text: '生效' })
    : el('span', { class: 'badge', text: state === 'stopped' ? '已保存' : '未核实' });
}

function routeNotices(id, report) {
  const notes = [], error = routeActionErrors.get(id);
  if (error) notes.push(noteBox('上次线路操作未完成。' + ' ' + error, 'error'));
  if (report && routeState(report) === 'unverified') {
    notes.push(noteBox('尚未核实代理归属或实际线路，请检查代理后刷新。', 'warn'));
  }
  return notes;
}

function networkRestartButton(actions, expected) {
  const id = detail.sb.id;
  const question = globalThis.leeOnMac && detail.sb.web_only ? '重启代理将短暂中断浏览器网络。继续吗？' : (globalThis.leeOnMac ? '重启代理将短暂中断网络，浏览器和虚拟机会保持打开。继续吗？' : '将按已保存的线路重启本沙箱的代理。连接会短暂中断，浏览器和 WSL 将保持打开。继续吗？');
  return el('button', { class: 'btn btn-small', type: 'button', text: '重启网络组件',
    disabled: !expected || detail.sb.status !== 'running' || routeActionsPending.has(id),
    onclick: async ({currentTarget}) => {
      if (!actions.current() || routeActionsPending.has(id) || !await nativeConfirm('重启网络组件', question)) return;
      if (!actions.current() || routeActionsPending.has(id)) return;
      return actions.run({action:'restart-network', egress_id:expected}, currentTarget, () => renderDetail());
    } });
}

function routeActionScope(box, tab, viewTab = tab) {
  const id = detail.sb.id, seq = detailSeq;
  const path = '/api/sandboxes/' + encodeURIComponent(id) + '/' + tab;
  const current = () => box.isConnected && seq === detailSeq && detail.sb?.id === id && detail.tab === viewTab;
  function load(draw) {
    const job = routeActionsPending.get(id);
    if (job) {
      box.replaceChildren(job.progress);
      job.done.then(error => {
        if (!current()) return;
        if (error) toast(error, true);
        load(draw);
      });
      return;
    }
    box.replaceChildren(...routeNotices(id), loadingBox());
    getJSON(path).then(data => {
      if (!current()) return;
      if (data[tab]?.sandbox_id !== id) {
        throw new Error('未取得当前沙箱的线路信息，请刷新重试。');
      }
      draw(data);
    }).catch(err => {
      if (current()) box.replaceChildren(...routeNotices(id), noteBox(lineSwitchMessage(err.message), 'warn'));
    });
  }
  async function run(payload, button, apply, running = detail.sb?.status === 'running') {
    if (!current() || routeActionsPending.has(id)) return;
    const restarting = payload.action === 'restart-network';
    const selecting = payload.action === 'select' || restarting;
    const verifying = selecting && running;
    const progress = el('div', { class: 'note', role: 'status', 'aria-live': 'polite',
      text: verifying ? '正在核验沙箱实际出口…' : selecting ? '正在保存线路选择…' : '正在处理线路操作…' });
    let finish;
    const done = new Promise(resolve => { finish = resolve; });
    routeActionsPending.set(id, { progress, done, restarting });
    const controls = [...box.querySelectorAll('button:not(:disabled), input:not(:disabled), select:not(:disabled)')];
    const oldText = button.textContent;
    let timer, failure;
    try {
      controls.forEach(control => { control.disabled = true; });
      if (selecting) {
        if (restarting) {
          button.textContent = '重启中…';
          box.append(progress);
          networkRestartBoundary(id, true);
          if ($('dash-network')) $('dash-network').textContent = '重启中…';
          if ($('dash-active')) $('dash-active').textContent = '—';
          const target = $('detail-exit-pair');
          if (target) target.replaceWith(exitPairNode(null));
          const panel = $('exit-monitor-section');
          if (panel) panel.replaceWith(renderExitMonitorSection());
        } else {
          button.textContent = '切换中…';
          button.closest('.line-row').after(progress);
        }
        if (verifying) timer = setTimeout(() => {
          if (window.leeDiagnostics === true) progress.textContent = '线路响应较慢，正在补测沙箱实际出口…';
        }, 20000);
      } else if (payload.action === 'test') button.textContent = '检测中…';
      const data = await postJSON(path, payload);
      if (data[tab]?.sandbox_id !== id) {
        throw new Error('未取得当前沙箱的线路信息，请刷新重试。');
      }
      const state = routeState(data[tab]);
      if (restarting && (state !== 'verified' || data[tab].active !== payload.egress_id ||
          !validLineEvidence(data[tab].verification) || data[tab].verification.valid < 2)) {
        throw new Error('尚未核实代理归属或实际线路，请检查代理后刷新。');
      }
      if (selecting && state === 'verified') routeActionErrors.delete(id);
      if (!current()) return;
      if (payload.action === 'test') {
        const count = data.nodes.nodes.filter(n => n.probe_state === 'ok').length;
        toast('检测通过 ' + count + '/' + data.nodes.nodes.length, count !== data.nodes.nodes.length);
      } else if (selecting && state === 'stopped') {
        toast('线路选择已保存，启动沙箱后核验。');
      } else if (selecting && state === 'unverified') {
        toast('尚未核实代理归属或实际线路，请检查代理后刷新。', true);
      } else toast(lineSwitchSummary(data.message, selecting && data[tab].verification));
      apply(data);
      return data;
    } catch (e) {
      failure = lineSwitchMessage(e.message);
      if (selecting || /\bdegraded\b/.test(e.message)) routeActionErrors.set(id, failure);
      if (current()) toast(failure, true);
    } finally {
      clearTimeout(timer);
      routeActionsPending.delete(id);
      if (restarting) networkRestartBoundary(id, false, !!failure);
      else if (selecting && typeof refresh === 'function') refresh().catch(() => {});
      if (current()) {
        progress.remove();
        button.textContent = oldText;
        controls.forEach(control => { control.disabled = false; });
      }
      finish(failure);
      // The attempted switch may have invalidated the previously displayed
      // route, even if the server could not restore or confirm the old one.
      if (failure && current() && routeActionErrors.get(id) === failure) renderDetail();
    }
  }
  return { current, load, run };
}

// ---------- 流量统计 ----------
function renderTrafficTab(body) {
  const box = loadingBox();
  body.append(box);
  loadFeature(box, `/api/sandboxes/${detail.sb.id}/traffic`, (data) => {
    const t = data.traffic;
    const total = (b) => (b ? b.up_bytes + b.down_bytes : 0);
    box.replaceChildren(
      section('流量统计',
        el('div', { class: 'pairs' },
          pair('出口', t.egress || '—', t.egress_id),
          pair('今天', `↑ ${fmtBytes(t.today.up_bytes)}  ↓ ${fmtBytes(t.today.down_bytes)}`),
          pair('总计', `↑ ${fmtBytes(t.total.up_bytes)}  ↓ ${fmtBytes(t.total.down_bytes)}`),
          pair('沙箱', t.running ? '运行中' : '未运行')),
        bars(t.days, total, fmtBytes),
        noteBox(t.shared ? `此出口由 ${t.sandboxes} 个沙箱共用。这里只统计当前沙箱在各条线路上的流量，按沙箱本地日期汇总。` : '这里只统计当前沙箱在各条线路上的流量，按沙箱本地日期汇总。')));
  });
}

// ---------- 用量 ----------
function renderUsageTab(body) {
  const box = loadingBox();
  body.append(box);
  loadFeature(box, `/api/sandboxes/${detail.sb.id}/usage`, (data) => {
    const u = data.usage;
    if (!u.running) {
      box.replaceChildren(section('用量', noteBox('沙箱未运行：会话记录在沙箱里，启动沙箱后再看用量。')));
      return;
    }
    const head = el('div', { class: 'pairs' },
      pair('最近', `${u.days} 天`),
      pair('合计', `${u.totals.total_tokens.toLocaleString('zh-CN')} token`),
      pair('输入', `${u.totals.input_tokens.toLocaleString('zh-CN')}`),
      pair('输出', `${u.totals.output_tokens.toLocaleString('zh-CN')}`),
      pair('缓存写入', `${u.totals.cache_creation_tokens.toLocaleString('zh-CN')}`),
      pair('缓存读取', `${u.totals.cache_read_tokens.toLocaleString('zh-CN')}`),
      pair('消息', `${u.totals.messages}`),
      pair('会话', `${u.sessions}`));
    const children = [section('用量趋势', head, bars(u.daily, (d) => d.total_tokens, (n) => `${n.toLocaleString('zh-CN')} token`))];
    if (u.models && u.models.length) {
      const table = el('table', { class: 'mini-table' }, el('thead', {}, el('tr', {}, el('th', { text: '模型' }), el('th', { text: '合计' }), el('th', { text: '消息' }))),
        el('tbody', {}, ...u.models.map((m) => el('tr', {}, el('td', { text: m.model }), el('td', { text: m.total_tokens.toLocaleString('zh-CN') }), el('td', { text: String(m.messages) })))));
      children.push(section('按模型', table));
    }
    if (!u.totals.messages) children.push(noteBox('暂无用量数据：在沙箱里用过一次 Claude Code 之后这里才有记录。'));
    children.push(el('div', { class: 'detail-actions' }, actionButton('刷新用量', () => renderDetail())));
    box.replaceChildren(...children);
  });
}

// ---------- 会话 ----------
function renderSessionsTab(body) {
  const sbId = detail.sb.id;
  const box = loadingBox();
  body.append(box);

  const viewURL = '/api/sandboxes/' + encodeURIComponent(sbId) + '/session-view';
  let view = null, saving = Promise.resolve(), generation = 0;
  function persistView() {
    const data = { ...view, collapsed: [...view.collapsed], pinned: [...view.pinned] };
    saving = saving.then(() => postJSON(viewURL, data)).catch(e => toast('无法保存会话视图，' + e.message, true));
  }
  let searchQ = '';
  const exportSelected = new Set();
  const dpill = (text, kind) => el('span', {
    class: 'badge' + (kind === 'danger' ? ' badge-danger' : kind === 'warn' ? ' badge-warn' : ''),
    text,
  });

  async function delJSON(url) {
    const res = await fetch(url, {
      method: 'DELETE',
      headers: apiHeaders({ 'Content-Type': 'application/json' }),
      body: '{}',
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `删除失败（HTTP ${res.status}）`);
    return data;
  }
  async function sessAction(payload) {
    const d = await postJSON(`/api/sandboxes/${encodeURIComponent(sbId)}/sessions`, payload);
    toast(d.message || '操作完成');
    return d;
  }

  function transcriptText(tr) {
    const msgs = tr.messages || tr.Messages || tr.transcript || [];
    if (Array.isArray(msgs) && msgs.length) {
      return msgs.map((m) => `【${m.role || m.type || '消息'}】${m.ts ? ' ' + fmtTime(m.ts) : ''}\n${m.text || m.content || m.body || ''}`).join('\n\n');
    }
    return tr.raw || JSON.stringify(tr, null, 2);
  }

  function sessionCard(s, groups) {
    const wrap = el('div', { class: 'line-row', style: 'flex-direction:column;align-items:stretch;gap:8px;padding:10px;' });
    const titleInput = el('input', { type: 'text', value: s.title || '', placeholder: '会话标题', class: 'grow' });
    const check = el('input', { type: 'checkbox' });
    check.checked = exportSelected.has(s.id);
    check.addEventListener('change', () => { if (check.checked) exportSelected.add(s.id); else exportSelected.delete(s.id); });

    const groupSel = el('select', {}, el('option', { value: '', text: '未归类' }),
      ...(groups || []).map((g) => el('option', { value: g.id, text: g.name })));
    groupSel.value = s.group_id || '';
    groupSel.addEventListener('change', async () => {
      try { await sessAction({ action: 'assign', session_id: s.id, group_id: groupSel.value }); }
      catch (e) { toast(e.message, true); }
    });

    const meta = el('div', { class: 'session-main' },
      el('div', { class: 'cell-main' },
        (s.archived ? el('span', { class: 'badge', style: 'margin-right:6px', text: '已归档' }) : null),
        document.createTextNode(s.title || `会话 ${String(s.id).slice(0, 8)}…`)),
      view.hide_meta ? null : el('div', { class: 'cell-sub', text: `${s.project || ''} · ${s.id} · ${fmtTime(s.updated_at)} · ${fmtBytes(s.bytes || 0)}` }));

    const transcriptBox = el('div', { hidden: 'hidden' });
    const viewBtn = actionButton('查看正文', async (ev) => {
      if (!transcriptBox.hidden) { transcriptBox.hidden = true; transcriptBox.replaceChildren(); ev.currentTarget.textContent = '查看正文'; return; }
      transcriptBox.hidden = false;
      transcriptBox.replaceChildren(noteBox('正在读取会话正文…'));
      try {
        const d = await getJSON(`/api/sandboxes/${encodeURIComponent(sbId)}/sessions/${encodeURIComponent(s.id)}`);
        const tr = d.transcript || {};
        transcriptBox.replaceChildren(
          tr.offline ? noteBox('沙箱未运行，以下为本地缓存副本（离线可读）', 'warn') : null,
          el('pre', { class: 'ad-pre', style: 'max-height:360px;overflow:auto;white-space:pre-wrap;', text: transcriptText(tr) }));
        ev.currentTarget.textContent = '收起正文';
      } catch (e) { transcriptBox.replaceChildren(noteBox('读取正文失败：' + e.message, 'warn')); }
    });

    const continueBtn = actionButton('继续', async () => {
      const prompt = await nativeInput('继续该会话，输入新的指令：');
      if (!prompt) return;
      try {
        const d = await postJSON(`/api/sandboxes/${encodeURIComponent(sbId)}/sessions/${encodeURIComponent(s.id)}/continue`,
          { prompt, title: titleInput.value.trim() });
        toast(d.message || '已启动');
      } catch (e) { toast(e.message, true); }
    }, { primary: true });

    const renameBtn = actionButton('改名', async () => {
      try {
        await postJSON(`/api/sandboxes/${encodeURIComponent(sbId)}/sessions/${encodeURIComponent(s.id)}/rename`,
          { title: titleInput.value.trim() });
        toast('已改名');
        refresh();
      } catch (e) { toast(e.message, true); }
    });

    const archiveBtn = actionButton(s.archived ? '取消归档' : '归档', async () => {
      try {
        await postJSON(`/api/sandboxes/${encodeURIComponent(sbId)}/sessions/${encodeURIComponent(s.id)}/archive`,
          { archived: !s.archived });
        toast(s.archived ? '已取消归档' : '已归档');
        refresh();
      } catch (e) { toast(e.message, true); }
    });

    const deleteBtn = actionButton('删除', async () => {
      if (!await nativeConfirm('删除会话', '删除会话前会先把 jsonl 备份到本地备份目录，确定删除？')) return;
      try {
        const d = await delJSON(`/api/sandboxes/${encodeURIComponent(sbId)}/sessions/${encodeURIComponent(s.id)}`);
        toast(d.message || '会话已删除');
        exportSelected.delete(s.id);
        if (view.pinned.includes(s.id)) {
          view.pinned = view.pinned.filter(x => x !== s.id);
          persistView();
        }
        refresh();
      } catch (e) { toast(e.message, true); }
    }, { danger: true });

    const pinned = view.pinned.includes(s.id);
    const pinBtn = actionButton(pinned ? '取消置顶' : '置顶', () => {
      if (!pinned && view.pinned.length >= 2048) { toast('置顶数量已到上限', true); return; }
      view.pinned = pinned ? view.pinned.filter(x => x !== s.id) : [s.id, ...view.pinned];
      persistView();
      refresh();
    });
    const actions = el('div', { class: 'detail-actions' },
      pinBtn, viewBtn, continueBtn, renameBtn, archiveBtn, deleteBtn);

    wrap.append(
      el('div', { class: 'line-row' }, check, meta, titleInput, groupSel),
      actions,
      transcriptBox);
    return wrap;
  }

  async function refresh() {
    box.replaceChildren(loadingBox());
    const seq = ++generation;
    try {
      if (!view) view = await getJSON(viewURL);
      if (seq !== generation) return;
      const qs = view.filter === 'active' ? 'false' : 'true';
      const [base, searchRes] = await Promise.all([
        getJSON(`/api/sandboxes/${encodeURIComponent(sbId)}/sessions?include_archived=${qs}`),
        searchQ
          ? getJSON(`/api/sandboxes/${encodeURIComponent(sbId)}/sessions-search?q=${encodeURIComponent(searchQ)}&include_archived=${qs}`)
          : Promise.resolve(null),
      ]);
      if (seq !== generation) return;
      const r = base.sessions || {};
      const groups = r.groups || [];
      let sessions = r.sessions || [];
      if (searchRes) {
        const sr = searchRes.sessions || {};
        sessions = sr.sessions || (Array.isArray(sr) ? sr : []);
      }

      const pinnedOrder = new Map(view.pinned.map((id, i) => [id, i]));
      const compareText = new Intl.Collator('zh-CN', { numeric: true, sensitivity: 'base' });
      function byPreference(a, b) {
        const position = (pinnedOrder.get(a.id) ?? Infinity) - (pinnedOrder.get(b.id) ?? Infinity);
        if (position) return position;
        const key = view.sort_by;
        let cmp;
        if (key === 'bytes') cmp = (a.bytes || 0) - (b.bytes || 0);
        else if (key === 'updated_at') cmp = (Date.parse(a.updated_at) || 0) - (Date.parse(b.updated_at) || 0);
        else cmp = compareText.compare(a[key] || '', b[key] || '');
        return (view.ascending ? cmp : -cmp) || compareText.compare(a.id, b.id);
      }
      sessions = sessions.slice().sort(byPreference);
      if (view.filter === 'archived') sessions = sessions.filter(s => s.archived);
      if (view.filter === 'active') sessions = sessions.filter(s => !s.archived);
      const groupList = el('div', { class: 'rows' });
      if (!groups.length) groupList.append(noteBox('还没有会话组：新建一个把会话归类，导出时可以按组挑。'));
      for (const g of groups) {
        const gInput = el('input', { type: 'text', value: g.name, class: 'grow' });
        const save = actionButton('保存', () => changeGroup('group_rename'));
        const remove = actionButton('删除', () => changeGroup('group_delete'), { danger: true });
        const notice = el('div', { class: 'line-row', role: 'alert' });
        async function changeGroup(action) {
          if (save.disabled) return;
          const request = { action, group_id: g.id, expected_name: g.name };
          if (action === 'group_rename') {
            request.name = gInput.value.trim();
            if (!request.name) { toast('填写会话组名称', true); return; }
            if (Array.from(request.name).length > 48) { toast('会话组名称最多 48 个字符', true); return; }
          }
          save.disabled = remove.disabled = gInput.disabled = true;
          try {
            await sessAction(request);
            await refresh();
          } catch (e) {
            gInput.disabled = false;
            if (e.payload && e.payload.code === 'session_group_changed') {
              notice.replaceChildren(el('span', { text: '其他窗口已修改此组。请先复制要保留的内容，再刷新。' }),
                actionButton('刷新', refresh));
              row.after(notice);
              return;
            }
            save.disabled = remove.disabled = false;
            toast(e.message, true);
          }
        }
        const row = el('div', { class: 'line-row' },
          el('span', { class: 'dot', style: `background:${g.color || '#6b7280'}` }),
          gInput,
          el('span', { class: 'muted', text: `${g.count} 个会话` }), save, remove);
        groupList.append(row);
      }
      const nameInput = el('input', { type: 'text', placeholder: '会话组名称', class: 'grow' });

      const rows = el('div', { class: 'rows' });
      if (!r.running) rows.append(noteBox(r.stale ? '离线索引 · ' + fmtTime(r.sampled_at) + '。启动沙箱后可读取正文并刷新。' : '没有离线索引，请先启动沙箱采集会话。'));
      else if (!sessions.length) rows.append(noteBox(searchQ ? '没有匹配的会话。' : '没有会话：在沙箱里用过一次 Claude Code 之后这里才有记录。'));
      if (!view.grouped) {
        for (const s of sessions) rows.append(sessionCard(s, groups));
      } else {
        const loose = '__ungrouped__';
        const buckets = new Map([...groups.map(g => [g.id, []]), [loose, []]]);
        for (const s of sessions) (buckets.get(s.group_id) || buckets.get(loose)).push(s);
        for (const g of [...groups, { id: loose, name: '未归类' }]) {
          const members = buckets.get(g.id);
          if (!members.length && (view.hide_empty || g.id === loose || searchQ)) continue;
          const head = el('summary', { class: 'session-group-title', text: g.name + ' · ' + members.length });
          const inner = el('div', { class: 'rows' });
          const group = el('details', { class: 'session-group' }, head, inner);
          let filled = false;
          const fill = () => {
            if (filled) return;
            filled = true;
            if (!members.length) inner.append(noteBox('此分组下没有符合筛选条件的会话。'));
            for (const s of members) inner.append(sessionCard(s, groups));
          };
          group.open = !view.collapsed.includes(g.id) || !!searchQ;
          if (group.open) fill();
          group.addEventListener('toggle', () => {
            if (group.open) fill();
            if (!group.isConnected || searchQ || seq !== generation) return;
            const set = new Set(view.collapsed);
            if (group.open === !set.has(g.id)) return;
            if (group.open) set.delete(g.id); else set.add(g.id);
            view.collapsed = [...set];
            persistView();
          });
          rows.append(group);
        }
      }

      const qInput = el('input', { type: 'text', value: searchQ, placeholder: '搜索标题 / 会话 ID / 项目 / 正文', class: 'grow' });
      const stateFilter = el('select', { 'aria-label': '会话状态' },
        ...[['active','未归档'],['archived','已归档'],['all','全部状态']].map(([value,text]) => el('option', { value, text })));
      stateFilter.value = view.filter;
      stateFilter.addEventListener('change', () => { view.filter = stateFilter.value; persistView(); refresh(); });
      const byGroup = el('input', { type: 'checkbox' });
      byGroup.checked = view.grouped;
      byGroup.addEventListener('change', () => { view.grouped = byGroup.checked; persistView(); refresh(); });
      const sortBy = el('select', { 'aria-label': '会话排序' },
        ...[['updated_at','更新时间'],['title','标题'],['project','项目'],['bytes','文件大小']].map(([value,text]) => el('option', { value, text })));
      sortBy.value = view.sort_by;
      sortBy.addEventListener('change', () => { view.sort_by = sortBy.value; persistView(); refresh(); });
      function flag(key, text) {
        const checkbox = el('input', { type: 'checkbox' });
        checkbox.checked = view[key];
        checkbox.addEventListener('change', () => { view[key] = checkbox.checked; persistView(); refresh(); });
        return el('label', { class: 'field', style: 'display:flex;align-items:center;gap:6px;' }, checkbox, text);
      }
      const doSearch = async () => { searchQ = qInput.value.trim(); refresh(); };
      qInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') doSearch(); });

      box.replaceChildren(
        section('会话组', groupList,
          el('div', { class: 'fields' }, el('label', { class: 'grow' }, '新会话组', nameInput)),
          el('div', { class: 'detail-actions' }, actionButton('新建会话组', async () => {
            if (!nameInput.value.trim()) { toast('填写会话组名称', true); return; }
            try { await sessAction({ action: 'group_create', name: nameInput.value.trim() }); nameInput.value = ''; refresh(); }
            catch (e) { toast(e.message, true); }
          }))),
        section('会话',
          el('div', { class: 'fields', style: 'flex-wrap:wrap' },
            el('label', { class: 'field' }, '排序', sortBy),
            actionButton(view.ascending ? '升序' : '降序', () => { view.ascending = !view.ascending; persistView(); refresh(); }),
            flag('hide_empty','隐藏空组'), flag('hide_meta','精简信息')),
          el('div', { class: 'fields' },
            el('label', { class: 'grow' }, '搜索', qInput),
            el('label', { class: 'field' }, '状态', stateFilter),
            el('label', { class: 'field', style: 'display:flex;align-items:center;gap:6px;' }, byGroup, '按组显示'),
            actionButton('搜索', doSearch),
            searchQ ? actionButton('清除搜索', () => { searchQ = ''; refresh(); }) : null),
          rows,
          el('div', { class: 'detail-actions' }, actionButton('导出勾选会话', async () => {
            if (!exportSelected.size) { toast('先勾选要导出的会话', true); return; }
            try {
              const d = await sessAction({ action: 'export', session_ids: [...exportSelected] });
              if (d.pack && d.pack.download_url) {
                const a = document.createElement('a');
                a.href = d.pack.download_url; a.download = d.pack.id + '.tar.gz'; a.click();
              }
            } catch (e) { toast(e.message, true); }
          }))),
        renderPacksSection());
    } catch (e) {
      if (seq === generation) box.replaceChildren(noteBox('读取会话失败：' + e.message, 'warn'));
    }
  }

  function packResultsBox(pack) {
    const items = pack.results || [];
    if (!items.length) return noteBox('导入完成，没有逐项回执。');
    return el('div', { class: 'rows' }, ...items.map((it) => el('div', { class: 'line-row' },
      dpill(it.status || 'unknown', it.status === 'failed' ? 'danger' : it.status === 'conflict' ? 'warn' : 'ok'),
      el('div', { class: 'session-main' }, el('div', { class: 'cell-main', text: it.session_id || '(未知)' })))));
  }

  async function renderPacksSection() {
    const wrap = el('div', { class: 'rows' });
    try {
      const d = await getJSON('/api/session-packs');
      const packs = d.packs || [];
      if (!packs.length) wrap.append(noteBox('还没有会话包：导出勾选会话，或上传 .tar.gz 会话包。'));
      for (const p of packs) {
        const previewBox = el('div', { hidden: 'hidden' });
        const resultBox = el('div', { hidden: 'hidden' });
        const head = el('div', { class: 'session-main' },
          el('div', { class: 'cell-main', text: `${p.id} · ${p.sessions} 个会话${p.conflicted ? ` · ${p.conflicted} 个冲突` : ''}` }),
          el('div', { class: 'cell-sub', text: `${fmtTime(p.created_at)} · ${fmtBytes(p.bytes || 0)}${p.download_url ? ' · 可下载' : ''}` }));

        const doPreview = async (ev) => {
          previewBox.hidden = false;
          previewBox.replaceChildren(noteBox('正在校验并预览冲突…'));
          try {
            const pd = await getJSON(`/api/sandboxes/${encodeURIComponent(detail.sb.id)}/session-packs/${encodeURIComponent(p.id)}/preview`);
            const pk = pd.pack || {};
            const entries = pk.entries || [];
            const picked = new Set(entries.map((e) => e.session_id));
            const list = el('div', { class: 'rows' });
            if (!entries.length) list.append(noteBox('清单里没有会话。'));
            for (const e of entries) {
              const cb = el('input', { type: 'checkbox' });
              cb.checked = picked.has(e.session_id);
              cb.addEventListener('change', () => { if (cb.checked) picked.add(e.session_id); else picked.delete(e.session_id); });
              list.append(el('div', { class: 'line-row' }, cb,
                el('div', { class: 'session-main' },
                  el('div', { class: 'cell-main', text: e.session_id }),
                  el('div', { class: 'cell-sub', text: `${e.project || ''}${e.conflict ? ' · 与现有会话冲突，导入会保留冲突副本' : ''}` })),
                e.conflict ? dpill('冲突', 'warn') : dpill('新增', 'ok')));
            }
            const importBtn = actionButton('导入勾选会话', async () => {
              if (!picked.size) { toast('至少勾选一个会话', true); return; }
              try {
                const res = await postJSON(`/api/sandboxes/${encodeURIComponent(detail.sb.id)}/session-packs/${encodeURIComponent(p.id)}/import`,
                  { selected: [...picked], preview_revision: pk.preview_revision });
                resultBox.hidden = false;
                resultBox.replaceChildren(
                  noteBox(res.message || `已导入 ${res.pack ? res.pack.imported : 0} 个会话`),
                  packResultsBox(res.pack || {}));
                toast(res.message || '导入完成');
              } catch (err) { toast(err.message, true); }
            }, { primary: true });
            previewBox.replaceChildren(
              noteBox(pd.message || `预览：${pk.sessions} 个会话，${pk.conflicted || 0} 个冲突`),
              list,
              el('div', { class: 'detail-actions' }, importBtn));
          } catch (err) {
            previewBox.replaceChildren(noteBox('预览失败：' + err.message, 'warn'));
          }
        };

        const actions = el('div', { class: 'detail-actions' });
        if (p.download_url) {
          const dl = document.createElement('a');
          dl.href = p.download_url;
          dl.download = `${p.id}.tar.gz`;
          dl.textContent = '下载';
          dl.className = 'btn btn-small';
          actions.append(dl);
        }
        actions.append(
          actionButton('预览冲突 / 选择导入', doPreview),
          actionButton('删除包', async () => {
            if (!await nativeConfirm('删除会话包', `确定删除会话包 ${p.id}？已导入的会话不受影响。`)) return;
            try {
              await postJSON('/api/session-packs/delete', { ref: p.path || p.id, confirm: true });
              toast('会话包已删除');
              refresh();
            } catch (e) { toast(e.message, true); }
          }, { danger: true }));

        wrap.append(el('div', { class: 'line-row', style: 'flex-direction:column;align-items:stretch;gap:8px;padding:10px;' },
          el('div', { class: 'line-row' }, head, actions), previewBox, resultBox));
      }
    } catch (e) {
      wrap.append(noteBox('读取会话包失败：' + e.message, 'warn'));
    }

    const fileInput = el('input', { type: 'file', accept: '.tar.gz,.tgz' });
    const uploadBtn = actionButton('上传并校验会话包', async () => {
      const f = fileInput.files && fileInput.files[0];
      if (!f) { toast('先选择 .tar.gz 会话包', true); return; }
      try {
        const b64 = await new Promise((resolve, reject) => {
          const fr = new FileReader();
          fr.onload = () => resolve(String(fr.result).split(',')[1] || '');
          fr.onerror = () => reject(new Error('读取文件失败'));
          fr.readAsDataURL(f);
        });
        const d = await postJSON('/api/session-packs/upload', {
          sandbox_id: sbId, filename: f.name, data_b64: b64, apply: false,
        });
        toast(d.message || '会话包已校验');
        refresh();
      } catch (e) { toast(e.message, true); }
    }, { primary: true });

    return section('会话包',
      noteBox('会话包放在本地数据目录的 session-packs；预览会标出与现有会话冲突的项，导入时可只勾选部分会话，同名会话保留冲突副本，不覆盖原文件。'),
      wrap,
      el('div', { class: 'fields' }, el('label', { class: 'grow' }, '上传 .tar.gz', fileInput)),
      el('div', { class: 'detail-actions' }, uploadBtn));
  }

  refresh();
}

// ---------- 线路 ----------
function renderLinesTab(body) {
  const box = loadingBox();
  body.append(box);
  const actions = routeActionScope(box, 'lines');
  actions.load((data) => {
    const r = data.lines, state = routeState(r);
    const runLineAction = (payload, button) => actions.run(payload, button, () => renderDetail(), state !== 'stopped');
    const rows = el('div', { class: 'rows' });
    if (!r.lines.length) rows.append(noteBox('线路池为空：至少加一条线路，沙箱总得有一个出口。'));
    for (const line of r.lines) {
      rows.append(el('div', { class: 'line-row' },
        el('span', { class: 'dot', style: `background:${line.active && state === 'verified' ? 'var(--ok)' : 'var(--muted)'}` }),
        el('div', { class: 'session-main' },
          el('div', { class: 'cell-main', text: line.name || line.egress_id }),
          el('div', { class: 'cell-sub diagnostic-only', text: `${line.egress_id} · ${line.label || '—'}` })),
        line.active ? routeBadge(state) : actionButton('切换', ev => runLineAction({ action: 'select', egress_id: line.egress_id }, ev.currentTarget)),
        r.lines.length > 1 ? actionButton('移除', ev => runLineAction({ action: 'remove', egress_id: line.egress_id }, ev.currentTarget), { danger: true }) : ''));
    }
    const egressSelect = el('select', {});
    getJSON('/api/egresses').then((list) => {
      if (!actions.current()) return;
      const have = new Set(r.lines.map((l) => l.egress_id));
      const rest = list.egresses.filter((e) => !have.has(e.id));
      egressSelect.replaceChildren(...(rest.length
        ? rest.map((e) => el('option', { value: e.id, text: `${e.name} · ${e.egress_label || e.id}` }))
        : [el('option', { value: '', text: '没有可加的出口' })]));
    }).catch(() => { if (actions.current()) egressSelect.replaceChildren(el('option', { value: '', text: '没有可加的出口' })); });
    box.replaceChildren(
      ...routeNotices(r.sandbox_id, r),
      ...(state === 'unverified' && r.active ? [networkRestartButton(actions,r.active)] : []),
      section('线路池', rows,
        noteBox('线路断开时沙箱断网，不改用本机网络。自动选择会按顺序试线路，第一条连得上的生效。'),
        el('div', { class: 'fields' }, el('label', { class: 'grow' }, '加一条线路', egressSelect)),
        el('div', { class: 'detail-actions' },
          actionButton('加入线路池', ev => {
            if (!egressSelect.value) { toast('没有可加的出口', true); return; }
            return runLineAction({ action: 'add', egress_id: egressSelect.value }, ev.currentTarget);
          }),
          actionButton(r.mode === 'auto' ? '改为手动选择' : '改为自动选择', ev => runLineAction({ action: 'mode', mode: r.mode === 'auto' ? 'manual' : 'auto' }, ev.currentTarget)))));
    const healthBox = el('div', {}, el('div', { class: 'loading small muted', text: '正在读取线路健康状态…' }));
    const drawHealth = (h) => {
      const rows = el('div', { class: 'rows' });
      const entries = h && h.lines ? Object.entries(h.lines) : [];
      if (!entries.length) { healthBox.replaceChildren(noteBox('暂无线路健康记录：点击「检测全部线路」立即探测，后台每 2 分钟自动检测一次。')); return; }
      for (const [eid, x] of entries) {
        const ok = x.ok;
        rows.append(el('div', { class: 'line-row' },
          el('span', { class: 'dot', style: `background:${ok ? 'var(--ok)' : 'var(--danger)'}` }),
          el('div', { class: 'session-main' },
            el('div', { class: 'cell-main', text: `${x.egress_id || eid} · ${ok ? '可用' : '不可用'}` }),
            el('div', { class: 'cell-sub', text: `${x.ip ? x.ip + ' · ' : ''}${x.error || (x.latency_ms ? x.latency_ms + ' ms' : '')} · 连续失败 ${x.consecutive_failures || 0} 次 · ${fmtTime(x.checked_at)}` }))));
      }
      healthBox.replaceChildren(rows);
    };
  });
}

// ---------- 节点 ----------
// mihomo 内核把整条线路池装进一个进程，换节点就是改 selector 里的选择，
// 代理不重启、连接不断；sing-box 是每条线路一个进程，没有节点可选。

const KERNEL_LABEL = {
  singbox: 'sing-box（每条线路一个进程，换线路要重启代理）',
  clash: 'mihomo（Clash 内核，整池节点一个进程，可以挑节点）',
};

function latencyChip(delay, status) {
  const states = { timeout: '检测超时', failed: '检测失败', unavailable: '不可检测', skipped: '已跳过', cancelled: '已取消' };
  if (Object.hasOwn(states, status)) return el('span', { class: 'latency is-bad', text: states[status] });
  if (!Number.isFinite(delay) || delay <= 0) return el('span', { class: 'latency', text: '未测' });
  const kind = delay < 800 ? 'is-good' : delay < 2000 ? 'is-fair' : 'is-bad';
  return el('span', { class: 'latency ' + kind, text: `${delay} ms` });
}

async function setKernel(kernel) {
  try {
    const data = await postJSON(`/api/sandboxes/${detail.sb.id}/kernel`, { kernel });
    toast(data.message);
    renderDetail();
  } catch (e) {
    toast(e.message, true);
  }
}

function renderNodesTab(body) {
  const box = loadingBox();
  body.append(box);
  const scope = routeActionScope(box, 'nodes');
  function draw(data) {
    const r = data.nodes, state = routeState(r);
    const runNodeAction = (payload, button) => scope.run(payload, button, draw, state !== 'stopped');
    const kernelChoice = el('div', { class: 'choices' }, ...['clash', 'singbox'].map((k) => el('label', {
      class: 'choice' + (r.kernel === k ? ' is-on' : ''),
      title: KERNEL_LABEL[k],
    },
    el('input', { type: 'radio', name: 'proxy-kernel', checked: r.kernel === k, onchange: () => setKernel(k) }),
    el('span', { text: k === 'clash' ? 'mihomo · 可挑节点' : 'sing-box · 单线路' }))));

    const rows = el('div', { class: 'rows' });
    if (!r.nodes.length) {
      rows.append(noteBox('线路池是空的：先去「线路」加一条出口，节点就从线路池来。'));
    } else {
      for (const node of r.nodes) {
        const active = node.active && state === 'verified';
        rows.append(el('div', { class: 'line-row' + (active ? ' is-active' : '') },
          el('span', { class: 'dot', style: `background:${active ? 'var(--ok)' : 'var(--muted)'}` }),
          el('div', { class: 'session-main' },
            el('div', { class: 'cell-main', text: node.name }),
            el('div', { class: 'cell-sub', text: `${node.type} · ${node.server}` })),
          el('span',{class:'diagnostic-only'},latencyChip(node.delay, node.probe_state)),
          node.active ? routeBadge(state)
            : actionButton('切到这里', ev => runNodeAction({ action: 'select', name: node.name }, ev.currentTarget))));
      }
    }

    const head = el('div', { class: 'pairs' },
      pair('代理内核', r.kernel === 'clash' ? 'mihomo' : 'sing-box'),
      pair('节点组', r.group || '—'),
      pair(state === 'stopped' ? '已保存的节点' : '当前节点', state === 'unverified' ? '未核实' : r.selected || '—'),
      pair('代理', state === 'verified' ? '运行中' : state === 'stopped' ? '未运行' : '未核实'));

    const test = actionButton(r.kernel === 'clash' ? '测一遍延迟' : '检测各线路出口', ev => runNodeAction({ action: 'test' }, ev.currentTarget));
    test.disabled = !r.nodes.length || (r.kernel === 'clash' && (!r.running || state === 'stopped'));
    const actions = el('div', { class: 'detail-actions' },
      el('span',{class:'diagnostic-only'},test),
      networkRestartButton(routeActionScope(box,'lines','nodes'), r.nodes.find(n=>n.active)?.egress_id || detail.sb.egress_id),
      actionButton('刷新', () => renderDetail()));

    box.replaceChildren(
      ...routeNotices(r.sandbox_id, r),
      section('宿主代理内核', kernelChoice,
        noteBox('内核按沙箱记在设置里，切换时如果沙箱在跑，会就地停掉代理再按新内核起来；沙箱网络不会改走本机网络。')),
      section('节点', head, rows,
        el('div',{class:'diagnostic-only'},noteBox(r.kernel === 'clash'
          ? (state === 'verified' ? '延迟由运行中的 mihomo 通过各节点请求 HTTPS generate_204 测得。'
            : state === 'stopped' ? '请先启动沙箱，再测试节点延迟。' : '节点延迟仅反映各节点的响应时间，当前线路仍待核实。')
          : '耗时包含启动临时代理和查询出口 IP。检测不会切换当前线路。')),
        actions));
  }
  scope.load(draw);
}

// ---------- 内核 ----------
function renderEngineTab(body) {
  const box = loadingBox();
  body.append(box);
  loadFeature(box, `/api/sandboxes/${detail.sb.id}/engine`, (data) => {
    const k = data.kernel;
    const rows = el('div', { class: 'rows' });
    if (!k.engines.length) rows.append(noteBox((globalThis.leeOnMac ? '未找到内置 Chromium，请重新安装完整应用。' : '浏览器引擎尚未安装：先装一个内核再切换。')));
    for (const engine of k.engines) {
      rows.append(el('div', { class: 'line-row' },
        el('span', { class: 'dot', style: `background:${engine.selected ? 'var(--ok)' : 'var(--muted)'}` }),
        el('div', { class: 'session-main' },
          el('div', { class: 'cell-main', text: `${engine.provider} ${engine.version}` }),
          el('div', { class: 'cell-sub', text: `${engine.brand} ${engine.brand_version} · ${engine.source}` })),
        engine.selected ? el('span', { class: 'badge badge-running', text: '选用' }) : actionButton('选用', async () => {
          try {
            const res = await postJSON(`/api/sandboxes/${detail.sb.id}/engine`, { provider: engine.provider, version: engine.version });
            toast(res.message);
            renderDetail();
          } catch (e) { toast(e.message, true); }
        })));
    }
    const stateLabels = { running: '运行中', unverified: '未确认运行', missing: '未安装', configured: '已配置', pending: '下次启动验证', installed: '已安装' };
    const describe = (p) => [p.name, p.version, stateLabels[p.state]].filter(Boolean).join(' · ');
    const info = el('div', { class: 'pairs' }, pair('代理内核', describe(k.proxy_kernel), k.proxy_kernel.path));
    if (k.transport) info.append(pair('线路组件', describe(k.transport), k.transport.path));
    if (!globalThis.leeOnMac && k.proxy_kernel?.guest_restart) rows.prepend(noteBox('WSL 代理的监听地址需要更新。请保存工作并重启这个沙箱，使代理仅监听本机和 WSL 虚拟网卡。'));
    if (k.transport?.legacy_access_log) rows.prepend(noteBox('该沙箱沿用了旧版访问日志设置。保存工作并重启此沙箱后，新的线路连接将不再记录访问目标。'));
    else if (k.transport?.previous_schema) rows.prepend(noteBox('该沙箱仍在运行上一次的线路配置。下次重启沙箱时将使用新格式。'));
    if (k.selection_error && k.engines.length) rows.prepend(noteBox(k.selection_error));
    box.replaceChildren(
      section('内核', info, rows,
        noteBox('切换版本前请先关闭此沙箱的浏览器。下次打开时使用选中的版本，其他沙箱保持原设置。')));
  });
}
// Connection details are scoped to this panel. Never keep passwords in state.
let forgetLogin = () => {};
window.addEventListener('blur', () => forgetLogin());
document.addEventListener('visibilitychange', () => { if (document.hidden) forgetLogin(); });
function renderLogin(body, user = 'workspace') {
  forgetLogin();
  const sb = detail.sb, id = sb.id, turn = detailSeq;
  const path = '/api/sandboxes/' + encodeURIComponent(id) + '/ssh/login';
  const panel = el('div', {class:'login-panel'}, el('span', {class:'muted', text:'正在读取连接配置…'}));
  body.replaceChildren(panel);
  const valid = () => panel.isConnected && detailSeq === turn && detail.tab === 'login' && $('detail-dialog').open;
  const request = (op, args) => postJSON(path, {op, user, ...args});
  const button = (text, fn, primary=false) => el('button',{type:'button',class:'btn'+(primary?' btn-primary':''),text,
    onclick:async e=>{const b=e.currentTarget;b.disabled=true;try{await fn();}catch(err){if(valid())toast(err.message,true);}finally{b.disabled=false;}}});
  const text = (tag, cls, value) => el(tag,{class:cls,text:value});
  function draw(data) {
    if(!valid() || data.id!==id || data.user!==user) return;
    forgetLogin();
    const enabled = data.enabled && (user === 'workspace' || (user === 'root' && data.root_login === true));
    const active = data.running && enabled && data.command;
    const field = (title,value) => el('div',{class:'login-field'},text('span','muted small',title),text('code','',value || '—'));
    const accounts = el('div',{class:'login-accounts'});
    for(const [u,lbl] of [['workspace','工作账号'],['root','管理员']]) {
      const b=button(u,()=>renderLogin(body,u)); b.append(text('small','',lbl));
      b.setAttribute('aria-pressed',String(u===user));accounts.append(b);
    }
    const open=button('打开 SSH 终端',async()=>{ await request('terminal'); if(valid())toast('已请求打开 '+user+' 终端'); },true);
    open.disabled=!active;
    const command=data.linked?'ssh '+data.alias:data.command;
    const copy=button('复制命令',()=>copyText(command)); copy.disabled=!active;
    const pass=text('code','secret-mask','••••••••••••');
    const reveal=button('显示密码',async()=>{
      if(pass.dataset.open){forgetLogin();return;}
      const epoch=++revealEpoch, res=await request('reveal');
      if(!valid()||epoch!==revealEpoch||res.id!==id||res.user!==user)return;
      pass.textContent=res.value; pass.dataset.open='yes'; reveal.textContent='隐藏密码';
      timer=setTimeout(forgetLogin,20000);
    });
    let timer, revealEpoch=0;
    forgetLogin=()=>{revealEpoch++;clearTimeout(timer);pass.textContent='••••••••••••'; delete pass.dataset.open;reveal.textContent='显示密码';};
    const copyPass=button('复制密码',async()=>{
      const epoch=revealEpoch,res=await request('reveal');
      if(valid() && epoch===revealEpoch && res.id===id && res.user===user) await copyText(res.value);
    });
    reveal.disabled=copyPass.disabled=!data.password||!enabled;
    const cred=el('section',{class:'login-card'},
      el('div',{class:'login-line'},text('strong','','SSH 登录'),open),
      accounts,
      el('div',{class:'login-facts'},field('主机',data.host),field('端口',String(data.port||'—')),field('用户名',user),field('别名',data.alias)),
      el('div',{class:'login-line'},text('span','muted small','登录密码'),pass,reveal,copyPass),
      text('p','muted small',enabled?(data.password?'显示 20 秒后自动隐藏。复制的内容会留在系统剪贴板。':'已启用仅密钥登录。'):(user==='root'?'root 登录已关闭，可在下方单独开启。':'SSH 登录不可用。')),
      el('div',{class:'login-command'},text('code','',active?command:'启动沙箱并启用账号后可连接'),copy),
      field('OpenSSH 密钥指纹',data.fingerprint || '首次启动后生成'),
      text('p','muted small','私钥保留在本机。交互式登录后会显示黄色隔离环境提示。'));
    const alias=el('input',{type:'text',class:'login-name','aria-label':'SSH 短别名',placeholder:'例如 studio',maxlength:31,value:data.short});
    const root=el('input',{type:'checkbox',checked:data.root_login});
    const pw=el('input',{type:'checkbox',checked:data.password});
    const save=button('保存登录设置',async()=>{
      if(root.checked&&!data.root_login&&!await nativeConfirm('保存登录设置', '允许本机以 root 身份登录这个沙箱？该账号可修改来宾系统文件。'))return;
      if (!valid()) return;
      const fresh=await request('save',{short:alias.value.trim(),password:pw.checked,root_login:root.checked});
      if(valid()){draw(fresh);toast('SSH 登录设置已更新');}
    },true);save.disabled=!data.running;
    const link=button(data.linked?'移除本机别名':'启用本机别名',async()=>{
      if(!await nativeConfirm('SSH', data.linked?'只移除 Lee Sandbox 添加的 Include，保留其余 SSH 配置？':'将 Lee Sandbox 的 Include 添加到本机 ~/.ssh/config？现有内容会先备份。此设置适用于所有 Lee 沙箱。'))return;
      if (!valid()) return;
      draw(await request('link',{link:!data.linked}));
    });
    const prefs=el('section',{class:'login-card'},text('strong','','连接设置'),
      el('div',{class:'login-line'},text('label','','短别名'),text('code','','lee-'),alias),
      text('p','muted small','留空使用沙箱 ID。管理员别名自动加 -root。'),
      el('label',{class:'login-option'},pw,'允许密码登录'),
      el('label',{class:'login-option'},root,'允许 root 从本机登录'),
      el('div',{class:'login-line'},save,link),
      text('p','muted small',data.running?'连接仅限 127.0.0.1。更改策略后，新连接使用新设置。':'启动沙箱后即可修改登录设置。'),
      field('配置文件',data.config));
    panel.replaceChildren(cred,prefs);
  }
  request('view').then(draw).catch(e=>{if(valid())panel.replaceChildren(noteBox(e.message,'warn'));});
}

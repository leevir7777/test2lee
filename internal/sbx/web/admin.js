'use strict';

// 工作台管理和项目工具。

(function () {
  const $id = (id) => document.getElementById(id);
  const h = () => apiHeaders({ 'Content-Type': 'application/json' });

  function jget(url) { return getJSON(url, 90000); }
  function jpost(url, body) { return postJSON(url, body || {}); }
  async function jdel(url) {
    const res = await fetch(url, { method: 'DELETE', headers: apiHeaders({ 'Content-Type': 'application/json' }), body: '{}' });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) { const err = new Error(data.error || `请求失败（${res.status}）`); err.payload = data; throw err; }
    return data;
  }
  async function runStream(url, body, title, sub) {
    // A deletion stream begins only after the host has obtained consent.
    const deferred = url.endsWith('/delete-options');
    const previous = deferred ? progressSequence : null;
    let current = deferred ? null : openProgress(title, sub || '');
    const restart = /^\/api\/sandboxes\/[^/]+\/browser\/restart$/.test(url);
    try {
      const d = await postStream(url, body || {}, (line) => {
        if (!current && previous === progressSequence) current = openProgress(title, sub || '');
        if (current?.()) progressLog(line);
      });
      if (current?.()) finishProgress(title, d.message || '完成', true, restart);
      else if (deferred && !current) toast(d.message || '完成');
      refresh().catch(() => {});
      return d;
    } catch (e) {
      if (current?.()) finishProgress(title, e.message, false);
      throw e;
    }
  }
  async function createWithLocation(picker, url, body, title) {
    if (globalThis.leeOnMac) return runStream(url,body,title);
    const wsl_root = await picker.resolve();
    if (!picker.element.isConnected) throw new Error('页面已更改，请重新选择安装目录。');
    return runStream(url, { ...body, wsl_root }, title);
  }
  function pill(text, kind) { return el('span', { class: 'ad-pill ad-pill-' + (kind || 'muted'), text }); }
  function btn(label, fn, opts) { return actionButton(label, fn, opts || {}); }
  function field(labelText, input) {
    const lab = el('label', { class: 'field' }, labelText);
    lab.append(input);
    return lab;
  }
  function input(value, placeholder, type) {
    return el('input', { type: type || 'text', value: value == null ? '' : String(value), placeholder: placeholder || '', autocomplete: 'off', spellcheck: 'false' });
  }
  function textarea(value, placeholder, rows) {
    const t = el('textarea', { placeholder: placeholder || '', rows: String(rows || 3), spellcheck: 'false' });
    t.value = value || '';
    return t;
  }
  function select(options, value) {
    const s = el('select', {});
    for (const o of options) s.append(el('option', { value: o[0], text: o[1] }));
    s.value = value == null ? '' : String(value);
    return s;
  }
  function note(text, kind) { return noteBox(text, kind); }
  function busyBtn(b, p) { if (b) b.disabled = true; return Promise.resolve(p).catch((e) => { if (!e.payload?.cancelled) toast(e.message, true); }).finally(() => { if (b) b.disabled = false; }); }
  function row(...kids) { return el('div', { class: 'line-row ad-row' }, ...kids); }

  // A session-only presentation option. It cannot grant desktop API access.
  window.leeDiagnostics = false;
  let tapStart=0, taps=0, expiry;
  function diagnostics(active) {
    taps=0;
    window.leeDiagnostics=active;
    document.body.classList.toggle('lee-diagnostics',active);
    clearTimeout(expiry);
    setLogOpen(active);
    if(active) {
      leeJournal.show();
      expiry=setTimeout(()=>diagnostics(false), 15*60*1000);
    } else {
      for(const id of ['progress-log','env-log','log-body']) $id(id)?.replaceChildren();
      leeJournal.show();
    }
    renderLiveExitUI();
    renderExitMonitorTop();
    renderEgresses();
    state.clients?.redraw?.();
    if(state.tab==='admin') renderAdmin();
    toast(active?'诊断已开启，15 分钟后关闭':'诊断已关闭');
  }
  $id('brand-version')?.addEventListener('click',ev=>{
    if (!ev.isTrusted) return;
    const now=Date.now();
    if (!taps || now-tapStart>8000) {taps=0;tapStart=now}
    if(++taps===10) diagnostics(!window.leeDiagnostics);
  });
  $id('lee-diagnostics-end')?.addEventListener('click',()=>diagnostics(false));

  window.renderLeeMCP = function(body) {
    if(!detail.sb?.id)return;
    const id=detail.sb.id, url='/api/sandboxes/'+encodeURIComponent(id)+'/mcp-mode';
    const panel=el('section',{class:'detail-section lee-mcp'});
    const description=el('p',{class:'muted',role:'status',text:'正在读取…'});
    const picker=el('div',{class:'lee-mode',role:'group','aria-label':'Claude Code 访问模式'});
    const title=el('div',{},el('h3',{text:'Claude Code · MCP'}),description);
    panel.append(title,picker);body.append(panel);
    let busy=false;
    const valid=()=>panel.isConnected && detail.sb?.id===id;
    function draw(data) {
      if(!valid()) return;
      const enabled=data.mode==='seamless';
      description.textContent=enabled ? (data.mapped ? '仅访问已授权项目。写入和运行任务需确认。' : '请先在「目录与密钥」中映射项目目录。') : '宿主工具已关闭。保留已映射目录。';
      picker.replaceChildren();
      for(const [mode,label] of [['isolated','隔离模式'],['seamless','无感模式']]){
        const b=btn(label,async()=>{
          if(!valid() || busy || data.mode===mode)return;
          busy=true;for(const el of picker.children)el.disabled=true;
          try {
            const next=await jpost(url,{mode});
            if(valid()) {draw(next);toast(mode==='isolated'?'已关闭宿主工具':'下次打开 Claude Code 时生效')}
          } catch(e) { if(valid()) toast(e.message,true); }
          finally {busy=false; for(const el of picker.children)el.disabled=false;}
        });
        b.setAttribute('aria-pressed',String(data.mode===mode));picker.append(b);
      }
    }
    jget(url).then(draw).catch(()=>{if(valid())description.textContent='无法读取访问模式，请重新打开此页面。'});
  };

  // ================= 全局管理页 =================

  const nav = document.querySelector('.sidebar-nav');
  const setupTab = $id('tab-setup');
  if (nav && setupTab) {
    const b = el('button', { class: 'sidebar-link', id: 'tab-admin', role: 'tab', 'aria-selected': 'false' },
      el('span', { class: 'ad-nav-ico', text: '⚙' }), '管理');
    b.addEventListener('click', () => { state.tab = 'admin'; renderTabs(); renderAdmin(); });
    nav.insertBefore(b, setupTab);
  }
  const content = $id('content');
  if (content) {
    const sec = el('section', { id: 'view-admin', hidden: 'hidden' });
    content.append(sec);
    TABS.push('admin');
    PAGE_TITLES.admin = '管理';
  }

  let adminData = null;
  async function renderAdmin() {
    const box = $id('view-admin');
    if (!box) return;
    box.replaceChildren(el('div', { class: 'content-head' }, el('div', {},
      el('h2', { class: 'content-title', text: '管理' }))));
    const wrap = el('div', { class: 'ad-page' }, el('div', { class: 'loading small muted', text: '正在读取管理数据…' }));
    box.append(wrap);
    let ops, prefs, upd, caps, diag, assets, tpls, projects, usage, packs, libbackups, engines;
    try {
      [ops, prefs, upd, caps, diag, assets, tpls, projects, usage, packs, libbackups, engines] = await Promise.all([
        jget('/api/operations'), jget('/api/prefs'), globalThis.leeOnMac ? {} : jget('/api/update'),
        globalThis.leeOnMac ? {} : jget('/api/update/capabilities').catch(() => ({ capabilities: {} })),
        window.leeDiagnostics === true ? jget('/api/diagnostics').catch(()=>({})) : Promise.resolve({}),
        jget('/api/env-assets'), jget('/api/templates'), jget('/api/projects'),
        jget('/api/usage/aggregate?days=30'), jget('/api/session-packs'), jget('/api/backups'),
        jget('/api/engines').catch(() => ({ engines: [], proxy_kernel: null })),
      ]);
    } catch (e) { wrap.replaceChildren(note('读取失败：' + e.message, 'warn')); return; }
    adminData = { ops, prefs, upd, caps, diag, assets, tpls, projects, usage, packs, libbackups, engines };
    // Apply saved theme preference to the admin view (auto follows the OS scheme).
    applyWorkspacePrefs(prefs.prefs);
    wrap.replaceChildren();
    if (state.tab !== 'admin') return;

    // 通知 + 操作历史
    const notices = ops.notices || [];
    const nlist = el('div', { class: 'rows' });
    if (!notices.length) nlist.append(note('暂无通知'));
    for (const n of notices) {
      nlist.append(row(el('span', { class: 'dot', style: `background:${n.level === 'error' ? 'var(--danger)' : n.level === 'warn' ? '#d97706' : 'var(--ok)'}` }),
        el('div', { class: 'session-main' }, el('div', { class: 'cell-main', text: n.title || n.kind || '通知' }), el('div', { class: 'cell-sub', text: (n.message || '') + ' · ' + fmtTime(n.created_at) })),
        n.read ? pill('已读') : btn('标为已读', () => jpost('/api/notices/read', { id: n.id }).then(() => renderAdmin()))));
    }
    const opsList = el('div', { class: 'rows ad-scroll' });
    if (!(ops.operations || []).length) opsList.append(note('暂无操作记录'));
    for (const o of ops.operations || []) {
      opsList.append(row(pill(o.status || 'ok', o.status === 'failed' ? 'danger' : 'ok'), el('div', { class: 'session-main' },
        el('div', { class: 'cell-main', text: `${o.title || o.kind || '操作'}${o.target ? ' · ' + o.target : ''}` }),
        el('div', { class: 'cell-sub', text: `${o.error || o.detail || ''} · ${fmtTime(o.finished_at || o.started_at)}` }))));
    }
    wrap.append(section('通知中心', nlist, el('div', { class: 'detail-actions' },
      btn('全部标为已读', () => busyBtn(null, jpost('/api/notices/read', {}).then(() => renderAdmin()))),
      btn('清空通知', () => jpost('/api/notices/clear', {}).then(() => renderAdmin()), { danger: true }),
      btn('清理已完成操作记录', () => busyBtn(null, jpost('/api/operations/clear', {}).then(() => renderAdmin()))))));

    // 全局偏好
    const p = prefs.prefs || {};
    // 真实语言资源：启动即应用 <html lang>，并拉取字典供设置页消费。
    let i18n = {};
    try {
      document.documentElement.lang = p.language || 'zh-CN';
      const ir = await jget('/api/i18n/' + encodeURIComponent(p.language || 'zh-CN'));
      i18n = (ir && ir.strings) || {};
    } catch (_) { i18n = {}; }
    const t = (k) => i18n[k] || k;
    const fClose = select([['ask', t('settings.close.ask')], ['tray', globalThis.leeOnMac ? '隐藏窗口' : t('settings.close.tray')], ['exit', t('settings.close.exit')]], p.close_behavior || 'ask');
    const fLogin = el('input', { type: 'checkbox' }); fLogin.checked = !!p.launch_at_login;
    const fLang = select([['zh-CN', '简体中文'], ['en-US', 'English']], p.language || 'zh-CN');
    const fTheme = select([['light', t('settings.theme.light')], ['auto', t('settings.theme.auto')], ['dark', t('settings.theme.dark')]], p.theme || 'light');
    const fTz = input(p.default_timezone || 'Asia/Shanghai', 'IANA 时区，如 Asia/Tokyo');
    const fLoc = input(p.default_locale || 'zh_CN.UTF-8', 'locale，如 en_US.UTF-8');
    const fConfirm = el('input', { type: 'checkbox' }); fConfirm.checked = p.confirm_destructive !== false;
    const prefNotes = [];
    if (p.autostart_mismatch) {
      prefNotes.push(note(t('settings.autostart_mismatch') + (p.autostart_value ? '（' + p.autostart_value + '）' : ''), 'warn'));
    }
    if (p.launch_at_login_effective !== undefined) {
      prefNotes.push(note(t('settings.autostart_effective') + '：' + (p.launch_at_login_effective ? '已启用' : '未启用') +
        (p.autostart_value ? ' · ' + p.autostart_value : ''), p.launch_at_login_effective ? 'ok' : 'muted'));
    }
    if (!globalThis.leeOnMac && p.close_behavior_supported === false) {
      prefNotes.push(note('当前桌面窗口仅支持“最小化到托盘”；“每次询问 / 直接退出”的原生关闭确认将在桌面壳接入后生效，在此之前不会改变窗口关闭行为。', 'warn'));
    }
    wrap.append(section(t('settings.title'), note('这些偏好作用于应用本身；新建沙箱的默认时区/语言也会使用这里的设置。'),
      el('div', { class: 'ad-form-grid' },
        field(t('settings.close_behavior'), fClose), field(t('settings.launch_at_login'), fLogin), field(t('settings.language'), fLang), field(t('settings.theme'), fTheme),
        field(t('settings.default_timezone'), fTz), field(t('settings.default_locale'), fLoc), field(t('settings.confirm'), fConfirm)),
      el('div', { class: 'rows' }, prefNotes),
      el('div', { class: 'detail-actions' }, btn(t('settings.save'), (ev) => {
        busyBtn(ev.currentTarget, jpost('/api/prefs', {
          close_behavior: fClose.value, launch_at_login: fLogin.checked, language: fLang.value, theme: fTheme.value,
          default_timezone: fTz.value.trim(), default_locale: fLoc.value.trim(), default_engine_version: p.default_engine_version || '', confirm_destructive: fConfirm.checked,
        }).then((d) => {
          const saved = d.prefs?.prefs || d.prefs;
          if (saved?.language && saved.language !== document.documentElement.lang) {
            // Fetch a complete localized page. Keep the access token in the
            // fragment, and never send it in a query string or a referrer.
            const hash = new URLSearchParams(location.hash.slice(1));
            hash.delete('sandbox');
            hash.set('tab', 'admin');
            history.replaceState(null, '', '#' + hash.toString());
            location.reload();
            return;
          }
          if (saved) applyWorkspacePrefs(saved);
          toast(t('settings.saved'));
          renderAdmin();
        }).catch((e) => toast(e.message || t('settings.save_failed'), true)));
      }, { primary: true }))));

    if (window.leeDiagnostics === true) {
    const dg = diag.diagnostics || {};
    const dRows = el('div', { class: 'ad-kv' });
    const addKV = (k, v, cls) => dRows.append(el('div', { class: 'ad-kv-row' }, el('span', { class: 'ad-k', text: k }), el('span', { class: 'ad-v ' + (cls || ''), text: typeof v === 'string' ? v : JSON.stringify(v) })));
    for (const c of dg.components || []) {
      addKV(c.name, `${c.status}${c.version ? ' · ' + c.version : ''}${c.detail ? ' · ' + c.detail : ''}`, c.status === 'ok' ? 'ok' : c.status === 'error' ? 'bad' : '');
    }
    addKV('数据目录', dg.local_root || '—');
    addKV('配置目录', dg.roaming_root || '—');
    addKV('运行中沙箱', (dg.sandboxes || []).filter((s) => s.status === 'running').map((s) => s.name || s.id).join('、') || '无');
    const sugg = el('div', { class: 'rows' });
    for (const s of dg.suggestions || []) sugg.append(note(typeof s === 'string' ? s : JSON.stringify(s), 'warn'));
    const repair = (action, label) => btn(label, (ev) => busyBtn(ev.currentTarget, jpost('/api/diagnostics/repair', { action }).then((d) => { toast(d.message || '修复完成'); renderAdmin(); })));
    const diagFiles = diag.files || [];
    const diagFileRows = el('div', { class: 'rows' });
    if (!diagFiles.length) diagFileRows.append(note('还没有导出过诊断包'));
    for (const fn of diagFiles.slice(0, 10)) {
      diagFileRows.append(row(el('div', { class: 'session-main' }, el('div', { class: 'cell-main', text: fn })), btn('下载', () => downloadDiag(fn))));
    }
    wrap.append(section('诊断与修复', dRows, sugg, diagFileRows,
      el('div', { class: 'detail-actions' }, repair('proxy', '修复沙箱代理'), repair('browser', '修复浏览器'), repair('clean-pids', '清理残留进程'), btn('重新检测', () => renderAdmin()),
        btn('导出并下载诊断包', (ev) => busyBtn(ev.currentTarget, jpost('/api/diagnostics/export', {}).then((d) => { toast(d.message || '已导出'); if (d.file) downloadDiag(d.file); renderAdmin(); }).catch((e) => toast(e.message, true))), { primary: true })),
      el('p', { class: 'muted small', text: '诊断包已脱敏（不含节点链接/凭据），导出后会自动下载，也可在上方列表再次下载。' })));

    wrap.lastElementChild.classList.add('diagnostic-only');
    wrap.append(section('操作记录', opsList));
    wrap.lastElementChild.classList.add('diagnostic-only');
    }

    // 更新：版本/可信身份/阶段作业/错误与数据库恢复状态全部来自 /api/update
    // 与 /api/update/capabilities；按钮可用态由后端 capability 投影决定。
    if (!globalThis.leeOnMac) {
    const u = (upd.update || {});
    const cap = (caps && caps.capabilities) || {};
    const backups = Array.isArray(upd.backups) ? upd.backups : [];
    const kv = (k, val) => {
      const v = el('span', { class: 'ad-v' });
      if (val instanceof Node) v.append(val);
      else v.textContent = (val === undefined || val === null || val === '') ? '—' : String(val);
      return el('div', { class: 'ad-kv-row' }, el('span', { class: 'ad-k', text: k }), v);
    };
    const statePill = () => {
      const map = { idle: ['空闲', 'muted'], available: ['有可用更新', 'ok'], downloaded: ['已下载待应用', 'ok'], staged: ['文件已暂存', 'muted'], applying: ['正在更新', 'muted'], rolling_back: ['正在回滚', 'muted'], error: ['错误', 'danger'] };
      const [txt, kind] = map[u.state] || [u.state || '未知', u.error ? 'danger' : 'muted'];
      return pill(txt, kind);
    };
    const updateKv = el('div', { class: 'ad-kv' },
      kv('当前版本', u.current_version),
      kv('最新版本', u.latest_version || (u.available ? '有更新' : '未检查')),
      kv('状态', statePill()),
      kv('发布身份', u.trusted ? pill('已校验（key ' + (u.release_key_id || '?') + ' / seq ' + (u.release_seq || '?') + '）', 'ok') : pill('未校验/来源不可信', 'danger')),
      kv('更新作业', cap.active_job_id ? `${cap.active_job_id} · ${cap.active_phase || ''}` : (u.operation_id || u.apply_op_id || '无进行中作业')),
      kv('回滚作业', u.rollback_op_id || (u.rollback_target_version ? '目标 ' + u.rollback_target_version : '—')),
      kv('数据库迁移', u.db_migration_version ? `v${u.db_migration_version}${u.db_restore_status ? ' · ' + u.db_restore_status : ''}` : '—'),
    );
    const updateAlerts = el('div', { class: 'rows' });
    const prepareNotice = '更新文件已就绪。请点击“启动更新”，等到确认提示后再退出工作台。';
    function handoffNotice(info, caps) {
      if (info.error || info.trusted !== true) return '';
      if (info.state === 'staged' && caps.can_launch === true) return prepareNotice;
      if (caps.active_job_id && caps.active_phase === 'launching') return '正在确认更新程序是否就绪，请保持工作台打开。';
      return '';
    }
    const handoff = handoffNotice(u, cap);
    if (handoff) updateAlerts.append(note(handoff, 'muted'));
    if (u.error) updateAlerts.append(note('更新错误：' + u.error, 'warn'));
    if (u.db_restore_warning) updateAlerts.append(note('数据库恢复警告：' + u.db_restore_warning, 'warn'));
    if (u.failure_restore_db) updateAlerts.append(note('上次更新失败已尝试自动恢复数据库；如数据异常，可在下方选择恢复策略后重试。', 'warn'));
    if (u.trusted === false && (u.available || u.candidate_dir || u.staged_path)) {
      updateAlerts.append(note('该更新包的发布身份未通过校验，应用/启动会被事务拒绝；请确认来源后重新检查下载。', 'warn'));
    }
    if (cap.trusted_reason) {
      updateAlerts.append(note('可信校验：' + cap.trusted_reason, 'bad'));
    }

    // 数据库保留/恢复策略：默认保留迁移后新写入；切换前快照仅含旧版本退出前
    // 已提交数据。选择“恢复快照”必须显式确认，后端还会校验 confirm token。
    const dbPolicy = select([
      ['preserve_current', '保留迁移后写入的当前数据库（默认，不回滚迁移后新数据）'],
      ['restore_pre_switch_snapshot', '恢复切换前数据库快照（会丢弃迁移后新写入）'],
    ], u.db_restore_policy || 'preserve_current');
    const dbAck = el('input', { type: 'checkbox' });
    const dbAckLabel = el('label', { class: 'field ad-check' }, dbAck,
      '我已知晓：恢复切换前快照只会保留旧版本退出前已提交的数据，迁移后写入的记录将被丢弃。');
    const dbScope = u.db_data_scope
      ? note('数据范围：' + u.db_data_scope, 'muted')
      : note('默认策略 preserve_current：保留迁移后当前数据库（含 WAL/SHM，已移至独立目录）；仅在显式选择恢复快照时才回退到切换前数据。', 'muted');
    const dbGateNote = el('div', { class: 'rows' });
    const dbTokenLine = u.db_confirm_token
      ? note('数据库恢复确认信息由程序自动校验。', 'muted')
      : null;

    const capBtn = (label, action, fn, opts) => {
      const b = btn(label, fn, opts);
      if (cap['can_' + action] !== true) {
        b.disabled = true;
        const why = (cap.reasons && cap.reasons[action]) || '当前状态不允许此操作';
        b.title = why;
        b.classList.add('ad-btn-disabled');
      }
      return b;
    };
    const transferLine = el('div', { class: 'cell-sub', role: 'status' });
    function showProgress(info, active) {
      const current = Number(info.downloaded_bytes || 0);
      const total = Number(info.size || 0);
      const bytes = total > 0 ? fmtBytes(current) + ' / ' + fmtBytes(total) + ' · ' + Math.floor(100 * current / total) + '%' : fmtBytes(current);
      transferLine.textContent = active ? '正在下载并校验 · ' + bytes : current > 0 ? '可继续下载 · ' + bytes : '';
    }
    showProgress(u, false);
    updateAlerts.append(transferLine);
    async function fetchPackage() {
      let done = false;
      async function readProgress() {
        if (done || !transferLine.isConnected) return;
        try {
          const state = await jget('/api/update');
          if (!done && state.update && state.update.sha256 === u.sha256) showProgress(state.update, true);
        } catch (_) { /* keep the transfer running while polling is unavailable */ }
        if (!done && transferLine.isConnected) setTimeout(readProgress, 850);
      }
      showProgress(u, true);
      readProgress();
      try {
        const d = await jpost('/api/update/download', {});
        toast(d.message || '更新包已校验');
      } catch (e) {
        toast(e.message, true);
      } finally {
        done = true;
        stopUpdatePoll();
        if (transferLine.isConnected) renderAdmin();
      }
    }
    const updateActions = el('div', { class: 'detail-actions' });
    updateActions.append(
      capBtn('检查更新', 'check', (ev) => busyBtn(ev.currentTarget, jpost('/api/update/check', {}).then((d) => { toast(d.message || '检查完成'); renderAdmin(); }).catch((e) => toast(e.message, true)))),
      capBtn('下载并校验更新', 'download', ev => busyBtn(ev.currentTarget, fetchPackage())),
      capBtn('准备更新', 'apply', (ev) => busyBtn(ev.currentTarget, jpost('/api/update/apply', { dry_run: false, db_restore: { db_restore_policy: 'preserve_current' } }).then((d) => { toast(d.message || '文件已暂存'); stopUpdatePoll(); renderAdmin(); }).catch((e) => toast(e.message, true))), { primary: true }),
      capBtn('启动更新', 'launch', (ev) => busyBtn(ev.currentTarget, jpost('/api/update/launch', {}).then(() => { toast('更新程序已确认就绪。请退出工作台以完成更新。'); renderAdmin(); }).catch((e) => { toast(e.message, true); renderAdmin(); }))),
    );

    // 回滚：允许指定具体更新前备份；留空时由引擎按最近一次兼容策略选择。
    // 备份列表只读展示，最终由后端按路径/备份 ID/CAS 再校验。
    const backupRows = el('div', { class: 'rows' });
    if (!backups.length) backupRows.append(note('暂无更新前备份。'));
    for (const bp of backups) {
      backupRows.append(row(el('div', { class: 'session-main' },
        el('div', { class: 'cell-main', text: String(bp).split(/[\\/]/).pop() || bp }),
        el('div', { class: 'cell-sub', text: bp }))));
    }
    const backupSel = select([
      ['', '自动选择最近一次更新前备份（兼容默认）'],
      ...backups.map((bp) => [bp, `${String(bp).split(/[\\/]/).pop() || bp} · ${bp}`]),
    ], '');
    const backupNote = note('回滚将使用所选更新前程序备份；若所选备份不存在或路径越界，后端会拒绝。数据库按下方策略处理。', 'muted');

    const rollbackBtn = capBtn('回滚 / 恢复数据库', 'rollback', async ({currentTarget}) => {
      const restoreSnapshot = dbPolicy.value === 'restore_pre_switch_snapshot';
      if (restoreSnapshot && !dbAck.checked) { toast('恢复切换前快照前必须勾选确认；默认保留迁移后数据。', true); return; }
      const msg = restoreSnapshot
        ? '将回滚程序并恢复切换前数据库快照（迁移后新写入会丢失），继续？'
        : '将回滚程序，数据库默认保留迁移后写入的当前数据，继续？';
      if (!await nativeConfirm('确认回滚', msg)) return;
      busyBtn(currentTarget, jpost('/api/update/rollback', {
        backup_id: backupSel.value || '',
        db_restore: {
          db_restore_policy: dbPolicy.value,
          db_restore_confirmed: restoreSnapshot ? dbAck.checked : false,
          db_confirm_token: u.db_confirm_token || '',
        },
      }).then((d) => {
        const r = d.result || {};
        toast(r.needs_restart === true ? '回滚程序已确认就绪。请退出工作台以完成回滚。' : (d.message || r.message || '已准备回滚'));
        if (r.db_restore_warning) toast(r.db_restore_warning, true);
        const jid = r.operation_id || r.job_id || u.rollback_op_id;
        if (jid) startUpdatePoll(jid);
        renderAdmin();
      }).catch((e) => toast(e.message, true)));
    }, { danger: true });
    const updateDbRestoreGate = () => {
      const snapshotWanted = dbPolicy.value === 'restore_pre_switch_snapshot';
      const dbBlocked = snapshotWanted && cap.db_restore_allowed !== true;
      const needAck = snapshotWanted && !dbAck.checked;
      const busy = cap.can_rollback !== true;
      rollbackBtn.disabled = busy || needAck || dbBlocked;
      rollbackBtn.title = busy
        ? ((cap.reasons && cap.reasons.rollback) || '当前不可回滚')
        : (dbBlocked
          ? (cap.db_restore_reason || '所选备份与数据库快照不兼容，禁止恢复快照')
          : (needAck ? '请先勾选数据库恢复确认' : ''));
      dbAck.disabled = dbBlocked;
      dbGateNote.replaceChildren();
      if (snapshotWanted) {
        if (dbBlocked) {
          dbGateNote.append(note('数据库快照恢复已被服务端能力投影阻止：' +
            (cap.db_restore_reason || '所选备份与当前数据库代次/快照元数据不兼容。'), true));
        } else if (cap.db_restore_allowed === true) {
          dbGateNote.append(note('已核验所选备份与切换前快照兼容' +
            (cap.compatible_db_generation ? '（数据库代次：' + cap.compatible_db_generation + '）' : '') +
            '；仍需勾选确认，最终以服务端事务裁决为准。', 'muted'));
        }
      }
      if (cap.selected_backup_id) {
        dbGateNote.append(note('服务端当前核验备份：' + cap.selected_backup_id, 'muted'));
      }
      refreshRollbackGate();
    };
    const refreshRollbackGate = () => {
      const snapshotWanted = dbPolicy.value === 'restore_pre_switch_snapshot';
      const busy = cap.can_rollback !== true;
      const needAck = snapshotWanted && !dbAck.checked;
      const dbBlocked = snapshotWanted && cap.db_restore_allowed !== true;
      rollbackBtn.disabled = busy || needAck || dbBlocked;
      rollbackBtn.title = busy
        ? ((cap.reasons && cap.reasons.rollback) || '当前不可回滚')
        : (dbBlocked
          ? (cap.db_restore_reason || '所选备份与数据库快照不兼容，禁止恢复快照')
          : (needAck ? '请先勾选数据库恢复确认' : ''));
    };
    let backupCapSeq = 0;
    const refreshBackupCapabilities = async () => {
      const seq = ++backupCapSeq;
      const query = backupSel.value
        ? '?backup_id=' + encodeURIComponent(backupSel.value)
        : '';
      try {
        const d = await jget('/api/update/capabilities' + query);
        if (seq !== backupCapSeq) return;
        Object.assign(cap, (d && d.capabilities) || {});
        updateDbRestoreGate();
      } catch (e) {
        if (seq !== backupCapSeq) return;
        cap.db_restore_allowed = false;
        cap.db_restore_reason = '备份能力查询失败：' + (e && e.message ? e.message : String(e));
        updateDbRestoreGate();
      }
    };
    dbPolicy.addEventListener('change', updateDbRestoreGate);
    dbAck.addEventListener('change', refreshRollbackGate);
    backupSel.addEventListener('change', refreshBackupCapabilities);
    updateDbRestoreGate();

    const dbBlock = el('div', { class: 'ad-dbblock' },
      el('div', { class: 'form-row' }, field('回滚程序备份', backupSel), field('数据库处理策略', dbPolicy)),
      dbAckLabel, dbScope, dbGateNote, dbTokenLine,
      el('div', { class: 'detail-actions' }, rollbackBtn),
    );
    wrap.append(section('检查更新', updateKv, updateAlerts, updateActions,
      section('数据库保留与回滚', dbBlock),
      section('更新前备份（只读）', backupRows, backupNote)));

    // 更新作业进度（operation_id / job_id 轮询，含阶段检查点与事件时间线）
    const jobIdInput = input('', '作业 ID / operation_id（留空并查询可列出进行中的作业）');
    const jobStatusBox = el('div', { class: 'rows' });
    const jobActiveBox = el('div', { class: 'rows' });
    let updatePollTimer = null;
    const stopUpdatePoll = () => { if (updatePollTimer) { clearInterval(updatePollTimer); updatePollTimer = null; } };
    const renderJobStatus = (st) => {
      const j = st.job || {};
      const head = el('div', { class: 'ad-card-head' }, el('div', {}, el('strong', { text: j.id || '作业' }), pill(j.phase || 'unknown', st.terminal ? (j.phase === 'failed' ? 'danger' : 'ok') : 'muted')), el('span', { class: 'muted small', text: `${j.source_version || ''} → ${j.target_version || ''} · ${fmtTime(j.updated_at)}` }));
      const body = [head];
      if (j.error) body.push(el('div', { class: 'cell-sub', style: 'color:#c0392b', text: '错误：' + j.error }));
      const steps = st.steps || [];
      if (steps.length) body.push(el('div', { class: 'cell-sub', text: '阶段：' + steps.map((x) => `${x.phase || '?'}(${x.state || ''})`).join(' → ') }));
      const evs = (st.events || []).slice(-12);
      if (evs.length) body.push(el('pre', { class: 'ad-pre', text: evs.map((e) => `[${e.created_at || ''}] ${e.level || 'info'} ${e.message || ''}`).join('\n') }));
      if (st.terminal) body.push(note('作业已结束（' + (j.phase || '') + '），停止轮询。'));
      jobStatusBox.replaceChildren(el('div', { class: 'ad-card' }, ...body));
    };
    const pollUpdateJob = async (id) => {
      try {
        const d = await jget('/api/update/jobs/' + encodeURIComponent(id));
        if (!document.body.contains(jobStatusBox)) { stopUpdatePoll(); return; }
        renderJobStatus(d.status || {});
        if ((d.status || {}).terminal) { stopUpdatePoll(); await renderAdmin(); }
      } catch (e) {
        if (document.body.contains(jobStatusBox)) jobStatusBox.replaceChildren(note(e.message || '查询作业失败', true));
        stopUpdatePoll();
      }
    };
    const startUpdatePoll = (id) => {
      stopUpdatePoll();
      jobIdInput.value = id;
      pollUpdateJob(id);
      updatePollTimer = setInterval(() => pollUpdateJob(id), 2500);
    };
    const refreshActiveJobs = async () => {
      try {
        const d = await jget('/api/update/jobs?active=1');
        const jobs = d.jobs || [];
        jobActiveBox.replaceChildren();
        if (!jobs.length) { jobActiveBox.append(note('当前没有进行中的更新作业。')); return; }
        for (const j of jobs) {
          jobActiveBox.append(row(el('div', { class: 'session-main' }, el('div', { class: 'cell-main', text: `${j.id} · ${j.phase}` }), el('div', { class: 'cell-sub', text: `${j.source_version || ''} → ${j.target_version || ''} · ${fmtTime(j.updated_at)}` })),
            btn('跟踪', (ev) => startUpdatePoll(j.id))));
        }
      } catch (e) { jobActiveBox.replaceChildren(note(e.message, true)); }
    };
    wrap.append(section('更新作业进度',
      el('div', { class: 'form-row' }, field('作业 ID', jobIdInput),
        btn('查询', (ev) => { const id = jobIdInput.value.trim(); if (!id) { refreshActiveJobs(); return; } startUpdatePoll(id); }),
        btn('刷新进行中', (ev) => refreshActiveJobs())),
      jobStatusBox, jobActiveBox));
    wrap.lastElementChild.classList.add('diagnostic-only');
    if (window.leeDiagnostics === true) refreshActiveJobs();
    }

    // 全局备份库（删除沙箱后的备份仍然可在这里恢复）
    const libRows = el('div', { class: 'rows' });
    const libs = (libbackups && libbackups.backups) || [];
    const locations = !globalThis.leeOnMac && (libs.length || tpls.templates?.length) ? jget('/api/storage/locations') : null;
    const backupLocation = !globalThis.leeOnMac && libs.length ? wslLocationPicker(false, locations) : null;
    if (!libs.length) libRows.append(note('备份库为空：在沙箱「生命周期」或删除沙箱时会自动备份工作区。'));
    for (const b of libs) {
      const target = select([['', '创建为新沙箱']].concat((state.sandboxes || []).map((x) => [x.id, '覆盖恢复到：' + x.name])), '');
      const nname = input((b.sandbox_name || '恢复沙箱') + '-恢复', '新沙箱名称');
      libRows.append(row(el('div', { class: 'session-main' }, el('div', { class: 'cell-main', text: `${b.name || b.id} · ${b.sandbox_name || b.sandbox_id}` }), el('div', { class: 'cell-sub', text: `${fmtTime(b.created_at)} · ${fmtBytes(b.bytes || 0)} · ${b.sha256 ? 'SHA256 ' + b.sha256.slice(0, 12) + '…' : ''}${b.sandbox_id && !(state.sandboxes || []).some((x) => x.id === b.sandbox_id) ? ' · 原沙箱已删除' : ''}` })),
        target, nname,
        btn('恢复', async ({currentTarget}) => {
          if (!await nativeConfirm('恢复备份', target.value ? '将覆盖目标沙箱当前 /workspace 工作区，继续？' : `将用备份 ${b.id} 创建一个新沙箱，继续？`)) return;
          const url = `/api/backups/${encodeURIComponent(b.id)}/restore`;
          const body = { sandbox_id: target.value, new_name: nname.value.trim(), confirm: true };
          const job = body.sandbox_id ? runStream(url, body, '恢复工作区备份') : createWithLocation(backupLocation, url, body, '恢复工作区备份');
          busyBtn(currentTarget, job.then(() => { refresh(); renderAdmin(); }));
        }, { primary: true }),
        btn('删除', async ({currentTarget}) => { if (!await nativeConfirm('删除备份', '从备份库永久删除该备份？')) return; busyBtn(currentTarget, jdel(`/api/backups/${encodeURIComponent(b.id)}`).then(() => renderAdmin())); }, { danger: true })));
    }
    wrap.append(section('工作区备份库', backupLocation?.element, libRows, note('删除沙箱不会删除备份；可恢复到现有沙箱，或用旧沙箱的备份创建新沙箱。')));

    // 环境组件
    const a = assets.assets || {};
    const assetRows = el('div', { class: 'rows' });
    for (const item of (a.assets || [])) {
      if (item.kind === 'engine' && engines?.engines?.length) continue;
      if (item.kind === 'proxy' && engines?.proxy_kernels?.length) continue;
      assetRows.append(row(pill(item.kind || '组件', 'muted'), el('div', { class: 'session-main' },
        el('div', { class: 'cell-main', text: item.name || item.id }), el('div', { class: 'cell-sub', text: `${item.version ? 'v' + item.version + ' · ' : ''}${item.path || ''}${item.bytes ? ' · ' + fmtBytes(item.bytes) : ''}${item.used_by && item.used_by.length ? ' · 被 ' + item.used_by.join('、') : ''}` })),
      item.removable ? btn('删除', async ({currentTarget}) => { if (!await nativeConfirm('删除组件', `确定删除 ${item.name || item.id}？`)) return; busyBtn(currentTarget, jpost('/api/env-assets/delete', { id: item.id, confirm: true }).then(() => renderAdmin())); }, { danger: true }) : pill(item.reason || '使用中', 'ok')));
    }
    if (!(a.assets || []).length) assetRows.append(note('环境组件清单为空'));
    wrap.append(section('环境组件与缓存', assetRows,
      el('div', { class: 'detail-actions' },
        btn('清理安装缓存', (ev) => busyBtn(ev.currentTarget, jpost('/api/env-assets/clear-cache', { id: 'installers' }).then((d) => { toast(d.message); renderAdmin(); }))),
        btn('清理浏览器缓存', (ev) => busyBtn(ev.currentTarget, jpost('/api/env-assets/clear-cache', { id: 'browser-caches' }).then((d) => { toast(d.message); renderAdmin(); }))))));

    // 浏览器内核管理
    const engRows = el('div', { class: 'rows' });
    const engList = engines?.engines || [];
    const kernelList = engines?.proxy_kernels || (engines?.proxy_kernel ? [engines.proxy_kernel] : []);
    for (const pk of kernelList) {
      engRows.append(row(pill(pk.name === 'Xray' ? '线路组件' : '代理内核', 'muted'),
        el('div', { class: 'session-main' },
          el('div', { class: 'cell-main', text: [pk.name, pk.version].filter(Boolean).join(' · ') }),
          el('div', { class: 'cell-sub', text: pk.path || '已安装' }))));
    }
    if (!engList.length) engRows.append(note(globalThis.leeOnMac ? '未找到内置 Chromium，请重新安装完整应用。' : '可在「设置 → 环境与安装 → 可选组件 · 浏览器」安装引擎。'));
    for (const e of engList) {
      const item = (a.assets || []).find((i) => i.kind === 'engine' && i.id === e.id);
      const label = e.provider + ' ' + e.version;
      const used = item?.used_by?.length ? ' · 用于 ' + item.used_by.join('、') : '';
      const remove = item?.removable && e.id ? btn('删除版本', async ({currentTarget}) => {
        if (!await nativeConfirm('删除浏览器内核', '确定删除 ' + label + '？不会删除沙箱的浏览器资料。')) return;
        busyBtn(currentTarget, jpost('/api/engines/delete', { id: e.id, confirm: true }).then((d) => {
          toast(d.message); renderAdmin();
        }).catch((err) => toast(err.message, true)));
      }, { danger: true }) : pill(item?.in_use ? '使用中' : '保留', item?.in_use ? 'ok' : 'muted');
      engRows.append(row(pill('浏览器', 'muted'), el('div', { class: 'session-main' },
        el('div', { class: 'cell-main', text: label }),
        el('div', { class: 'cell-sub', text: (item?.path || e.exe || '') + used }),
        item?.reason && !item.in_use ? el('div', { class: 'cell-sub', text: item.reason }) : null), remove));
    }
    wrap.append(section('浏览器与代理内核', engRows));

    // 模板
    const tlist = el('div', { class: 'rows' });
    const templateLocation = !globalThis.leeOnMac && tpls.templates?.length ? wslLocationPicker(false, locations) : null;
    if (!(tpls.templates || []).length) tlist.append(note('还没有模板：打开某个沙箱的「生命周期」页可把它的非秘密配置保存为模板。'));
    for (const t of tpls.templates || []) {
      const tg = select((state.egresses || []).filter((e) => !e.disabled).map((e) => [e.id, e.name]), '');
      const nm = input('', '新沙箱名称');
      tlist.append(row(el('div', { class: 'session-main' }, el('div', { class: 'cell-main', text: `${t.name}  v${t.version || 1}` }), el('div', { class: 'cell-sub', text: t.description || t.id })),
        nm, tg, btn('从模板创建', (ev) => { if (!nm.value.trim()) { toast('填写新沙箱名称', true); return; } busyBtn(ev.currentTarget, createWithLocation(templateLocation, `/api/templates/${encodeURIComponent(t.id)}/create-sandbox`, { name: nm.value.trim(), egress_id: tg.value }, '从模板创建 sandbox').then(() => { nm.value = ''; refresh(); })); }, { primary: true }),
        btn('编辑', async ({currentTarget}) => {
          const nn = await nativeInput('模板名称', t.name || ''); if (nn === null) return;
          const nd = await nativeInput('模板说明', t.description || ''); if (nd === null) return;
          busyBtn(currentTarget, jpost(`/api/templates/${encodeURIComponent(t.id)}/update`, { name: nn.trim(), description: nd.trim() }).then((d) => { toast(d.message || '模板已更新'); renderAdmin(); }).catch((err) => toast(err.message, true)));
        }),
        btn('删除', async ({currentTarget}) => { if (!await nativeConfirm('删除模板', '确定删除模板？')) return; busyBtn(currentTarget, jpost(`/api/templates/${encodeURIComponent(t.id)}/delete`, {}).then(() => renderAdmin())); }, { danger: true })));
    }
    wrap.append(section('沙箱模板', templateLocation?.element, tlist));

    // 项目
    const plist = el('div', { class: 'rows' });
    if (!(projects.projects || []).length) plist.append(note('还没有项目：左侧打开一个沙箱，在「Claude 与项目」页新建项目。'));
    for (const pj of projects.projects || []) {
      plist.append(row(el('div', { class: 'session-main' }, el('div', { class: 'cell-main', text: `${pj.pinned ? '📌 ' : ''}${pj.name}` }), el('div', { class: 'cell-sub', text: `${pj.guest_path} · ${pj.sandbox_id}` })),
        btn('打开目录', (ev) => busyBtn(ev.currentTarget, jpost(`/api/projects/${encodeURIComponent(pj.id)}/open`, {}).then((d) => toast(d.message || '已打开')).catch((err) => toast(err.message, true)))),
        projectRebindButton(pj, renderAdmin),
        btn(pj.pinned ? '取消置顶' : '置顶', (ev) => busyBtn(ev.currentTarget, jpost(`/api/projects/${encodeURIComponent(pj.id)}/update`, { pinned: !pj.pinned }).then(() => { toast(pj.pinned ? '已取消置顶' : '已置顶'); renderAdmin(); }).catch((err) => toast(err.message, true)))),
        btn('编辑', async ({currentTarget}) => {
          const nn = await nativeInput('项目名称', pj.name || ''); if (nn === null) return;
          const nd = await nativeInput('项目说明', pj.description || ''); if (nd === null) return;
          busyBtn(currentTarget, jpost(`/api/projects/${encodeURIComponent(pj.id)}/update`, { name: nn.trim(), description: nd.trim() }).then((d) => { toast('项目已更新'); renderAdmin(); }).catch((err) => toast(err.message, true)));
        }),
        btn('移除记录', async ({currentTarget}) => { projectDeleteConfirm(pj, false).then((ok) => { if (!ok) return; busyBtn(currentTarget, jpost(`/api/projects/${encodeURIComponent(pj.id)}/delete`, { delete_dir: false, confirm: true }).then(() => renderAdmin())); }); }, { danger: true })));
    }
    wrap.append(section('Claude 项目', plist));

    // 用量汇总
    const ug = (usage.usage || {});
    const days = input('30', '天数', 'number'); days.style.width = '80px';
    const pjf = input('', '按项目过滤'); const mf = input('', '按模型过滤');
    const urender = el('div', { class: 'ad-kv' });
    const tot = ug.totals || {};
    if (['partial','uncollected','stale'].includes(ug.availability)) {
      urender.append(note(ug.availability === 'uncollected' ? '未采集到用量，当前数值未知。' : ug.note, true));
    }
    urender.append(
      el('div', { class: 'ad-kv-row' }, el('span', { class: 'ad-k', text: '消息数' }), el('span', { class: 'ad-v', text: ug.availability === 'uncollected' ? '—' : String(tot.messages || 0) })),
      el('div', { class: 'ad-kv-row' }, el('span', { class: 'ad-k', text: '消息数 / 输入 / 输出' }), el('span', { class: 'ad-v', text: ug.availability === "uncollected" ? "—" : `${tot.messages || 0} / ${tot.input_tokens || 0} / ${tot.output_tokens || 0}` })),
      el('div', { class: 'ad-kv-row' }, el('span', { class: 'ad-k', text: '口径' }), el('span', { class: 'ad-v', text: ug.note || '本地会话 JSONL 解析，缓存写入单列，不参与计费估算' })));
    const projRows = el('div', { class: 'rows' });
    for (const pr of ug.projects || []) projRows.append(row(el('div', { class: 'session-main' }, el('div', { class: 'cell-main', text: pr.project || '(未命名)' }), el('div', { class: 'cell-sub', text: `${pr.sandbox_name || pr.sandbox_id || ''} · ${pr.sessions || 0} 会话 · ${pr.messages || 0} 消息` }))));
    wrap.append(section('用量汇总（跨沙箱）', el('div', { class: 'form-row' }, field('天数', days), field('项目', pjf), field('模型', mf)),
      el('div', { class: 'detail-actions' },
        btn('查询', (ev) => busyBtn(ev.currentTarget, jget(`/api/usage/aggregate?days=${encodeURIComponent(days.value)}&project=${encodeURIComponent(pjf.value)}&model=${encodeURIComponent(mf.value)}`).then((d) => { const t = d.usage || {}; urender.replaceChildren(el('div', { class: 'ad-kv-row' }, el('span', { class: 'ad-k', text: '结果' }), el('span', { class: 'ad-v', text: `${(t.totals || {}).messages || 0} 消息 · 输入 ${(t.totals || {}).input_tokens || 0} · 输出 ${(t.totals || {}).output_tokens || 0} · 缓存写 ${(t.totals || {}).cache_creation_tokens || 0} / 读 ${(t.totals || {}).cache_read_tokens || 0}` }))); projRows.replaceChildren(...(t.projects || []).map((pr) => row(el('span', { class: 'cell-main', text: `${pr.project || '(未命名)'} · ${pr.sessions || 0} 会话 · ${pr.messages || 0} 消息` })))); const av = t.availability; if (av === 'partial') urender.append(note(t.note, true)); else if (av === 'uncollected') urender.append(note('所有沙箱均未成功采集（已停止或读取失败），当前为“未知/未采集”，不能当作 0。' + (t.note ? ' ' + t.note : ''), true)); else if (av === 'stale') urender.append(note(t.note || '当前无运行中沙箱，以下为最近一次成功采集的离线快照，可能滞后。', true)); else if (av === 'empty') urender.append(note('已成功采集：本窗口内确实没有用量记录（0 条），不是采集失败。')); }))),
        btn('导出 CSV', (ev) => busyBtn(ev.currentTarget, jpost('/api/usage/export', { days: Number(days.value) || 30, project: pjf.value, model: mf.value }).then((d) => { if (d.download_url) return downloadGenerated(d.download_url, 'usage.csv'); toast(d.message || '已生成'); }).catch((e) => toast(e.message, true))))),
      urender, projRows));

    // 会话包
    const pklist = el('div', { class: 'rows' });
    if (!(packs.packs || []).length) pklist.append(note('还没有会话包：在沙箱「任务与会话」页导出，或上传 .tar.gz 会话包。'));
    for (const pk of packs.packs || []) {
      pklist.append(row(el('div', { class: 'session-main' }, el('div', { class: 'cell-main', text: pk.id }), el('div', { class: 'cell-sub', text: `${pk.sessions || 0} 个会话 · ${fmtBytes(pk.bytes || 0)}` })),
        btn('删除包', async ({currentTarget}) => { if (!await nativeConfirm('删除会话包', '确定删除该会话包？')) return; busyBtn(currentTarget, jpost('/api/session-packs/delete', { ref: pk.path || pk.id, confirm: true }).then(() => renderAdmin())); }, { danger: true })));
    }
    const packFile = el('input', { type: 'file', accept: '.gz,.tgz,.tar.gz' });
    const packSb = select((state.sandboxes || []).map((s) => [s.id, s.name]), (state.sandboxes[0] || {}).id || '');
    const packApply = el('input', { type: 'checkbox' }); packApply.checked = true;
    wrap.append(section('会话包', pklist,
      el('div', { class: 'form-row' }, field('目标沙箱', packSb), field('选择 .tar.gz', packFile), el('label', { class: 'field' }, '校验后直接导入', packApply)),
      el('div', { class: 'detail-actions' }, btn('上传会话包', async (ev) => {
        const clickBtn = ev.currentTarget;
        const f = (packFile.files || [])[0]; if (!f) { toast('先选择文件', true); return; }
        if (!packSb.value) { toast('先选择目标沙箱', true); return; }
        clickBtn.disabled = true;
        try {
          const buf = await f.arrayBuffer(); let bin = ''; const bytes = new Uint8Array(buf); const chunk = 0x8000;
          for (let i = 0; i < bytes.length; i += chunk) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
          const b64 = btoa(bin);
          const d = await jpost('/api/session-packs/upload', { sandbox_id: packSb.value, filename: f.name, data_b64: b64, apply: packApply.checked });
          toast(d.message || '会话包已处理'); renderAdmin();
        } catch (e) { toast(e.message, true); } finally { clickBtn.disabled = false; }
      }, { primary: true }))));
    groupAdminPanels(wrap);
  }

  // Collapse secondary sections without recreating their forms or event handlers.
  let adminOpened = '';
  function groupAdminPanels(wrap) {
    const items = [...wrap.children].filter(n=>n.classList.contains('detail-section'));
    for(const panel of items) {
      const heading = panel.querySelector('h3');
      if (!heading) continue;
      const label = heading.textContent;
      const fold = el('details',{class:'lee-admin-fold'});
      if(panel.classList.contains('diagnostic-only'))fold.classList.add('diagnostic-only');
      const key = 'admin-'+items.indexOf(panel);
      fold.open = key === adminOpened || (!adminOpened && items.indexOf(panel)===0);
      fold.addEventListener('toggle',()=>{if(fold.open)adminOpened=key});
      heading.remove();
      const summary = el('summary',{text:label});
      panel.replaceWith(fold); fold.append(summary,panel);
    }
  }

  async function downloadGenerated(url, fallbackName) {
    if (!url) { toast('服务器未返回下载地址', true); return; }
    try {
      const res = await fetch(url, { headers: apiHeaders() });
      if (!res.ok) throw new Error('下载失败（' + res.status + '）');
      const blob = await res.blob();
      let fn = fallbackName || 'export';
      const cd = res.headers.get('Content-Disposition') || '';
      const m = /filename="?([^";]+)"?/.exec(cd);
      if (m && m[1]) fn = m[1];
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = fn;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 15000);
    } catch (e) { toast(e.message || '下载失败', true); }
  }

  function projectRebindButton(pj, redraw) {
    return btn('重新绑定目录', async ({currentTarget}) => {
      const path = await nativeInput('输入本沙箱内已存在的项目目录。只更新项目路径，不移动或删除文件。', pj.guest_path);
      if (path === null || path === pj.guest_path) return;
      if (!path.trim()) { toast('请输入项目目录', true); return; }
      return busyBtn(currentTarget, jpost(`/api/projects/${encodeURIComponent(pj.id)}/rebind`, {
        expected_path: pj.guest_path, guest_path: path
      }).then(() => { toast('项目目录已重新绑定'); redraw(); }));
    });
  }

  async function projectDeleteConfirm(pj, deleteDir) {
    let imp = null;
    try {
      const d = await jget(`/api/projects/${encodeURIComponent(pj.id)}/impact`);
      imp = d.impact || null;
    } catch (e) { /* 影响统计失败不阻断删除，但保留原确认 */ }
    const lines = [deleteDir ? '将删除项目记录及其宿主目录，此操作不可恢复（除非已有备份）。' : '只移除项目记录，不删除宿主目录。'];
    if (imp) {
      lines.push(`关联任务 ${imp.tasks || 0} 个（其中运行中 ${imp.running_tasks || 0}），会话 ${imp.session_count || 0} 个；删除项目记录不会删除历史任务/会话数据。`);
      if (imp.running_tasks > 0) lines.push('存在运行中任务，建议先取消或等待结束。');
    }
    return nativeConfirm('移除项目', lines.join('\n'));
  }

  async function downloadDiag(name) {
    try {
      const res = await fetch('/api/diagnostics/file/' + encodeURIComponent(name), { headers: apiHeaders() });
      if (!res.ok) throw new Error('下载失败（' + res.status + '）');
      const blob = await res.blob();
      const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = name; a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 15000);
    } catch (e) { toast(e.message, true); }
  }

  // ================= 出口管理增强 =================

  async function refreshEgressAdmin() {
    if (typeof renderEgressAdmin === 'function') await renderEgressAdmin();
  }

  function egressRecoveryReportText(rep) {
    if (!rep) return '没有逐实例恢复结果。';
    const lines = [];
    lines.push(`出口 ${rep.egress_id || ''}：恢复 ${rep.recovered || 0}，降级 ${rep.degraded || 0}`);
    if (rep.egress_restored === false) lines.push('出口记录未能恢复。');
    for (const it of (rep.items || [])) {
      const name = it.sandbox_name || it.sandbox_id || '未知沙箱';
      let line = `${name}：${it.status || 'unknown'}`;
      if (it.phase) line += `（${it.phase}）`;
      if (it.reason) line += `：${it.reason}`;
      const flags = [];
      if (it.pool_restored) flags.push('池/顺序已恢复');
      if (it.runtime_ready) flags.push('运行态已验证');
      if (it.active_restored) flags.push('活动线路已恢复');
      if (flags.length) line += ` [${flags.join('、')}]`;
      lines.push(line);
    }
    if ((rep.restore_errors || []).length) lines.push('全局恢复错误：' + rep.restore_errors.join('；'));
    return lines.join('\n');
  }

  async function recoverEgressDelete(id) {
    try {
      const d = await jpost(`/api/egresses/${encodeURIComponent(id)}/recover-delete`, {});
      const rep = d.recovery || null;
      if (d.degraded || (rep && rep.degraded > 0)) {
        await nativeDialog('notice', '重试恢复', '重试恢复仍有降级实例：\n' + egressRecoveryReportText(rep));
      } else {
        toast('删除补偿重试完成：' + (rep ? `恢复 ${rep.recovered || 0} 个实例` : (d.message || '')));
      }
      await refreshEgressAdmin();
      refresh().catch(() => {});
      return d;
    } catch (err) {
      const payload = err.payload || {};
      if (payload.recovery) {
        await nativeDialog('notice', '重试恢复', '重试恢复结果：\n' + egressRecoveryReportText(payload.recovery));
      } else {
        toast(err.message || '重试恢复失败', true);
      }
      throw err;
    }
  }

  let egressRenderSequence = 0;
  window.renderEgressAdmin = async function () {
    const form = $id('egress-form');
    if (!form) return;
    const turn = ++egressRenderSequence;
    const current = () => turn === egressRenderSequence;
    let host = $id('egress-admin');
    if (!host) {
      host = el('div', { id: 'egress-admin', class: 'ad-page' });
      form.parentNode.insertBefore(host, form.nextSibling);
    }
    let data;
    try { data = await jget('/api/egresses'); } catch (e) {
      if (current()) host.replaceChildren(note('读取出口管理数据失败：' + e.message, 'warn'));
      return;
    }
    if (!current()) return;
    state.egresses = data.egresses || state.egresses;
    const views = data.egresses || [];
    const subs = await jget('/api/subscriptions').catch(() => ({ subscriptions: [] }));
    if (!current()) return;

    const vRows = el('div', { class: 'rows' });
    if (!views.length) vRows.append(note('还没有出口'));
    for (const e of views) {
      const probe = state.egressExit[e.id];
      const actions = el('div', { class: 'ad-actions' });
      const check = btn(probe?.checking ? '检测中…' : '检测出口', () => checkEgressExit(e.id));
      check.disabled = !!probe?.checking;
      actions.append(check);
      actions.append(btn('编辑', async ({currentTarget}) => {
        const name = await nativeInput('出口名称', e.name || '');
        if (name === null) return;
        const link = await nativeInput('新的分享链接（留空保持不变）', '', true);
        if (link === null) return;
        const exp = await nativeInput('到期时间 YYYY-MM-DD 或 ISO8601（留空表示无到期）', e.expires_at || '');
        if (exp === null) return;
        const tags = await nativeInput('标签（逗号分隔）', (e.tags || []).join(', '));
        if (tags === null) return;
        busyBtn(currentTarget, jpost(`/api/egresses/${encodeURIComponent(e.id)}/update`, {
          name: name.trim(), node_link: link.trim(), expires_at: exp.trim(),
          tags: tags.split(/[,\uFF0C]/).map((x) => x.trim()).filter(Boolean),
        }).then((d) => { delete state.egressExit[e.id]; toast(d.message || '出口已更新'); renderEgressAdmin(); refresh(); }).catch((err) => toast(err.message, true)));
      }));
      actions.append(btn(e.disabled ? '启用' : '禁用', (ev) => busyBtn(ev.currentTarget, jpost(`/api/egresses/${encodeURIComponent(e.id)}/disable`, { disabled: !e.disabled }).then((d) => { toast(d.message); renderEgressAdmin(); }).catch((err) => toast(err.message, true)))));
      actions.append(btn('查看引用', async () => {
        try { const r = await jget(`/api/egresses/${encodeURIComponent(e.id)}/references`); toast((r.references || []).length ? `被 ${r.references.length} 个沙箱引用：` + r.references.map((x) => x.sandbox_name || x.sandbox_id || x.id).join('、') : '没有沙箱引用这条出口'); } catch (err) { toast(err.message, true); }
      }));
      actions.append(btn('重试恢复', (ev) => busyBtn(ev.currentTarget, recoverEgressDelete(e.id))));
      actions.append(btn('删除', async (ev) => {
        if (!await nativeConfirm('删除出口', `确定删除「${e.name}」？如仍被沙箱引用会要求确认强制删除。`)) return;
        try { await jdel(`/api/egresses/${encodeURIComponent(e.id)}`); toast('出口已删除'); renderEgressAdmin(); refresh(); }
        catch (err) {
          if (err.payload && err.payload.need_force) {
            const refs = (err.payload.references || []).map((x) => x.sandbox_name || x.sandbox_id).join('、');
            if (await nativeConfirm('出口仍被引用', err.message + (refs ? '\n引用沙箱：' + refs : '') + '\n\n强制删除会先将引用沙箱切到其他可用线路，无法切换时会拒绝。仍要继续吗？')) {
              try { await jdel(`/api/egresses/${encodeURIComponent(e.id)}?force=1`); toast('已强制删除'); renderEgressAdmin(); refresh(); }
              catch (e2) {
                const p2 = e2.payload || {};
                if (p2.degraded || p2.recovery) {
                  const detail = egressRecoveryReportText(p2.recovery);
                  if (await nativeConfirm('强删补偿存在降级实例', `${e2.message || '强制删除失败'}\n\n${detail}\n\n是否立即重试恢复？`)) {
                    await recoverEgressDelete(e.id).catch(() => {});
                  } else {
                    await nativeDialog('notice', '重试恢复', detail);
                  }
                } else {
                  toast(e2.message, true);
                }
              }
            }
          } else toast(err.message, true);
        }
      }, { danger: true }));
      const lastCheck = e.last_checked_at ? ` · 上次检测 ${e.last_check_ok ? '成功' : '失败'} ${fmtTime(e.last_checked_at)}${e.last_exit_ip ? ' ' + e.last_exit_ip : ''}${!e.last_check_ok && e.last_check_error ? ' ' + e.last_check_error : ''}` : '';
      vRows.append(el('div', { class: 'ad-card' },
        el('div', { class: 'ad-card-head' },
          el('div', {}, el('strong', { text: e.name }), e.disabled ? pill('已禁用', 'danger') : pill('启用', 'ok'), ...(e.tags || []).map((t) => pill(t, 'muted'))),
          el('span', { class: 'muted small', text: `${e.egress_label || e.label || ''} · ${e.id} · 引用 ${e.references || 0}` })),
        markExitIP(el('div', { class: 'cell-sub', text: probe?.checking ? probe.message : `${probe ? (probe.ok ? '实时出口 ' + (probe.ip || '') + ' ' + (probe.country_code || probe.country || '') : '检测失败：' + (probe.error || '')) : '尚未检测'}${exitProbeDetail(probe)}${e.expires_at ? ' · 到期 ' + e.expires_at : ''}${lastCheck}` }), probe?.egress_id === e.id && !probe.sandbox_id ? probe : null),
        actions));
    }

    const bui = window.__leeBatchUI || (window.__leeBatchUI = { target: '', selected: [], report: null, preview: null, execReport: null, reports: [], busy: false, view: null, executeToken: 0 });
    let batchDrawToken = 0;
    const batchCanonicalHash = async (egressID, previewID, ids, revisions) => {
      const sortedIds = [...new Set((ids || []).map((x) => String(x || '').trim()).filter(Boolean))].sort();
      const revKeys = Object.keys(revisions || {}).sort();
      const lines = [`egress=${egressID}`, `preview=${previewID || ''}`, `ids=${sortedIds.join(',')}`];
      for (const id of revKeys) lines.push(`${id}=${revisions[id] || ''}`);
      const data = new TextEncoder().encode(lines.join('\n'));
      const digest = await crypto.subtle.digest('SHA-256', data);
      return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
    };
    let history = [];
    try { history = (await jget('/api/batch-assign')).reports || []; } catch (e) { history = []; }
    if (!current()) return;
    bui.reports = history;
    const batchTarget = select(views.filter((e) => !e.disabled).map((e) => [e.id, e.name + (e.expires_at ? ' · 到期 ' + e.expires_at : '')]), bui.target || '');
    batchTarget.addEventListener('change', () => {
      bui.target = batchTarget.value;
      // Target changed after a preview: the bound snapshot no longer applies.
      bui.preview = null;
      bui.execReport = null;
      bui.view = null;
      if (typeof drawBatch === 'function') drawBatch(null);
      else batchReport.replaceChildren();
    });
    if (bui.target && views.some((e) => e.id === bui.target)) batchTarget.value = bui.target;
    const batchChecks = new Map();
    const batchList = el('div', { class: 'rows' });
    const sbs = (state.sandboxes || []).slice();
    if (!sbs.length) batchList.append(note('暂无沙箱'));
    for (const sb of sbs) {
      const cb = el('input', { type: 'checkbox' });
      cb.checked = bui.selected.includes(sb.id);
      cb.addEventListener('change', () => {
        if (cb.checked) { if (!bui.selected.includes(sb.id)) bui.selected.push(sb.id); }
        else bui.selected = bui.selected.filter((x) => x !== sb.id);
        // Selection changed after a preview: require a fresh preview so the
        // executed target set/version matches what the user sees.
        bui.preview = null;
        bui.execReport = null;
        bui.view = null;
        if (typeof drawBatch === 'function') drawBatch(null);
        else batchReport.replaceChildren();
      });
      batchChecks.set(sb.id, cb);
      batchList.append(el('label', { class: 'ad-card', style: 'display:flex;gap:8px;align-items:center' }, cb,
        el('span', { class: 'cell-main', text: `${sb.name || sb.id}（${sb.status || '-'}）` }),
        el('span', { class: 'cell-sub', text: `当前线路 ${sb.egress || sb.custom_egress_id || '无'} · ${sb.id}` })));
    }
    const batchReport = el('div', { class: 'rows' });
    const statusText = (rep) => ({
      preview: '预览', completed: '已完成', partial: '部分成功', failed: '全部失败',
      running: '执行中（可能中断）', receipt_write_failed: '回执写入失败（结果未知，可恢复）',
      rolled_back: '已全部回滚', partially_rolled_back: '部分回滚（可重试）',
      rollback_conflict: '回滚冲突（未覆盖新选择）', rollback_failed: '回滚失败（可重试）',
    }[rep.status] || rep.status || '');
    const drawBatch = (rep, source) => {
      const token = ++batchDrawToken;
      batchReport.replaceChildren();
      if (!rep) {
        if (token === batchDrawToken) bui.report = null;
        return;
      }
      if (rep.preview) {
        bui.preview = rep;
        bui.execReport = null;
        bui.view = { kind: 'preview', id: rep.id, token };
      } else {
        bui.execReport = rep;
        bui.preview = null;
        bui.view = { kind: source === 'history' ? 'history' : 'report', id: rep.id, token };
      }
      bui.report = rep;
      const canResume = !rep.preview && ['partial', 'failed', 'receipt_write_failed', 'running'].includes(rep.status);
      const head = el('div', { class: 'detail-actions' },
        note(`${rep.preview ? '预览（版本 ' + (rep.preview_id || rep.id) + '）' : '回执 ' + rep.id + ' · ' + statusText(rep)}：共 ${rep.total} · 可执行 ${rep.executable || 0} · 成功 ${rep.succeeded || 0} · 失败 ${rep.failed || 0} · 跳过 ${rep.skipped || 0}${rep.partial ? '（部分成功）' : ''}`, rep.failed || rep.status === 'receipt_write_failed' ? 'warn' : ''),
        !rep.preview && (rep.succeeded > 0) && rep.status !== 'rolled_back' ? btn('回滚本次批量分配', async ({currentTarget}) => {
          if (!await nativeConfirm('回滚批量线路分配', `按回执 ${rep.id} 把仍保持在本次执行结果的沙箱切回原线路并移除批量添加的线路？已产生后续修改的沙箱会被跳过，失败项可再次点击重试。`)) return;
          busyBtn(currentTarget, jpost(`/api/batch-assign/${encodeURIComponent(rep.id)}/rollback`, {}).then((d) => { drawBatch(d.report); toast(d.message || '回滚完成'); refresh(); }).catch((err) => toast(err.message, true)));
        }, { danger: true }) : null,
        canResume ? btn('重试未完成项', async ({currentTarget}) => {
          if (!await nativeConfirm('恢复批量执行', `按回执 ${rep.id} 的持久 intent 与真实线路状态继续未完成目标？已被第三方修改或存在版本冲突的目标会跳过而不是覆盖。`)) return;
          busyBtn(currentTarget, jpost(`/api/batch-assign/${encodeURIComponent(rep.id)}/resume`, {}).then((d) => { drawBatch(d.report); toast(d.message || '已恢复执行'); refresh(); }).catch((err) => toast(err.message, true)));
        }) : null);
      batchReport.append(head);
      for (const it of rep.items || []) {
        let tag;
        if (it.conflict) tag = pill('冲突', 'danger');
        else if (it.rollback_error) tag = pill('回滚失败', 'danger');
        else if (it.rolled_back) tag = pill('已回滚', 'ok');
        else if (it.ok) tag = pill('成功', 'ok');
        else if (it.error) tag = pill('失败', 'danger');
        else if (it.executable) tag = pill(rep.preview ? '可执行' : '待执行', 'muted');
        else tag = pill('跳过', 'warn');
        let sub = it.rollback_error || it.error || it.reason || ('原线路 ' + (it.before_active || '无'));
        if ((it.error || it.reason || it.rollback_error || it.conflict) && it.phase) sub += '（阶段：' + it.phase + '）';
        batchReport.append(row(tag, el('span', { class: 'cell-main', text: `${it.sandbox_name || it.sandbox_id} · ${it.action || ''}` }), el('span', { class: 'cell-sub', text: sub })));
      }
      for (const line of rep.rollback_log || []) batchReport.append(note('回滚：' + line));
    };
    // Explicit view state prevents a stale execute report from overwriting a
    // newly selected preview and preserves a reopened history receipt across
    // list refreshes.
    const initialBatchView = bui.view && bui.view.kind === 'preview' ? bui.preview : bui.execReport;
    drawBatch(initialBatchView || null, bui.view && bui.view.kind === 'history' ? 'history' : 'report');
    const histRows = el('div', { class: 'rows' });
    if (!history.length) histRows.append(note('暂无历史批量分配回执'));
    for (const hr of history) {
      histRows.append(row(pill(statusText(hr), hr.failed ? 'danger' : 'ok'),
        el('span', { class: 'cell-main', text: `${hr.id} · ${hr.egress_name || hr.egress_id} · 成功 ${hr.succeeded} / 失败 ${hr.failed} / 跳过 ${hr.skipped}` }),
        el('span', { class: 'cell-sub', text: fmtTime(hr.created_at) }),
        btn('查看回执', () => { drawBatch(hr, 'history'); batchReport.scrollIntoView({ block: 'nearest' }); })));
    }
    const runBatch = async ({currentTarget: btnEl}, preview) => {
      if (bui.busy) { toast('批量操作进行中，请稍候', true); return; }
      if (!batchTarget.value) { toast('先选择目标线路', true); return; }
      bui.target = batchTarget.value;
      const ids = [...batchChecks.entries()].filter(([, cb]) => cb.checked).map(([id]) => id);
      if (!ids.length) { toast('先勾选沙箱', true); return; }
      if (!preview && !await nativeConfirm('批量分配线路', `把选中的 ${ids.length} 个沙箱切换到「${batchTarget.selectedOptions[0] ? batchTarget.selectedOptions[0].textContent : batchTarget.value}」？单条失败不会中断其余项，结果会给出回执。`)) return;
      bui.busy = true;
      if (btnEl) btnEl.disabled = true;
      const requestToken = ++bui.executeToken;
      try {
        // Executing a preview binds its exact target/version snapshot.
        // If the selection changed after preview, backend rejects and the
        // user must re-preview instead of blind-executing a stale plan.
        const previewId = (!preview && bui.preview && bui.preview.id) ? bui.preview.id : '';
        let execIds = ids;
        let expectedRevisions = null;
        let paramsHash = '';
        if (previewId) {
          execIds = (bui.preview.items || []).map((it) => it.sandbox_id).filter(Boolean);
          if (!execIds.length) execIds = ids;
          expectedRevisions = {};
          for (const it of bui.preview.items || []) {
            if (it.sandbox_id && it.before_revision) expectedRevisions[it.sandbox_id] = it.before_revision;
          }
          paramsHash = await batchCanonicalHash(batchTarget.value, previewId, execIds, expectedRevisions);
        }
        const d = await jpost(`/api/egresses/${encodeURIComponent(batchTarget.value)}/batch-assign`, {
          sandbox_ids: execIds,
          preview,
          preview_id: previewId,
          params_hash: paramsHash,
          expected_revisions: expectedRevisions,
        });
        if (requestToken !== bui.executeToken) return;
        // A stale execute response must not replace a newer preview/history
        // view. The token guard plus explicit preview_id check makes this
        // state transition deterministic.
        if (d.report && !preview && previewId && d.report.preview_id && d.report.preview_id !== previewId) return;
        drawBatch(d.report, preview ? 'preview' : 'report');
        if (!preview) {
          const rep = d.report || {};
          toast(rep.status === 'partial' ? '部分完成，请查看回执' : rep.status === 'failed' ? '执行失败，请查看回执' : '批量分配完成', rep.status !== 'completed');
          await refresh();
        }
      } catch (err) {
        if (requestToken === bui.executeToken) toast(err.message, true);
      } finally {
        if (requestToken === bui.executeToken) {
          bui.busy = false;
          if (btnEl) btnEl.disabled = false;
        }
      }
    };
    const batchBox = section('批量分配线路',
      note('选择一条出口和多个沙箱：先预览可执行项与不可执行原因，再执行；失败项可重试，也可按回执撤销仍保持本次结果的沙箱（已产生后续修改的会标记冲突且不覆盖）。刷新或切页后最近回执与勾选会保留。'),
      field('目标线路', batchTarget),
      batchList,
      batchReport,
      el('div', { class: 'detail-actions' }, btn('预览影响', (ev) => runBatch(ev, true)), btn('执行分配', (ev) => runBatch(ev, false), { primary: true })),
      el('h4', { text: '历史回执' }), histRows);

    const impText = textarea('', '粘贴 Clash YAML（proxies:）或 base64 订阅内容，或每行一条 vless:// / trojan:// / ss:// 链接', 5);
    const impPrefix = input('', '名称前缀（可选）');
    const impReport = el('div', { class: 'rows' });
    const drawImportReport = (rep) => {
      impReport.replaceChildren();
      if (!rep) return;
      impReport.append(note(`共 ${rep.total || 0} 条：有效/已保存 ${rep.saved || rep.valid || 0} · 重复 ${rep.duplicate || 0} · 无效 ${rep.invalid || 0}`, rep.invalid ? 'warn' : ''));
      for (const it of rep.items || []) impReport.append(row(pill(it.kind, it.kind === 'invalid' || it.kind === 'duplicate' ? 'warn' : 'ok'), el('span', { class: 'cell-main', text: `${it.line ? '第 ' + it.line + ' 行' : (it.index || '') + '.'} ${it.name || ''}` }), el('span', { class: 'cell-sub', text: it.reason || '' })));
      if ((rep.issues || []).length) impReport.append(note(`无效/重复问题 ${rep.issues.length} 项，已在上方逐项列出行号、原因`));
    };
    wrapImport: {
      // 占位，实际控件在下方
    }
    const subName = input('', '订阅名称');
    const subUrl = input('', 'https://… 订阅链接');
    const subRows = el('div', { class: 'rows' });
    if (!(subs.subscriptions || []).length) subRows.append(note('还没有订阅。添加订阅后节点进入出口列表，刷新时保留已导入节点 id，失败自动保留上次可用版本。'));
    const changeMeta = {
      added: ['新增', 'ok'], updated: ['变更', 'warn'], removed: ['移除', 'danger'],
      conflict: ['冲突', 'danger'], unchanged: ['无变化', 'muted'],
    };
    const drawSubDiff = (box, diff, sub) => {
      box.replaceChildren();
      const head = el('div', { class: 'ad-card-head' },
        el('strong', { text: `预览结果：新增 ${diff.added || 0} · 变更 ${diff.updated || 0} · 移除 ${diff.removed || 0} · 冲突 ${diff.conflicts || 0}` }),
        pill('revision ' + (diff.preview_revision ?? sub.revision ?? 0), 'muted'));
      const list = el('div', { class: 'rows ad-diff-list' });
      const changes = diff.changes || [];
      if (!changes.length) list.append(note('本次订阅内容没有逐项变化。'));
      for (const c of changes) {
        const [label, kind] = changeMeta[c.type] || [c.type, 'muted'];
        list.append(row(pill(label, kind),
          el('div', { class: 'session-main' },
            el('div', { class: 'cell-main', text: c.name || '(未命名节点)' }),
            c.detail ? el('div', { class: 'cell-sub', text: c.detail }) : null)));
      }
      const staleNote = el('div', { class: 'ad-stale', hidden: 'hidden' }, note('预览已过期（订阅在预览后被更新），请重新预览后再确认。', 'warn'));
      const actions = el('div', { class: 'detail-actions' },
        btn('确认应用以上变更', (ev) => {
          busyBtn(ev.currentTarget, jpost(`/api/subscriptions/${encodeURIComponent(sub.id)}/confirm`, { revision: diff.preview_revision ?? sub.revision ?? 0, preview_digest: diff.preview_digest })
            .then((d) => { toast(d.message || '订阅变更已应用'); renderEgressAdmin(); refresh(); })
            .catch((e) => {
              if (e && e.payload && e.payload.stale) {
                staleNote.hidden = false;
                toast('预览已过期，请重新预览', true);
                return previewSub(box, sub);
              }
              toast(e.message, true);
            }));
        }, { primary: true }),
        btn('重新预览', (ev) => previewSub(box, sub, ev.currentTarget)),
        btn('放弃', () => { box.hidden = true; box.replaceChildren(); }));
      box.append(head, list, staleNote, actions);
      box.hidden = false;
    };
    const previewSub = (box, sub, btnEl) => {
      const run = jpost(`/api/subscriptions/${encodeURIComponent(sub.id)}/refresh`, { preview: true })
        .then((d) => drawSubDiff(box, d.diff || {}, sub))
        .catch((e) => { box.hidden = false; box.replaceChildren(note('预览失败：' + e.message, true)); });
      if (btnEl) return busyBtn(btnEl, run);
      return run;
    };
    for (const s of subs.subscriptions || []) {
      const diffBox = el('div', { class: 'ad-subdiff', hidden: 'hidden' });
      const card = el('div', { class: 'ad-subcard' },
        row(el('div', { class: 'session-main' },
          el('div', { class: 'cell-main', text: s.name || s.id }),
          el('div', { class: 'cell-sub', text: `${String(s.url || '').replace(/(https?:\/\/)[^@/]+@/, '$1***@').replace(/[?&](token|key|auth|access_token)=[^&]+/gi, '$1=***')} · ${s.node_count || 0} 节点 · revision ${s.revision || 0} · ${s.last_error ? '上次失败：' + s.last_error : '上次成功：' + fmtTime(s.last_success)}` })),
          btn('预览变更', (ev) => previewSub(diffBox, s, ev.currentTarget)),
          btn('直接应用最新', (ev) => busyBtn(ev.currentTarget, jpost(`/api/subscriptions/${encodeURIComponent(s.id)}/refresh`, { preview: false }).then((d) => { toast(d.message || '已刷新'); renderEgressAdmin(); refresh(); }).catch((err) => toast(err.message, true))), { primary: true }),
          btn('删除订阅', (ev) => busyBtn(ev.currentTarget, jdel(`/api/subscriptions/${encodeURIComponent(s.id)}`).then(() => renderEgressAdmin())), { danger: true })),
        diffBox);
      subRows.append(card);
    }

    const doImport = (ev, save) => {
      busyBtn(ev.currentTarget, jpost('/api/egresses/import', { name_prefix: impPrefix.value.trim(), content: impText.value, save }).then((d) => {
        toast(d.message || (save ? '导入完成' : '预览完成'));
        drawImportReport(d.report);
        if (save) refresh();
      }).catch((err) => toast(err.message, true)));
    };
    const addSub = (ev) => {
      if (!subUrl.value.trim()) { toast('填写订阅链接', true); return; }
      busyBtn(ev.currentTarget, jpost('/api/subscriptions', { name: subName.value.trim(), url: subUrl.value.trim() }).then((d) => {
        toast(d.message || '已添加'); subUrl.value = ''; refresh(); renderEgressAdmin();
      }).catch((err) => toast(err.message, true)));
    };
    const importBox = section('批量导入节点',
      field('节点内容', impText),
      el('div', { class: 'form-row' }, field('名称前缀', impPrefix)),
      impReport,
      el('div', { class: 'detail-actions' },
        btn('仅预览', (ev) => doImport(ev, false)),
        btn('导入并保存', (ev) => doImport(ev, true), { primary: true })));
    const subBox = section('订阅管理', subRows,
      el('div', { class: 'form-row' }, field('名称', subName), field('订阅链接', subUrl)),
      el('div', { class: 'detail-actions' }, btn('添加订阅', addSub, { primary: true })));
    host.replaceChildren(
      section('出口管理', vRows, note('禁用或过期的出口不会用于新建沙箱、加入线路池或自动选线；仍被沙箱引用时删除会先列出引用并要求确认。')),
      batchBox,
      importBox,
      subBox);
  };

  // ================= 工作台搜索 / 标签 / 收藏 / 批量 =================

  const sbSel = new Set();
  let sbToolbar = null;
  function ensureSandboxToolbar() {
    if (sbToolbar || !$id('view-sandboxes')) return;
    const anchor = document.querySelector('#view-sandboxes .welcome-head');
    if (!anchor) return;
    const q = input('', '搜索沙箱、标签或出口');
    q.type='search'; q.setAttribute('aria-label',q.placeholder); q.className='lee-search';
    const st = select([['', '全部状态'], ['running', '运行中'], ['stopped', '已停止'], ['error', '出错']], '');
    const favOnly = el('input', { type: 'checkbox' });
    const statusLine = el('span', { class: 'muted small', id: 'sb-batch-count' });
    const applyFilter = () => { if (window.decorateSandboxCards) window.decorateSandboxCards(); };
    q.addEventListener('input', applyFilter); st.addEventListener('change', applyFilter); favOnly.addEventListener('change', applyFilter);
    const batch = async (action, label) => {
      const ids = [...sbSel];
      if (!ids.length) { toast('先勾选沙箱', true); return; }
      if (ids.some(id => state.busy.has(id) || detailActionsPending.has(id))) {
        toast('所选沙箱有操作正在进行，请稍后重试。', true);
        return;
      }
      const stopping = action === 'stop';
      const current = stopping && openProgress(label, (globalThis.leeOnMac ? '正在停止浏览器、桌面版、终端和虚拟机…' : '正在检查所选沙箱的浏览器、Claude 后台进程、终端和 WSL…'));
      if (stopping) {
        ids.forEach(id => state.busy.set(id, label));
        renderSandboxes();
        renderSidebarSandboxes();
        updatePollHint();
      }
      try {
        const d = await jpost('/api/sandboxes/batch', { action, ids });
        if (stopping && (!Array.isArray(d.results) || d.results.length !== ids.length ||
            !ids.every(id => d.results.some(r => r?.id === id && typeof r.ok === 'boolean')))) {
          throw new Error('停止结果不完整，请刷新后重试。');
        }
        const failed = (d.results || []).filter((r) => !r.ok);
        const counts = `${label}：成功 ${(d.results || []).length - failed.length}，失败 ${failed.length}`;
        const summary = counts + (failed.length ? '（' + failed.map((r) => (r.name || r.id) + ':' + (r.error || '')).join('；') + '）' : '');
        if (current && current()) {
          failed.forEach(r => progressLog((r.name || r.id) + ': ' + (r.error || ''), 'err'));
          finishProgress(label, counts, !failed.length);
        }
        toast(summary, failed.length > 0);
        if (stopping) {
          (d.results || []).filter(r => r.ok).forEach(r => sbSel.delete(r.id));
        } else if (action === 'delete' || action === 'start') ids.forEach(x => sbSel.delete(x));
      } catch (e) {
        if (current && current()) {
          if (e.payload?.cancelled) $('progress-dialog').close();
          else finishProgress(label, e.message, false);
        }
        if (!e.payload?.cancelled) toast(e.message, true);
      } finally {
        if (stopping) {
          ids.forEach(id => state.busy.delete(id));
          renderSandboxes();
          renderSidebarSandboxes();
          updatePollHint();
        }
        refresh().catch(() => {});
      }
    };
    sbToolbar = el('div', { class: 'ad-toolbar' },
      el('div',{class:'lee-filter-row'},q, st, el('label', { class: 'ad-inline-check' }, favOnly, '仅收藏'),
      btn('全选当前', () => {
        (state.sandboxes || []).forEach((s) => { const c = document.querySelector(`.sandbox-card[data-sbid="${s.id}"]`); if (c && !c.hidden) sbSel.add(s.id); });
        applyFilter();
      })),
      el('div',{class:'lee-selection',hidden:'hidden'},statusLine,
      btn('开始选中', () => batch('start', '批量启动')),
      btn('停止选中', () => batch('stop', '批量停止')),
      btn('删除选中', () => batch('delete', '批量删除'), { danger: true }),btn('取消选择',()=>{sbSel.clear();document.querySelectorAll('.sb-select').forEach(box=>{box.checked=false});updateCount()})));
    anchor.insertAdjacentElement('afterend', sbToolbar);
    sbToolbar._filter = () => ({ q: q.value.trim().toLowerCase(), st: st.value, fav: favOnly.checked });
  }
  window.decorateSandboxCards = function () {
    ensureSandboxToolbar();
    const f = sbToolbar && sbToolbar._filter ? sbToolbar._filter() : { q: '', st: '', fav: false };
    const cards = [...document.querySelectorAll('.sandbox-card')];
    const ids = new Set((state.sandboxes||[]).map(s=>s.id));
    for(const id of sbSel) if(!ids.has(id)) sbSel.delete(id);
    if(sbToolbar) sbToolbar.hidden = !ids.size;
    cards.forEach((card, i) => {
      const sb = (state.sandboxes || [])[i]; if (!sb) return;
      card.dataset.sbid = sb.id;
      const tags = sb.tags || [];
      const hay = `${sb.name} ${sb.id} ${sb.egress || ''} ${tags.join(' ')}`.toLowerCase();
      const show = (!f.q || hay.includes(f.q)) && (!f.st || sb.status === f.st) && (!f.fav || sb.favorite);
      card.hidden = !show;
      if (card.querySelector('.sb-select')) return;
      const head = card.querySelector('.sandbox-head'); if (!head) return;
      const cb = el('input', { type: 'checkbox', class: 'sb-select', title: '选择此沙箱用于批量操作' });
      cb.checked = sbSel.has(sb.id);
      cb.addEventListener('click', (ev) => ev.stopPropagation());
      cb.addEventListener('change', () => { if (cb.checked) sbSel.add(sb.id); else sbSel.delete(sb.id); updateCount(); });
      head.insertBefore(cb, head.firstChild);
      const star = el('button', { type: 'button', class: 'ad-star', title: sb.favorite ? '取消收藏' : '收藏', text: sb.favorite ? '★' : '☆' });
      star.addEventListener('click', (ev) => { ev.stopPropagation(); jpost(`/api/sandboxes/${encodeURIComponent(sb.id)}/meta`, { tags, favorite: !sb.favorite }).then(() => refresh()).catch((e) => toast(e.message, true)); });
      head.insertBefore(star, head.querySelector('.badge'));
      if (tags.length) {
        const tagBox = el('div', { class: 'ad-card-tags' }, ...tags.map((t) => pill(t, 'muted')));
        card.insertBefore(tagBox, card.querySelector('.sandbox-meta'));
      }
    });
    updateCount();
    let empty=$id('lee-filter-empty');
    if (!empty && sbToolbar) {
      empty=el('p',{id:'lee-filter-empty',class:'muted empty',text:'没有符合条件的沙箱'});
      sbToolbar.insertAdjacentElement('afterend',empty);
    }
    if (empty) empty.hidden=!ids.size || cards.some(c=>!c.hidden);
  };
  function updateCount() {
    const c = $id('sb-batch-count'); if(c?.parentElement) c.parentElement.hidden = !sbSel.size;
    if (c) c.textContent = sbSel.size ? `已选 ${sbSel.size} 个` : '';
  }
  // ================= 详情页新增分页 =================

  const EXTRA_TABS = [
    ['lifecycle', '生命周期'], ['ai', 'Claude CLI / 项目'], ['tasks', '任务与会话'], ['browserops', '浏览器运维'], ['bookmarks', '书签与历史'], ['assets', '终端与文件'],
  ];
  if (typeof DETAIL_TABS !== 'undefined') {
    for (const [k, v] of EXTRA_TABS) { if (!DETAIL_TABS.includes(k)) DETAIL_TABS.push(k); DETAIL_TAB_LABEL[k] = v; }
  }

  const D = () => detail.sb;
  const idu = (u) => u.replace('{id}', encodeURIComponent(D().id));

  function resourceSummary(res) {
    const notes = {
      stopped: '沙箱已停止，启动后可查看资源。',
      unknown: (globalThis.leeOnMac ? '无法确认 Lima 运行状态，请刷新。' : '无法确认 WSL 运行状态，请检查访问权限后刷新。'),
      incomplete: '资源数据不完整或无效，请刷新重试。',
    };
    if (!res || res.probe_status !== 'available' || !res.actual_available) {
      return { cpu: '—', memory: '—', disk: '—', note: notes[res?.probe_status] || '无法读取沙箱资源，请稍后刷新。' };
    }
    const capacity = (mb) => mb >= 1024 ? (mb / 1024).toFixed(1) + ' GiB' : mb + ' MiB';
    return {
      cpu: res.cpus + ' 个逻辑处理器',
      memory: `${res.memory_mb} MiB（可用 ${res.memory_available_mb} MiB）`,
      disk: `总计 ${capacity(res.disk_total_mb)} / 已用 ${capacity(res.disk_used_mb)} / 可用 ${capacity(res.disk_free_mb)}`,
      note: (globalThis.leeOnMac ? '磁盘数据来自 /workspace 所在文件系统。' : 'WSL2 各发行版共享 CPU 和内存。磁盘数据来自 /workspace 所在文件系统。Lee 未设置单个沙箱的资源配额。'),
    };
  }

  function resourceSection(id, data, summary, expanded = false) {
    const url = '/api/sandboxes/' + encodeURIComponent(id) + '/resources';
    const block = section('沙箱可见资源');
    block.classList.add('ad-resource');
    const active = () => block.isConnected && detail.sb?.id === id && detail.tab === 'lifecycle';
    const units = [
      ['min_cpus', '逻辑处理器数', 1024],
      ['min_memory_mb', (globalThis.leeOnMac ? '可用内存（MiB）' : 'WSL 可用内存（MiB）'), 2147483647],
      ['min_workspace_mb', '工作区可用空间（MiB）', 2147483647],
      ['min_host_disk_mb', '安装盘可用空间（MiB）', 2147483647],
    ];
    const labels = {
      disabled: ['未设置', 'muted'], pending: ['启动时检查', 'muted'],
      ready: ['满足条件', 'ok'], blocked: ['资源不足', 'danger'], unknown: ['待核实', 'warn'],
    };
    const available = data?.host_disk_free_mb;
    const host = Number.isSafeInteger(available) && available >= 0
      ? [data.host_volume, available >= 1024 ? (available / 1024).toFixed(2) + ' GiB' : available + ' MiB'].filter(Boolean).join(' · ')
      : '—';
    const kv = (k, v) => el('div', {class:'ad-kv-row'}, el('span', {class:'ad-k',text:k}), el('span', {class:'ad-v',text:v}));
    const report = el('div', {class:'ad-kv'}, kv((globalThis.leeOnMac ? 'CPU' : 'WSL 共享 CPU'),summary.cpu), kv((globalThis.leeOnMac ? '内存' : 'WSL 共享内存'),summary.memory),
      kv('工作区文件系统',summary.disk),kv('安装盘剩余空间',host));
    const msg = el('div',{class:'small muted',role:'status','aria-live':'polite'});
    const setMessage = (text, bad) => { msg.textContent = text; msg.classList.toggle('bad',!!bad); };
    const validConfig = a => Number.isSafeInteger(a?.revision) && a.revision >= 0 &&
      units.every(([key,,max]) => Number.isSafeInteger(a[key]) && a[key] >= 0 && a[key] <= max);
    let adviceBox;
    let saved = data?.admission;
    const editable = data?.sandbox_id === id && validConfig(saved);
    const [status, kind] = (editable && Object.hasOwn(labels,data.admission_status) && labels[data.admission_status]) || labels.unknown;
    const flag = pill(status,kind);
    const pane = el('details', {class:'ad-resource-settings',open:expanded || kind==='danger' || kind==='warn'},
      el('summary',{}, '启动前资源检查', flag));
    const grid = el('div',{class:'ad-form-grid'}), fields = {};
    const actions = el('div',{class:'detail-actions'});
    const dirty = () => editable && units.some(([key])=>fields[key].value !== String(saved[key]));
    let pending = false;
    const refreshButton = btn('刷新资源', async () => {
      if (!active() || pending || (dirty() && !await nativeConfirm('刷新资源', '刷新会放弃未保存的启动条件。继续吗？'))) return;
      await reload(false);
    });
    const saveButton = btn('保存启动条件', save, {primary:true});
    function busy(on) {
      pending = on;
      refreshButton.disabled = on;
      saveButton.disabled = on || !editable;
      for (const f of Object.values(fields)) f.disabled = on;
    }
    async function reload(afterSave) {
      busy(true);
      try {
        const fresh = (await jget(url))?.resources;
        if (!active()) return;
        if (!fresh || fresh.sandbox_id !== id || !validConfig(fresh.admission) ||
            (editable && fresh.admission.revision < saved.revision)) throw new Error();
        block.replaceWith(resourceSection(id,fresh,resourceSummary(fresh),pane.open));
      } catch {
        if (active()) setMessage(afterSave ? '已保存，当前可用量读取失败，请刷新资源。' : '资源刷新失败，已保留原来的设置。', true);
      } finally { if (active()) busy(false); }
    }
    async function save() {
      if (!active() || pending || !editable) return;
      const body = {revision:saved.revision};
      for (const [key,label,max] of units) {
        const f = fields[key], raw = f.value.trim(), value = Number(raw);
        if (!/^[0-9]+$/.test(raw) || !Number.isSafeInteger(value) || value > max) {
          setMessage(label + ' · ' + '请填写非负整数，最大值为 ' + max, true);
          f.focus();
          return;
        }
        body[key] = value;
      }
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 15000);
      busy(true);
      setMessage('正在保存启动条件…');
      try {
        const res = await fetch(url,{method:'PUT',headers:h(),body:JSON.stringify(body),signal:controller.signal});
        if (!active()) return;
        if (res.status === 409) {
          setMessage('沙箱正在操作中或设置已更改，请刷新资源后重试。',true);
          return;
        }
        if (!res.ok) throw new Error();
        const ack = (await res.json())?.admission;
        if (!active()) return;
        if (!validConfig(ack) || ack.revision !== body.revision+1 || units.some(([key])=>ack[key]!==body[key])) throw new Error();
        saved = ack;
        adviceBox?.remove();
        flag.textContent = labels.unknown[0];
        flag.className = 'ad-pill ad-pill-warn';
        flag.textContent = '待核实';
        flag.className = 'ad-pill ad-pill-warn';
        for (const [key] of units) fields[key].value = String(saved[key]);
        toast('启动条件已保存，下次启动时检查。');
        await reload(true);
      } catch {
        if (active()) setMessage('未确认保存结果。请刷新资源，核对后再试。',true);
      } finally {
        clearTimeout(timer);
        if (active()) busy(false);
      }
    }
    if (editable) {
      for (const [key,label,max] of units) {
        const f = input(saved[key], '0', 'number');
        f.min='0'; f.max=String(max); f.step='1'; f.name=key;
        grid.append(field(label,f)); fields[key]=f;
      }
      pane.append(el('p',{class:'small muted',text:'每项填写启动所需的最低值，0 表示关闭该项。下次启动时，若资源不足或无法核实，将暂停启动。设置不会预留资源或限制运行中的用量。'}));
      if (data.admission_status !== 'disabled') {
        const values = [data.cpus, data.memory_available_mb, data.disk_free_mb, available];
        const short = units.filter(([key],i) => saved[key]>0 && (i===3 || data.actual_available) &&
          Number.isSafeInteger(values[i]) && values[i] < saved[key]).map(([,name])=>name);
        const reason = {blocked: '请释放资源或调低未满足的启动条件。' + short.join(' · '),
          ready:'当前可用量满足已保存的启动条件。',pending:'已停止，将在下次启动时核对资源。'};
        const advice = Object.hasOwn(reason, data.admission_status) ? reason[data.admission_status] : (globalThis.leeOnMac ? '请检查 Lima 状态和可用空间。' : '未能核实所需资源，请检查 WSL 状态和安装盘后刷新。');
        adviceBox = note(advice, kind==='ok' || kind==='muted' ? '' : 'warn');
        pane.append(adviceBox);
      }
      actions.append(saveButton);
      pane.append(grid,actions);
    } else {
      setMessage('无法读取启动条件，请刷新资源。',true);
    }
    block.append(report,el('div',{class:'small muted',text:summary.note}),pane,msg,el('div',{class:'detail-actions'},refreshButton));
    return block;
  }

  function renderLifecycle(body) {
    const id = D().id;
    const box = el('div', {}, el('div', { class: 'loading small muted', text: '正在读取生命周期信息…' }));
    body.append(box);
    Promise.all([
      jget(`/api/sandboxes/${encodeURIComponent(id)}/meta`).catch(() => ({ meta: {} })),
      jget(`/api/sandboxes/${encodeURIComponent(id)}/backups`).catch(() => ({ backups: [] })),
      jget(`/api/sandboxes/${encodeURIComponent(id)}/resources`).catch(() => ({ resources: null })),
      jget(`/api/sandboxes/${encodeURIComponent(id)}/delete-preview`).catch(() => ({ preview: null })),
    ]).then(([metaR, bR, resR, prevR]) => {
      if (!detail.sb || detail.sb.id !== id) return;
      const meta = metaR.meta || {};
      const nameIn = input(D().name, '沙箱名称');
      const tagsIn = input((meta.tags || []).join(', '), '标签，逗号分隔');
      const fav = el('input', { type: 'checkbox' }); fav.checked = !!meta.favorite;
      const res = resourceSummary(resR.resources);
      const backups = bR.backups || [];
      const bRows = el('div', { class: 'rows' });
      if (!backups.length) bRows.append(note('还没有工作区备份。备份只保存 /workspace 工作区，不含节点凭据。'));
      for (const b of backups) {
        bRows.append(row(el('div', { class: 'session-main' }, el('div', { class: 'cell-main', text: b.id }), el('div', { class: 'cell-sub', text: `${fmtTime(b.created_at)} · ${fmtBytes(b.bytes || 0)}${b.note ? ' · ' + b.note : ''}` })),
          btn('恢复', async ({currentTarget}) => { if (!await nativeConfirm('恢复备份', '恢复会覆盖当前 /workspace 工作区，继续？')) return; busyBtn(currentTarget, runStream(`/api/sandboxes/${encodeURIComponent(id)}/backups/restore`, { backup_id: b.id, confirm: true }, '恢复工作区备份').then(() => renderDetail())); }, { primary: true }),
          btn('删除', async ({currentTarget}) => { if (!await nativeConfirm('删除备份', '确定删除该备份？')) return; busyBtn(currentTarget, jdel(`/api/sandboxes/${encodeURIComponent(id)}/backups/${encodeURIComponent(b.id)}`).then(() => renderDetail())); }, { danger: true })));
      }
      const clName = input(D().name + '-clone', '克隆名称');
      const cloneLocation = globalThis.leeOnMac ? null : wslLocationPicker();
      const clCopy = el('input', { type: 'checkbox' }); clCopy.checked = true;
      const tplName = input(D().name + '-template', '模板名称');
      const tplDesc = input('', '模板说明');
      const prev = prevR.preview || {};
      const backup = el('input', {type:'checkbox', checked:true, disabled:true});
      const keep = el('input', {type:'checkbox', checked:true});
      const removeAll = el('input', {type:'checkbox'});
      removeAll.addEventListener('change', () => {
        backup.checked = keep.checked = !removeAll.checked;
        keep.disabled = removeAll.checked;
      });
      const renderParts = [
        section('基本设置',
          el('div', { class: 'ad-form-grid' }, field('改名', nameIn), field('标签', tagsIn), el('label', { class: 'field' }, '收藏', fav)),
          el('div', { class: 'detail-actions' },
            btn('保存名称与标签', (ev) => busyBtn(ev.currentTarget, jpost(`/api/sandboxes/${encodeURIComponent(id)}/meta`, { tags: tagsIn.value.split(/[,\uFF0C]/).map((x) => x.trim()).filter(Boolean), favorite: fav.checked }).then((d) => { const nn = nameIn.value.trim(); if (nn && nn !== D().name) return jpost(`/api/sandboxes/${encodeURIComponent(id)}/rename`, { name: nn }).then((r) => toast(r.message || '已保存')); toast(d.message || '已保存'); }).then(() => { refresh(); renderDetail(); })), { primary: true }))),
      section('运行控制',
          el('div', { class: 'detail-actions' },
            btn('重启沙箱', (ev) => busyBtn(ev.currentTarget, runStream(`/api/sandboxes/${encodeURIComponent(id)}/restart`, {}, '重启沙箱').then(() => renderDetail()))),
            btn('重建运行环境', async ({currentTarget}) => {
              if (!await nativeConfirm('重建沙箱', globalThis.leeOnMac ? '请先保存工作并关闭沙箱应用。重建会替换当前虚拟机。继续吗？' : '请先关闭此沙箱的所有浏览器窗口并完全退出 Claude 桌面版。系统会备份当前工作区，再注销旧 WSL 实例并创建新实例。浏览器和客户端资料会保留。若重建失败，系统会尝试用安全快照恢复工作区。继续重建吗？')) return;
              busyBtn(currentTarget, runStream(`/api/sandboxes/${encodeURIComponent(id)}/rebuild`, { confirm: true }, '重建沙箱运行环境').then(() => { refresh(); renderDetail(); }));
            }),
            btn('卸载运行环境', async ({currentTarget}) => {
              if (!await nativeConfirm('卸载运行环境', globalThis.leeOnMac ? '请先保存工作并关闭沙箱应用。卸载将移除当前虚拟机。继续吗？' : '请先停止此沙箱，关闭所有浏览器窗口并退出该沙箱的 Claude 桌面版。卸载 WSL 前会备份当前工作区，保留沙箱记录、浏览器和客户端资料。下次启动时系统会尝试重建运行环境并恢复最近的工作区备份。继续卸载吗？')) return;
              busyBtn(currentTarget, runStream(`/api/sandboxes/${encodeURIComponent(id)}/runtime/uninstall`, { confirm: true }, '卸载运行环境').then(() => { refresh(); renderDetail(); }));
            }))),
      section('克隆与模板',
          el('div', { class: 'ad-form-grid' }, field('克隆名称', clName), el('label', { class: 'field' }, '复制工作区', clCopy)),
          cloneLocation?.element,
          el('div', { class: 'detail-actions' }, btn('克隆沙箱', (ev) => busyBtn(ev.currentTarget, createWithLocation(cloneLocation, `/api/sandboxes/${encodeURIComponent(id)}/clone`, { name: clName.value.trim(), copy_workspace: clCopy.checked }, '克隆沙箱').then(() => { refresh(); })), { primary: true })),
          el('div', { class: 'ad-form-grid' }, field('模板名称', tplName), field('模板说明', tplDesc)),
          el('div', { class: 'detail-actions' }, btn('保存为模板', (ev) => busyBtn(ev.currentTarget, jpost('/api/templates', { sandbox_id: id, name: tplName.value.trim(), description: tplDesc.value.trim() }).then((d) => { toast(d.message || '已保存'); renderDetail(); }).catch((e) => toast(e.message, true)))))),
      section('工作区备份', bRows, el('div', { class: 'detail-actions' }, btn('立即备份', (ev) => busyBtn(ev.currentTarget, runStream(`/api/sandboxes/${encodeURIComponent(id)}/backups`, {}, '备份工作区').then(() => renderDetail())), { primary: true }))),
      resourceSection(id, resR.resources, res),
      section('删除策略',
          note(`删除前预览：将移除沙箱 ${prev.name || D().name || id}；运行环境 ${fmtBytes(prev.runtime_bytes || 0)}、浏览器资料 ${fmtBytes(prev.browser_bytes || 0)}、持久化数据 ${fmtBytes(prev.persistent_bytes || 0)}。已有工作区备份 ${prev.backup_count || 0} 个（${fmtBytes(prev.backup_bytes || 0)}）保留在全局备份库，删除后仍可恢复到新沙箱。`, 'warn'),
          el('div', { class: 'ad-form-grid' },
            field('删除前先备份工作区', backup),
            field('保留 persistent 数据', keep),
            field('彻底删除（含 persistent，不可恢复）', removeAll)),
          el('div', { class: 'detail-actions' },
            btn('删除沙箱', (ev) => {
              busyBtn(ev.currentTarget, runStream(`/api/sandboxes/${encodeURIComponent(id)}/delete-options`, {
                backup_first: !removeAll.checked, keep_persistent: keep.checked, permanent: removeAll.checked, confirm: true,
              }, '删除沙箱').then(() => { if (detail.sb?.id === id) $id('detail-dialog').close(); refresh(); }));
            }, { danger: true })))]; box.replaceChildren(...renderParts);
    }).catch((e) => { box.replaceChildren(note('读取失败：' + e.message, 'warn')); });
  }

  function renderAI(body) {
    const id = D().id;
    const box = el('div', {}, el('div', { class: 'loading small muted', text: '正在检测 Claude Code CLI 与项目…' }));
    body.append(box);
    Promise.all([
      jget(`/api/sandboxes/${encodeURIComponent(id)}/ai-components?network=skip`).catch((e) => ({ component: null, error: e.message })),
      jget(`/api/projects?sandbox_id=${encodeURIComponent(id)}`).catch(() => ({ projects: [] })),
    ]).then(([cR, pR]) => {
      if (!detail.sb || detail.sb.id !== id) return;
      const c = cR.component || {};
      const backups = c.backups || [];
      const backupSel = select([['', '最新备份']].concat(backups.map((b) => [b.name || b, b.name || b])), '');
      const cliRows = el('div', { class: 'ad-kv' });
      const kv = (k, v, cls) => cliRows.append(el('div', { class: 'ad-kv-row' }, el('span', { class: 'ad-k', text: k }), el('span', { class: 'ad-v ' + (cls || ''), text: v })));
      kv('Claude Code CLI', c.version ? `已安装 ${c.version}` : (c.installed ? '已安装（版本未知）' : '未安装'), c.installed ? 'ok' : 'bad');
      kv('安装路径', c.binary_path || '—');
      const deps = c.dependencies || [];
      kv('依赖', Array.isArray(deps) ? (deps.map((x) => `${x.name}:${x.installed ? '✓' : '✗'}${x.version ? '(' + x.version + ')' : ''}`).join('  ') || '无依赖数据') : '—');
      kv('备份', backups.length ? backups.map((b) => typeof b === 'string' ? b : `${b.name}${b.version ? ' v' + b.version : ''}`).join('、') : '暂无');
      if (cR.error) kv('错误', cR.error, 'bad');

      const aiAct = (action, label, opts) => btn(label, (ev) => busyBtn(ev.currentTarget, jpost(`/api/sandboxes/${encodeURIComponent(id)}/ai-components`, { action, backup_name: backupSel.value }).then((d) => { toast(d.message || '完成'); renderDetail(); }).catch((e) => toast(e.message, true))), opts);
      const pjRows = el('div', { class: 'rows' });
      for (const pj of pR.projects || []) {
        pjRows.append(row(el('div', { class: 'session-main' }, el('div', { class: 'cell-main', text: `${pj.pinned ? '📌 ' : ''}${pj.name}` }), el('div', { class: 'cell-sub', text: `${pj.guest_path} · ${pj.description || '无说明'}` })),
          btn('打开目录', (ev) => busyBtn(ev.currentTarget, jpost(`/api/projects/${encodeURIComponent(pj.id)}/open`, {}).then((d) => { toast(d.message || '已打开'); renderDetail(); }))),
          projectRebindButton(pj, renderDetail),
          btn('移除记录', async ({currentTarget}) => { projectDeleteConfirm(pj, false).then((ok) => { if (!ok) return; busyBtn(currentTarget, jpost(`/api/projects/${encodeURIComponent(pj.id)}/delete`, { delete_dir: false, confirm: true }).then(() => renderDetail())); }); }, { danger: true })));
      }
      if (!(pR.projects || []).length) pjRows.append(note('还没有项目。新建项目会在沙箱里创建并授权 /workspace/... 目录，作为 Claude 任务与终端默认目录。'));
      const pjName = input('', '项目名称'); const pjPath = input('/workspace/projects/my-app', '沙箱内路径'); const pjDesc = input('', '说明（可选）');
      box.replaceChildren(
        section('Claude Code CLI 组件', cliRows,
          el('div', { class: 'detail-actions' },
            aiAct('install', '安装', { primary: true }), aiAct('upgrade', '升级（失败自动回滚）'), aiAct('uninstall', '卸载（保留 ~/.claude）', { danger: true })),
          el('div', { class: 'form-row' }, field('回滚备份', backupSel), btn('回滚到所选备份', (ev) => busyBtn(ev.currentTarget, jpost(`/api/sandboxes/${encodeURIComponent(id)}/ai-components`, { action: 'rollback', backup_name: backupSel.value }).then((d) => { toast(d.message || '已回滚'); renderDetail(); }).catch((e) => toast(e.message, true))))),
          note('安装/升级使用 Claude Code 官方安装脚本，以 workspace 用户执行并设置 HOME=/workspace；升级前备份当前二进制，验证失败自动回滚；卸载保留 ~/.claude 里的配置与会话。')),
        section('项目', pjRows,
          el('div', { class: 'ad-form-grid' }, field('名称', pjName), field('路径', pjPath), field('说明', pjDesc)),
          el('div', { class: 'detail-actions' }, btn('新建项目', (ev) => { if (!pjName.value.trim()) { toast('填写项目名称', true); return; } busyBtn(ev.currentTarget, jpost('/api/projects', { sandbox_id: id, name: pjName.value.trim(), guest_path: pjPath.value.trim(), description: pjDesc.value.trim() }).then((d) => { toast(d.message || '已创建'); renderDetail(); }).catch((e) => toast(e.message, true))); }, { primary: true }))));
    });
  }

  function renderTasks(body) {
    const id = D().id;
    const box = el('div', {}, el('div', { class: 'loading small muted', text: '正在读取任务与会话…' }));
    body.append(box);
    let includeArchived = false;
    const cancelErrMap = {};
    const cancelCategory = (msg) => {
      const m = String(msg || '');
      if (m.includes('身份') || m.includes('复用') || m.includes('mismatch')) return '进程身份不匹配，已拒绝远程终止（未标记取消）';
      if (m.includes('仍存活') || m.includes('尚未确认退出') || m.includes('alive')) return '终止信号已发送但进程尚未退出（未标记取消）';
      if (m.includes('PID') || m.includes('pid') || m.includes('no_pid')) return '找不到 PID/无法确认退出（未标记取消）';
      if (m.includes('凭据') || m.includes('令牌') || m.includes('token')) return '缺少进程身份凭据，为避免误杀已拒绝远程终止';
      if (m.includes('已结束') || m.includes('已取消')) return '任务已结束，无需取消';
      return '取消未完成：' + m;
    };
    const draw = () => {
      Promise.all([
        jget(`/api/sandboxes/${encodeURIComponent(id)}/tasks`).catch(() => ({ tasks: [] })),
        jget(`/api/sandboxes/${encodeURIComponent(id)}/sessions?include_archived=${includeArchived ? 'true' : 'false'}`).catch(() => ({ sessions: { sessions: [], groups: [], running: false } })),
        jget('/api/projects').catch(() => ({ projects: [] })),
      ]).then(([tR, sR, pR]) => {
        if (!detail.sb || detail.sb.id !== id) return;
        const projects = (pR.projects || []).filter((p) => p.sandbox_id === id);
        const tasks = tR.tasks || [];
        const taskRows = el('div', { class: 'rows' });
        if (!tasks.length) taskRows.append(note('还没有后台任务。可在下方发起 Claude 非交互任务、继续某个会话，或运行 shell 命令。'));
        const loadTaskEvents = (box, tid, btn) => {
          if (!box.hidden) { box.hidden = true; box.replaceChildren(); btn.textContent = '事件时间线'; return; }
          box.hidden = false;
          box.replaceChildren(note('正在加载事件…'));
          jget(`/api/tasks/${encodeURIComponent(tid)}/events?sandbox_id=${encodeURIComponent(id)}`).then((d) => {
            const evs = d.events || [];
            if (!evs.length) { box.replaceChildren(note('暂无任务事件。')); return; }
            box.replaceChildren(...evs.slice(-50).map((e) => row(
              pill(e.status || e.level || 'info', e.status === 'failed' || e.level === 'error' ? 'danger' : e.status === 'cancelled' || e.level === 'warn' ? 'warn' : 'muted'),
              el('div', { class: 'session-main' },
                el('div', { class: 'cell-main', text: e.detail || e.message || e.kind || e.type || '' }),
                el('div', { class: 'cell-sub', text: `${e.seq != null ? '#' + e.seq + ' · ' : ''}${fmtTime(e.at || e.created_at || e.ts || e.time)}` })))));
          }).catch((e) => box.replaceChildren(note('事件加载失败：' + e.message, true)));
        };
        for (const t of tasks) {
          const badge = el('span', {});
          const tail = el('pre', { class: 'ad-pre' });
          const refreshTask = (value) => {
            const active = ['queued', 'running', 'cancelling'].includes(value.status);
            const tag = value.status === 'running' || value.status === 'done' ? 'ok'
              : value.status === 'failed' || value.status === 'interrupted' ? 'danger' : 'muted';
            badge.replaceChildren(pill(value.status || '', tag));
            tail.hidden = !value.output;
            tail.textContent = (value.output || '').slice(-4000);
            return active;
          };
          const evBox = el('div', { class: 'ad-events', hidden: 'hidden' });
          const cancelErr = cancelErrMap[t.id]
            ? note(cancelCategory(cancelErrMap[t.id]), 'warn')
            : null;
          const incompleteEvents = t.events_incomplete
            ? note('事件不完整：' + (t.event_error || '部分任务事件未能写入日志'), 'warn')
            : null;
          const killErr = t.kill_error
            ? note('取消信号未确认：' + t.kill_error, 'warn')
            : null;
          const actions = el('div', { class: 'ad-actions' });
          actions.append(
            btn('事件时间线', (ev) => loadTaskEvents(evBox, t.id, ev.currentTarget)),
            t.status === 'running' ? btn('取消任务', (ev) => {
              busyBtn(ev.currentTarget, jpost(`/api/tasks/${encodeURIComponent(t.id)}/cancel?sandbox_id=${encodeURIComponent(id)}`, {}).then(() => {
                delete cancelErrMap[t.id];
                draw();
              }).catch((e) => {
                cancelErrMap[t.id] = e.message;
                toast(cancelCategory(e.message), true);
                draw();
              }));
            }, { danger: true }) : null);
          taskRows.append(el('div', { class: 'ad-card' },
            el('div', { class: 'ad-card-head' }, el('div', {}, el('strong', { text: t.title || t.prompt || t.kind || '任务' }), badge),
              el('span', { class: 'muted small', text: `${t.kind || ''} · ${fmtTime(t.created_at)}` })),
            el('div', { class: 'cell-sub', text: `${t.cwd || ''}${t.session_id ? ' · 会话 ' + t.session_id : ''}${t.project_id ? ' · 项目 ' + t.project_id : ''}` }),
            t.error ? el('div', { class: 'cell-sub', style: 'color:#c0392b', text: '错误：' + t.error }) : null,
            cancelErr,
            incompleteEvents,
            killErr,
            tail,
            evBox,
            actions));
          const poll = async () => {
            if (!badge.isConnected || !detail.sb || detail.sb.id !== id) return;
            try {
              const result = await jget('/api/tasks/' + encodeURIComponent(t.id) + '?sandbox_id=' + encodeURIComponent(id));
              if (!badge.isConnected) return;
              const current = result.task;
              const active = refreshTask(current);
              if (current.status !== 'running' && actions.children.length > 1) actions.lastElementChild.remove();
              if (t.status === 'queued' && current.status === 'running') { draw(); return; }
              if (!active) {
                if (!evBox.hidden) { evBox.hidden = true; loadTaskEvents(evBox, t.id, actions.firstElementChild); }
                return;
              }
            } catch (e) {
              if (!badge.isConnected) return;
              badge.replaceChildren(pill('正在重连', 'warn'));
            }
            setTimeout(poll, 1200);
          };
          if (refreshTask(t)) setTimeout(poll, 900);
        }
        const r = sR.sessions || {};
        const sessionRows = el('div', { class: 'rows' });
        const sess = r.sessions || [];
        if (!sess.length) sessionRows.append(note('还没有会话：在沙箱中使用 Claude Code 后这里会出现会话。'));
        for (const s of sess) {
          const title = input(s.title || '', '会话标题');
          sessionRows.append(el('div', { class: 'ad-card' },
            el('div', { class: 'ad-card-head' }, el('div', {}, el('strong', { text: s.title || ('会话 ' + s.id.slice(0, 8)) }), s.archived ? pill('已归档', 'muted') : null),
              el('span', { class: 'muted small', text: `${s.project || ''} · ${fmtTime(s.updated_at)} · ${fmtBytes(s.bytes || 0)}` })),
            el('div', { class: 'ad-actions' },
              btn('查看正文', () => viewTranscript(id, s.id, '')),
              btn('继续会话', async () => {
                const prompt = await nativeInput('继续该会话，输入新的指令：'); if (!prompt) return;
                try { const d = await jpost(`/api/sandboxes/${encodeURIComponent(id)}/sessions/${encodeURIComponent(s.id)}/continue`, { prompt, title: title.value.trim() }); toast(d.message || '已启动'); draw(); } catch (e) { toast(e.message, true); }
              }, { primary: true }),
              btn('改名', (ev) => busyBtn(ev.currentTarget, jpost(`/api/sandboxes/${encodeURIComponent(id)}/sessions/${encodeURIComponent(s.id)}/rename`, { title: title.value.trim() }).then(() => draw()).catch((e) => toast(e.message, true)))),
              btn(s.archived ? '取消归档' : '归档', (ev) => busyBtn(ev.currentTarget, jpost(`/api/sandboxes/${encodeURIComponent(id)}/sessions/${encodeURIComponent(s.id)}/archive`, { archived: !s.archived }).then(() => draw()).catch((e) => toast(e.message, true)))),
              btn('删除', async ({currentTarget}) => { if (!await nativeConfirm('删除会话', '删除前会自动备份 jsonl 到本地备份目录，继续？')) return; busyBtn(currentTarget, jdel(`/api/sandboxes/${encodeURIComponent(id)}/sessions/${encodeURIComponent(s.id)}`).then((d) => { toast(d.message || '已删除'); draw(); }).catch((e) => toast(e.message, true))); }, { danger: true }))));
        }
        const qIn = input('', '搜索标题 / 会话 ID / 项目 / 正文');
        const archToggle = el('input', { type: 'checkbox' });
        archToggle.checked = includeArchived;
        archToggle.addEventListener('change', () => { includeArchived = archToggle.checked; draw(); });
        const kind = select([['claude', 'Claude 非交互任务'], ['shell', 'Shell 命令']], 'claude');
        const prompt = textarea('', '给 Claude 的指令（或 shell 命令）', 3);
        const cwd = input('/workspace', '工作目录');
        const title = input('', '任务标题（可选）');
        const projectSel = select([['', '不绑定项目（手动指定目录）'], ...projects.map((p) => [p.id, `${p.name}（${p.guest_path || ''}）`])], '');
        projectSel.addEventListener('change', () => {
          const p = projects.find((x) => x.id === projectSel.value);
          if (p && p.guest_path) cwd.value = p.guest_path;
        });
        const transcriptBox = el('div', {});
        box.replaceChildren(
          section('后台任务',
            el('div', { class: 'ad-form-grid' }, field('类型', kind), field('关联项目', projectSel), field('工作目录', cwd), field('标题', title)),
            field('指令', prompt),
            el('div', { class: 'detail-actions' }, btn('启动任务', (ev) => { if (!prompt.value.trim()) { toast('填写指令', true); return; } busyBtn(ev.currentTarget, jpost(`/api/sandboxes/${encodeURIComponent(id)}/tasks`, { kind: kind.value, prompt: prompt.value.trim(), command: kind.value === 'shell' ? prompt.value.trim() : '', cwd: cwd.value.trim(), project_id: projectSel.value, title: title.value.trim() }).then((d) => { toast(d.message || '已启动'); prompt.value = ''; draw(); }).catch((e) => toast(e.message, true))); }, { primary: true })),
            taskRows),
          section('会话管理', sessionRows,
            el('div', { class: 'form-row' },
              field('搜索', qIn),
              el('label', { class: 'field ad-check' }, archToggle, '包含已归档'),
              btn('搜索', async (ev) => {
              busyBtn(ev.currentTarget, jget(`/api/sandboxes/${encodeURIComponent(id)}/sessions-search?q=${encodeURIComponent(qIn.value)}&include_archived=${includeArchived ? 'true' : 'false'}`).then((d) => {
                const list = (d.sessions && d.sessions.sessions) || [];
                transcriptBox.replaceChildren(section('搜索结果', list.length ? el('div', { class: 'rows' }, ...list.map((s) => row(btn(s.title || s.id, () => viewTranscript(id, s.id, qIn.value)), el('span', { class: 'cell-sub', text: `${s.project || ''} · ${fmtTime(s.updated_at)}` })))) : note('没有匹配的会话')));
              }).catch((e) => toast(e.message, true)));
            })),
            transcriptBox));
      }).catch((e) => box.replaceChildren(note('读取失败：' + e.message, 'warn')));
    };
    function viewTranscript(sid, sessionId, q) {
      jget(`/api/sandboxes/${encodeURIComponent(sid)}/sessions/${encodeURIComponent(sessionId)}?q=${encodeURIComponent(q || '')}`).then((d) => {
        const tr = d.transcript || {};
        const msgs = tr.messages || tr.Messages || tr.transcript || [];
        const lines = msgs.map((m) => `【${m.role || m.type || '消息'}】${m.ts ? ' ' + fmtTime(m.ts) : ''}\n${m.text || m.content || m.body || ''}`).join('\n\n');
        const dlg = $id('detail-body');
        const box = el('div', { class: 'ad-transcript' }, el('h4', { text: `会话正文 ${sessionId}` }), tr.offline ? note('沙箱未运行，以下为本地缓存副本（离线可读）', 'warn') : null, el('pre', { class: 'ad-pre', text: lines || tr.raw || '（没有可显示的消息）' }));
        if (dlg) dlg.prepend(box);
      }).catch((e) => toast(e.message, true));
    }
    draw();
  }

  // Only the current, closed profile can supply an authoritative count.
  // Missing, unreadable and recovered files have different safe actions.
  function bookmarkView(id, bkR, bR) {
    const st = bR.browser || bR;
    const b = bkR.bookmarks || {};
    const cap = st.capabilities || {};
    const known = !bR.error && !st.error && st.sandbox_id === id && typeof st.open === 'boolean';
    const closed = known && !st.open && !st.unknown && !st.pending && !st.closing &&
      !['pending', 'closing', 'failed'].includes(st.phase);
    const reliable = closed && cap.bookmarks_reliable === true;
    const canMutate = closed && cap.can_mutate_profile === true;
    const valid = reliable && !bkR.error && !b.error && b.sandbox_id === id;
    const readable = valid && b.available === true && Array.isArray(b.bookmarks) && b.count === b.bookmarks.length;
    const primary = readable && b.source === 'primary';
    const backup = readable && b.source === 'backup';
    const missing = valid && b.available === false && b.source === 'missing';
    const summary = !reliable ? '书签数量未知，请先关闭浏览器并确认退出。'
      : primary ? `当前书签 ${b.count} 条`
      : backup ? `主文件不可用，仅显示备份 Bookmarks.bak · ${b.count} 条`
      : missing ? '尚未创建书签文件，可导入书签。' : '书签数量未知（读取失败）';
    const stateText = !known ? '状态未确认' : st.open ? '运行中' : st.phase === 'failed' ? '关闭失败'
      : st.closing || st.phase === 'closing' ? '关闭中' : st.pending || st.phase === 'pending' ? '正在确认关闭结果'
      : st.unknown ? '状态未确认' : '已关闭';
    return { stateText, summary, reliable, canMutate, canExport: primary,
      canImport: canMutate && (primary || missing), items: primary || backup ? b.bookmarks : [] };
  }

  function renderBrowserOps(body) {
    const id = D().id;
    const box = el('div', {}, el('div', { class: 'loading small muted', text: '正在读取浏览器状态…' }));
    body.append(box);
    Promise.all([
      jget(`/api/sandboxes/${encodeURIComponent(id)}/browser`).catch((e) => ({ error: e.message })),
      jget(`/api/sandboxes/${encodeURIComponent(id)}/bookmarks`).catch((e) => ({ error: e.message, bookmarks: {} })),
    ]).then(([bR, bkR]) => {
      if (!detail.sb || detail.sb.id !== id || !box.isConnected) return;
      const st = bR.browser || bR;
      const { stateText, summary, reliable, canMutate, canImport, canExport, items } = bookmarkView(id, bkR, bR);
      const kv = el('div', { class: 'ad-kv' });
      const rowKV = (k, v, cls) => kv.append(el('div', { class: 'ad-kv-row' }, el('span', { class: 'ad-k', text: k }), el('span', { class: 'ad-v ' + (cls || ''), text: String(v) })));
      rowKV('运行状态', stateText, st.open ? 'ok' : (st.unknown || st.pending || st.phase === 'failed' ? 'danger' : ''));
      rowKV('PID', st.pid || st.PID || '—');
      if (st.profile_exists !== undefined) {
        rowKV('资料目录', `${st.profile_exists ? '已创建' : '未创建'} · 资料 ${fmtBytes(st.profile_bytes || 0)} · 缓存 ${fmtBytes(st.cache_bytes || 0)}`);
      }
      if (bR.error) rowKV('错误', bR.error, 'bad');
      const capWarn = !reliable
        ? note('浏览器状态尚未确认（运行中/关闭中/结果未知），此时书签文件可能被锁定或为旧副本，不能据此判定“暂无书签”，导出、导入与清理已暂禁；请先关闭并确认退出。', true)
        : null;
      if (capWarn) kv.append(capWarn);
      const mode = select([['cache', '仅清理缓存（保留登录/资料/书签）'], ['reset', '重置资料（清空登录与站点数据）']], 'cache');
      const keep = el('input', { type: 'checkbox' }); keep.checked = true;
      const bks = el('div', { class: 'rows ad-scroll' });
      for (const i of items.slice(0, 80)) bks.append(el('div', { class: 'line-row' }, el('span', { class: 'cell-main', text: i.name || i.title || i.url || '' }), el('span', { class: 'cell-sub', text: i.url || '' })));
      box.replaceChildren(
        section('浏览器进程', kv,
          el('div', { class: 'detail-actions' },
            btn('刷新状态', () => renderDetail()),
            btn('关闭浏览器', (ev) => busyBtn(ev.currentTarget, jpost(`/api/sandboxes/${encodeURIComponent(id)}/browser/close`, {}).then((d) => { toast(d.message || '已关闭'); renderDetail(); }).catch((e) => toast(e.message, true)))),
            btn('重启浏览器', (ev) => busyBtn(ev.currentTarget, runStream(`/api/sandboxes/${encodeURIComponent(id)}/browser/restart`, {}, '重启浏览器').then(() => renderDetail())), { primary: true })),
          note('关闭时只会结束已确认属于当前沙箱的浏览器进程，并等待进程退出。')),
        section('清理浏览器数据',
          el('div', { class: 'ad-form-grid' }, field('模式', mode), el('label', { class: 'field' }, '重置时保留书签', keep)),
          el('div', { class: 'detail-actions' }, btn('执行清理', async ({currentTarget}) => {
            if (!canMutate) { toast('浏览器未确认已关闭（运行中/关闭中/状态未知），暂不能清理或重置资料；请先关闭并等待状态确认。', true); return; }
            if (mode.value === 'reset' && !await nativeConfirm('重置浏览器资料', '将清空该沙箱浏览器的登录状态、Cookie 与站点数据' + (keep.checked ? '，保留书签' : '，包括书签') + '。继续？')) return;
            busyBtn(currentTarget, jpost(`/api/sandboxes/${encodeURIComponent(id)}/browser/clean`, { mode: mode.value, keep_bookmarks: keep.checked, confirm: mode.value === 'reset' }).then((d) => { toast(d.message || '已清理'); renderDetail(); }).catch((e) => toast(e.message, true))); }, { danger: true })),
          note('清理前需要先关闭该沙箱的浏览器；重置会把资料目录重命名后重建，并按选项保留 Default/Bookmarks。')),
        section('书签导出与导入',
          el('div', { class: 'cell-sub', text: summary }), bks,
          el('div', { class: 'detail-actions' }, (() => {
            const exportBtn = btn('导出书签', (ev) => busyBtn(ev.currentTarget, jpost(`/api/sandboxes/${encodeURIComponent(id)}/bookmarks/export`, {}).then((d) => { if (d.download_url) return downloadGenerated(d.download_url, 'bookmarks.html'); toast(d.message || '已生成'); }).catch((e) => toast(e.message, true))));
            if (!canExport) {
              exportBtn.disabled = true;
              exportBtn.title = summary;
            }
            return exportBtn;
          })())),
        section('导入书签（Netscape HTML）',
          (() => { const f = el('input', { type: 'file', accept: '.html,.htm' }); f.id = 'bm-file'; f.disabled = !canImport; return f; })(),
          el('div', { class: 'detail-actions' }, (() => {
            const importBtn = btn('导入所选书签文件', async (ev) => {
              if (!canImport) { toast(summary, true); return; }
              const f = $id('bm-file').files[0]; if (!f) { toast('先选择书签 HTML 文件', true); return; }
              try { const text = await f.text(); const d = await jpost(`/api/sandboxes/${encodeURIComponent(id)}/bookmarks/import`, { content: text }); toast(d.message || '已导入'); renderDetail(); } catch (e) { toast(e.message, true); }
            }, { primary: true });
            if (!canImport) {
              importBtn.disabled = true;
              importBtn.title = summary;
            }
            return importBtn;
          })()),
          note('导入要求该沙箱浏览器已关闭；仅接受 http/https 书签，javascript/data/file 等协议会被拒绝；先备份现有书签，合并去重。')));
    });
  }

  function renderBookmarks(body) {
    const id = D().id;
    const box = el('div', {}, el('div', { class: 'loading small muted', text: '正在读取书签…' }));
    body.append(box);
    const activity = el('div',{class:'rows ad-scroll'});
    let serial=0;
    const readActivity=async kind=>{
      const seq=++serial;
      activity.replaceChildren(note('正在读取…'));
      try {
        const report=await jget('/api/sandboxes/'+encodeURIComponent(id)+'/browser-activity?kind='+kind);
        if(seq!==serial||!activity.isConnected)return;
        const items=report.items||[];
        activity.replaceChildren(...items.map(x=>row(el('span',{class:'cell-main',text:x.name}),el('span',{class:'cell-sub',text:x.stamp+' · '+x.info}))));
        if(!items.length)activity.replaceChildren(note('暂无记录'));
      }catch(e){if(seq===serial)activity.replaceChildren(note(e.message,'warn'));}
    };
    body.append(el('section',{class:'login-card'},
      el('div',{class:'login-line'},el('strong',{text:'本沙箱的浏览器记录'}),
      btn('浏览历史',()=>readActivity('history')),btn('下载记录',()=>readActivity('downloads')),
      btn('收起',()=>{serial++;activity.replaceChildren();})),
      note('点击后只读查看最近 100 条，显示域名或文件名。'),activity));
    Promise.all([
      jget(`/api/sandboxes/${encodeURIComponent(id)}/bookmarks`).catch((e) => ({ error: e.message, bookmarks: {} })),
      jget(`/api/sandboxes/${encodeURIComponent(id)}/browser`).catch((e) => ({ error: e.message, browser: { capabilities: {} } })),
    ]).then(([bkR, bR]) => {
      if (!detail.sb || detail.sb.id !== id || !box.isConnected) return;
      const { summary, canImport, canExport, items } = bookmarkView(id, bkR, bR);
      const rows = el('div', { class: 'rows ad-scroll' });
      for (const i of items) rows.append(row(el('span', { class: 'cell-main', text: i.name || i.title || '' }), el('span', { class: 'cell-sub', text: i.url || '' })));
      const ta = textarea('', '粘贴 Netscape 书签 HTML', 5);
      ta.disabled = !canImport;
      const exportBtn = btn('导出书签 HTML', (ev) => busyBtn(ev.currentTarget, jpost(`/api/sandboxes/${encodeURIComponent(id)}/bookmarks/export`, {}).then((x) => { if (x.download_url) return downloadGenerated(x.download_url, 'bookmarks.html'); toast(x.message || '已生成'); }).catch((e) => toast(e.message, true))));
      if (!canExport) {
        exportBtn.disabled = true;
        exportBtn.title = summary;
      }
      const importBtn = btn('导入', (ev) => {
        if (!canImport) { toast(summary, true); return; }
        if (!ta.value.trim()) { toast('粘贴书签内容', true); return; }
        busyBtn(ev.currentTarget, jpost(`/api/sandboxes/${encodeURIComponent(id)}/bookmarks/import`, { content: ta.value }).then((x) => { toast(x.message || '已导入'); renderDetail(); }).catch((e) => toast(e.message, true)));
      }, { primary: true });
      if (!canImport) {
        importBtn.disabled = true;
        importBtn.title = summary;
      }
      box.replaceChildren(section('书签', rows,
        note(summary),
        el('div', { class: 'detail-actions' }, exportBtn),
        note('导入/导出需要可靠的浏览器状态；导入还要求浏览器已关闭，仅接受 http/https 书签，且会先备份现有书签、合并去重。'),
        field('导入书签 HTML', ta),
        el('div', { class: 'detail-actions' }, importBtn)));
    }).catch((e) => box.replaceChildren(note('读取失败：' + e.message, 'warn')));
  }

  function renderAssets(body) {
    const id = D().id;
    const mac = !!globalThis.leeOnMac;
    const updateMounts = renderMountsSection(body);
    const panel = mac ? el('div', {id:'detail-assets'}) : body;
    if (mac) {
      panel.style.display = 'contents';
      body.append(panel);
    }
    const dirIn = input('/workspace', '沙箱内目录');
    const fileIn = input('/workspace', '沙箱内文件路径');
    const cwdIn = hasFeature(D(),'terminal') ? input('/workspace', '终端工作目录') : null;
    const view = el('div', {});
    let request = 0, status, lastDir = '/workspace';
    const active = () => !mac || (panel.isConnected && D()?.id === id && !D().web_only && D().status === 'running' && status === 'running');
    const listDir = (dir, refresh = false) => {
      if (!active()) return;
      const current = ++request;
      const previous = [dirIn.value, fileIn.value, cwdIn?.value];
      jget(`/api/sandboxes/${encodeURIComponent(id)}/files?dir=${encodeURIComponent(dir || '/workspace')}`).then((d) => {
        if (!active() || current !== request) return;
        lastDir = dir;
        if (!refresh) {
          if (dirIn.value === previous[0]) dirIn.value = dir;
          if (fileIn.value === previous[1]) fileIn.value = dir;
          if (cwdIn && cwdIn.value === previous[2]) cwdIn.value = dir;
        }
        const files = d.files || [];
        const rows = el('div', { class: 'rows ad-scroll' });
        if (dir !== '/workspace') rows.append(btn('上一级', () => listDir(dir.replace(/\/+$/, '').replace(/\/[^/]+$/, '') || '/workspace')));
        if (!files.length) rows.append(note('目录为空'));
        for (const f of files) {
          const p = f.path || ((d.dir || dir).replace(/\/$/, '') + '/' + f.name);
          const isDir = f.is_dir ?? f.dir;
          const bytes = f.bytes ?? f.size;
          rows.append(row(pill(isDir ? '目录' : '文件', 'muted'), el('span', { class: 'cell-main', text: f.name || p }), el('span', { class: 'cell-sub', text: !isDir && bytes != null ? fmtBytes(bytes) : '' }),
            isDir ? btn('进入', () => listDir(p)) : btn('查看', () => readFile(p, dir))));
        }
        view.replaceChildren(rows);
      }).catch((e) => { if (active() && current === request) view.replaceChildren(note('读取目录失败：' + e.message, 'warn')); });
    };
    const readFile = (path, dir) => {
      if (!active()) return;
      const current = ++request;
      fileIn.value = path;
      const back = btn('返回目录', () => listDir(dir));
      jget(`/api/sandboxes/${encodeURIComponent(id)}/file?path=${encodeURIComponent(path)}`).then((d) => {
        if (!active() || current !== request) return;
        view.replaceChildren(back, el('div', { class: 'ad-card-head' }, el('strong', { text: path }), el('span', { class: 'muted small', text: '只读（≤512KiB，拒绝会话 jsonl 与凭据文件）' })), el('pre', { class: 'ad-pre', text: d.content || '' }));
      }).catch((e) => { if (active() && current === request) view.replaceChildren(back, note('读取文件失败：' + e.message, 'warn')); });
    };
    const copyPath = ev => {
      if (!active()) return;
      const current = request, path = fileIn.value;
      return busyBtn(ev.currentTarget, jget(`/api/sandboxes/${encodeURIComponent(id)}/host-path?path=${encodeURIComponent(path)}`).then(d => {
        if (active() && current === request && fileIn.value === path) return copyText(d.host_path || '');
      }));
    };
    const tools = section(mac ? '沙箱路径' : cwdIn ? '隔离终端与编辑器' : '编辑器',
      el('div', { class: 'ad-form-grid' }, cwdIn && field('终端工作目录', cwdIn), field(mac ? '沙箱内文件路径' : '在 VS Code 打开（沙箱路径）', fileIn)),
      el('div', { class: 'detail-actions' },
        cwdIn && btn('打开隔离终端', (ev) => active() && busyBtn(ev.currentTarget, jpost(`/api/sandboxes/${encodeURIComponent(id)}/terminal`, { cwd: cwdIn.value.trim() }).then((d) => toast(d.message || '已打开')).catch((e) => toast(e.message, true))), { primary: true }),
        mac ? null : btn('用 VS Code 打开', (ev) => busyBtn(ev.currentTarget, jpost(`/api/sandboxes/${encodeURIComponent(id)}/editor`, { path: fileIn.value }).then(() => toast('已请求 VS Code 打开。首次访问时，请在编辑器中核对 wsl.localhost 的访问提示。')).catch((e) => toast(e.message, true)))),
        btn(mac ? '复制沙箱路径' : '复制宿主机路径', copyPath)));
    const files = section('沙箱文件', el('div', { class: 'form-row' }, field('目录', dirIn), btn('浏览', () => listDir(dirIn.value.trim() || '/workspace'))), view);
    function update(next) {
      if (status === next) return;
      status = next;
      request++;
      updateMounts?.(status);
      view.replaceChildren();
      if (mac) panel.replaceChildren();
      if (status !== 'running') {
        panel.append(section('沙箱文件', note('启动沙箱后即可浏览文件。')));
        return;
      }
      panel.append(tools, files);
      listDir(lastDir, true);
    }
    if (mac) panel.updateStatus = update;
    update(D().status);
  }

  window.DETAIL_RENDERERS = {
    lifecycle: renderLifecycle,
    ai: renderAI,
    tasks: renderTasks,
    browserops: renderBrowserOps,
    bookmarks: renderBookmarks,
    assets: renderAssets,
  };

  // Only the workspace boot sequence resolves the requested tab. Never start
  // the admin requests while recovery or deep-link selection is pending.
  workspaceReady.then(ready => {
    if (ready && state.tab === 'admin') return renderAdmin();
  });
})();

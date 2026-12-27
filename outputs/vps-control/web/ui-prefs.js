/* Panel preferences, public homepage visual editor, ntfy alert config (redacted + offline dry-run), and settings tabs. */
'use strict';

function defaultPanelPrefs() {
  return {
    schema: 1,
    subscription_ui: {
      brand_title: '',
      invite_note: '',
      sub_note: '',
      support_note: '',
      show_clash: true,
      show_shadowrocket: true,
      show_singbox: true,
      show_raw_uri: true,
      show_qrcode: true,
    },
    routing_prefs: {
      direct_domains: [],
      block_ads: false,
    },
    billing_plans: {},
    sni_candidates: ['www.microsoft.com', 'itunes.apple.com', 'swdist.apple.com'],
  };
}

function defaultHomeUiConfig() {
  return {
    schema: 1,
    brand_name: '',
    hero_title: '',
    hero_subtitle: '',
    bio: '',
    footer_note: '',
    show_panel_entry: true,
    show_vault_entry: false,
    show_notify_entry: false,
    show_stats_entry: false,
    custom_links: [],
  };
}

function defaultAlertConfig() {
  return {
    schema: 1,
    enabled: false,
    server_url: '',
    topic: '',
    token_configured: false,
    token_hint: '',
    priority: 3,
    on_node_down: true,
    on_cert_expiry: true,
    on_quota_warn: true,
    on_backup_fail: true,
    on_login_fail: true,
    cooldown_minutes: 30,
    dry_run_history: [],
  };
}

function activePanelPrefs() {
  if (!panelPrefs || typeof panelPrefs !== 'object') panelPrefs = defaultPanelPrefs();
  return panelPrefs;
}

function activeHomeUiConfig() {
  if (!homeUiConfig || typeof homeUiConfig !== 'object') homeUiConfig = defaultHomeUiConfig();
  return homeUiConfig;
}

function activeAlertConfig() {
  if (!alertConfig || typeof alertConfig !== 'object') alertConfig = defaultAlertConfig();
  return alertConfig;
}

let activeSettingsTab = 'node';

function setSettingsTab(group, {focus = false} = {}) {
  const valid = ['node', 'portal', 'routing', 'billing'];
  const target = valid.includes(group) ? group : 'node';
  activeSettingsTab = target;
  document.querySelectorAll('[data-settings-tab]').forEach((tab) => {
    const selectedTab = tab.dataset.settingsTab === target;
    tab.classList.toggle('is-active', selectedTab);
    tab.setAttribute('aria-selected', String(selectedTab));
    tab.setAttribute('tabindex', selectedTab ? '0' : '-1');
    if (selectedTab && focus) tab.focus();
  });
  document.querySelectorAll('[data-settings-panel]').forEach((panel) => {
    panel.hidden = panel.dataset.settingsPanel !== target;
  });
  if (target === 'billing' && typeof refreshSecurityPanels === 'function') {
    refreshSecurityPanels().catch(() => {});
  }
}

function buildWechatInviteText(userName, subscriptionUrl, subUi) {
  const ui = (subUi && typeof subUi === 'object') ? subUi : activePanelPrefs().subscription_ui;
  const brand = (ui.brand_title || '').trim();
  const inviteNote = (ui.invite_note || '').trim();
  const supportNote = (ui.support_note || '').trim();
  const showRocket = ui.show_shadowrocket !== false;
  const showClash = ui.show_clash !== false;
  const showSingbox = ui.show_singbox !== false;
  const showRawUri = ui.show_raw_uri !== false;
  const hasAnyAlt = showRocket || showClash || showSingbox || showRawUri;
  const header = brand
    ? `【${brand}】专属节点配置「${userName}」。请使用系统浏览器打开下方链接，内含个人凭据，请勿转发他人。`
    : `专属节点配置「${userName}」。请使用系统浏览器打开下方链接，内含个人凭据，请勿转发他人。`;
  const lines = [header, subscriptionUrl || 'https://example.invalid/sub/<token>', ''];
  if (inviteNote) {
    lines.push(inviteNote, '');
  }
  if (showRocket) {
    lines.push('Shadowrocket：依次点击「导入节点订阅」与「安装分流规则」，在「配置」页启用规则，首页全局路由选择「配置」并优先使用主节点。节点显示为数字 IP 属正常现象，更换服务器后请刷新原订阅并重连。');
  }
  const desktopApps = [];
  if (showClash) desktopApps.push('Clash Verge Rev / FlClash');
  if (showSingbox) desktopApps.push('Sing-box');
  if (desktopApps.length) {
    lines.push(`${desktopApps.join(' 或 ')} 请选择对应客户端导入，首次使用请确认规则集已下载完成；若未自动唤起应用，可复制专用订阅地址手动添加。`);
  }
  if (!showRocket && !desktopApps.length) {
    lines.push('打开连接向导后可复制通用订阅地址导入客户端。');
  }
  lines.push(
    hasAnyAlt
      ? '连接异常时，请先刷新原订阅并重连；若向导页提供「备用地址」，可复制对应链接另建配置对照。'
      : '连接异常时，请先刷新原订阅并重新连接。'
  );
  if (supportNote) {
    lines.push('', supportNote);
  }
  return lines.join('\n');
}

function readSubUiForm() {
  const form = $('sub-ui-form');
  if (!form) return activePanelPrefs().subscription_ui;
  return {
    brand_title: form.elements.brand_title.value.trim(),
    invite_note: form.elements.invite_note.value.trim(),
    sub_note: form.elements.sub_note.value.trim(),
    support_note: form.elements.support_note.value.trim(),
    show_clash: Boolean(form.elements.show_clash.checked),
    show_shadowrocket: Boolean(form.elements.show_shadowrocket.checked),
    show_singbox: Boolean(form.elements.show_singbox.checked),
    show_raw_uri: Boolean(form.elements.show_raw_uri.checked),
    show_qrcode: Boolean(form.elements.show_qrcode.checked),
  };
}

function renderSubUiPreview() {
  const box = $('sub-ui-preview');
  if (!box) return;
  const ui = readSubUiForm();
  box.textContent = buildWechatInviteText('示例设备', location.origin + '/sub/示例链接', ui);
}

function renderSniCandidates() {
  const wrap = $('sni-candidates-list');
  if (!wrap) return;
  const list = Array.isArray(activePanelPrefs().sni_candidates)
    ? activePanelPrefs().sni_candidates
    : defaultPanelPrefs().sni_candidates;
  wrap.replaceChildren();
  if (!list.length) {
    wrap.append(element('span', 'sni-empty-note', '暂无候选域名，可在下方添加。'));
    return;
  }
  list.forEach((dom) => {
    const item = element('span', 'sni-chip-item');
    const fillBtn = element('button', 'chip-btn', dom);
    fillBtn.dataset.sni = dom;
    fillBtn.title = '一键填入上方伪装域名输入框';
    fillBtn.onclick = () => {
      const input = $('node-sni-input');
      if (input && !input.disabled) {
        input.value = dom;
        input.focus();
      } else if (input) {
        notice('当前主机尚未部署节点，部署后可一键填入伪装域名。');
      }
    };
    const delBtn = element('button', 'chip-remove-btn', '×');
    delBtn.setAttribute('aria-label', `删除 SNI 候选 ${dom}`);
    delBtn.title = `删除 ${dom}`;
    delBtn.onclick = () => {
      const next = list.filter(x => x !== dom);
      work('正在更新 SNI 候选列表', async () => {
        panelPrefs = await api('/api/prefs', {op: 'save_sni_candidates', sni_candidates: next});
        renderSniCandidates();
      }, `已移除候选 SNI：${dom}`);
    };
    item.append(fillBtn, delBtn);
    wrap.append(item);
  });
}

function syncBillingPlanForm() {
  const form = $('billing-plan-form');
  if (!form) return;
  const host = hosts.find(h => h.id === selected);
  const label = $('billing-host-name');
  if (label) label.textContent = host ? host.name : '未选择主机';
  const plan = (selected && activePanelPrefs().billing_plans?.[selected]) || null;
  form.elements.reset_day.value = plan ? String(plan.reset_day) : '1';
  form.elements.monthly_quota_gb.value = plan ? String(plan.monthly_quota_gb ?? 0) : '0';
  form.elements.monthly_cost.value = plan && plan.monthly_cost !== null && plan.monthly_cost !== undefined
    ? String(plan.monthly_cost) : '';
  form.elements.currency.value = plan?.currency || 'USD';
  form.elements.warn_percent.value = plan ? String(plan.warn_percent ?? 80) : '80';
  form.elements.note.value = plan?.note || '';
  const clearBtn = $('billing-plan-clear');
  if (clearBtn) clearBtn.hidden = !plan;
  syncNodeAutomationForm();
}

function syncNodeAutomationForm() {
  const form = $('node-automation-form');
  if (!form) return;
  const host = hosts.find(h => h.id === selected);
  const label = $('automation-host-name');
  if (label) label.textContent = host ? host.name : '未选择主机';
  const node = current?.node || null;
  form.elements.auto_enforce_limits.checked = Boolean(node?.auto_enforce_limits);
  form.elements.monthly_auto_reset.checked = Boolean(node?.monthly_auto_reset);
  form.elements.monthly_reset_day.value = String(node?.monthly_reset_day || 1);
  const pill = $('automation-reset-cycle-pill');
  if (pill) {
    const cycle = current?.usage_summary?.last_auto_reset_cycle;
    pill.textContent = cycle ? `上次自动重置：${cycle}` : '尚未触发自动重置';
    pill.className = cycle ? 'pill ready' : 'pill neutral';
  }
}

/* ---------- P2-1: Homepage visual editor (home_ui) ---------- */
function appendHomeCustomLinkRow(item = {label: '', url: '', note: ''}) {
  const listEl = $('home-custom-links-list');
  if (!listEl) return;
  if (listEl.querySelectorAll('.home-link-row').length >= 8) {
    notice('自定义公开入口最多支持 8 条。', true);
    return;
  }
  const row = element('div', 'home-link-row');
  const labelInput = element('input', 'home-link-label');
  labelInput.type = 'text';
  labelInput.maxLength = 28;
  labelInput.placeholder = '入口名称（如 博客）';
  labelInput.setAttribute('aria-label', '自定义入口名称');
  labelInput.value = item.label || '';

  const urlInput = element('input', 'home-link-url');
  urlInput.type = 'text';
  urlInput.maxLength = 200;
  urlInput.placeholder = 'https://... 或 /path';
  urlInput.setAttribute('aria-label', '自定义入口地址');
  urlInput.spellcheck = false;
  urlInput.value = item.url || '';

  const noteInput = element('input', 'home-link-note');
  noteInput.type = 'text';
  noteInput.maxLength = 60;
  noteInput.placeholder = '简短说明（可选）';
  noteInput.setAttribute('aria-label', '自定义入口说明');
  noteInput.value = item.note || '';

  const rmBtn = element('button', 'text-button danger home-link-remove', '移除');
  rmBtn.onclick = () => {
    row.remove();
    renderHomeUiPreview();
  };
  [labelInput, urlInput, noteInput].forEach((el) => el.addEventListener('input', renderHomeUiPreview));
  row.append(labelInput, urlInput, noteInput, rmBtn);
  listEl.append(row);
}

function readHomeUiForm() {
  const form = $('home-ui-form');
  if (!form) return activeHomeUiConfig();
  const customLinks = [];
  const listEl = $('home-custom-links-list');
  if (listEl) {
    listEl.querySelectorAll('.home-link-row').forEach((row) => {
      const label = row.querySelector('.home-link-label')?.value.trim() || '';
      const url = row.querySelector('.home-link-url')?.value.trim() || '';
      const note = row.querySelector('.home-link-note')?.value.trim() || '';
      if (label || url || note) {
        customLinks.push({label, url, note});
      }
    });
  }
  return {
    brand_name: form.elements.brand_name.value.trim(),
    hero_title: form.elements.hero_title.value.trim(),
    hero_subtitle: form.elements.hero_subtitle.value.trim(),
    bio: form.elements.bio.value.trim(),
    footer_note: form.elements.footer_note.value.trim(),
    show_panel_entry: Boolean(form.elements.show_panel_entry.checked),
    show_vault_entry: Boolean(form.elements.show_vault_entry.checked),
    show_notify_entry: Boolean(form.elements.show_notify_entry.checked),
    show_stats_entry: Boolean(form.elements.show_stats_entry.checked),
    custom_links: customLinks,
  };
}

function renderHomeUiPreview() {
  const box = $('home-ui-preview');
  const pill = $('home-ui-status-pill');
  const cfg = readHomeUiForm();
  const isCustom = Boolean(
    cfg.brand_name || cfg.hero_title || cfg.hero_subtitle || cfg.bio || cfg.footer_note
    || cfg.show_panel_entry === false || cfg.show_vault_entry || cfg.show_notify_entry || cfg.show_stats_entry
    || (cfg.custom_links && cfg.custom_links.length > 0)
  );
  if (pill) {
    pill.textContent = isCustom ? '已自定义' : '默认配置';
    pill.className = isCustom ? 'pill ready' : 'pill neutral';
  }
  if (!box) return;
  const entries = [];
  if (cfg.show_panel_entry) entries.push('控制台 (/panel/)');
  if (cfg.show_vault_entry) entries.push('密码库 (vault.*)');
  if (cfg.show_notify_entry) entries.push('通知服务 (notify.*)');
  if (cfg.show_stats_entry) entries.push('站点统计 (stats.*)');
  (cfg.custom_links || []).forEach((item) => {
    entries.push(`${item.label || '未命名'} (${item.url || '未填地址'})`);
  });
  const lines = [
    `品牌：${cfg.brand_name || 'Veilport（默认）'}`,
    `主标题：${cfg.hero_title || 'Veilport（默认）'}`,
    `副标题：${cfg.hero_subtitle || '443 同口复用 · 自托管节点与隐私基础设施控制面（默认）'}`,
    `简介：${cfg.bio || '零第三方依赖 · Python 标准库与原厂内核驱动（默认）'}`,
    `页脚：${cfg.footer_note || 'Veilport · MIT License（默认）'}`,
    `公开入口：${entries.length ? entries.join(' · ') : '无额外快捷入口'}`,
  ];
  box.textContent = lines.join('\n');
}

function renderHomeUiForm() {
  const form = $('home-ui-form');
  if (!form) return;
  const cfg = activeHomeUiConfig();
  form.elements.brand_name.value = cfg.brand_name || '';
  form.elements.hero_title.value = cfg.hero_title || '';
  form.elements.hero_subtitle.value = cfg.hero_subtitle || '';
  form.elements.bio.value = cfg.bio || '';
  form.elements.footer_note.value = cfg.footer_note || '';
  form.elements.show_panel_entry.checked = cfg.show_panel_entry !== false;
  form.elements.show_vault_entry.checked = Boolean(cfg.show_vault_entry);
  form.elements.show_notify_entry.checked = Boolean(cfg.show_notify_entry);
  form.elements.show_stats_entry.checked = Boolean(cfg.show_stats_entry);
  const listEl = $('home-custom-links-list');
  if (listEl) {
    listEl.replaceChildren();
    (cfg.custom_links || []).forEach((item) => appendHomeCustomLinkRow(item));
  }
  renderHomeUiPreview();
}

/* ---------- P2-2: ntfy alert config & offline dry-run ---------- */
const ALERT_SCENARIO_NAMES = {
  node_down: '节点离线',
  cert_expiry: '证书临期',
  quota_warn: '流量超配额',
  backup_fail: '备份失败',
  login_fail: '登录连续失败',
};

function renderAlertHistory(history) {
  const box = $('alert-sim-history');
  if (!box) return;
  const list = Array.isArray(history) ? history : [];
  box.replaceChildren();
  if (!list.length) {
    box.append(element('p', 'alert-sim-empty', '尚无离线模拟演练记录。保存 ntfy 地址与 Topic 后可点击上方按钮进行离线演练。'));
    return;
  }
  box.append(element('span', 'overline', `最近离线演练记录（${list.length} 条）`));
  const ul = element('ul', 'alert-sim-list');
  [...list].reverse().forEach((rec) => {
    const li = element('li');
    const ts = rec.tested_at
      ? new Date(rec.tested_at * 1000).toLocaleString('zh-CN', {month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit'})
      : '—';
    const scName = ALERT_SCENARIO_NAMES[rec.scenario] || rec.scenario || '未知';
    const badge = element('span', rec.status === 'ok' ? 'pill ready' : 'pill neutral', rec.status === 'ok' ? '策略生效' : '策略静默');
    li.append(
      badge,
      element('span', '', `${ts} · ${scName} · ${rec.target_url || '—'} · 离线模拟（未发公网）`)
    );
    ul.append(li);
  });
  box.append(ul);
}

function renderAlertConfig() {
  const form = $('alert-config-form');
  if (!form) return;
  const cfg = activeAlertConfig();
  form.elements.enabled.checked = Boolean(cfg.enabled);
  form.elements.server_url.value = cfg.server_url || '';
  form.elements.topic.value = cfg.topic || '';
  form.elements.auth_token.value = '';
  form.elements.clear_token.checked = false;
  form.elements.priority.value = String(cfg.priority || 3);
  form.elements.cooldown_minutes.value = String(cfg.cooldown_minutes || 30);
  form.elements.on_node_down.checked = cfg.on_node_down !== false;
  form.elements.on_cert_expiry.checked = cfg.on_cert_expiry !== false;
  form.elements.on_quota_warn.checked = cfg.on_quota_warn !== false;
  form.elements.on_backup_fail.checked = cfg.on_backup_fail !== false;
  if (form.elements.on_login_fail) form.elements.on_login_fail.checked = cfg.on_login_fail !== false;
  const pill = $('alert-token-status');
  if (pill) {
    pill.textContent = cfg.token_configured
      ? `已配置密钥：${cfg.token_hint || '****'}`
      : '未配置密钥';
    pill.className = cfg.token_configured ? 'pill ready' : 'pill neutral';
  }
  renderAlertHistory(cfg.dry_run_history);
}

function renderPanelPrefs() {
  const prefs = activePanelPrefs();
  const subForm = $('sub-ui-form');
  if (subForm) {
    const ui = prefs.subscription_ui || defaultPanelPrefs().subscription_ui;
    subForm.elements.brand_title.value = ui.brand_title || '';
    subForm.elements.invite_note.value = ui.invite_note || '';
    subForm.elements.sub_note.value = ui.sub_note || '';
    subForm.elements.support_note.value = ui.support_note || '';
    subForm.elements.show_clash.checked = ui.show_clash !== false;
    subForm.elements.show_shadowrocket.checked = ui.show_shadowrocket !== false;
    subForm.elements.show_singbox.checked = ui.show_singbox !== false;
    subForm.elements.show_raw_uri.checked = ui.show_raw_uri !== false;
    subForm.elements.show_qrcode.checked = ui.show_qrcode !== false;
    renderSubUiPreview();
  }

  const routeForm = $('routing-prefs-form');
  if (routeForm) {
    const rp = prefs.routing_prefs || defaultPanelPrefs().routing_prefs;
    routeForm.elements.direct_domains.value = (rp.direct_domains || []).join('\n');
    routeForm.elements.block_ads.checked = Boolean(rp.block_ads);
    const countEl = $('routing-direct-count');
    if (countEl) countEl.textContent = `已配置 ${(rp.direct_domains || []).length} / 200 条直连白名单`;
  }

  renderSniCandidates();
  syncBillingPlanForm();
  renderHomeUiForm();
  renderAlertConfig();
  if (typeof renderUsageDashboard === 'function') renderUsageDashboard();
}

async function loadPanelPrefs() {
  const [prefsRes, homeRes, alertRes] = await Promise.allSettled([
    api('/api/prefs', {op: 'get'}),
    api('/api/home-ui', {op: 'get'}),
    api('/api/alerts', {op: 'get'}),
  ]);
  if (prefsRes.status === 'fulfilled') panelPrefs = prefsRes.value;
  else if (!panelPrefs) panelPrefs = defaultPanelPrefs();
  if (homeRes.status === 'fulfilled') homeUiConfig = homeRes.value;
  else if (!homeUiConfig) homeUiConfig = defaultHomeUiConfig();
  if (alertRes.status === 'fulfilled') alertConfig = alertRes.value;
  else if (!alertConfig) alertConfig = defaultAlertConfig();
  renderPanelPrefs();
}

function bindPanelPrefsHandlers() {
  const settingsTabs = Array.from(document.querySelectorAll('[data-settings-tab]'));
  if (settingsTabs.length) {
    setSettingsTab(activeSettingsTab);
    settingsTabs.forEach((tab, idx) => {
      tab.onclick = () => setSettingsTab(tab.dataset.settingsTab);
      tab.addEventListener('keydown', (e) => {
        let next = -1;
        if (e.key === 'ArrowRight') next = (idx + 1) % settingsTabs.length;
        else if (e.key === 'ArrowLeft') next = (idx - 1 + settingsTabs.length) % settingsTabs.length;
        else if (e.key === 'Home') next = 0;
        else if (e.key === 'End') next = settingsTabs.length - 1;
        if (next >= 0) {
          e.preventDefault();
          setSettingsTab(settingsTabs[next].dataset.settingsTab, {focus: true});
        }
      });
    });
  }

  const subForm = $('sub-ui-form');
  if (subForm) {
    subForm.addEventListener('input', renderSubUiPreview);
    subForm.addEventListener('change', renderSubUiPreview);
    subForm.onsubmit = (e) => {
      e.preventDefault();
      const payload = readSubUiForm();
      work('正在保存订阅展示与邀请文案', async () => {
        panelPrefs = await api('/api/prefs', {op: 'save_subscription_ui', subscription_ui: payload});
        renderPanelPrefs();
      }, '订阅展示与邀请文案已保存。');
    };
  }

  const routeForm = $('routing-prefs-form');
  if (routeForm) {
    routeForm.onsubmit = (e) => {
      e.preventDefault();
      const rawLines = routeForm.elements.direct_domains.value
        .split('\n')
        .map(x => x.trim())
        .filter(Boolean);
      const payload = {
        direct_domains: rawLines,
        block_ads: Boolean(routeForm.elements.block_ads.checked),
      };
      work('正在校验并保存分流偏好', async () => {
        panelPrefs = await api('/api/prefs', {op: 'save_routing_prefs', routing_prefs: payload});
        renderPanelPrefs();
      }, '分流白名单与去广告设置已保存，客户端更新订阅或重新导出后生效。');
    };
  }

  const billingForm = $('billing-plan-form');
  if (billingForm) {
    billingForm.onsubmit = (e) => {
      e.preventDefault();
      if (!selected) {
        notice('请先选择一台 VPS 主机后再保存账单套餐。', true);
        return;
      }
      const resetRaw = billingForm.elements.reset_day.value.trim();
      const quotaText = billingForm.elements.monthly_quota_gb.value.trim();
      const costText = billingForm.elements.monthly_cost.value.trim();
      const warnRaw = billingForm.elements.warn_percent.value.trim();

      const resetDay = Number(resetRaw);
      const quotaGb = quotaText === '' ? 0 : Number(quotaText);
      const monthlyCost = costText === '' ? null : Number(costText);
      const warnPercent = Number(warnRaw);

      if (!resetRaw || !Number.isInteger(resetDay) || resetDay < 1 || resetDay > 31) {
        notice('每月重置日必须是 1 到 31 的整数。', true);
        return;
      }
      if (!Number.isFinite(quotaGb) || quotaGb < 0 || quotaGb > 1000000) {
        notice('月度流量配额必须是 0 到 1000000 之间的有效数字。', true);
        return;
      }
      if (monthlyCost !== null && (!Number.isFinite(monthlyCost) || monthlyCost < 0 || monthlyCost > 1000000)) {
        notice('月费金额必须是 0 到 1000000 之间的有效数字。', true);
        return;
      }
      if (!warnRaw || !Number.isInteger(warnPercent) || warnPercent < 10 || warnPercent > 100) {
        notice('预警阈值必须是 10 到 100 的整数。', true);
        return;
      }

      const payload = {
        reset_day: resetDay,
        monthly_quota_gb: quotaGb,
        monthly_cost: monthlyCost,
        currency: billingForm.elements.currency.value || 'USD',
        warn_percent: warnPercent,
        note: billingForm.elements.note.value.trim(),
      };
      work('正在保存主机月度账单套餐', async () => {
        panelPrefs = await api('/api/prefs', {
          op: 'save_billing_plan',
          host_id: selected,
          billing_plan: payload,
        });
        renderPanelPrefs();
      }, '当前主机的月度账单套餐已保存。');
    };
  }

  const clearBillingBtn = $('billing-plan-clear');
  if (clearBillingBtn) {
    clearBillingBtn.onclick = () => {
      if (!selected) return;
      if (!confirm('确认清除当前主机的月度账单套餐设置？流量历史不受影响。')) return;
      work('正在清除账单套餐', async () => {
        panelPrefs = await api('/api/prefs', {op: 'delete_billing_plan', host_id: selected});
        renderPanelPrefs();
      }, '已清除当前主机的账单套餐设置。');
    };
  }

  const syncBillingDayBtn = $('automation-sync-billing-day');
  if (syncBillingDayBtn) {
    syncBillingDayBtn.onclick = () => {
      const billingFormEl = $('billing-plan-form');
      const autoFormEl = $('node-automation-form');
      if (!billingFormEl || !autoFormEl) return;
      const dayVal = Number(billingFormEl.elements.reset_day.value);
      if (!Number.isInteger(dayVal) || dayVal < 1 || dayVal > 31) {
        notice('请先在上方填写有效的账单重置日（1–31）。', true);
        return;
      }
      autoFormEl.elements.monthly_reset_day.value = String(dayVal);
      notice(`已将账单重置日（每月 ${dayVal} 日）同步填入，点击「保存自动化策略」后生效。`);
    };
  }

  const autoForm = $('node-automation-form');
  if (autoForm) {
    autoForm.onsubmit = (e) => {
      e.preventDefault();
      if (!selected || !current?.installed) {
        notice('当前主机尚未部署代理节点，无法保存自动化策略。', true);
        return;
      }
      const dayRaw = autoForm.elements.monthly_reset_day.value.trim();
      const resetDay = Number(dayRaw);
      if (!dayRaw || !Number.isInteger(resetDay) || resetDay < 1 || resetDay > 31) {
        notice('节点月度重置日必须是 1 到 31 的整数。', true);
        return;
      }
      const payload = {
        auto_enforce_limits: Boolean(autoForm.elements.auto_enforce_limits.checked),
        monthly_auto_reset: Boolean(autoForm.elements.monthly_auto_reset.checked),
        monthly_reset_day: resetDay,
      };
      work('正在保存节点自动化策略', async () => {
        const res = await perform('set_automation_policy', payload, selected);
        renderStatus(res);
        if (hosted) await loadSubscriptionSources();
        notice('节点自动化策略已保存' + hotReloadSuffix(res) + '。');
      });
    };
  }

  const addSniBtn = $('sni-candidate-add');
  const sniInput = $('sni-candidate-input');
  const addSni = () => {
    if (!sniInput) return;
    const raw = sniInput.value.trim();
    if (!raw) return;
    const currentList = Array.isArray(activePanelPrefs().sni_candidates)
      ? [...activePanelPrefs().sni_candidates]
      : [...defaultPanelPrefs().sni_candidates];
    currentList.push(raw);
    work('正在添加 SNI 候选域名', async () => {
      panelPrefs = await api('/api/prefs', {op: 'save_sni_candidates', sni_candidates: currentList});
      sniInput.value = '';
      renderSniCandidates();
    }, `已保存 SNI 候选：${raw.toLowerCase()}`);
  };
  if (addSniBtn) addSniBtn.onclick = addSni;
  if (sniInput) {
    sniInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        addSni();
      }
    });
  }

  // P2-1: home_ui editor handlers
  const homeForm = $('home-ui-form');
  if (homeForm) {
    homeForm.addEventListener('input', renderHomeUiPreview);
    homeForm.addEventListener('change', renderHomeUiPreview);
    homeForm.onsubmit = (e) => {
      e.preventDefault();
      const payload = readHomeUiForm();
      work('正在保存公开主页可视化配置', async () => {
        homeUiConfig = await api('/api/home-ui', {op: 'save', home_ui: payload});
        renderHomeUiForm();
      }, '公开主页配置已保存，刷新主页（/）即可生效。');
    };
  }
  const addHomeLinkBtn = $('home-link-add');
  if (addHomeLinkBtn) {
    addHomeLinkBtn.onclick = () => {
      appendHomeCustomLinkRow();
      renderHomeUiPreview();
    };
  }
  const resetHomeBtn = $('home-ui-reset');
  if (resetHomeBtn) {
    resetHomeBtn.onclick = () => {
      if (!confirm('确认恢复公开主页为默认配置？所有自定义标题、入口显隐与自定义公开链接都将被清除。')) return;
      work('正在恢复公开主页默认配置', async () => {
        homeUiConfig = await api('/api/home-ui', {op: 'reset'});
        renderHomeUiForm();
      }, '已恢复公开主页默认配置。');
    };
  }

  // P2-2: alert_config & offline simulation handlers
  const alertForm = $('alert-config-form');
  if (alertForm) {
    alertForm.onsubmit = (e) => {
      e.preventDefault();
      const priority = Number(alertForm.elements.priority.value);
      const cooldown = Number(alertForm.elements.cooldown_minutes.value);
      if (!Number.isInteger(priority) || priority < 1 || priority > 5) {
        notice('告警优先级必须是 1 到 5 的整数。', true);
        return;
      }
      if (!Number.isInteger(cooldown) || cooldown < 5 || cooldown > 1440) {
        notice('告警冷却分钟数必须是 5 到 1440 的整数。', true);
        return;
      }
      const payload = {
        enabled: Boolean(alertForm.elements.enabled.checked),
        server_url: alertForm.elements.server_url.value.trim(),
        topic: alertForm.elements.topic.value.trim(),
        auth_token: alertForm.elements.auth_token.value,
        clear_token: Boolean(alertForm.elements.clear_token.checked),
        priority,
        cooldown_minutes: cooldown,
        on_node_down: Boolean(alertForm.elements.on_node_down.checked),
        on_cert_expiry: Boolean(alertForm.elements.on_cert_expiry.checked),
        on_quota_warn: Boolean(alertForm.elements.on_quota_warn.checked),
        on_backup_fail: Boolean(alertForm.elements.on_backup_fail.checked),
        on_login_fail: alertForm.elements.on_login_fail ? Boolean(alertForm.elements.on_login_fail.checked) : true,
      };
      work('正在校验并保存 ntfy 告警配置', async () => {
        alertConfig = await api('/api/alerts', {op: 'save', alert_config: payload});
        renderAlertConfig();
      }, 'ntfy 告警配置已保存（密钥已脱敏隔离存储）。');
    };
  }

  const simBtn = $('alert-sim-btn');
  if (simBtn) {
    simBtn.onclick = () => {
      const scenario = $('alert-sim-scenario')?.value || 'node_down';
      work('正在执行离线模拟告警演练', async () => {
        const res = await api('/api/alerts', {op: 'simulate', scenario});
        if (res.config) alertConfig = res.config;
        renderAlertConfig();
        const out = $('alert-sim-result');
        if (out) {
          const headerLines = Object.entries(res.headers || {}).map(([k, v]) => `  ${k}: ${v}`);
          out.textContent = [
            `模式：离线模拟演练（未向公网发送真实通知）`,
            `目标：POST ${res.target_url}`,
            `结果：${res.record?.note || '校验通过'}`,
            '请求头（已脱敏）：',
            ...headerLines,
            `正文：${res.body || ''}`,
          ].join('\n');
          out.hidden = false;
        }
      }, '已完成离线模拟告警演练（未向公网发送真实通知）。');
    };
  }

  bindSecurityPanelHandlers();
  bindPhase3OpsHandlers();
}

/* ---------- Phase 2: TOTP 2FA, Active Sessions & Security Audit Log ---------- */
let totpStatusState = null;
let lastRecoveryCodes = [];

function formatSecurityTime(ts) {
  if (!ts) return '—';
  try {
    return new Date(Number(ts) * 1000).toLocaleString('zh-CN', {hour12: false});
  } catch {
    return String(ts);
  }
}

function renderTotpStatus(status) {
  totpStatusState = status || {enabled: false, remaining_recovery_codes: 0, enabled_at: null, pending: false};
  const pill = $('totp-status-pill');
  const meta = $('totp-meta-text');
  const setupForm = $('totp-setup-form');
  const verifyBox = $('totp-verify-box');
  const manageForm = $('totp-manage-form');
  const enabled = Boolean(totpStatusState.enabled);
  if (pill) {
    pill.textContent = enabled ? '已启用' : '未启用';
    pill.className = enabled ? 'pill ready' : 'pill neutral';
  }
  if (meta) {
    meta.textContent = enabled
      ? `双重验证已于 ${formatSecurityTime(totpStatusState.enabled_at)} 启用，当前剩余 ${totpStatusState.remaining_recovery_codes || 0} 组一次性恢复码。`
      : '使用支持 RFC 6238 的身份验证器应用（如 Apple 密码、1Password、Google Authenticator）为管理员登录增加动态验证码与一次性恢复码保护。';
  }
  if (setupForm) setupForm.hidden = enabled;
  if (manageForm) manageForm.hidden = !enabled;
  if (enabled && verifyBox) verifyBox.hidden = true;
}

function renderRecoveryCodes(codes) {
  const box = $('totp-recovery-box');
  const grid = $('totp-recovery-list');
  lastRecoveryCodes = Array.isArray(codes) ? [...codes] : [];
  if (!box || !grid) return;
  if (!lastRecoveryCodes.length) {
    box.hidden = true;
    grid.replaceChildren();
    return;
  }
  grid.replaceChildren(...lastRecoveryCodes.map((code) => element('code', 'totp-recovery-code', code)));
  box.hidden = false;
}

async function loadTotpStatus() {
  if (!hosted || !$('totp-security-card')) return;
  try {
    const data = await apiGet('/api/totp/status');
    renderTotpStatus(data);
  } catch {}
}

/* ---------- Passkey / WebAuthn Management ---------- */
let passkeysState = [];
let passkeyRenameTargetId = '';
let passkeyDeleteTargetId = '';

function passkeyB64urlToBytes(str) {
  const clean = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
  const padded = clean + '='.repeat((4 - (clean.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

function passkeyBytesToB64url(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function updatePasskeyEnvironmentNotice() {
  const hint = $('passkeys-env-hint');
  const addBtn = $('passkey-add-btn');
  const supported = Boolean(window.PublicKeyCredential && navigator.credentials?.create);
  const secure = Boolean(window.isSecureContext);
  if (!hint || !addBtn) return;
  if (!supported) {
    hint.textContent = '当前浏览器不支持 WebAuthn 通行密钥，请更换现代浏览器（Safari / Chrome / Edge）或继续使用密码登录。';
    hint.hidden = false;
    addBtn.disabled = true;
    return;
  }
  if (!secure) {
    hint.textContent = '当前页面未处于安全上下文（需要 HTTPS 域名或 localhost 访问），暂无法注册通行密钥。';
    hint.hidden = false;
    addBtn.disabled = true;
    return;
  }
  hint.hidden = true;
  hint.textContent = '';
  addBtn.disabled = passkeysState.length >= 10;
}

function renderPasskeysList(items) {
  passkeysState = Array.isArray(items) ? items : [];
  if (passkeyRenameTargetId && !passkeysState.some((pk) => pk.id === passkeyRenameTargetId)) {
    passkeyRenameTargetId = '';
  }
  if (passkeyDeleteTargetId && !passkeysState.some((pk) => pk.id === passkeyDeleteTargetId)) {
    passkeyDeleteTargetId = '';
  }
  const box = $('passkeys-list');
  const pill = $('passkeys-count-pill');
  if (pill) {
    pill.textContent = passkeysState.length ? `已添加 ${passkeysState.length} 个` : '未添加';
    pill.className = passkeysState.length ? 'pill ready' : 'pill neutral';
  }
  updatePasskeyEnvironmentNotice();
  if (!box) return;
  if (!passkeysState.length) {
    box.replaceChildren(element('p', 'subtitle', '尚未添加通行密钥。添加后可在登录页一键使用 Touch ID / Face ID 免密登录。'));
    return;
  }
  const nodes = passkeysState.map((pk) => {
    const displayName = pk.name || '通行密钥';
    const wrap = element('div', 'passkey-item');
    const row = element('div', 'security-row');
    const main = element('div', 'security-row-main');
    const title = element('div', 'security-row-title');
    title.append(element('strong', '', displayName));
    title.append(element('span', 'pill info passkey-alg-pill', pk.alg || 'ES256'));
    if (pk.rp_id) title.append(element('code', 'audit-event-code', pk.rp_id));
    main.append(title);
    const lastUsedText = pk.last_used_at ? formatSecurityTime(pk.last_used_at) : '尚未使用';
    main.append(element(
      'span',
      'security-row-meta',
      `创建时间：${formatSecurityTime(pk.created_at)} · 最近使用：${lastUsedText}`
    ));
    row.append(main);

    const ops = element('div', 'security-row-ops');
    const renameBtn = element('button', 'text-button', '重命名');
    renameBtn.type = 'button';
    renameBtn.dataset.passkeyRenameTrigger = pk.id;
    renameBtn.setAttribute('aria-expanded', passkeyRenameTargetId === pk.id ? 'true' : 'false');
    renameBtn.setAttribute('aria-label', `重命名通行密钥「${displayName}」`);
    renameBtn.onclick = () => {
      passkeyDeleteTargetId = '';
      passkeyRenameTargetId = passkeyRenameTargetId === pk.id ? '' : pk.id;
      renderPasskeysList(passkeysState);
      if (passkeyRenameTargetId) {
        const nameEl = box.querySelector('[data-passkey-rename-input]');
        if (nameEl) {
          nameEl.focus();
          nameEl.select();
        }
      }
    };
    const delBtn = element('button', 'text-button danger', '删除');
    delBtn.type = 'button';
    delBtn.dataset.passkeyDeleteTrigger = pk.id;
    delBtn.setAttribute('aria-expanded', passkeyDeleteTargetId === pk.id ? 'true' : 'false');
    delBtn.setAttribute('aria-label', `删除通行密钥「${displayName}」`);
    delBtn.onclick = () => {
      passkeyRenameTargetId = '';
      passkeyDeleteTargetId = passkeyDeleteTargetId === pk.id ? '' : pk.id;
      renderPasskeysList(passkeysState);
      if (passkeyDeleteTargetId) {
        const pwdEl = box.querySelector('[data-passkey-delete-pwd]');
        if (pwdEl) pwdEl.focus();
      }
    };
    ops.append(renameBtn, delBtn);
    row.append(ops);
    wrap.append(row);

    if (passkeyRenameTargetId === pk.id) {
      const renameForm = element('form', 'passkey-rename-inline');
      const label = element('label', 'passkey-rename-label', `重命名「${displayName}」（1–40 个字符）`);
      const nameInput = document.createElement('input');
      nameInput.type = 'text';
      nameInput.name = 'name';
      nameInput.autocomplete = 'off';
      nameInput.maxLength = 40;
      nameInput.required = true;
      nameInput.value = pk.name || '';
      nameInput.placeholder = '例如 书房 MacBook Pro Touch ID';
      nameInput.dataset.passkeyRenameInput = pk.id;
      label.append(nameInput);
      const errEl = element('p', 'passkey-inline-error');
      errEl.setAttribute('role', 'alert');
      errEl.hidden = true;
      const actions = element('div', 'passkey-rename-actions');
      const cancelBtn = element('button', 'text-button', '取消');
      cancelBtn.type = 'button';
      const closeRename = (restoreFocus) => {
        passkeyRenameTargetId = '';
        renderPasskeysList(passkeysState);
        if (restoreFocus) {
          const trigger = Array.from(box.querySelectorAll('[data-passkey-rename-trigger]'))
            .find((el) => el.dataset.passkeyRenameTrigger === pk.id);
          if (trigger) trigger.focus();
        }
      };
      cancelBtn.onclick = () => closeRename(true);
      const saveBtn = element('button', 'button secondary', '保存名称');
      saveBtn.type = 'submit';
      actions.append(cancelBtn, saveBtn);
      renameForm.append(label, errEl, actions);
      renameForm.onkeydown = (ev) => {
        if (ev.key === 'Escape') {
          ev.preventDefault();
          closeRename(true);
        }
      };
      renameForm.onsubmit = async (ev) => {
        ev.preventDefault();
        const cleaned = nameInput.value.replace(/[\x00-\x1f\x7f]+/g, ' ').replace(/\s+/g, ' ').trim();
        if (!cleaned) {
          errEl.textContent = '请输入新的设备名称（1–40 个字符）。';
          errEl.hidden = false;
          nameInput.focus();
          return;
        }
        if (cleaned.length > 40) {
          errEl.textContent = '设备名称不能超过 40 个字符。';
          errEl.hidden = false;
          nameInput.focus();
          return;
        }
        if (cleaned === (pk.name || '')) {
          closeRename(true);
          notice('通行密钥名称未变化。');
          return;
        }
        errEl.hidden = true;
        saveBtn.disabled = true;
        cancelBtn.disabled = true;
        nameInput.disabled = true;
        try {
          const res = await api('/api/passkeys/rename', {id: pk.id, name: cleaned});
          passkeyRenameTargetId = '';
          renderPasskeysList(res.passkeys);
          loadAuditLog().catch(() => {});
          notice(`已将通行密钥重命名为「${res.passkey?.name || cleaned}」。`);
        } catch (err) {
          errEl.textContent = err?.message || '重命名通行密钥失败，请稍后重试。';
          errEl.hidden = false;
          saveBtn.disabled = false;
          cancelBtn.disabled = false;
          nameInput.disabled = false;
          nameInput.focus();
        }
      };
      wrap.append(renameForm);
    }

    if (passkeyDeleteTargetId === pk.id) {
      const confirmForm = element('form', 'passkey-delete-inline');
      const label = element('label', 'passkey-delete-label', `删除「${displayName}」需验证当前管理员密码`);
      const pwdInput = document.createElement('input');
      pwdInput.type = 'password';
      pwdInput.name = 'current_password';
      pwdInput.autocomplete = 'current-password';
      pwdInput.maxLength = 256;
      pwdInput.required = true;
      pwdInput.placeholder = '输入当前管理员密码';
      pwdInput.dataset.passkeyDeletePwd = pk.id;
      label.append(pwdInput);
      const errEl = element('p', 'passkey-inline-error');
      errEl.setAttribute('role', 'alert');
      errEl.hidden = true;
      const actions = element('div', 'passkey-delete-actions');
      const cancelBtn = element('button', 'text-button', '取消');
      cancelBtn.type = 'button';
      cancelBtn.onclick = () => {
        passkeyDeleteTargetId = '';
        renderPasskeysList(passkeysState);
      };
      const confirmBtn = element('button', 'button danger', '确认删除');
      confirmBtn.type = 'submit';
      actions.append(cancelBtn, confirmBtn);
      confirmForm.append(label, errEl, actions);
      confirmForm.onsubmit = async (ev) => {
        ev.preventDefault();
        const pwd = pwdInput.value;
        if (!pwd) {
          errEl.textContent = '请输入当前管理员密码。';
          errEl.hidden = false;
          return;
        }
        errEl.hidden = true;
        confirmBtn.disabled = true;
        cancelBtn.disabled = true;
        try {
          const res = await api('/api/passkeys/delete', {id: pk.id, current_password: pwd});
          passkeyDeleteTargetId = '';
          renderPasskeysList(res.passkeys);
          loadAuditLog().catch(() => {});
          notice(`已删除通行密钥「${displayName}」。`);
        } catch (err) {
          errEl.textContent = err?.message || '删除通行密钥失败，请核对密码后重试。';
          errEl.hidden = false;
          confirmBtn.disabled = false;
          cancelBtn.disabled = false;
        }
      };
      wrap.append(confirmForm);
    }
    return wrap;
  });
  box.replaceChildren(...nodes);
}

async function loadPasskeysList() {
  if (!hosted || !$('passkeys-security-card')) return;
  updatePasskeyEnvironmentNotice();
  try {
    const data = await apiGet('/api/passkeys');
    renderPasskeysList(data.passkeys);
  } catch (err) {
    const box = $('passkeys-list');
    if (box) box.replaceChildren(element('p', 'subtitle', err.message || '无法读取通行密钥列表。'));
  }
}

function formatSessionTypeBadge(sess) {
  if (sess && sess.remembered) {
    const exp = Number(sess.expires_at || 0);
    const remSec = Math.max(0, exp - Math.floor(Date.now() / 1000));
    const remDays = Math.floor(remSec / 86400);
    return {
      cls: 'pill info session-type-pill',
      text: remDays >= 1 ? `已记住本机（剩余 ${remDays} 天）` : '已记住本机（不足 1 天）',
    };
  }
  return {
    cls: 'pill neutral session-type-pill',
    text: '临时会话（12 小时）',
  };
}

function renderSessionsList(sessions) {
  const box = $('sessions-list');
  if (!box) return;
  const rows = Array.isArray(sessions) ? sessions : [];
  const othersBtn = $('sessions-revoke-others-btn');
  if (othersBtn) othersBtn.disabled = !rows.some((r) => !r.current);
  if (!rows.length) {
    box.replaceChildren(element('p', 'subtitle', '暂无活跃会话记录。'));
    return;
  }
  const nodes = rows.map((sess) => {
    const row = element('div', 'security-row');
    const main = element('div', 'security-row-main');
    const title = element('div', 'security-row-title');
    title.append(element('strong', '', sess.ua_summary || '未知设备'));
    if (sess.current) title.append(element('span', 'pill ready', '当前设备'));
    const typeBadge = formatSessionTypeBadge(sess);
    title.append(element('span', typeBadge.cls, typeBadge.text));
    main.append(title);
    main.append(element(
      'span',
      'security-row-meta',
      `来源 IP：${sess.ip || 'unknown'} · 登录时间：${formatSecurityTime(sess.created_at)} · 最近活跃：${formatSecurityTime(sess.last_seen)}`
    ));
    row.append(main);
    if (!sess.current) {
      const ops = element('div', 'security-row-ops');
      const revokeBtn = element('button', 'text-button danger', '强制下线');
      revokeBtn.type = 'button';
      revokeBtn.onclick = () => {
        if (!confirm(`确认强制下线设备「${sess.ua_summary || '未知设备'}」（${sess.ip || 'unknown'}）？`)) return;
        work('正在强制下线指定会话', async () => {
          const res = await api('/api/sessions/revoke', {session_id: sess.id});
          renderSessionsList(res.sessions);
          loadAuditLog().catch(() => {});
        }, '已强制下线该设备会话。');
      };
      ops.append(revokeBtn);
      row.append(ops);
    }
    return row;
  });
  box.replaceChildren(...nodes);
}

async function loadSessionsList() {
  if (!hosted || !$('sessions-list')) return;
  try {
    const data = await apiGet('/api/sessions');
    renderSessionsList(data.sessions);
  } catch (err) {
    $('sessions-list').replaceChildren(element('p', 'subtitle', err.message || '无法读取活跃会话。'));
  }
}

function renderAuditLog(events) {
  const box = $('audit-log-list');
  if (!box) return;
  const rows = Array.isArray(events) ? events : [];
  if (!rows.length) {
    box.replaceChildren(element('p', 'subtitle', '暂无匹配的审计日志记录。'));
    return;
  }
  const nodes = rows.map((ev) => {
    const row = element('div', 'security-row');
    const main = element('div', 'security-row-main');
    const title = element('div', 'security-row-title');
    title.append(element('code', 'audit-event-code', ev.event || 'event'));
    title.append(element('span', ev.ok ? 'pill ready' : 'pill warn', ev.ok ? '成功' : '失败'));
    if (ev.target) title.append(element('strong', '', ev.target));
    main.append(title);
    const metaParts = [
      formatSecurityTime(ev.ts),
      `操作者：${ev.actor || 'system'}`,
      ev.ip ? `IP：${ev.ip}` : '',
      ev.detail || '',
    ].filter(Boolean);
    main.append(element('span', 'security-row-meta', metaParts.join(' · ')));
    row.append(main);
    return row;
  });
  box.replaceChildren(...nodes);
}

async function loadAuditLog() {
  if (!$('audit-log-list')) return;
  const params = new URLSearchParams({limit: '50'});
  const evVal = $('audit-event-filter')?.value?.trim();
  const qVal = $('audit-query-input')?.value?.trim();
  if (evVal) params.set('event', evVal);
  if (qVal) params.set('q', qVal);
  try {
    const data = await apiGet('/api/audit?' + params.toString());
    renderAuditLog(data.events);
  } catch (err) {
    $('audit-log-list').replaceChildren(element('p', 'subtitle', err.message || '无法读取审计日志。'));
  }
}

async function refreshSecurityPanels() {
  const tasks = [loadAuditLog()];
  if (hosted) {
    tasks.push(loadTotpStatus(), loadPasskeysList(), loadSessionsList());
  }
  await Promise.allSettled(tasks);
}

function bindSecurityPanelHandlers() {
  const setupForm = $('totp-setup-form');
  if (setupForm) {
    setupForm.onsubmit = (e) => {
      e.preventDefault();
      const pwd = setupForm.elements.password.value;
      work('正在生成双重验证绑定二维码', async () => {
        const res = await api('/api/totp/setup', {password: pwd});
        setupForm.reset();
        const secretEl = $('totp-manual-secret');
        if (secretEl) secretEl.textContent = res.secret || '';
        if (typeof drawQR === 'function' && res.otpauth_uri) {
          drawQR('totp-qr-code', res.otpauth_uri, '双重验证绑定二维码');
        }
        const verifyBox = $('totp-verify-box');
        if (verifyBox) verifyBox.hidden = false;
        setupForm.hidden = true;
        const enableForm = $('totp-enable-form');
        if (enableForm) {
          enableForm.reset();
          enableForm.elements.password.value = pwd;
        }
        loadAuditLog().catch(() => {});
      }, '已生成绑定二维码，请使用身份验证器扫描并输入 6 位动态码完成确认。');
    };
  }

  const copySecretBtn = $('totp-copy-secret');
  if (copySecretBtn) {
    copySecretBtn.onclick = () => {
      const secret = $('totp-manual-secret')?.textContent?.trim();
      if (!secret) return;
      if (navigator.clipboard?.writeText) {
        navigator.clipboard.writeText(secret).then(() => notice('已复制 Base32 绑定密钥。')).catch(() => notice('请手动选择并复制密钥。', true));
      } else {
        notice('请手动选择并复制密钥。');
      }
    };
  }

  const cancelSetupBtn = $('totp-cancel-setup');
  if (cancelSetupBtn) {
    cancelSetupBtn.onclick = () => {
      const verifyBox = $('totp-verify-box');
      if (verifyBox) verifyBox.hidden = true;
      if (setupForm && !totpStatusState?.enabled) setupForm.hidden = false;
      const secretEl = $('totp-manual-secret');
      if (secretEl) secretEl.textContent = '';
      const qrEl = $('totp-qr-code');
      if (qrEl) qrEl.replaceChildren();
      const enableForm = $('totp-enable-form');
      if (enableForm) enableForm.reset();
    };
  }

  const enableForm = $('totp-enable-form');
  if (enableForm) {
    enableForm.onsubmit = (e) => {
      e.preventDefault();
      const password = enableForm.elements.password.value;
      const code = enableForm.elements.code.value.trim();
      work('正在验证并启用双重验证', async () => {
        const res = await api('/api/totp/enable', {password, code});
        enableForm.reset();
        renderTotpStatus(res);
        renderRecoveryCodes(res.recovery_codes);
        loadAuditLog().catch(() => {});
      }, '双重验证已正式启用，请立即离线保存下方一次性恢复码。');
    };
  }

  const copyRecBtn = $('totp-copy-recovery');
  if (copyRecBtn) {
    copyRecBtn.onclick = () => {
      if (!lastRecoveryCodes.length) return;
      const text = lastRecoveryCodes.join('\n');
      if (navigator.clipboard?.writeText) {
        navigator.clipboard.writeText(text).then(() => notice('已复制全部一次性恢复码，请妥善离线保存。')).catch(() => notice('请手动复制恢复码。', true));
      } else {
        notice('请手动复制恢复码。');
      }
    };
  }

  const regenBtn = $('totp-regen-btn');
  const disableBtn = $('totp-disable-btn');
  const manageForm = $('totp-manage-form');
  if (manageForm) {
    manageForm.onsubmit = (e) => { e.preventDefault(); };
  }
  if (regenBtn && manageForm) {
    regenBtn.onclick = () => {
      const password = manageForm.elements.password.value;
      const code = manageForm.elements.code.value.trim();
      if (!password || !code) {
        notice('请先填写当前管理员密码与有效的动态码或恢复码。', true);
        return;
      }
      if (!confirm('确认重新生成 8 组一次性恢复码？旧恢复码将立即作废。')) return;
      work('正在重新生成一次性恢复码', async () => {
        const res = await api('/api/totp/regenerate-codes', {password, code});
        manageForm.reset();
        renderTotpStatus(res);
        renderRecoveryCodes(res.recovery_codes);
        loadAuditLog().catch(() => {});
      }, '已生成全新一次性恢复码，请立即离线保存。');
    };
  }
  if (disableBtn && manageForm) {
    disableBtn.onclick = () => {
      const password = manageForm.elements.password.value;
      const code = manageForm.elements.code.value.trim();
      if (!password || !code) {
        notice('请先填写当前管理员密码与有效的动态码或恢复码。', true);
        return;
      }
      if (!confirm('确认停用双重验证？停用后登录仅需管理员密码。')) return;
      work('正在停用双重验证', async () => {
        const res = await api('/api/totp/disable', {password, code});
        manageForm.reset();
        renderRecoveryCodes([]);
        renderTotpStatus(res);
        loadAuditLog().catch(() => {});
      }, '已停用双重验证。');
    };
  }

  const passkeyAddForm = $('passkey-add-form');
  if (passkeyAddForm) {
    updatePasskeyEnvironmentNotice();
    passkeyAddForm.onsubmit = (e) => {
      e.preventDefault();
      if (!window.PublicKeyCredential || !window.isSecureContext || !navigator.credentials?.create) {
        notice('当前环境不支持创建通行密钥，请使用支持 WebAuthn 的 HTTPS 域名或 localhost 访问。', true);
        return;
      }
      const name = passkeyAddForm.elements.name.value.trim();
      const currentPassword = passkeyAddForm.elements.current_password.value;
      if (!currentPassword) {
        notice('请先输入当前管理员密码。', true);
        return;
      }
      work('正在创建并注册通行密钥', async () => {
        const opt = await api('/api/passkeys/register/options', {
          name: name || undefined,
          current_password: currentPassword,
        });
        const pk = opt.publicKey;
        const creationOptions = {
          challenge: passkeyB64urlToBytes(pk.challenge),
          rp: pk.rp,
          user: {
            id: passkeyB64urlToBytes(pk.user.id),
            name: pk.user.name,
            displayName: pk.user.displayName,
          },
          pubKeyCredParams: pk.pubKeyCredParams,
          timeout: pk.timeout || 60000,
          attestation: pk.attestation || 'none',
          authenticatorSelection: pk.authenticatorSelection,
          excludeCredentials: Array.isArray(pk.excludeCredentials)
            ? pk.excludeCredentials.map((item) => ({
                type: item.type || 'public-key',
                id: passkeyB64urlToBytes(item.id),
              }))
            : [],
        };
        let created;
        try {
          created = await navigator.credentials.create({publicKey: creationOptions});
        } catch (credErr) {
          if (credErr && (credErr.name === 'NotAllowedError' || credErr.name === 'AbortError')) {
            throw new Error('已取消通行密钥创建，可随时重新添加。');
          }
          if (credErr && credErr.name === 'InvalidStateError') {
            throw new Error('当前设备已注册过此通行密钥，请勿重复添加。');
          }
          throw new Error(credErr?.message || '浏览器创建通行密钥失败，请重试。');
        }
        if (!created || !created.response) {
          throw new Error('未获取到有效的通行密钥注册凭据。');
        }
        const transports = typeof created.response.getTransports === 'function'
          ? created.response.getTransports()
          : [];
        const res = await api('/api/passkeys/register/verify', {
          challenge_id: opt.challenge_id,
          name: name || undefined,
          credential: {
            id: created.id,
            rawId: passkeyBytesToB64url(created.rawId),
            type: created.type,
            response: {
              clientDataJSON: passkeyBytesToB64url(created.response.clientDataJSON),
              attestationObject: passkeyBytesToB64url(created.response.attestationObject),
              transports,
            },
          },
        });
        passkeyAddForm.reset();
        renderPasskeysList(res.passkeys);
        loadAuditLog().catch(() => {});
      }, '通行密钥已添加，下次登录可直接使用 Touch ID / Face ID。');
    };
  }

  const sessRefresh = $('sessions-refresh-btn');
  if (sessRefresh) sessRefresh.onclick = () => loadSessionsList();
  const sessRevokeOthers = $('sessions-revoke-others-btn');
  if (sessRevokeOthers) {
    sessRevokeOthers.onclick = () => {
      if (!confirm('确认强制踢出除当前设备外的全部其他活跃会话？')) return;
      work('正在强制其他设备下线', async () => {
        const res = await api('/api/sessions/revoke', {others_only: true});
        renderSessionsList(res.sessions);
        loadAuditLog().catch(() => {});
        notice(`已强制下线 ${res.revoked_count || 0} 个其他会话。`);
      });
    };
  }

  const auditRefresh = $('audit-refresh-btn');
  const auditFilter = $('audit-event-filter');
  const auditSearch = $('audit-query-input');
  if (auditRefresh) auditRefresh.onclick = () => loadAuditLog();
  if (auditFilter) auditFilter.onchange = () => loadAuditLog();
  if (auditSearch) {
    let auditSearchTimer = null;
    auditSearch.addEventListener('input', () => {
      clearTimeout(auditSearchTimer);
      auditSearchTimer = setTimeout(() => loadAuditLog(), 220);
    });
  }
}

/* ---------- Phase 3: Xray Core Upgrade/Rollback & Outbound Routing / WARP ---------- */
let xrayVersionCache = null;
let xrayVersionHostId = '';

function renderXrayCoreInfo(info) {
  const curEl = $('xray-current-version');
  const bakEl = $('xray-backup-version');
  const latEl = $('xray-latest-version');
  const pill = $('xray-update-pill');
  const rbBtn = $('xray-rollback-btn');
  const installed = Boolean(current?.installed);
  const curVer = info?.current_version || current?.node?.version || '—';
  const statusBak = current?.xray_backup || current?.node?.xray_backup || null;
  const hasBackup = (info && typeof info.has_backup === 'boolean')
    ? info.has_backup
    : Boolean(statusBak?.has_backup);
  const backupVer = (info && typeof info.has_backup === 'boolean')
    ? (info.backup_version || '')
    : (statusBak?.backup_version || '');
  if (curEl) curEl.textContent = installed ? curVer : '未部署';
  if (bakEl) {
    bakEl.textContent = hasBackup
      ? (backupVer || '已备份')
      : '无备份';
  }
  if (latEl) {
    if (info?.latest_version) {
      const pub = info.latest_published_at ? `（${String(info.latest_published_at).slice(0, 10)}）` : '';
      latEl.textContent = info.latest_version + pub;
    } else if (info?.check_error) {
      latEl.textContent = '查询失败';
    } else {
      latEl.textContent = '尚未查询';
    }
  }
  if (pill) {
    if (!installed) {
      pill.textContent = '未部署';
      pill.className = 'pill neutral';
    } else if (info?.check_error) {
      pill.textContent = '检查失败';
      pill.className = 'pill warn';
    } else if (info?.update_available) {
      pill.textContent = `可升级至 ${info.latest_version}`;
      pill.className = 'pill warn';
    } else if (info?.latest_version) {
      pill.textContent = '已是最新稳定版';
      pill.className = 'pill ready';
    } else {
      pill.textContent = curVer !== '—' ? `当前 ${curVer}` : '等待检查';
      pill.className = 'pill neutral';
    }
  }
  if (rbBtn) rbBtn.disabled = !installed || !hasBackup;
}

function syncXrayCoreCard() {
  if (xrayVersionHostId !== selected) {
    xrayVersionHostId = selected;
    xrayVersionCache = null;
  }
  renderXrayCoreInfo(xrayVersionCache);
}

function syncOutboundRoutingForm() {
  const form = $('outbound-routing-form');
  if (!form) return;
  const host = hosts.find(h => h.id === selected);
  const hostLabel = $('outbound-host-name');
  if (hostLabel) hostLabel.textContent = host ? host.name : '未选择主机';
  const cfg = current?.node?.outbound_routing || null;
  const ipv4List = Array.isArray(cfg?.ipv4_domains)
    ? cfg.ipv4_domains
    : [
      'anthropic.com', 'claude.ai', 'claude.com', 'claudeusercontent.com',
      'challenges.cloudflare.com', 'cloudflare.com', 'openai.com', 'chatgpt.com',
      'oaistatic.com', 'oaiusercontent.com',
    ];
  const warp = cfg?.warp || {};
  form.elements.ipv4_domains.value = ipv4List.join('\n');
  form.elements.warp_enabled.checked = Boolean(warp.enabled);
  form.elements.warp_endpoint.value = warp.endpoint || 'engage.cloudflareclient.com:2408';
  form.elements.warp_peer_public_key.value = warp.peer_public_key || 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=';
  form.elements.warp_private_key.value = '';
  form.elements.warp_clear_private_key.checked = false;
  form.elements.warp_addresses.value = Array.isArray(warp.addresses) ? warp.addresses.join(', ') : '';
  form.elements.warp_reserved.value = Array.isArray(warp.reserved) && warp.reserved.length ? warp.reserved.join(',') : '';
  form.elements.warp_mtu.value = String(warp.mtu || 1280);
  form.elements.warp_domains.value = Array.isArray(warp.domains) ? warp.domains.join('\n') : '';
  const pill = $('warp-key-status');
  if (pill) {
    pill.textContent = warp.private_key_configured
      ? `已配置私钥：${warp.private_key_hint || '****'}`
      : '未配置私钥';
    pill.className = warp.private_key_configured ? 'pill ready' : 'pill neutral';
  }
}

function bindPhase3OpsHandlers() {
  const checkBtn = $('xray-check-latest-btn');
  if (checkBtn) {
    checkBtn.onclick = () => {
      if (!selected || !current?.installed) {
        notice('当前主机尚未部署代理节点，无法检查 Xray 版本。', true);
        return;
      }
      const reqHost = selected;
      work('正在检查 Xray 内核与官方最新稳定版本', async () => {
        const res = await perform('xray_version_info', {check_latest: true}, reqHost);
        if (selected !== reqHost) return;
        xrayVersionHostId = reqHost;
        xrayVersionCache = res;
        renderXrayCoreInfo(res);
        if (res.check_error) {
          notice(res.check_error, true);
        } else if (res.update_available) {
          notice(`发现新版本 ${res.latest_version}（当前 ${res.current_version || '未知'}），可点击「安全升级内核」。`);
        } else {
          notice(`当前内核 ${res.current_version || '未知'} 已是最新稳定版本。`);
        }
      });
    };
  }

  const upgradeBtn = $('xray-upgrade-btn');
  if (upgradeBtn) {
    upgradeBtn.onclick = () => {
      if (!selected || !current?.installed) {
        notice('当前主机尚未部署代理节点，无法升级内核。', true);
        return;
      }
      const targetTag = xrayVersionCache?.latest_version || '';
      const targetDesc = targetTag ? `升级至 ${targetTag}` : '升级至最新稳定版本';
      if (!confirm(`确认将当前主机 Xray 内核${targetDesc}？升级前将校验官方 SHA-256 摘要并备份旧版本，重启期间连接会短暂重连；若启动失败将自动回滚。`)) return;
      const reqHost = selected;
      work('正在校验摘要并安全升级 Xray 内核', async () => {
        const args = targetTag ? {version: targetTag} : {};
        const res = await perform('upgrade_xray', args, reqHost);
        if (selected !== reqHost) return;
        if (res.status) renderStatus(res.status);
        xrayVersionHostId = reqHost;
        xrayVersionCache = {
          ...(xrayVersionCache || {}),
          current_version: res.current_version || current?.node?.version || '',
          has_backup: Boolean(res.has_backup),
          backup_version: res.backup_version || '',
          update_available: !res.upgraded && !res.already_current && Boolean(xrayVersionCache?.update_available),
        };
        renderXrayCoreInfo(xrayVersionCache);
        if (res.upgraded) {
          notice(`Xray 内核已从 ${res.previous_version || '旧版'} 升级至 ${res.current_version}，旧内核已备份可随时回滚。`);
        } else if (res.already_current) {
          notice(`当前 Xray 内核已是目标版本 ${res.current_version}，未执行重复升级。`);
        } else {
          notice(res.error || '升级未成功，已自动回滚至原内核版本。', true);
        }
      });
    };
  }

  const rollbackBtn = $('xray-rollback-btn');
  if (rollbackBtn) {
    rollbackBtn.onclick = () => {
      if (!selected || !current?.installed) return;
      const bak = xrayVersionCache?.backup_version || current?.xray_backup?.backup_version || '上一版本';
      if (!confirm(`确认将当前主机 Xray 内核回滚至 ${bak}？节点服务会短暂重启并校验监听状态。`)) return;
      const reqHost = selected;
      work('正在校验备份并回滚 Xray 内核', async () => {
        const res = await perform('rollback_xray', {}, reqHost);
        if (selected !== reqHost) return;
        if (res.status) renderStatus(res.status);
        xrayVersionHostId = reqHost;
        xrayVersionCache = {
          ...(xrayVersionCache || {}),
          current_version: res.current_version || current?.node?.version || '',
          has_backup: Boolean(res.has_backup),
          backup_version: res.backup_version || '',
        };
        renderXrayCoreInfo(xrayVersionCache);
        notice(`Xray 内核已回滚至 ${res.current_version} 并恢复正常监听。`);
      });
    };
  }

  const outboundForm = $('outbound-routing-form');
  if (outboundForm) {
    outboundForm.onsubmit = (e) => {
      e.preventDefault();
      if (!selected || !current?.installed) {
        notice('当前主机尚未部署代理节点，无法保存服务端出站策略。', true);
        return;
      }
      const parseLines = (raw) => String(raw || '')
        .split(/[\r\n,]+/)
        .map(s => s.trim())
        .filter(Boolean);
      const ipv4Domains = parseLines(outboundForm.elements.ipv4_domains.value);
      const warpDomains = parseLines(outboundForm.elements.warp_domains.value);
      const addresses = parseLines(outboundForm.elements.warp_addresses.value);
      const reservedRaw = outboundForm.elements.warp_reserved.value.trim();
      let reserved = [];
      if (reservedRaw) {
        const parts = reservedRaw.split(/[,\s]+/).filter(Boolean);
        reserved = parts.map(p => Number(p));
        if (reserved.length !== 3 || reserved.some(v => !Number.isInteger(v) || v < 0 || v > 255)) {
          notice('WARP Reserved 必须留空或填写 3 个 0 到 255 的整数（逗号分隔）。', true);
          return;
        }
      }
      const mtu = Number(outboundForm.elements.warp_mtu.value);
      if (!Number.isInteger(mtu) || mtu < 1280 || mtu > 1500) {
        notice('WARP MTU 必须是 1280 到 1500 的整数。', true);
        return;
      }
      const payload = {
        ipv4_domains: ipv4Domains,
        warp: {
          enabled: Boolean(outboundForm.elements.warp_enabled.checked),
          endpoint: outboundForm.elements.warp_endpoint.value.trim(),
          peer_public_key: outboundForm.elements.warp_peer_public_key.value.trim(),
          private_key: outboundForm.elements.warp_private_key.value.trim(),
          clear_private_key: Boolean(outboundForm.elements.warp_clear_private_key.checked),
          addresses,
          reserved,
          mtu,
          domains: warpDomains,
        },
      };
      const reqHost = selected;
      work('正在校验并应用服务端出站分流策略', async () => {
        const res = await perform('set_outbound_routing', {outbound_routing: payload}, reqHost);
        if (selected !== reqHost) return;
        renderStatus(res);
        syncOutboundRoutingForm();
      }, '服务端出站分流与 WARP 策略已校验并重载生效。');
    };
  }
}

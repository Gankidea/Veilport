'use strict';
(function () {
  const $ = (id) => document.getElementById(id);
  const rawEl = $('sub-data');
  if (!rawEl) return;
  let data;
  try {
    data = JSON.parse(rawEl.textContent);
  } catch {
    if ($('sub-user-title')) $('sub-user-title').textContent = '配置数据解析失败';
    if ($('sub-copy-status')) $('sub-copy-status').textContent = '请刷新页面或联系管理员重新获取订阅链接。';
    return;
  }

  function fmtBytes(n) {
    const val = Number(n);
    if (!Number.isFinite(val) || val <= 0) return '0 MB';
    if (val >= 1024 ** 4) return (val / 1024 ** 4).toFixed(2) + ' TB';
    if (val >= 1024 ** 3) return (val / 1024 ** 3).toFixed(2) + ' GB';
    if (val >= 1024 ** 2) return (val / 1024 ** 2).toFixed(1) + ' MB';
    return Math.max(1, Math.round(val / 1024)) + ' KB';
  }

  function urlSafeB64(str) {
    const bytes = new TextEncoder().encode(str);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function safeHttpUrl(raw, fallback) {
    try {
      const parsed = new URL(raw);
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') return parsed;
    } catch {}
    return fallback ? new URL(fallback) : null;
  }

  function withQuery(baseUrl, params) {
    const u = safeHttpUrl(baseUrl);
    if (!u) return baseUrl;
    for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v);
    return u.toString();
  }

  const uiPrefs = (data.subscription_ui && typeof data.subscription_ui === 'object') ? data.subscription_ui : {};
  const showClash = uiPrefs.show_clash !== false;
  const showRocket = uiPrefs.show_shadowrocket !== false;
  const showSingbox = uiPrefs.show_singbox !== false;
  const showRawUri = uiPrefs.show_raw_uri !== false;
  const showQr = uiPrefs.show_qrcode !== false;
  const brandTitle = typeof uiPrefs.brand_title === 'string' ? uiPrefs.brand_title.trim() : '';
  const customNote = typeof uiPrefs.sub_note === 'string' ? uiPrefs.sub_note.trim() : '';
  const supportNote = typeof uiPrefs.support_note === 'string' ? uiPrefs.support_note.trim() : '';

  if (brandTitle) {
    if ($('sub-brand-name')) $('sub-brand-name').textContent = brandTitle;
    document.title = `${brandTitle} · 专属连接向导`;
  }
  if ($('sub-custom-note')) {
    $('sub-custom-note').textContent = customNote;
    $('sub-custom-note').hidden = !customNote;
  }
  if ($('sub-support-note')) {
    $('sub-support-note').textContent = supportNote;
    $('sub-support-note').hidden = !supportNote;
  }

  $('sub-node-name').textContent = data.node_name || '专属节点';
  $('sub-user-title').textContent = data.user_name;
  $('sub-user-note').textContent = (data.note ? data.note + ' · ' : '') + 'VLESS / REALITY / Vision';
  $('sub-ipv6-guide').hidden = !data.ipv6_endpoint;
  function classifyEndpoint(host, isV6Slot) {
    if (!host) return '';
    const isIpv6Lit = host.includes(':');
    const isIpv4Lit = /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
    const addr = (isIpv6Lit ? '[' + host + ']' : host) + ':' + data.port;
    if (isIpv6Lit) return `${addr}（IPv6 数字地址）`;
    if (isIpv4Lit) return `${addr}（IPv4 数字地址）`;
    return `${addr}（${isV6Slot ? 'IPv6 域名' : 'IPv4 域名'}）`;
  }
  const endpoints = (primary, v6) => [
    classifyEndpoint(primary, false),
    classifyEndpoint(v6, true),
  ].filter(Boolean).join(' · ');
  $('sub-endpoint').textContent = endpoints(data.endpoint, data.ipv6_endpoint);
  const actualRocketPrimary = data.rocket_endpoint || data.endpoint;
  const actualRocketV6 = data.rocket_ipv6_endpoint || data.ipv6_endpoint;
  if (showRocket && actualRocketPrimary) {
    $('sub-rocket-endpoint').textContent = endpoints(actualRocketPrimary, actualRocketV6);
    $('sub-rocket-guide').hidden = false;
  } else if ($('sub-rocket-guide')) {
    $('sub-rocket-guide').hidden = true;
  }
  if ($('sub-ipv6-rocket-tip')) $('sub-ipv6-rocket-tip').hidden = !showRocket;
  if ($('sub-step-rules-body')) {
    const ruleParts = [];
    if (showRocket) ruleParts.push('Shadowrocket 需单独更新并启用远程配置。');
    const ruleClients = [];
    if (showClash) ruleClients.push('Mihomo');
    if (showSingbox) ruleClients.push('Sing-box');
    if (ruleClients.length) {
      ruleParts.push(`${ruleClients.join(' 与 ')} 的专用订阅已含分流，请检查规则集是否下载成功。`);
    }
    if (!ruleParts.length) {
      ruleParts.push('使用通用订阅地址导入后，请在客户端中确认分流与规则更新状态。');
    }
    $('sub-step-rules-body').textContent = ruleParts.join('');
  }
  const hasAlternatives = Boolean(
    data.rocket_endpoint && (data.rocket_endpoint !== data.endpoint || data.rocket_ipv6_endpoint !== data.ipv6_endpoint)
  );
  if (hasAlternatives) {
    $('copy-alt-rocket').onclick = e => copyText(withQuery(data.sub_url, {format: 'shadowrocket', address: 'original'}), 'Shadowrocket 原地址订阅已复制', e.currentTarget);
    $('copy-alt-mihomo').onclick = e => copyText(withQuery(data.mihomo_url, {address: 'ip'}), 'Mihomo IP 订阅已复制', e.currentTarget);
    $('copy-alt-singbox').onclick = e => copyText(withQuery(data.singbox_url, {address: 'ip'}), 'Sing-box IP 订阅已复制', e.currentTarget);
    if (data.numeric_vless_uri && showRawUri) {
      $('copy-alt-vless').hidden = false;
      $('copy-alt-vless').onclick = e => copyText(data.numeric_vless_uri, '已复制主节点，地址变化后请重新导入', e.currentTarget);
    } else if ($('copy-alt-vless')) {
      $('copy-alt-vless').hidden = true;
    }
  }

  const used = (data.uplink || 0) + (data.downlink || 0);
  const quotaBytes = (data.quota_gb || 0) * (1024 ** 3);
  $('sub-usage-text').textContent = data.monitor_enabled || used > 0
    ? `历史总计 ${fmtBytes(used)}（↑ ${fmtBytes(data.uplink)} / ↓ ${fmtBytes(data.downlink)}）`
    : '未开启流量统计';

  const todayTotal = data.today_total || 0;
  const l24Total = data.last_24h_total || 0;
  const l7Total = data.last_7d_total || 0;
  if (data.monitor_enabled || todayTotal > 0 || l24Total > 0 || l7Total > 0) {
    $('sub-recent-text').hidden = false;
    $('sub-recent-text').textContent = `今日 ${fmtBytes(todayTotal)} · 近 24h ${fmtBytes(l24Total)} · 近 7 天 ${fmtBytes(l7Total)}`;
  }

  if (quotaBytes > 0) {
    $('sub-quota-text').textContent = `总配额 ${data.quota_gb} GB`;
    $('sub-quota-bar').value = Math.min(100, (used / quotaBytes) * 100);
  } else {
    $('sub-quota-text').textContent = '不限配额';
    $('sub-quota-bar').hidden = true;
  }

  if (data.expires_at) {
    const remaining = data.expires_at * 1000 - Date.now();
    const days = Math.ceil(remaining / 86400000);
    const dStr = new Date(data.expires_at * 1000).toLocaleDateString('zh-CN', {timeZone: 'Asia/Shanghai'});
    $('sub-expire-pill').textContent = remaining > 0 ? `有效期至 ${dStr}（剩 ${days} 天）` : `已到期（${dStr}）`;
    if (remaining <= 0) {
      $('sub-status-pill').textContent = '已到期';
      $('sub-status-pill').className = 'pill warn';
    }
    $('sub-expire-pill').className = 'pill ' + (days <= 7 ? 'warn' : 'ready');
  }

  if (data.enforced_suspended) {
    const isExpired = data.enforced_reason === 'expired';
    $('sub-status-pill').textContent = isExpired ? '已到期暂停' : '已超额暂停';
    $('sub-status-pill').className = 'pill warn';
    const banner = $('sub-enforced-banner');
    if (banner) {
      banner.textContent = isExpired
        ? '当前配置已到期并触发自动暂停，请联系管理员续期后自动恢复。'
        : '当前配置已达到流量配额上限并触发自动暂停，请联系管理员提额或等待下个计费周期重置后自动恢复。';
      banner.hidden = false;
    }
  }

  const parsedSub = safeHttpUrl(data.sub_url, location.href);
  const title = encodeURIComponent(parsedSub.hostname);
  const parsedRules = safeHttpUrl(data.rules_url, parsedSub.origin + '/sub-assets/shadowrocket.conf');
  const rulesUrl = parsedRules.toString();
  const rocketScheme = 'sub://' + urlSafeB64(parsedSub.toString()) + '?remark=' + title;
  const rocketRulesScheme = 'shadowrocket://config/add/' + rulesUrl;
  const clashScheme = 'clash://install-config?url=' + encodeURIComponent(data.mihomo_url) + '&name=' + title;
  const singboxScheme = 'sing-box://import-remote-profile?url=' + encodeURIComponent(data.singbox_url) + '#' + title;
  const hiddifyScheme = 'hiddify://import/' + encodeURIComponent(parsedSub.toString()) + '#' + title;

  if (/Windows|Linux|Android/i.test(navigator.userAgent)) {
    document.querySelector('.sub-platform-grid').after(document.querySelector('.sub-primary-cta'));
  }
  $('btn-rocket').href = rocketScheme;
  $('btn-rocket-rules').href = rocketRulesScheme;
  $('btn-clash').href = clashScheme;
  $('btn-singbox').href = singboxScheme;
  $('btn-hiddify').href = hiddifyScheme;

  if ($('sub-block-rocket')) $('sub-block-rocket').hidden = !showRocket;
  if ($('btn-clash')) $('btn-clash').hidden = !showClash;
  if ($('btn-singbox')) $('btn-singbox').hidden = !showSingbox;
  if ($('sub-copy-mihomo-row')) $('sub-copy-mihomo-row').hidden = !showClash;
  if ($('sub-copy-singbox-row')) $('sub-copy-singbox-row').hidden = !showSingbox;
  if ($('sub-copy-rules-row')) $('sub-copy-rules-row').hidden = !showRocket;
  if ($('sub-copy-vless-row')) $('sub-copy-vless-row').hidden = !showRawUri;
  if ($('copy-alt-rocket')) $('copy-alt-rocket').hidden = !showRocket;
  if ($('copy-alt-mihomo')) $('copy-alt-mihomo').hidden = !showClash;
  if ($('copy-alt-singbox')) $('copy-alt-singbox').hidden = !showSingbox;
  if ($('copy-alt-vless')) $('copy-alt-vless').hidden = !(showRawUri && hasAlternatives && data.numeric_vless_uri);
  const visibleAltCount = ['copy-alt-rocket', 'copy-alt-mihomo', 'copy-alt-singbox', 'copy-alt-vless']
    .filter((id) => $(id) && !$(id).hidden).length;
  if ($('sub-alternatives')) {
    $('sub-alternatives').hidden = !(hasAlternatives && visibleAltCount > 0);
  }

  async function copyText(txt, okMsg, btn) {
    const manual = $('sub-manual-copy');
    manual.hidden = true;
    manual.value = '';
    try {
      await navigator.clipboard.writeText(txt);
      $('sub-copy-status').textContent = okMsg;
      if (btn) {
        const orig = btn.dataset.origLabel || btn.textContent;
        btn.dataset.origLabel = orig;
        btn.textContent = '已复制';
        clearTimeout(btn._copyTimer);
        btn._copyTimer = setTimeout(() => { btn.textContent = orig; }, 1800);
      }
    } catch {
      manual.value = txt;
      manual.hidden = false;
      manual.focus();
      manual.select();
      $('sub-copy-status').textContent = '自动复制失败，请手动复制选中的链接。';
    }
  }

  $('btn-copy-sub').onclick = () => copyText(data.sub_url, '通用订阅链接已复制，可直接粘贴到客户端订阅栏', $('btn-copy-sub'));
  $('btn-copy-mihomo').onclick = () => copyText(data.mihomo_url, 'Mihomo 订阅链接已复制', $('btn-copy-mihomo'));
  $('btn-copy-singbox').onclick = () => copyText(data.singbox_url, 'Sing-box 订阅链接已复制', $('btn-copy-singbox'));
  if ($('sub-rules-meta') && data.rules_status) {
    const status = {
      current: 'Johnshall Top500 白名单去广告规则',
      stale: 'Johnshall Top500 缓存规则（同步失败或超时）',
      fallback: '内置精简分流规则（等待上游同步）',
    }[data.rules_status];
    const checked = data.rules_checked_at && new Date(data.rules_checked_at * 1000).toLocaleString(
      'zh-CN', {timeZone: 'Asia/Shanghai', hour12: false}
    );
    $('sub-rules-meta').textContent = [
      status, data.rules_build_time && `上游构建 ${data.rules_build_time}`,
      checked && `最近同步成功 ${checked}（北京时间）`, '含本站直连',
    ].filter(Boolean).join(' · ');
  }
  if ($('btn-copy-rules')) {
    $('btn-copy-rules').onclick = () => copyText(rulesUrl, '规则链接已复制，请在 Shadowrocket「配置」页添加并启用', $('btn-copy-rules'));
  }
  $('btn-copy-vless').onclick = () => copyText(data.vless_uri, 'VLESS 单节点链接已复制', $('btn-copy-vless'));

  function drawQR(mode) {
    const frame = $('sub-qr-frame');
    try {
      if (window.qrcode?.stringToBytesFuncs?.['UTF-8']) {
        window.qrcode.stringToBytes = window.qrcode.stringToBytesFuncs['UTF-8'];
      }
      const qr = qrcode(0, 'M');
      qr.addData(mode === 'vless' ? data.vless_uri : rocketScheme);
      qr.make();
      const img = document.createElement('img');
      img.src = qr.createDataURL(5, 16);
      img.alt = mode === 'vless' ? '通用 VLESS 二维码' : 'Shadowrocket 订阅二维码';
      frame.replaceChildren(img);
    } catch {
      const tip = document.createElement('p');
      tip.className = 'subtitle';
      tip.textContent = '二维码暂时无法生成，请使用上方复制链接功能。';
      frame.replaceChildren(tip);
    }
  }

  const qrWrap = $('sub-qr-wrap');
  const qrSubBtn = $('tab-qr-sub');
  const qrVlessBtn = $('tab-qr-vless');
  const qrHasSub = showRocket;
  const qrHasVless = showRawUri;
  if (qrSubBtn) qrSubBtn.hidden = !qrHasSub;
  if (qrVlessBtn) qrVlessBtn.hidden = !qrHasVless;
  if (qrWrap && (!showQr || (!qrHasSub && !qrHasVless))) {
    qrWrap.hidden = true;
  } else {
    document.querySelectorAll('[data-qr-mode]').forEach((btn) => {
      btn.onclick = () => {
        document.querySelectorAll('[data-qr-mode]').forEach((b) => {
          b.classList.toggle('active', b === btn);
          b.setAttribute('aria-pressed', String(b === btn));
        });
        drawQR(btn.dataset.qrMode);
      };
    });
    const initialMode = qrHasSub ? 'sub' : 'vless';
    document.querySelectorAll('[data-qr-mode]').forEach((b) => {
      const active = b.dataset.qrMode === initialMode;
      b.classList.toggle('active', active);
      b.setAttribute('aria-pressed', String(active));
    });
    drawQR(initialMode);
  }
})();

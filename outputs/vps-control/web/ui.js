/* Entry point: global event bindings, enrollment form initialization, DNSPod handlers, and bootstrap. */
'use strict';
document.querySelectorAll('[data-view]').forEach(button => button.onclick = () => {
  view(button.dataset.view);
  window.scrollTo(0, 0);
});
if (!hosted) {
  $('open-key-terminal-guide').onclick = () => {
    updateGuideVerifyCommand(document.querySelector('[data-guide-system][aria-pressed="true"]').dataset.guideSystem);
    if ($('guide-key-terminal-wrap')) $('guide-key-terminal-wrap').open = true;
    $('guide-key-route').focus();
  };
}
document.querySelectorAll('[data-copy-guide-command]').forEach(button => button.onclick = async () => {
  const command = $(button.dataset.copyGuideCommand);
  const status = (button.dataset.copyStatus && $(button.dataset.copyStatus)) || $('guide-key-copy-status');
  try {
    await navigator.clipboard.writeText(command.textContent);
    status.textContent = '终端命令已复制。';
  } catch {
    const selection = window.getSelection();
    const range = document.createRange();
    range.selectNodeContents(command);
    selection?.removeAllRanges();
    selection?.addRange(range);
    status.textContent = '请手动复制命令。';
  }
  status.hidden = false;
});
document.querySelectorAll('[data-host-pane]').forEach(button => button.onclick = () => showHostPane(button.dataset.hostPane));
$('add-host').onclick = () => {
  if (!enrollmentResult) enrollStep = 'prepare';
  showHostPane('enroll');
  if (!hosted && enrollStep === 'connect') $('host-form').elements.host.focus({preventScroll: true});
};
if ($('hosted-diag-status')) {
  $('hosted-diag-status').onclick = () => {
    const hostId = $('hosted-diag-host').value;
    if (!hostId) return;
    work('正在读取已授权 VPS 状态', async () => {
      const res = await perform('status', {}, hostId);
      const out = $('hosted-diag-output');
      const hostName = hosts.find(h => h.id === hostId)?.name || hostId;
      const lines = [
        `主机：${hostName}`,
        `节点安装：${res.installed ? '已部署' : '未部署'}`,
        `代理服务：${res.active ? '运行中' : '未运行'}`,
        res.node ? `入口：${res.node.endpoint}:${res.node.port} · 配置数：${(res.node.users || []).length} · 流量监测：${res.node.monitor_enabled ? '已开启' : '未开启'}` : '尚未部署节点',
      ];
      out.textContent = lines.join('\n');
      out.hidden = false;
    }, '已读取该已授权 VPS 状态。');
  };
}
function probeLines(result) {
  return result.paths.map(path => {
    const detail = path.error || (path.ok ? `${path.elapsed_ms} ms · 出口 ${path.exit_ip}` : `出口不符 · ${path.exit_ip}`);
    return `${path.label} · ${detail}`;
  });
}

if ($('hosted-diag-probe')) {
  $('hosted-diag-probe').onclick = () => {
    const hostId = $('hosted-diag-host').value;
    if (!hostId) return;
    work('正在通过已授权 VPS 验证节点出口', async () => {
      const out = $('hosted-diag-output');
      out.hidden = true;
      const res = await perform('probe', {}, hostId);
      const hostName = hosts.find(h => h.id === hostId)?.name || hostId;
      out.textContent = [
        `主机：${hostName}`,
        ...probeLines(res),
        '由网站后台发起，耗时包含完整 HTTPS 请求。',
      ].join('\n');
      out.hidden = false;
      if (!res.ok) notice('有入口未通过验证，请查看分项结果。', true);
    });
  };
}
if (hostPane) view('hosts');
document.querySelectorAll('[data-share-tab]').forEach(btn => btn.onclick = () => selectShareTab(btn.dataset.shareTab));
document.querySelectorAll('[data-usage-range]').forEach(btn => {
  btn.onclick = () => {
    usageRange = btn.dataset.usageRange;
    renderUsageDashboard();
  };
});
if (typeof bindSegGroupKeyboard === 'function') {
  const usageRangeGroup = document.querySelector('[data-usage-range]')?.closest('.seg-group');
  bindSegGroupKeyboard(usageRangeGroup, '[data-usage-range]', (btn) => {
    usageRange = btn.dataset.usageRange;
    renderUsageDashboard();
  });
}
if ($('usage-host-filter')) {
  $('usage-host-filter').onchange = (e) => {
    usageHostFilter = e.target.value || 'all';
    renderConfiguration();
    availability();
  };
}
if ($('usage-goto-hosts')) {
  $('usage-goto-hosts').onclick = () => {
    view('hosts');
    showHostPane('inventory');
  };
}
$('usage-user-filter').onchange = (e) => {
  usageUserFilter = e.target.value || 'all';
  renderUsageDashboard();
};

$('goto-users-monitor').onclick = () => view('users');
$('refresh').onclick = () => {
  if (autoRefreshRunning) { notice('自动刷新正在进行，请稍候。'); return; }
  if (selected) readonlyUnsupportedHosts.delete(selected);
  if ($('overview-auto-status')) $('overview-auto-status').textContent = '';
  return work('正在刷新节点状态', async () => {
  if (!hosted) detectEnrollmentSites();
  await refresh();
});
};
$('deploy').onclick = () => work('正在部署节点，首次安装约需数分钟', async () => {
  renderStatus(await perform('install'));
}, '节点部署完成。请先选择配置并导入，随后在实际网络中验证。');
$('overview-share').onclick = openPickConfig;
$('close-pick-config').onclick = () => $('pick-config-dialog').close();
$('pick-goto-users').onclick = () => {
  $('pick-config-dialog').close();
  view('users');
};
$('test-link').onclick = () => work('正在逐项验证代理出口，首次测试需下载并校验核心', async () => {
  $('probe-result').replaceChildren(element('span', 'probe-empty', '等待本次结果'));
  let result;
  try {
    result = await perform('probe');
  } catch (error) {
    $('probe-result').replaceChildren(element('strong', 'error', '测试未完成'),
      element('small', '', '请核对主机连接后重试。'));
    throw error;
  }
  const passed = result.paths.filter(p => p.ok).length;
  $('probe-result').replaceChildren(element('strong', result.ok ? '' : 'error', `${passed}/${result.paths.length} 个入口通过`),
    ...probeLines(result).map((line, i) => element('small', result.paths[i].ok ? '' : 'error', line)),
    element('small', '', (hosted ? '网站后台' : '本机') + '发起的完整请求，手机需单独验证。'));
  if (!result.ok) notice('有入口未通过验证，请查看分项结果。', true);
});
$('measure-speed').onclick = () => {
  const stack = ($('speed-stack') && !$('speed-stack').hidden) ? $('speed-stack').value : 'ipv4';
  const stackLabel = stack === 'dual' ? 'IPv4/IPv6 双栈对照' : (stack === 'ipv6' ? 'IPv6 入口' : 'IPv4 主入口');
  work(
    hosted ? `正在测量服务器代理出口速度（${stackLabel}）` : `正在测量本机经 VPS 的代理速度（${stackLabel}）`,
    async () => {
      const res = await perform('speed', {stack});
      await refresh();
      if (res?.dual_stack && res.stacks?.ipv6?.error) {
        notice(`IPv4 测速已完成，IPv6 分项未完成：${res.stacks.ipv6.error}`, true);
      } else if (res?.complete === false) {
        notice('本次测速存在未传满的短样本，已在历史记录中标注「不完整」。', true);
      }
    },
    hosted ? '服务器测速已完成。移动端链路速度请使用 Ookla Speedtest 单独测量。' : '本机测速已完成。移动端链路速度请使用 Ookla Speedtest 单独测量。'
  );
};
$('optimize').onclick = () => work('正在保存原配置并启用内核 BBR，节点会短暂重连', async () => {
  await perform('optimize'); await refresh();
}, 'BBR 已启用，原参数已保存。请重新测速比较，线路拥塞不会因开启 BBR 自动消失。');
$('revert-network').onclick = () => work('正在恢复网络原参数，节点会短暂重连', async () => {
  await perform('revert_network'); await refresh();
}, '网络参数已恢复。');

$('check-tls').onclick = () => {
  resetDiagHealthReport();
  return work('正在检查伪装域名 TLS 1.3 握手', async () => {
    const res = await perform('tls');
    lastDiagLogsText = '';
    if ($('diag-log-toolbar')) $('diag-log-toolbar').hidden = true;
    if ($('log-copy-btn')) $('log-copy-btn').disabled = true;
    $('diag-output').hidden = false;
    $('diag-output').textContent = `伪装域名 TLS 检查正常：版本 ${res.tls}，ALPN ${res.alpn || '默认'}`;
  }, '伪装域名握手正常。');
};

function sanitizeDiagReason(err, fallback = '检查未完成，请稍后重试') {
  const raw = String(err?.message || err || '').replace(/[\x00-\x1f\x7f]+/g, ' ').replace(/\s+/g, ' ').trim();
  return raw ? raw.slice(0, 120) : fallback;
}

function buildDiagHealthReport(statusRes, tlsRes, xrayRes, opts = {}) {
  const checkLatest = Boolean(opts && opts.checkLatest);
  const items = [];
  const st = statusRes.status === 'fulfilled' ? statusRes.value : null;
  const stErr = statusRes.status === 'rejected' ? sanitizeDiagReason(statusRes.reason, '无法读取主机运行状态') : '';

  // 1. 核心服务状态
  if (!st) {
    items.push({
      key: 'services',
      title: '核心服务状态',
      level: 'error',
      summary: '状态读取失败',
      detail: stErr,
    });
  } else if (!st.installed) {
    items.push({
      key: 'services',
      title: '核心服务状态',
      level: 'error',
      summary: '尚未部署节点',
      detail: '目标主机尚未安装代理服务，请先在概览页执行部署。',
    });
  } else if (!st.active) {
    items.push({
      key: 'services',
      title: '核心服务状态',
      level: 'error',
      summary: '代理服务未运行',
      detail: 'vps-xray 当前未处于活跃状态，请查看脱敏日志或重启代理服务。',
    });
  } else if (st.infra?.present && !st.infra.active) {
    items.push({
      key: 'services',
      title: '核心服务状态',
      level: 'warn',
      summary: 'Xray 正常 · 基础服务异常',
      detail: 'vps-xray 运行中，但宿主机 Nginx 或基础设施容器存在异常，请核对基础服务卡片。',
    });
  } else {
    const extra = st.infra?.present
      ? 'Nginx 统一反代与基础设施容器正常'
      : (st.cert ? '站点 HTTPS 服务证书在线' : '独立节点监听正常');
    items.push({
      key: 'services',
      title: '核心服务状态',
      level: 'ok',
      summary: 'Xray 服务运行正常',
      detail: `vps-xray 活跃运行（${extra}）。`,
    });
  }

  // 2. 伪装域名 TLS 握手
  const sniName = st?.node?.sni || current?.node?.sni || '';
  if (tlsRes.status === 'rejected') {
    items.push({
      key: 'tls',
      title: '伪装域名 TLS 握手',
      level: 'error',
      summary: '握手检测失败',
      detail: sanitizeDiagReason(tlsRes.reason, '无法与伪装域名完成 TLS 握手'),
    });
  } else {
    const tlsData = tlsRes.value || {};
    const tlsVer = String(tlsData.tls || '');
    const alpn = tlsData.alpn || '默认';
    if (tlsVer.includes('1.3')) {
      items.push({
        key: 'tls',
        title: '伪装域名 TLS 握手',
        level: 'ok',
        summary: `${tlsVer} 握手通过`,
        detail: `${sniName ? `伪装域名 ${sniName} ` : ''}实测握手正常（ALPN：${alpn}）。`,
      });
    } else {
      items.push({
        key: 'tls',
        title: '伪装域名 TLS 握手',
        level: 'warn',
        summary: `协议版本：${tlsVer || '未知'}`,
        detail: `${sniName ? `伪装域名 ${sniName} ` : ''}未协商至 TLS 1.3（ALPN：${alpn}），建议更换支持 TLS 1.3 的伪装域名。`,
      });
    }
  }

  // 3. TLS 证书余期（聚合主站、密码库及全部托管应用证书，按最短余期定级）
  if (!st) {
    items.push({
      key: 'cert',
      title: 'TLS 证书余期',
      level: 'error',
      summary: '无法读取证书状态',
      detail: stErr,
    });
  } else {
    const certs = [];
    const seenDomains = new Set();
    if (st.cert && Number.isFinite(Number(st.cert.days_left))) {
      certs.push({label: '主站', shortLabel: '主站', days: Number(st.cert.days_left)});
    }
    const vaultDom = String(st.infra?.vault_domain || '').trim().toLowerCase();
    if (st.infra?.vault_cert && Number.isFinite(Number(st.infra.vault_cert.days_left))) {
      certs.push({
        label: vaultDom ? `密码库 (${vaultDom})` : '密码库',
        shortLabel: '密码库',
        days: Number(st.infra.vault_cert.days_left),
      });
      if (vaultDom) seenDomains.add(vaultDom);
    }
    const infraDomains = Array.isArray(st.infra?.domains) ? st.infra.domains : [];
    infraDomains.forEach((d) => {
      if (!d || !d.cert || !Number.isFinite(Number(d.cert.days_left))) return;
      const dom = String(d.domain || '').trim().toLowerCase();
      if (dom && seenDomains.has(dom)) return;
      if (dom) seenDomains.add(dom);
      const label = d.domain || d.name || '托管应用';
      const shortLabel = d.name || label;
      certs.push({label, shortLabel, days: Number(d.cert.days_left)});
    });
    if (certs.length === 0) {
      items.push({
        key: 'cert',
        title: 'TLS 证书余期',
        level: 'ok',
        badgeText: '无证书',
        summary: '未配置站点证书',
        detail: '当前主机未检测到站点或托管应用 HTTPS 证书（纯代理节点无需本地域名证书）。',
      });
    } else {
      let minCert = certs[0];
      for (const c of certs) {
        if (c.days < minCert.days) minCert = c;
      }
      const minDays = minCert.days;
      let level = 'ok';
      let advice = '全部证书有效期充足（≥30 天）。';
      if (minDays < 7) {
        level = 'error';
        advice = '存在剩余不足 7 天的证书，请立即排查 Certbot 自动续签任务。';
      } else if (minDays < 30) {
        level = 'warn';
        advice = '存在余期 7–29 天的证书，请关注自动续签状态。';
      }
      const summary = certs.length === 1
        ? `剩余 ${minDays} 天（${minCert.shortLabel}）`
        : `最短剩余 ${minDays} 天（${minCert.shortLabel}，共 ${certs.length} 张）`;
      const breakdown = certs.map((c) => `${c.label}：剩余 ${c.days} 天`).join('；');
      items.push({
        key: 'cert',
        title: 'TLS 证书余期',
        level,
        summary,
        detail: `${breakdown}。${advice}`,
      });
    }
  }

  // 4. Xray 内核与回滚保护
  if (xrayRes.status === 'rejected') {
    items.push({
      key: 'xray',
      title: 'Xray 内核与回滚保护',
      level: 'error',
      summary: '内核信息读取失败',
      detail: sanitizeDiagReason(xrayRes.reason, '无法读取 Xray 内核版本与回滚备份状态'),
    });
  } else {
    const xinfo = xrayRes.value || {};
    const curVer = xinfo.current_version || st?.node?.version || '';
    const hasBackup = Boolean(xinfo.has_backup);
    const bakVer = xinfo.backup_version || '';
    const latestVer = String(xinfo.latest_version || '').trim();
    const updateAvailable = Boolean(xinfo.update_available);
    const checkError = String(xinfo.check_error || '').trim();
    let xLevel = !curVer || !hasBackup ? 'warn' : 'ok';
    let xSummary = !curVer
      ? '内核版本未知'
      : (hasBackup ? `${curVer} · 已具备回滚备份` : `${curVer} · 暂无回滚备份`);
    let xDetail = !curVer
      ? (hasBackup
          ? `检测到回滚备份 ${bakVer || '.prev'}，但未能识别当前运行版本。`
          : '未能识别当前 Xray 版本，且未检测到 .prev 回滚备份。')
      : (hasBackup
          ? `已检测到旧内核回滚文件 ${bakVer || '(.prev)'}，升级异常时可随时一键回滚。`
          : '当前未检测到 .prev 回滚备份文件，执行在线安全升级后将自动留存上一版本。');
    if (checkLatest) {
      if (checkError) {
        if (xLevel === 'ok') xLevel = 'warn';
        xSummary = `${xSummary} · 最新版检查失败`;
        xDetail = `${xDetail} 联网检查最新版本失败：${sanitizeDiagReason(checkError, '无法访问 GitHub Releases')}。`;
      } else if (latestVer && updateAvailable) {
        if (xLevel === 'ok') xLevel = 'warn';
        xSummary = curVer
          ? `${curVer} → 可升级 ${latestVer}${hasBackup ? ' · 有回滚备份' : ' · 暂无回滚备份'}`
          : `内核版本未知 · 最新 ${latestVer}`;
        xDetail = `${xDetail} 检测到新版本 ${latestVer}，可前往「设置 → 节点与 SNI」执行在线安全升级。`;
      } else if (latestVer) {
        xSummary = curVer
          ? `${curVer}（已是最新）· ${hasBackup ? '已具备回滚备份' : '暂无回滚备份'}`
          : `内核版本未知 · 最新 ${latestVer}`;
        xDetail = `${xDetail} 联网核对 GitHub 最新版本为 ${latestVer}，当前已是最新。`;
      } else {
        if (xLevel === 'ok') xLevel = 'warn';
        xSummary = `${xSummary} · 未获取到最新版`;
        xDetail = `${xDetail} 已尝试联网检查最新版本，但未获取到有效版本信息。`;
      }
    }
    items.push({
      key: 'xray',
      title: 'Xray 内核与回滚保护',
      level: xLevel,
      summary: xSummary,
      detail: xDetail,
    });
  }

  // 5. 系统资源水位
  if (!st) {
    items.push({
      key: 'resources',
      title: '系统资源水位',
      level: 'error',
      summary: '资源水位读取失败',
      detail: stErr,
    });
  } else {
    const memPct = st.memory_total > 0 ? Math.min(100, Math.max(0, (st.memory_used || 0) / st.memory_total * 100)) : null;
    const diskPct = st.disk_total > 0 ? Math.min(100, Math.max(0, (st.disk_used || 0) / st.disk_total * 100)) : null;
    const loadVal = Number.isFinite(Number(st.load)) ? Number(st.load) : null;
    let level = 'ok';
    if ((memPct !== null && memPct >= 90) || (diskPct !== null && diskPct >= 90) || (loadVal !== null && loadVal >= 4.0)) {
      level = 'error';
    } else if ((memPct !== null && memPct >= 80) || (diskPct !== null && diskPct >= 80) || (loadVal !== null && loadVal >= 2.0)) {
      level = 'warn';
    }
    const memText = memPct !== null ? `${memPct.toFixed(0)}%` : '—';
    const diskText = diskPct !== null ? `${diskPct.toFixed(0)}%` : '—';
    const loadText = loadVal !== null ? loadVal.toFixed(2) : '—';
    items.push({
      key: 'resources',
      title: '系统资源水位',
      level,
      summary: `内存 ${memText} · 磁盘 ${diskText} · 负载 ${loadText}`,
      detail: `已用内存 ${formatStorageBytes(st.memory_used)} / ${formatStorageBytes(st.memory_total)}，已用磁盘 ${formatStorageBytes(st.disk_used)} / ${formatStorageBytes(st.disk_total)}（阈值：内存/磁盘 ≥80% 关注、≥90% 告警；负载 ≥2.0 关注、≥4.0 告警）。`,
    });
  }

  const counts = {
    ok: items.filter(i => i.level === 'ok').length,
    warn: items.filter(i => i.level === 'warn').length,
    error: items.filter(i => i.level === 'error').length,
  };
  const overall = counts.error > 0 ? 'error' : (counts.warn > 0 ? 'warn' : 'ok');
  return {
    overall,
    counts,
    checkedAt: new Date().toLocaleTimeString('zh-CN', {hour12: false}),
    items,
  };
}

async function runDiagHealthCheck() {
  if (!selected || !current?.installed || diagHealthRunning) return;
  const reqHost = selected;
  const epoch = ++diagHealthEpoch;
  const checkLatest = Boolean($('diag-health-check-latest')?.checked);
  diagHealthRunning = true;
  const btn = $('diag-health-check-btn');
  if (btn) {
    btn.disabled = true;
    btn.textContent = '正在执行全面体检…';
  }
  if ($('diag-health-check-latest')) $('diag-health-check-latest').disabled = true;
  if ($('diag-log-toolbar')) $('diag-log-toolbar').hidden = true;
  if ($('diag-output')) $('diag-output').hidden = true;
  const reportBox = $('diag-health-report');
  if (reportBox) {
    reportBox.hidden = false;
    reportBox.replaceChildren(element('p', 'diag-health-loading', '正在执行全面体检…'));
  }
  try {
    const statusTask = perform('status_readonly', {}, reqHost).catch((err) => {
      if (typeof isReadonlyUnsupportedError === 'function' && isReadonlyUnsupportedError(err)) {
        return perform('status', {}, reqHost);
      }
      throw err;
    });
    const [statusRes, tlsRes, xrayRes] = await Promise.allSettled([
      statusTask,
      perform('tls', {}, reqHost),
      perform('xray_version_info', {check_latest: checkLatest}, reqHost),
    ]);
    if (epoch !== diagHealthEpoch || reqHost !== selected) return;
    const report = buildDiagHealthReport(statusRes, tlsRes, xrayRes, {checkLatest});
    renderDiagHealthReport(report);
  } finally {
    if (epoch === diagHealthEpoch) {
      diagHealthRunning = false;
      if (btn) btn.textContent = '一键全面体检';
      availability();
    }
  }
}

if ($('diag-health-check-btn')) {
  $('diag-health-check-btn').onclick = () => {
    runDiagHealthCheck();
  };
}

let diagLogLines = 50;
let diagLogLevel = 'all';
let lastDiagLogsText = '';

function resetDiagLogState() {
  diagLogLines = 50;
  diagLogLevel = 'all';
  lastDiagLogsText = '';
  if ($('log-keyword-input')) $('log-keyword-input').value = '';
  if ($('diag-log-meta')) $('diag-log-meta').textContent = '';
  if ($('diag-log-toolbar')) $('diag-log-toolbar').hidden = true;
  if ($('log-copy-btn')) $('log-copy-btn').disabled = true;
  syncDiagLogControls();
}

function syncDiagLogControls() {
  const linesGroup = $('log-lines-group');
  if (linesGroup) {
    linesGroup.dataset.value = String(diagLogLines);
    linesGroup.querySelectorAll('[data-log-lines]').forEach((btn) => {
      const active = Number(btn.dataset.logLines) === diagLogLines;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', String(active));
    });
  }
  const levelGroup = $('log-level-group');
  if (levelGroup) {
    levelGroup.dataset.value = diagLogLevel;
    levelGroup.querySelectorAll('[data-log-level]').forEach((btn) => {
      const active = btn.dataset.logLevel === diagLogLevel;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', String(active));
    });
  }
}

async function fetchDiagLogs({silentNotice = false} = {}) {
  const reqHost = selected;
  const keyword = ($('log-keyword-input')?.value || '').trim();
  const res = await perform('logs', {lines: diagLogLines, level: diagLogLevel, keyword}, reqHost);
  if (selected !== reqHost) return;
  lastDiagLogsText = typeof res.logs === 'string' ? res.logs : '';
  if ($('diag-log-toolbar')) $('diag-log-toolbar').hidden = false;
  if ($('log-copy-btn')) $('log-copy-btn').disabled = !lastDiagLogsText;
  $('diag-output').hidden = false;
  $('diag-output').textContent = lastDiagLogsText || '暂无匹配的脱敏运行日志';
  const metaEl = $('diag-log-meta');
  if (metaEl) {
    const levelLabels = {all: '全部级别', warn: '警告及以上', error: '仅错误'};
    const total = Number(res.total_lines ?? 0);
    const matched = Number(res.matched_lines ?? (res.logs ? res.logs.split('\n').length : 0));
    const kwNote = res.keyword ? ` · 关键词「${res.keyword}」` : '';
    metaEl.textContent = `已读取最近 ${res.lines || diagLogLines} 行（${levelLabels[res.level || diagLogLevel] || '全部级别'}${kwNote}），匹配 ${matched} / 共 ${total} 行。`;
  }
  if (!silentNotice) {
    notice(`已加载脱敏运行日志（匹配 ${res.matched_lines ?? 0} 行）。`);
  }
}

$('view-logs').onclick = () => {
  resetDiagHealthReport();
  return work('正在读取脱敏运行日志', async () => {
    syncDiagLogControls();
    await fetchDiagLogs();
  });
};

if ($('log-lines-group')) {
  const selectLines = (btn) => {
    diagLogLines = Number(btn.dataset.logLines) || 50;
    syncDiagLogControls();
    work('正在按所选行数读取脱敏日志', () => fetchDiagLogs({silentNotice: true}));
  };
  $('log-lines-group').querySelectorAll('[data-log-lines]').forEach((btn) => {
    btn.addEventListener('click', () => selectLines(btn));
  });
  if (typeof bindSegGroupKeyboard === 'function') {
    bindSegGroupKeyboard($('log-lines-group'), '[data-log-lines]', selectLines);
  }
}

if ($('log-level-group')) {
  const selectLevel = (btn) => {
    diagLogLevel = btn.dataset.logLevel || 'all';
    syncDiagLogControls();
    work('正在按日志级别筛选脱敏日志', () => fetchDiagLogs({silentNotice: true}));
  };
  $('log-level-group').querySelectorAll('[data-log-level]').forEach((btn) => {
    btn.addEventListener('click', () => selectLevel(btn));
  });
  if (typeof bindSegGroupKeyboard === 'function') {
    bindSegGroupKeyboard($('log-level-group'), '[data-log-level]', selectLevel);
  }
}

if ($('log-apply-btn')) {
  $('log-apply-btn').onclick = () => work('正在筛选脱敏运行日志', () => fetchDiagLogs({silentNotice: true}));
}
if ($('log-keyword-input')) {
  $('log-keyword-input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      work('正在筛选脱敏运行日志', () => fetchDiagLogs({silentNotice: true}));
    }
  });
}
if ($('log-clear-btn')) {
  $('log-clear-btn').onclick = () => {
    diagLogLines = 50;
    diagLogLevel = 'all';
    if ($('log-keyword-input')) $('log-keyword-input').value = '';
    syncDiagLogControls();
    work('正在重置日志筛选条件', () => fetchDiagLogs({silentNotice: true}));
  };
}
if ($('log-copy-btn')) {
  $('log-copy-btn').disabled = true;
  $('log-copy-btn').onclick = () => {
    if (!lastDiagLogsText) return;
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(lastDiagLogsText).then(() => notice('已复制当前脱敏日志。')).catch(() => notice('请手动选择并复制日志。', true));
    } else {
      notice('请手动选择并复制日志。');
    }
  };
}

$('restart-service').onclick = () => {
  if (!confirm('确认重启代理服务（vps-xray）？现有连接会短暂重连，网站不受影响。')) return;
  resetDiagHealthReport();
  work('正在重启代理服务', async () => {
    renderStatus(await perform('restart'));
  }, '代理服务已重启并恢复监听。');
};

$('sync-aaaa').onclick = () => {
  if (hosted) return;
  const host = hosts.find(h => h.id === selected);
  if (!host) return;
  work('正在核对主机公网 IPv6 和 DNSPod 域名', async () => {
    const target = await api('/api/dnspod', {op: 'preview_aaaa', host_id: host.id});
    if (!confirm(`将 ${target.fqdn} 的 AAAA 记录指向「${host.name}」的 ${target.target_ipv6}？域名节点随 DNS 生效切换，使用数字地址的设备需更新订阅。主域名和 node 的 A 记录不变。`)) return;
    const result = await api('/api/dnspod', {op: 'switch_aaaa', host_id: host.id, ...target});
    $('node-form').elements.ipv6_endpoint.value = result.fqdn;
    $('dnspod-records-preview').hidden = true;
    notice(`${result.fqdn} 的 AAAA 记录已回读核验。请保存设置以更新订阅入口。`);
  });
};

$('node-form').onsubmit = e => {
  e.preventDefault();
  const args = Object.fromEntries(new FormData(e.target));
  args.port = Number(args.port);
  if (current?.node?.ipv6_endpoint && !args.ipv6_endpoint.trim() &&
      !confirm('停用此节点的 IPv6 订阅入口？已配置的 DNS 记录会保留。')) return;
  work('正在验证并保存节点设置', async () => renderStatus(await perform('configure', args)), '设置已保存。地址或端口有变化时，请更新订阅或重新导入。');
};

$('user-form').onsubmit = e => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const name = fd.get('name');
  const note = fd.get('note') || '';
  const quota_gb = Number(fd.get('quota_gb') || 0);
  const expires_at = dateInputToUnix(fd.get('expires_date'));
  const max_online_ips = Math.max(0, Math.min(20, Math.trunc(Number(fd.get('max_online_ips') || 0))));
  const monitor = e.target.elements.monitor.checked;
  work('正在创建独立配置凭据', async () => {
    const res = await updateConfiguration('add_user', {name, note, quota_gb, expires_at, max_online_ips, monitor});
    e.target.reset();
    e.target.elements.quota_gb.value = 0;
    if (e.target.elements.max_online_ips) e.target.elements.max_online_ips.value = 0;
    e.target.elements.monitor.checked = true;
    notice('配置已创建' + hotReloadSuffix(res) + '，请点击「导入配置」获取连接信息。');
  });
};

$('edit-user-form').onsubmit = e => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const args = {
    user_id: fd.get('user_id'),
    name: fd.get('name'),
    note: fd.get('note') || '',
    quota_gb: Number(fd.get('quota_gb') || 0),
    expires_at: dateInputToUnix(fd.get('expires_date')),
    max_online_ips: Math.max(0, Math.min(20, Math.trunc(Number(fd.get('max_online_ips') || 0)))),
    monitor: e.target.elements.monitor.checked,
  };
  work('正在保存配置设置', async () => {
    const res = await updateConfiguration('update_user', args);
    $('edit-user-dialog').close();
    notice('配置信息已更新' + hotReloadSuffix(res) + '。');
  });
};
$('close-edit-user').onclick = $('cancel-edit-user').onclick = () => $('edit-user-dialog').close();
if ($('close-online-ips')) $('close-online-ips').onclick = () => $('online-ips-dialog').close();
if ($('done-online-ips')) $('done-online-ips').onclick = () => $('online-ips-dialog').close();
if ($('refresh-online-ips')) $('refresh-online-ips').onclick = () => fetchOnlineIpsModal();

function initializeEnrollment() {
  let pastedBandwidth = null;
  function fillHostForm(raw) {
    work('正在智能识别主机信息', async () => {
      let parsed;
      try { parsed = await api('/api/parse-host', {raw}); }
      catch (error) { showHostError(error.message); error.inline = true; throw error; }
      const form = $('host-form').elements;
      if (parsed.host && parsed.host !== form.host.value.trim()) {
        form.name.value = form.password.value = '';
        form.port.value = '22';
        form.user.value = 'root';
      }
      showHostError();
      resetHostFingerprint();
      if ((parsed.port && Number(form.port.value) !== parsed.port) || (parsed.user && form.user.value !== parsed.user)) form.password.value = '';
      if (parsed.host) form.host.value = parsed.host;
      pastedBandwidth = parsed.host && parsed.bandwidth_mbps
        ? {host: parsed.host, mbps: parsed.bandwidth_mbps} : null;
      if (parsed.port) form.port.value = parsed.port;
      if (parsed.user) form.user.value = parsed.user;
      if (parsed.password && !$('host-password-panel').hidden) form.password.value = parsed.password;
      if (parsed.host_key_fingerprint) form.host_key_fingerprint.value = parsed.host_key_fingerprint;
      updateHostAdvancedSummary();
      updateFingerprintCommand();
      syncEnrollmentGrant();
      const labels = {host: 'SSH 地址', port: '端口', user: '用户',
        password: '密码', host_key_fingerprint: 'SSH 指纹', bandwidth_mbps: '带宽'};
      const detected = parsed.detected.filter(key => labels[key]);
      $('parse-status').textContent = detected.length
        ? '已识别 ' + detected.map(key => labels[key]).join('、')
        : '未识别出明确字段，请检查粘贴文本。';
      if (parsed.password && $('host-password-panel').hidden) $('parse-status').textContent += ' 当前为密钥接入，已忽略密码。';
      $('vps-paste-input').value = '';
    }, '已填入表单，请核对指纹和登录信息。');
  }
  $('parse-host-btn').onclick = () => fillHostForm($('vps-paste-input').value);
  $('vps-paste-input').addEventListener('paste', event => {
    const text = event.clipboardData?.getData('text');
    if (!text?.trim()) return;
    event.preventDefault();
    $('vps-paste-input').value = text;
    fillHostForm(text);
  });
  $('clear-parse-btn').onclick = () => {
    pastedBandwidth = null;
    $('vps-paste-input').value = '';
    $('parse-status').textContent = '';
  };

  const authModes = [...document.querySelectorAll('[data-auth-mode]')];
  let scannedFingerprint = null;
  function showHostError(message = '', code) {
    $('host-form-error').hidden = !message;
    $('host-form-error').textContent = message;
    $('host-key-next').hidden = code !== 'ssh_password_unavailable';
  }
  function resetHostFingerprint() {
    $('host-form').elements.host_key_fingerprint.value = '';
    scannedFingerprint = null;
    $('confirm-host-fingerprint').checked = false;
    $('host-first-trust').hidden = true;
    $('host-fingerprint-status').textContent = '扫描只读取主机公钥。';
  }
  function updateFingerprintCommand() {
    const form = $('host-form').elements;
    const address = /^[A-Za-z0-9][A-Za-z0-9.:_-]*$/.test(form.host.value.trim()) ? form.host.value.trim() : '203.0.113.10';
    const port = Number(form.port.value) || 22;
    updateGuideVerifyCommand(document.querySelector('[data-guide-system][aria-pressed="true"]').dataset.guideSystem);
    $('host-fingerprint-command').textContent = `ssh-keyscan -T 8 -t ed25519 -p ${port} ${address} | ssh-keygen -lf -`;
  }
  for (const name of ['host', 'port']) $('host-form').elements[name].addEventListener('input', () => {
    $('host-form').elements.password.value = '';
    showHostError();
    resetHostFingerprint();
    updateFingerprintCommand();
    syncEnrollmentGrant();
  });
  $('host-form').elements.host_key_fingerprint.addEventListener('input', event => {
    const value = event.target.value;
    resetHostFingerprint();
    event.target.value = value;
  });
  function scanHostFingerprint() {
    const form = $('host-form').elements;
    if (!form.host.reportValidity() || !form.port.reportValidity()) return;
    const host = form.host.value.trim(), port = Number(form.port.value);
    showHostError();
    resetHostFingerprint();
    return work('正在获取 SSH 指纹', async () => {
      let result;
      try { result = await api('/api/hosts', {op: 'scan_fingerprint', host, port}); }
      catch (error) { showHostError(error.message); error.inline = true; throw error; }
      if (form.host.value.trim() !== host || Number(form.port.value) !== port) return;
      scannedFingerprint = result;
      form.host_key_fingerprint.value = result.fingerprint;
      $('host-first-trust').hidden = result.previously_trusted;
      $('host-fingerprint-status').textContent = result.previously_trusted
        ? '与已保存的主机指纹一致。' : '指纹已获取；请确认首次信任，再授权接入。';
    }, '已获取 SSH 指纹。');
  }
  $('scan-host-fingerprint').onclick = scanHostFingerprint;
  function updateHostAdvancedSummary() {
    const form = $('host-form').elements;
    $('host-advanced-summary').textContent = (form.user.value || 'root') + ' / ' + (form.port.value || '22');
  }
  for (const name of ['port', 'user']) {
    const field = $('host-form').elements[name];
    field.oninput = updateHostAdvancedSummary;
    field.addEventListener('invalid', () => { $('host-advanced').open = true; });
  }
  $('host-form').elements.user.addEventListener('input', () => { $('host-form').elements.password.value = ''; });
  function setHostAuthMode(mode) {
    const passwordMode = mode === 'password';
    const form = $('host-form').elements;
    $('host-password-panel').hidden = form.password.disabled = !passwordMode;
    $('host-key-panel').hidden = form.identity.disabled = passwordMode;
    form.identity.required = !passwordMode;
    if (!passwordMode) form.password.value = '';
    showHostError();
    $('connect-host').textContent = passwordMode ? '装钥并验证接入' : '验证密钥并接入';
    authModes.forEach(button => button.setAttribute('aria-pressed', String(button.dataset.authMode === mode)));
  }
  authModes.forEach(button => button.onclick = () => setHostAuthMode(button.dataset.authMode));
  $('continue-with-key').onclick = () => {
    setHostAuthMode('key');
    const field = $('host-form').elements.identity;
    (field.value ? field : $('generate-host-key')).focus();
  };
  if (document.body.dataset.controllerSystem === 'windows') {
    document.querySelector('[data-auth-mode="password"]').hidden = true;
    $('windows-enrollment-note').hidden = false;
  }
  setHostAuthMode('key');

  $('copy-host-fingerprint').onclick = async () => {
    const command = $('host-fingerprint-command');
    try {
      await navigator.clipboard.writeText(command.textContent);
      $('host-fingerprint-copy-status').textContent = '已复制指纹查询命令';
      notice('已复制，请在本地管理终端执行（无需登录 VPS）。');
    } catch {
      const selection = window.getSelection();
      if (selection) {
        const range = document.createRange();
        range.selectNodeContents(command);
        selection.removeAllRanges();
        selection.addRange(range);
      }
      notice('请选择并手动复制指纹查询命令。');
    }
  };

  $('generate-host-key').onclick = () => {
    const form = $('host-form').elements;
    if (form.identity.value.trim()) {
      notice('私钥路径已有内容，请先使用当前密钥。', true);
      return;
    }
    work('正在生成本机专用密钥', async () => {
      const key = await api('/api/hosts', {op: 'generate_key'});
      form.identity.value = key.identity;
      form.password.value = '';
      $('generated-host-public').value = key.public_key;
      $('generated-host-key').hidden = false;
      $('copy-host-public-status').textContent = '';
    }, '密钥已保存在本机，请将公钥授权到 VPS 后再连接。');
  };
  $('copy-host-public').onclick = async () => {
    const field = $('generated-host-public');
    const status = $('copy-host-public-status');
    try {
      await navigator.clipboard.writeText(field.value);
      status.textContent = '已复制公钥';
    } catch {
      field.select();
      status.textContent = '请手动复制公钥';
    }
  };

  $('host-form').onsubmit = e => {
    e.preventDefault();
    showHostError();
    const host = Object.fromEntries(new FormData(e.target));
    if (!host.host_key_fingerprint.trim()) { scanHostFingerprint(); return; }
    if (scannedFingerprint) {
      if (host.host.trim() !== scannedFingerprint.host || Number(host.port) !== scannedFingerprint.port ||
          host.host_key_fingerprint !== scannedFingerprint.fingerprint) {
        resetHostFingerprint();
        return showHostError('连接参数已变化，请重新获取指纹。');
      }
      if (!scannedFingerprint.previously_trusted && !$('confirm-host-fingerprint').checked) {
        $('confirm-host-fingerprint').focus();
        return showHostError('请先确认首次信任此指纹。');
      }
      host.fingerprint_source = 'scan';
      host.trust_on_first_use = true;
    }
    host.name = host.name.trim();
    if (pastedBandwidth?.host === host.host.trim()) host.bandwidth_mbps = pastedBandwidth.mbps;
    const automatic = !host.identity;
    if (!['first', 'add'].includes(enrollmentRole)) return showHostError('请等待网站检测完成。');
    const firstSite = enrollmentRole === 'first';
    const grant_panel_id = firstSite ? '' : $('enrollment-grant-panel').value;
    work(grant_panel_id ? '正在接入并授权公网面板' : automatic ? '正在核对指纹、安装公钥并验证密钥登录' : '正在核对指纹并验证密钥登录', async () => {
      let result;
      try { result = await api('/api/hosts', {host, grant_panel_id, enrollment_role: enrollmentRole}); }
      catch (error) {
        e.target.elements.password.value = '';
        showHostError(error.message, error.code);
        await loadHosts(selected).catch(() => {});
        error.inline = true;
        throw error;
      }
      const added = result.hosts[result.hosts.length - 1];
      e.target.reset();
      pastedBandwidth = null;
      e.target.querySelectorAll('details').forEach(details => { details.open = false; });
      resetHostFingerprint();
      updateFingerprintCommand();
      updateHostAdvancedSummary();
      $('generated-host-key').hidden = true;
      $('vps-paste-input').value = '';
      $('parse-status').textContent = '';
      hosts = result.hosts;
      pendingEnrollments = result.pending_enrollments || [];
      selected = added.id;
      saveSelectedHost(selected);
      resetUserFilters();
      resetDiagHealthReport();
      current = null;
      enrollmentResult = {id: added.id, firstSite};
      enrollStep = 'followup';
      renderHosts();
      renderEnrollmentRole();
      const grantNote = result.grant_result ? (result.grant_result.authorized ? '网站授权已验证。' : '网站授权失败，本机连接已保存。') : '';
      showEnrollmentNext('status', '已接入 ' + added.name + '。' + grantNote);
      try {
        const status = await perform('status');
        renderStatus(status);
        showEnrollmentNext(status.installed ? 'probe' : 'install', added.name + ' 已接入。' + grantNote +
          (status.installed ? '节点已安装，可以验证出口。' : '下一步可在此部署节点。'));
      } catch { /* Keep the status retry on the newly enrolled host. */ }
      $('host-workspace-nav').scrollIntoView({block: 'start'});
    }, '本机接入已保存。');
  };

}
if (!hosted) initializeEnrollment();

$('edit-host-form').onsubmit = e => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const body = {op: 'update', host_id: fd.get('host_id'), name: fd.get('name')};
  if (!hosted) {
    const siteId = websiteServerHost()?.id || '';
    if (siteId) body.sync_panel_id = siteId;
  }
  if (!$('edit-host-remote-fields').hidden) {
    body.host = fd.get('host');
    body.port = Number(fd.get('port'));
    body.user = fd.get('user');
  }
  work('正在更新主机信息', async () => {
    const res = await api('/api/hosts', body);
    hosts = res.hosts;
    renderHosts();
    if (current) renderStatus(current);
    if (hosted) await loadSubscriptionSources();
    $('edit-host-dialog').close();
    if (res.web_sync?.error) {
      notice('本机主机信息已保存，但同步至公网网站清单失败：' + res.web_sync.error, true);
    } else if (res.web_sync?.synced) {
      notice('主机信息已保存，并已同步至公网网站清单。');
    } else {
      notice('主机信息已保存。');
    }
  });
};
$('close-edit-host').onclick = $('cancel-edit-host').onclick = () => $('edit-host-dialog').close();

if ($('dnspod-form')) {
  $('dnspod-form').onsubmit = e => {
    e.preventDefault();
    if (hosted) return;
    const args = Object.fromEntries(new FormData(e.currentTarget));
    work('正在校验腾讯云 DNSPod 密钥权限', async () => {
      const res = await api('/api/dnspod', {
        op: 'save',
        secret_id: args.secret_id || '',
        secret_key: args.secret_key || '',
        domain: (args.domain || '').trim(),
      });
      $('dnspod-secret-key').value = '';
      dnspodEditing = false;
      renderDnspodPanel(res.status, res.records);
      notice('DNSPod 自动解析密钥已校验并保存至本机，可在上方执行「一键切换 DNS 并正式上线」。');
    });
  };
}
if ($('dnspod-test')) {
  $('dnspod-test').onclick = () => {
    if (hosted) return;
    work('正在从 DNSPod 读取当前权威解析记录', async () => {
      const res = await api('/api/dnspod', {op: 'test'});
      renderDnspodPanel(res.status, res.records);
      notice('已成功读取 DNSPod 权威解析记录。');
    });
  };
}
if ($('dnspod-edit')) {
  $('dnspod-edit').onclick = () => {
    dnspodEditing = !dnspodEditing;
    renderDnspodPanel(dnspodStatus);
    if (dnspodEditing) $('dnspod-secret-id')?.focus();
  };
}
if ($('dnspod-clear')) {
  $('dnspod-clear').onclick = () => {
    if (hosted || !confirm('确认从管理电脑本机清除已保存的 DNSPod API 密钥？清除后切流时将恢复为手动修改 DNS 模式。')) return;
    work('正在清除本机 DNSPod 密钥', async () => {
      const res = await api('/api/dnspod', {op: 'clear'});
      dnspodEditing = false;
      renderDnspodPanel(res.status, []);
      notice('已从本机清除 DNSPod API 密钥。');
    });
  };
}

if (hosted) {
  $('logout').onclick = async () => {
    try {
      await api('/api/logout', {});
      location.assign('/panel/login');
    } catch (error) {
      notice(error.message || '退出登录失败，请稍后重试。', true);
    }
  };
  $('password-form').onsubmit = e => {
    e.preventDefault();
    const form = e.currentTarget;
    const args = Object.fromEntries(new FormData(form));
    const feedback = $('password-error');
    feedback.hidden = true;
    work('正在更新管理员密码', async () => {
      try {
        await api('/api/password', args);
      } catch (error) {
        feedback.textContent = error.message;
        feedback.hidden = false;
        error.inline = true;
        throw error;
      }
      form.reset();
      location.assign('/panel/login');
    });
  };
  $('copy-subscription').onclick = () => copyShare(exported.subscription, '通用订阅地址已复制');
  $('copy-rules-url').onclick = () => copyShare(exported.rulesUrl, '规则链接已复制，请在 Shadowrocket「配置」页添加并启用');
  $('copy-mihomo-subscription').onclick = () => copyShare(exported.subscription + '?format=mihomo', 'Mihomo 订阅地址已复制');
  $('copy-singbox-subscription').onclick = () => copyShare(exported.subscription + '?format=singbox', 'Sing-box 订阅地址已复制');
  $('copy-wechat-invite').onclick = () => {
    const subUi = exported?.subscription_ui || (typeof activePanelPrefs === 'function' ? activePanelPrefs().subscription_ui : null);
    const invite = typeof buildWechatInviteText === 'function'
      ? buildWechatInviteText(exported.userName, exported.subscription, subUi)
      : `专属节点配置「${exported.userName}」：\n${exported.subscription}`;
    return copyShare(invite, '邀请文案已复制，请仅发送给配置使用者。');
  };
  $('reset-subscription').onclick = () => {
    if (!confirm('重置将同步更新受管副本的订阅链接。旧链接失效，已导入的节点仍可使用。如需断开，请停用该配置。')) return;
    work('正在重置订阅链接', async () => {
      const subscription = await perform('subscription_reset', {user_id: exported.userId}, exported.hostId);
      updateSubscriptionLinks(subscription.token);
      $('copy-status').textContent = '旧订阅地址已失效，请重新分享新地址';
    });
  };
  work('正在读取服务器状态', async () => {
    const response = await fetch('/panel/api/session');
    if (response.status === 401) { location.assign('/panel/login'); return; }
    const text = await response.text();
    let payload = null;
    try { payload = JSON.parse(text); } catch { payload = null; }
    if (!response.ok || !payload?.data?.csrf) {
      throw new Error(payload?.error || `无法建立会话（HTTP ${response.status}）`);
    }
    token = payload.data.csrf;
    await loadHosts();
    if (typeof loadPanelPrefs === 'function') await loadPanelPrefs();
    await refresh();
  });
} else if (!token) {
  notice('请从本机启动面板，并使用启动时打开的地址进入。', true);
  availability();
} else {
  work('正在连接受管主机', async () => { await loadHosts(); detectEnrollmentSites(); loadDnspodStatus(); if (typeof loadPanelPrefs === 'function') await loadPanelPrefs(); await refresh(); await recoverEnrollmentCore(); });
}

if (typeof bindPanelPrefsHandlers === 'function') bindPanelPrefsHandlers();
const userSearchInput = $('user-search-input');
const userSearchClear = $('user-search-clear');
if (userSearchInput) {
  userSearchInput.addEventListener('input', (e) => {
    userSearchQuery = e.target.value || '';
    if (userSearchClear) userSearchClear.hidden = !userSearchQuery;
    renderUsers();
  });
}
if (userSearchClear) {
  userSearchClear.onclick = () => {
    userSearchQuery = '';
    if (userSearchInput) {
      userSearchInput.value = '';
      userSearchInput.focus();
    }
    userSearchClear.hidden = true;
    renderUsers();
  };
}
const userStatusGroup = $('user-status-filter');
if (userStatusGroup) {
  const selectUserStatus = (btn) => {
    userStatusFilter = btn.dataset.userStatus || 'all';
    syncUserFilterControls();
    renderUsers();
  };
  userStatusGroup.querySelectorAll('[data-user-status]').forEach((btn) => {
    btn.addEventListener('click', () => selectUserStatus(btn));
  });
  if (typeof bindSegGroupKeyboard === 'function') {
    bindSegGroupKeyboard(userStatusGroup, '[data-user-status]', selectUserStatus);
  }
}
const usageUnitGroup = $('usage-unit-select');
if (usageUnitGroup) {
  if (typeof syncTrafficUnitControl === 'function') syncTrafficUnitControl();
  usageUnitGroup.querySelectorAll('[data-traffic-unit]').forEach((btn) => {
    btn.addEventListener('click', () => {
      setTrafficUnit(btn.dataset.trafficUnit);
      syncTrafficUnitViews();
    });
  });
  if (typeof bindSegGroupKeyboard === 'function') {
    bindSegGroupKeyboard(usageUnitGroup, '[data-traffic-unit]', (btn) => {
      setTrafficUnit(btn.dataset.trafficUnit);
      syncTrafficUnitViews();
    });
  }
}
if ($('usage-export-csv')) {
  $('usage-export-csv').onclick = exportUsageCsv;
}

$('usage-date-preset').addEventListener('change', () => { usageRange = 'selected'; renderUsageDashboard(); });
['usage-start-date', 'usage-end-date'].forEach(id => $(id).addEventListener('change', () => { $('usage-date-preset').value = 'custom'; usageRange = 'selected'; renderUsageDashboard(); }));

// A single timeout is scheduled only while the overview is visible.
const AUTO_REFRESH_KEY = 'overview-auto-refresh';
const autoRefreshGroup = $('overview-auto-refresh');
const VALID_AUTO_REFRESH = ['0', '30', '60', '300'];
const readonlyUnsupportedHosts = new Set();
let autoRefreshValue = '0';
let autoRefreshTimer = null, autoRefreshRunning = false;
try {
  const savedRefresh = localStorage.getItem(AUTO_REFRESH_KEY) || '0';
  if (VALID_AUTO_REFRESH.includes(savedRefresh)) autoRefreshValue = savedRefresh;
} catch {}
function syncAutoRefreshControl() {
  if (!autoRefreshGroup) return;
  autoRefreshGroup.dataset.value = autoRefreshValue;
  autoRefreshGroup.querySelectorAll('[data-refresh-sec]').forEach((btn) => {
    const active = btn.dataset.refreshSec === autoRefreshValue;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-pressed', String(active));
  });
}
function setAutoRefreshValue(next, {persist = true} = {}) {
  autoRefreshValue = VALID_AUTO_REFRESH.includes(String(next)) ? String(next) : '0';
  syncAutoRefreshControl();
  if (persist) {
    try { localStorage.setItem(AUTO_REFRESH_KEY, autoRefreshValue); } catch {}
  }
  scheduleOverviewRefresh();
}
syncAutoRefreshControl();
function isReadonlyUnsupportedError(error) {
  const msg = String(error?.message || '');
  return /不支持|unknown|unsupported|not allowed|操作不允许|无效操作|status_readonly/i.test(msg);
}
function isOverviewActive() {
  return ($('main')?.dataset.activeView || 'overview') === 'overview';
}
function scheduleOverviewRefresh() {
  clearTimeout(autoRefreshTimer); autoRefreshTimer = null;
  const seconds = Number(autoRefreshValue);
  if (!seconds) {
    if ($('overview-auto-status')) $('overview-auto-status').textContent = '';
    return;
  }
  if (selected && readonlyUnsupportedHosts.has(selected)) {
    if ($('overview-auto-status')) $('overview-auto-status').textContent = '自动刷新不可用：节点可能尚未支持只读查询。请更新节点或手动刷新。';
    return;
  }
  if (document.visibilityState === 'hidden' || !isOverviewActive() || autoRefreshRunning) return;
  autoRefreshTimer = setTimeout(async () => {
    autoRefreshTimer = null;
    if (document.visibilityState === 'hidden' || !isOverviewActive()) return;
    if (busy || document.body.dataset.busy === 'true' || !selected) { scheduleOverviewRefresh(); return; }
    if (readonlyUnsupportedHosts.has(selected)) return;
    autoRefreshRunning = true;
    const host = selected;
    const epoch = statusEpoch;
    let shouldReschedule = true;
    try {
      const status = await perform('status_readonly', {}, host);
      readonlyUnsupportedHosts.delete(host);
      if (host === selected && epoch === statusEpoch && !busy && document.body.dataset.busy !== 'true'
          && document.visibilityState !== 'hidden' && isOverviewActive()) {
        renderStatus(status);
      }
      if (host === selected && $('overview-auto-status')) $('overview-auto-status').textContent = '';
    } catch (error) {
      if (error?.code === 'unauthorized' || error?.status === 401) {
        shouldReschedule = false;
        if ($('overview-auto-status')) $('overview-auto-status').textContent = '登录已过期，请重新登录。';
      } else if (isReadonlyUnsupportedError(error)) {
        readonlyUnsupportedHosts.add(host);
        shouldReschedule = false;
        if (host === selected && $('overview-auto-status')) {
          $('overview-auto-status').textContent = '自动刷新不可用：节点可能尚未支持只读查询。请更新节点或手动刷新。';
        }
      } else if (host === selected && $('overview-auto-status')) {
        $('overview-auto-status').textContent = '自动刷新暂不可用（连接或网络异常），稍后将自动重试。';
      }
    } finally {
      autoRefreshRunning = false;
      if (shouldReschedule) scheduleOverviewRefresh();
    }
  }, seconds * 1000);
}
if (autoRefreshGroup) {
  autoRefreshGroup.querySelectorAll('[data-refresh-sec]').forEach((btn) => {
    btn.addEventListener('click', () => setAutoRefreshValue(btn.dataset.refreshSec));
  });
  if (typeof bindSegGroupKeyboard === 'function') {
    bindSegGroupKeyboard(autoRefreshGroup, '[data-refresh-sec]', (btn) => setAutoRefreshValue(btn.dataset.refreshSec));
  }
}
window.addEventListener('storage', (event) => {
  if (event.key !== AUTO_REFRESH_KEY && event.key !== null) return;
  let next = event.newValue;
  if (event.key === null) {
    try { next = localStorage.getItem(AUTO_REFRESH_KEY) || '0'; } catch { next = '0'; }
  }
  setAutoRefreshValue(next || '0', {persist: false});
});
document.addEventListener('visibilitychange', scheduleOverviewRefresh);
document.addEventListener('overview-view-change', scheduleOverviewRefresh);
document.addEventListener('overview-host-change', scheduleOverviewRefresh);
scheduleOverviewRefresh();

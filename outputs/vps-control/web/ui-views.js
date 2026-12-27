/* Host inventory cards, overview, configuration/users views, speed history, and shared dialogs. */
'use strict';
function renderHostedEnrollmentViews() {
  if (!hosted) return;
  const diagSelect = $('hosted-diag-host');
  if (diagSelect) {
    const prev = diagSelect.value;
    diagSelect.replaceChildren();
    const usable = hosts.filter(h => !h.revocation && !h.retirement && (!h.key_expires_at || h.key_expires_at * 1000 > Date.now()));
    if (!usable.length) {
      diagSelect.append(new Option('暂无可用已授权 VPS', ''));
    } else {
      usable.forEach(h => diagSelect.append(new Option(
        `${h.name} · ${h.host}${h.local ? '（网站本机）' : ''}`, h.id)));
      diagSelect.value = usable.some(h => h.id === prev) ? prev : usable[0].id;
    }
    const disabled = !usable.length;
    diagSelect.disabled = disabled;
    if ($('hosted-diag-status')) $('hosted-diag-status').disabled = disabled;
    if ($('hosted-diag-probe')) $('hosted-diag-probe').disabled = disabled;
  }
  const authList = $('hosted-authorized-list');
  if (authList) {
    authList.replaceChildren();
    if (!hosts.length) {
      authList.append(element('p', 'subtitle', '网站当前尚未收到任何受管 VPS 授权。请先在管理电脑启动本地面板接入并授权给本网站。'));
    } else {
      orderedHosts().forEach(h => {
        const card = element('div', 'hosted-auth-item');
        const info = element('div');
        const titleRow = element('div', 'host-title-row');
        titleRow.append(element('strong', '', h.name));
        titleRow.append(element('span', 'pill ' + (h.local ? 'neutral' : 'ready'), h.local ? '网站本机' : '已授权节点'));
        info.append(titleRow, element('small', '', `${h.host} · SSH ${h.port} · ${hostAccessStatusText(h)}`));
        const act = element('button', 'button secondary', '检查状态');
        act.type = 'button';
        act.onclick = () => {
          changeHost(h.id);
          view('overview');
        };
        card.append(info, act);
        authList.append(card);
      });
    }
  }
}

function retireHost(h, destroyed = false) {
  if (busy || h.local || h.id === websiteServerHost()?.id) return;
  if (destroyed && (hosted || enrollmentRole === 'checking' || detectedSites.includes(h.id))) return;
  const target = h.name + '（' + h.host + '）';
  const scope = hosted
    ? '仅清理网站端的主机记录、授权、测速记录和 SSH 指纹。管理电脑上的资料仍需在本地面板退役。'
    : '将清理网站授权、主机记录、托管密钥、测速记录、指纹、专属备份和已交接的独有快照。共享密钥会阻止退役。保留外部密钥与整站加密离机备份。';
  const warning = destroyed
    ? '仅限已在服务商处销毁的实例。将跳过该主机的远端撤权，连接超时请先重试正常退役。'
    : '此操作不会销毁服务商实例。';
  const action = destroyed ? '清理已销毁主机' : hosted ? '移除' : '退役';
  if (!confirm(`确认${action} ${target}？\n\n${scope}\n\n${warning}`)) return;
  const request = {op: 'delete', host_id: h.id};
  if (destroyed) {
    const address = prompt('再次确认实例已销毁。请输入完整主机地址 ' + h.host + ' 以清理资料。');
    if (address === null) return;
    if (address !== h.host) return notice('主机地址不匹配，未清理任何资料。', true);
    request.destroyed_host = address;
  } else if (!hosted && ['unknown', 'pending'].includes((h.revocation || h.retirement)?.state)) {
    const path = prompt('若上次撤销后响应丢失，可填写本机另一把已授权私钥的路径核对。留空用原钥重试。');
    if (path === null) return;
    if (path.trim()) request.verification_identity = path.trim();
  }
  work('正在' + action + '并清理资料', async () => {
    try {
      await api('/api/hosts', request);
    } catch (error) {
      await loadHosts(selected).catch(() => {});
      throw error;
    }
    history.replaceState(null, '', location.pathname + '#hosts');
    location.reload();
  });
}

function positionHostMenu(targetMore = null) {
  const more = (targetMore && targetMore.open ? targetMore : null) || document.querySelector('.host-more[open]');
  if (!more) return;
  const rect = more.querySelector('summary').getBoundingClientRect();
  const nav = document.querySelector('.sidebar nav');
  const bottom = getComputedStyle(nav).position === 'fixed' ? nav.getBoundingClientRect().top : innerHeight;
  const above = rect.top - document.querySelector('.toolbar').getBoundingClientRect().bottom - 10;
  const below = bottom - rect.bottom - 10;
  const menu = more.querySelector('div');
  more.classList.toggle('opens-up', menu.scrollHeight > below && above > below);
  menu.style.maxHeight = Math.max(above, below) + 'px';
}

let hostMenuResizeRaf = 0;
window.addEventListener('resize', () => {
  if (hostMenuResizeRaf) return;
  hostMenuResizeRaf = requestAnimationFrame(() => {
    hostMenuResizeRaf = 0;
    positionHostMenu();
  });
});
document.addEventListener('click', event => {
  const menu = document.querySelector('.host-more[open]');
  if (menu && !menu.contains(event.target)) menu.open = false;
});
document.addEventListener('keydown', event => {
  const menu = event.key === 'Escape' && document.querySelector('.host-more[open]');
  if (menu) {
    menu.open = false;
    menu.querySelector('summary').focus();
  }
});

function renderHosts() {
  renderEnrollmentRole();
  syncEnrollmentGrant();
  $('host-count').textContent = `${hosts.length} 台`;
  const siteServer = websiteServerHost();
  const siteLabel = $('site-server-name');
  siteLabel.textContent = siteServer
    ? siteServer.name
    : (!hosted && enrollmentRole === 'checking'
        ? '检测中…'
        : (!hosted && enrollmentRole === 'unknown' ? '检测异常（请刷新重试）' : '未检测到网站'));
  siteLabel.title = siteLabel.textContent;
  const siteHostChip = siteLabel.closest('.site-host-label');
  if (siteHostChip) siteHostChip.title = `网站服务器：${siteLabel.textContent}`;
  const sortedHosts = orderedHosts();
  const primarySiteId = siteServer?.id || null;
  const activeHost = sortedHosts.find(h => h.id === selected) || sortedHosts[0] || null;
  const multiHosts = sortedHosts.length > 1;
  if ($('overview-host-switch')) $('overview-host-switch').hidden = !multiHosts;
  if ($('settings-host-switch-label')) $('settings-host-switch-label').hidden = !multiHosts;
  if ($('overview-host-name')) {
    $('overview-host-name').textContent = activeHost ? activeHost.name : '尚未添加主机';
  }
  if ($('overview-host-meta')) {
    $('overview-host-meta').textContent = activeHost ? `${activeHost.host} · SSH ${activeHost.port}` : '';
  }
  if ($('overview-host-role')) {
    const roleEl = $('overview-host-role');
    if (activeHost) {
      const isSite = Boolean(activeHost.local || (primarySiteId && activeHost.id === primarySiteId));
      roleEl.hidden = false;
      roleEl.className = 'pill ' + (isSite ? 'ready' : 'neutral');
      roleEl.textContent = activeHost.local ? '网站本机' : (isSite ? '网站服务器' : '独立节点');
    } else {
      roleEl.hidden = true;
    }
  }
  if ($('overview-host-icon')) {
    const isSite = Boolean(activeHost && (activeHost.local || (primarySiteId && activeHost.id === primarySiteId)));
    $('overview-host-icon').classList.toggle('is-site', isSite);
  }
  for (const selId of ['overview-host-select', 'settings-host-select']) {
    const sel = $(selId);
    if (!sel) continue;
    sel.hidden = !multiHosts;
    sel.replaceChildren(...sortedHosts.map(item => {
      const isSite = Boolean(item.local || (primarySiteId && item.id === primarySiteId));
      const label = isSite ? `${item.name}（${item.local ? '网站本机' : '网站服务器'}）` : item.name;
      return new Option(label, item.id);
    }));
    if (sortedHosts.some(item => item.id === selected)) sel.value = selected;
    sel.title = sel.selectedOptions[0]?.textContent || '';
  }
  const migSource = migrationSourceHost();
  $('empty-hosts').hidden = hosts.length > 0;
  const prevTarget = $('migration-target').value;
  $('hosts-list').replaceChildren();
  $('migration-target').replaceChildren();
  $('offsite-backup-result').hidden = true;
  const initial = element('option', '', '请选择目标服务器');
  initial.value = '';
  $('migration-target').append(initial);
  sortedHosts.forEach(h => {
    const card = element('article', 'host-card');
    const avatar = element('span', 'avatar', [...h.name][0] || 'H');
    avatar.setAttribute('aria-hidden', 'true');
    card.append(avatar);
    const info = element('div');
    const titleRow = element('div', 'host-title-row');
    titleRow.append(element('h3', '', h.name));
    const isPrimarySite = !hosted && h.id === primarySiteId;
    if (h.local) titleRow.append(element('span', 'pill neutral', '网站本机'));
    else if (isPrimarySite) titleRow.append(element('span', 'pill ready', '网站服务器'));
    else if (!hosted && (detectedSites || []).includes(h.id) && h.id !== primarySiteId) titleRow.append(element('span', 'pill neutral', '旧网站（已迁出）'));
    const wa = !hosted ? h.web_access : null;
    const waExpired = Boolean(wa?.expires_at && wa.expires_at * 1000 <= Date.now());
    const waBelongs = !primarySiteId || !wa?.panel_id || wa.panel_id === primarySiteId;
    const waOk = Boolean(wa && wa.state === 'authorized' && !waExpired && !isPrimarySite && waBelongs);
    if (waOk) titleRow.append(element('span', 'pill ready', '公网已授权'));
    info.append(titleRow, element('p', '', h.host + ' · SSH ' + h.port + ' · ' + h.user));
    if (h.key_expires_at) info.append(element('p', '', '授权到期：' + new Date(h.key_expires_at * 1000).toLocaleString()));
    if (h.revocation) info.append(element('p', '', ({
      pending: '正在撤销',
      unknown: hosted ? '撤销状态未确认，请重试' : '撤销状态未确认，请重试或使用独立密钥复核',
      revoked: '远端已撤销，待完成清理',
    })[h.revocation.state]));
    if (wa && !waOk && !isPrimarySite && waBelongs) {
      info.append(element('p', '', '公网授权状态：' + (waExpired ? '已到期' : '待验证')));
    }
    const usageEntry = hosted
      ? (subscriptionSources?.usage_by_host || []).find(item => item.host_id === h.id)
      : (h.id === selected && current ? {
        host_id: h.id,
        name: h.name,
        state: current.installed ? (current.node?.monitor_enabled ? 'ok' : 'monitor_off') : 'not_installed',
        monitor_enabled: Boolean(current.node?.monitor_enabled),
        users: current.node?.users || [],
      } : null);
    if (usageEntry && usageEntry.state !== 'not_installed') {
      const monLabel = usageEntry.state === 'ok' ? '开启'
        : usageEntry.state === 'monitor_off' ? '已关闭'
          : usageEntry.state === 'unavailable' ? '暂时不可用'
            : usageEntry.state === 'unauthorized' ? '授权不可用' : '未知';
      info.append(element('p', 'host-monitor-status', '流量监测：' + monLabel));
    }
    card.append(info);

    const actions = element('div', 'host-actions');
    const selectBtn = element('button', 'button secondary', '查看运行状态');
    selectBtn.onclick = () => changeHost(h.id, true);
    actions.append(selectBtn);
    const more = element('details', 'host-more');
    more.ontoggle = () => {
      if (!more.open) return;
      document.querySelectorAll('.host-more[open]').forEach(other => {
        if (other !== more) other.open = false;
      });
      positionHostMenu(more);
    };
    const summary = element('summary', '', '更多');
    summary.setAttribute('aria-label', h.name + '的更多操作');
    const menu = element('div');
    more.append(summary, menu);
    const editBtn = element('button', 'text-button', '编辑');
    editBtn.onclick = () => { more.open = false; openEditHost(h); };
    menu.append(editBtn);
    const canManageMonitor = Boolean(usageEntry && (usageEntry.state === 'ok' || usageEntry.state === 'monitor_off') &&
      (!hosted || (subscriptionSources?.target_ids || []).includes(h.id)));
    if (canManageMonitor) {
      const nextMonitor = !usageEntry.monitor_enabled;
      const monBtn = element('button', 'text-button', nextMonitor ? '开启流量监测' : '关闭流量监测');
      monBtn.onclick = () => {
        more.open = false;
        if (!confirm(nextMonitor
          ? `确定为「${h.name}」开启流量与在线监测？这会重启该机代理服务（约 1 秒短暂重连）。`
          : `确定关闭「${h.name}」的流量与在线监测？已有累计数据会保留，代理服务将短暂重连。`)) return;
        work(nextMonitor ? `正在为 ${h.name} 开启流量监测` : `正在关闭 ${h.name} 流量监测`, async () => {
          const result = await perform('set_monitoring', {enabled: nextMonitor}, h.id);
          if (h.id === selected) renderStatus(result);
          if (hosted) await loadSubscriptionSources();
          else renderHosts();
        }, nextMonitor ? `已为 ${h.name} 开启流量监测。` : `已关闭 ${h.name} 流量监测。`);
      };
      menu.append(monBtn);
      const hasHostUsage = Boolean(usageEntry.users?.some(u => u.usage?.uplink || u.usage?.downlink));
      if (usageEntry.monitor_enabled || hasHostUsage) {
        const resetHostBtn = element('button', 'text-button', '清空用量记录');
        resetHostBtn.onclick = () => {
          more.open = false;
          if (!confirm(`确认将「${h.name}」全部配置的累计与分时流量记录清零？`)) return;
          work(`正在清零 ${h.name} 用量记录`, async () => {
            const result = await perform('reset_usage', {}, h.id);
            if (h.id === selected) renderStatus(result);
            if (hosted) await loadSubscriptionSources();
            else renderHosts();
          }, `已清空 ${h.name} 的用量记录。`);
        };
        menu.append(resetHostBtn);
      }
    }
    const panel = (!hosted && !isPrimarySite && waBelongs) ? hosts.find(item => item.id === h.web_access?.panel_id) : null;
    if (panel) {
      const renew = element('button', 'text-button', waOk ? '重新验证网站授权' : '重试网站授权');
      renew.onclick = () => {
        more.open = false;
        if (!confirm('为「' + panel.name + '」重新验证到「' + h.name + '」的网站授权？')) return;
        work('正在验证网站授权', async () => {
          try { await api('/api/action', {host_id: panel.id, action: 'grant_web_access', args: {target_id: h.id}}); }
          finally { await loadHosts(selected); }
        }, '网站已验证连接，网站授权长期有效。');
      };
      if (waOk) menu.append(renew);
      else actions.append(renew);
      const revokeBtn = element('button', 'text-button danger', '撤销网站授权');
      revokeBtn.onclick = () => {
        more.open = false;
        if (!confirm('确认撤销「' + panel.name + '」对「' + h.name + '」的网站授权？撤销后公网面板和跨机订阅无法再更新此 VPS（已分配的个人订阅需先切换目标 VPS）。')) return;
        work('正在撤销网站授权', async () => {
          try { await api('/api/action', {host_id: panel.id, action: 'revoke_web_access', args: {target_id: h.id}}); }
          finally { await loadHosts(selected); }
        }, '已撤销网站对该主机的访问授权。');
      };
      menu.append(revokeBtn);
    }
    if (!hosted && !h.local && !isPrimarySite && !panel) {
      const grantBtn = element('button', 'text-button', '授权网站管理');
      grantBtn.onclick = () => {
        more.open = false;
        if (!confirm('确认授权公网控制台管理「' + h.name + '」的节点与订阅？（仅限来源 IP，长期有效，可随时撤销）')) return;
        work('正在核验公网控制台并授权', async () => {
          const r = await api('/api/enrollment-sites', {});
          const sites = r.sites || [];
          if (!sites.length) throw new Error('本机尚未识别已部署公网控制台的主机，无法授权；请先在「备份与迁移」部署网站。');
          const websiteId = sites.find(id => id !== h.id);
          if (!websiteId) throw new Error('「' + h.name + '」为网站本机，无需对自身授权；请选择其他已接入 VPS。');
          const res = await api('/api/action', {host_id: websiteId, action: 'grant_web_access', args: {target_id: h.id}});
          if (!res.authorized) throw new Error('网站授权未完成：' + (res.error || '未知错误'));
          await loadHosts(selected);
        }, '已授予公网控制台受限管理权限（限来源 IP、长期有效，可于本机撤销）。');
      };
      menu.append(grantBtn);
    }
    if (!h.local && !isPrimarySite) {
      const label = h.revocation ? '重试撤销 / 清理' : hosted ? '移除并清理' : '退役并清理';
      const delBtn = element('button', 'text-button danger', label);
      delBtn.onclick = () => { more.open = false; retireHost(h); };
      menu.append(delBtn);
      if (!hosted && enrollmentRole !== 'checking' && !detectedSites.includes(h.id)) {
        const offline = element('button', 'text-button danger', '已销毁主机清理');
        offline.onclick = () => { more.open = false; retireHost(h, true); };
        menu.append(offline);
      }
    }
    actions.append(more);
    card.append(actions);
    $('hosts-list').append(card);

    if (h.id !== migSource?.id) {
      const option = element('option', '', h.name + ' · ' + h.host);
      option.value = h.id;
      $('migration-target').append(option);
    }
  });
  const keptTarget = prevTarget && hosts.some(h => h.id === prevTarget && h.id !== migSource?.id);
  if (keptTarget) {
    $('migration-target').value = prevTarget;
  } else {
    resetMigrationPreview();
  }
  $('migration-source').textContent = migSource?.name || '尚未识别网站服务器';
  if ($('settings-host-label')) {
    $('settings-host-label').textContent = activeHost ? `当前主机：${activeHost.name} · ` : '';
  }
  $('host-recovery').hidden = pendingEnrollments.length === 0;
  $('pending-hosts').replaceChildren();
  for (const pending of pendingEnrollments) {
    const card = element('article', 'host-pending');
    const revoked = pending.state === 'revoked';
    const checked = pending.has_verifier || revoked;
    card.append(element('h3', '', pending.name), element('p', '', pending.host + ' · SSH ' + pending.port + (pending.registered_id
      ? revoked ? ' · 已登记，保留原密钥，仅清理已撤销记录' : ' · 已登记，重连核实后仅清理重复记录' : revoked
      ? ' · 公钥已核对，待清理记录' : checked ? ' · 可用已登记的连接核对公钥' : ' · 授权结果未确认')));
    const controls = element('div', 'host-actions');
    const actions = revoked ? [['revoke_enrollment', '清理已撤销记录']] :
      pending.registered_id ? [['resume_enrollment', '重连并清理重复记录']] : [['revoke_enrollment', '核对并清理记录']];
    if (!checked && !pending.registered_id && !hosted) actions.unshift(['resume_enrollment', '重连并保存主机']);
    if (hosted) { card.append('请在管理电脑核对历史授权。'); $('pending-hosts').append(card); continue; }
    for (const [op, label] of actions) {
      const button = element('button', 'button secondary', label);
      button.onclick = () => {
        let verification_identity;
        if (op === 'revoke_enrollment') {
          const question = revoked ? (pending.registered_id ? '只清理本地重复记录，保留已登记主机和密钥？'
            : '清理已撤销的本地记录及其专用密钥？') : '在线核对并撤销这次接入授权？失败会保留密钥与记录。';
          if (!confirm(question)) return;
          if (!checked) {
            verification_identity = prompt('可选：填写本机另一把已授权私钥的路径。留空使用本次密钥。');
            if (verification_identity === null) return;
            verification_identity = verification_identity.trim();
          }
        }
        work('正在' + label, async () => {
          let res;
          try { res = await api('/api/hosts', {op, journal:pending.journal, registered_id: pending.registered_id, verification_identity}); }
          catch (error) { await loadHosts(selected).catch(() => {}); throw error; }
          hosts = res.hosts;
          pendingEnrollments = res.pending_enrollments || [];
          if (op === 'resume_enrollment') { selected = pending.registered_id || hosts.at(-1)?.id || ''; saveSelectedHost(selected); resetUserFilters(); resetDiagHealthReport(); current = null; }
          renderHosts();
          if (op === 'resume_enrollment') {
            try { await refresh(); }
            catch (error) { throw new Error('主机已登记。读取运行状态时发生错误：' + error.message); }
          }
        }, label + '已完成。');
      };
      controls.append(button);
    }
    card.append(controls);
    $('pending-hosts').append(card);
  }
  renderHostedEnrollmentViews();
}

function renderStatus(data) {
  current = data;
  const n = data.node;
  const monitorOn = Boolean(n?.monitor_enabled);

  $('state-pill').textContent = data.active ? '服务运行中' : data.installed ? '服务未运行' : '尚未部署';
  $('state-pill').className = 'pill ' + (data.active ? 'ready' : 'neutral');

  if (data.cert) {
    $('cert-pill').hidden = false;
    $('cert-pill').textContent = `证书剩余 ${data.cert.days_left} 天`;
    $('cert-pill').className = 'pill ' + (data.cert.days_left < 21 ? 'warn' : 'ready');
  } else {
    $('cert-pill').hidden = true;
  }

  $('connection-icon').classList.toggle('ready', data.active);
  $('node-title').textContent = data.active ? '节点已就绪' : data.installed ? '检查节点服务' : '尚未部署代理节点';
  $('node-detail').textContent = n ? 'VLESS / REALITY · TCP ' + n.port : '一键安装核心并生成独立连接凭据';
  $('route-node').textContent = hosts.find(h => h.id === selected)?.name || 'VPS 节点';
  $('route-endpoint').textContent = n ? n.endpoint : '尚未部署';
  $('protocol-label').textContent = n?.version ? 'Xray ' + n.version : '配置保存于目标主机';

  const memPct = data.memory_total > 0 ? Math.min(100, Math.max(0, (data.memory_used || 0) / data.memory_total * 100)) : 0;
  const diskPct = data.disk_total > 0 ? Math.min(100, Math.max(0, (data.disk_used || 0) / data.disk_total * 100)) : 0;
  $('memory-value').textContent = formatStorageBytes(data.memory_used);
  $('memory-total').textContent = '/ ' + formatStorageBytes(data.memory_total);
  $('memory-bar').value = memPct;
  $('disk-value').textContent = formatStorageBytes(data.disk_used);
  $('disk-total').textContent = '/ ' + formatStorageBytes(data.disk_total);
  $('disk-bar').value = diskPct;

  const users = n?.users || [];
  $('user-count').textContent = n ? users.filter(u => u.enabled).length : '0';

  const totalTraffic = users.reduce((acc, u) => acc + (u.usage?.uplink || 0) + (u.usage?.downlink || 0), 0);
  const totalUp = users.reduce((acc, u) => acc + (u.usage?.uplink || 0), 0);
  const totalDown = users.reduce((acc, u) => acc + (u.usage?.downlink || 0), 0);
  const l24Total = data.usage_summary?.last_24h?.total || 0;
  $('traffic-total').textContent = monitorOn || totalTraffic > 0 ? formatBytes(totalTraffic) : '未开启';
  $('traffic-detail').textContent = monitorOn
    ? `近 24h ${formatBytes(l24Total)} · ↑ ${formatBytes(totalUp)} / ↓ ${formatBytes(totalDown)}`
    : (totalTraffic > 0 ? '已有历史累计（当前暂停监测）' : '可在「主机管理」中开启');

  if (monitorOn && users.some(u => u.usage?.sample_ok === false)) {
    $('traffic-detail').textContent = '采样未完成，仅显示历史累计';
    if (!totalTraffic) $('traffic-total').textContent = '—';
  }

  const loadVal = Number(data.load);
  $('os-label').textContent = (data.os || 'Linux') + ' · 系统负载 ' + (Number.isFinite(loadVal) ? loadVal.toFixed(2) : '—');
  $('uptime-pill').textContent = formatUptime(data.uptime_seconds);
  $('network-cc').textContent = (data.network?.congestion_control || '未知').toUpperCase();
  renderInfraStatus(data.infra);
  if ($('speed-stack')) {
    const hasIpv6 = Boolean(n && (n.ipv6_endpoint || n.public_ipv6));
    $('speed-stack').hidden = !hasIpv6;
    if (!hasIpv6) $('speed-stack').value = 'ipv4';
  }
  $('optimize').textContent = data.network?.congestion_control === 'bbr' ? 'BBR 已启用' : '启用 BBR 优化';
  $('host-dot').className = 'tiny-dot';
  $('updated-time').textContent = '更新于 ' + new Date().toLocaleTimeString('zh-CN', {hour: '2-digit', minute: '2-digit'});

  for (const key of ['endpoint', 'port', 'sni', 'ipv6_endpoint']) $('node-form').elements[key].value = n?.[key] ?? '';
  if (typeof syncNodeAutomationForm === 'function') syncNodeAutomationForm();
  if (typeof syncOutboundRoutingForm === 'function') syncOutboundRoutingForm();
  if (typeof syncXrayCoreCard === 'function') syncXrayCoreCard();
  renderHosts();
  renderConfiguration();
  availability();
}

function renderInfraStatus(infra) {
  const panel = $('infra-panel');
  if (!panel) return;
  if (!infra || !infra.present) {
    panel.hidden = true;
    return;
  }
  panel.hidden = false;
  const containers = Array.isArray(infra.containers) ? infra.containers : [];
  const byName = name => containers.find(c => c && c.name === name) || null;
  const formatContainer = item => {
    if (!item) return {text: infra.docker_active ? '未运行' : 'Docker 停用', detail: ''};
    const stateMap = {running: '运行中', exited: '已退出', restarting: '重启中', missing: '未创建', paused: '已暂停'};
    const text = stateMap[item.state] || item.state || '未知';
    const health = item.health && item.health !== 'none' ? `健康状态：${item.health}` : (item.ok ? '容器状态正常' : '请检查容器日志');
    return {text, detail: health};
  };
  const caddyItem = byName('infra-caddy');
  const isCaddyMode = infra.mode === 'caddy' || Boolean(caddyItem);
  const subtitle = $('infra-subtitle');
  if (subtitle) {
    subtitle.textContent = isCaddyMode
      ? '过渡态（含 Caddy）：容器运行状态、密码库证书与定时任务'
      : '宿主机 Nginx + Certbot 统一接入：容器、密码库证书与定时任务状态';
  }
  if (isCaddyMode) {
    const caddy = formatContainer(caddyItem);
    $('infra-mode-state').textContent = `Caddy 过渡态（${caddy.text}）`;
    $('infra-mode-detail').textContent = caddy.detail || '可迁移归并至宿主机 Nginx';
  } else {
    const okCount = containers.filter(c => c && c.ok).length;
    $('infra-mode-state').textContent = 'Nginx + Certbot';
    $('infra-mode-detail').textContent = infra.docker_active
      ? `宿主机统一代理 · ${okCount}/${containers.length} 个容器正常`
      : 'Docker 服务未运行';
  }
  const vault = formatContainer(byName('infra-vaultwarden'));
  $('infra-vault-state').textContent = vault.text;
  $('infra-vault-detail').textContent = vault.detail;

  const vaultCert = infra.vault_cert;
  let certWarn = Boolean(vaultCert && Number.isFinite(Number(vaultCert.days_left)) && Number(vaultCert.days_left) <= 14);
  if (vaultCert && Number.isFinite(Number(vaultCert.days_left))) {
    $('infra-vault-cert').textContent = `剩余 ${vaultCert.days_left} 天`;
  } else {
    $('infra-vault-cert').textContent = infra.active ? '未读取' : '等待启动';
  }
  const certSource = vaultCert && vaultCert.source === 'caddy' ? '（Caddy）' : '';
  $('infra-vault-domain').textContent = `${infra.vault_domain || '未配置'}${certSource}`;

  const extraList = $('infra-apps-list');
  if (extraList) {
    extraList.replaceChildren();
    const extraContainers = containers.filter(c => c && c.name && c.name !== 'infra-vaultwarden' && c.name !== 'infra-caddy');
    const allDomains = Array.isArray(infra.domains) ? infra.domains : [];
    const extraDomains = allDomains.filter(d => d && d.domain && d.domain !== (infra.vault_domain || ''));
    const domainByKey = new Map();
    extraDomains.forEach(d => {
      if (d.name) domainByKey.set(String(d.name).toLowerCase(), d);
      const sub = String(d.domain).split('.')[0].toLowerCase();
      domainByKey.set(sub, d);
    });
    const usedDomains = new Set();
    const rows = [];
    extraContainers.forEach(c => {
      const info = formatContainer(c);
      const shortName = String(c.name).replace(/^infra-/, '');
      const aliasMap = {ntfy: 'notify', goatcounter: 'stats'};
      const domEntry = domainByKey.get(shortName.toLowerCase()) || domainByKey.get(aliasMap[shortName.toLowerCase()] || '');
      let certNote = info.detail;
      let rowWarn = false;
      if (domEntry) {
        usedDomains.add(domEntry.domain);
        const days = domEntry.cert && Number.isFinite(Number(domEntry.cert.days_left)) ? Number(domEntry.cert.days_left) : null;
        if (days !== null && days <= 14) {
          certWarn = true;
          rowWarn = true;
        }
        certNote = `${domEntry.domain} · ${days !== null ? `证书剩余 ${days} 天` : '证书未读取'}`;
      }
      rows.push({
        title: c.name,
        detail: certNote,
        pillText: c.ok ? (rowWarn ? '证书临期' : info.text) : info.text,
        pillCls: !c.ok ? 'danger' : (rowWarn ? 'warn' : 'ready'),
      });
    });
    extraDomains.forEach(d => {
      if (usedDomains.has(d.domain)) return;
      const days = d.cert && Number.isFinite(Number(d.cert.days_left)) ? Number(d.cert.days_left) : null;
      const rowWarn = days !== null && days <= 14;
      if (rowWarn) certWarn = true;
      rows.push({
        title: d.domain,
        detail: days !== null ? `托管域名证书剩余 ${days} 天` : '托管域名证书未读取',
        pillText: rowWarn ? '证书临期' : (days !== null ? `剩余 ${days} 天` : '待核对'),
        pillCls: rowWarn ? 'warn' : (days !== null ? 'ready' : 'neutral'),
      });
    });
    rows.forEach(r => {
      const chip = element('div', 'infra-app-chip');
      const meta = element('div', 'infra-app-chip-meta');
      meta.append(element('strong', '', r.title), element('small', '', r.detail));
      chip.append(meta, element('span', 'pill ' + r.pillCls, r.pillText));
      extraList.append(chip);
    });
    extraList.hidden = rows.length === 0;
  }

  const backupOk = Boolean(infra.backup_timer_active);
  const certbotOk = Boolean(infra.certbot_timer_active);
  $('infra-timers-state').textContent = backupOk ? '每日备份已启用' : '每日备份未运行';
  $('infra-timers-detail').textContent = `证书续签：${certbotOk ? '已启用' : '未启用'}`;

  const pill = $('infra-pill');
  if (!infra.active) {
    pill.textContent = '存在异常';
    pill.className = 'pill danger';
  } else if (certWarn || !backupOk) {
    pill.textContent = certWarn ? '证书临期' : '备份待核对';
    pill.className = 'pill warn';
  } else {
    pill.textContent = '运行正常';
    pill.className = 'pill ready';
  }
}

function renderConfiguration() {
  const source = hosts.find(host => host.id === configurationHostId());
  $('configuration-source').hidden = !source || hosted;
  $('configuration-source').textContent = source ? source.name : '';
  renderUsageDashboard();
  renderUsers();
}

function renderSubscriptionVps(info, user) {
  const route = () => subscriptionSources.routes[user.id];
  const defaultId = subscriptionSources.default_host_id;
  const defaultHost = hosts.find(h => h.id === defaultId);
  const committed = () => route()?.host_id || 'inherit';
  const targetHosts = hosts.filter(h => subscriptionSources.target_ids.includes(h.id));
  const sel = element('select', 'user-server-select');
  sel.setAttribute('aria-label', user.name + ' 的订阅 VPS');
  const inheritOption = new Option(defaultHost ? `默认・${defaultHost.name}` : '默认', 'inherit');
  inheritOption.disabled = !targetHosts.some(h => h.id === defaultId);
  sel.append(inheritOption);
  if (committed() === defaultId) {
    sel.append(new Option('固定・' + (defaultHost?.name || '当前默认 VPS'), defaultId));
  }
  for (const host of targetHosts) {
    if (host.id !== defaultId) sel.append(new Option(host.name, host.id));
  }
  if (committed() !== 'inherit' && committed() !== defaultId && !targetHosts.some(h => h.id === route().host_id)) {
    const unavailable = new Option('当前 VPS 不可用', route().host_id);
    unavailable.disabled = true;
    sel.append(unavailable);
  }
  sel.value = committed();
  sel.disabled = !targetHosts.length;
  const msg = element('small', 'user-server-result');
  msg.setAttribute('role', 'status');
  msg.hidden = true;
  sel.onchange = () => {
    const previous = committed(), next = sel.value;
    sel.value = previous;
    if (busy || next === previous) return;
    const inherit = next === 'inherit';
    msg.classList.remove('error');
    msg.hidden = false;
    msg.textContent = '正在验证所选 VPS…';
    work('正在切换订阅 VPS', async () => {
      try {
        const published = await perform('publish_subscription', {
          target_id: inherit ? defaultId : next, user_id: user.id, inherit,
        }, configurationHostId(user.id));
        if (published.route) subscriptionSources.routes[user.id] = published.route;
        else delete subscriptionSources.routes[user.id];
      } catch (error) {
        sel.value = previous;
        msg.classList.add('error');
        msg.textContent = '切换失败。' + error.message;
        return;
      }
      try {
        await loadSubscriptionSources();
        notice(user.enabled ? '已保存。请在设备上更新原订阅。' : '已保存。启用后请在设备上更新原订阅。');
      } catch {
        renderUsers();
        notice('订阅已保存，暂时无法刷新用量。请稍后刷新页面核对。', true);
      }
    });
  };
  const wrap = element('label', 'user-server');
  wrap.append(element('span', '', '订阅 VPS'), sel);
  info.append(wrap, msg);
}

function subscriptionUsage(user) {
  const hostId = hosted ? subscriptionSources.routes[user.id]?.host_id || subscriptionSources.default_host_id : selected;
  const assigned = hosted && hostId !== subscriptionSources.default_host_id;
  let account = user;
  let monitorOn = configurationStatus()?.node?.monitor_enabled;
  if (assigned) {
    const entry = subscriptionSources.usage_by_host?.find(item => item.host_id === hostId);
    if (!entry || !['ok', 'monitor_off'].includes(entry.state)) {
      return {hostId, canReset: false, note: '当前订阅 VPS 不可用，无法确认用量和在线状态'};
    }
    account = entry.users.find(item => item.id === user.id);
    if (!account || account.enabled !== user.enabled) return {hostId, canReset: false, note: '订阅 VPS 的配置未同步，无法确认用量和在线状态'};
    monitorOn = entry.monitor_enabled && entry.state === 'ok';
  }
  const enforcedSuspended = Boolean(account.enforced_suspended);
  const enforcedReason = account.enforced_reason || '';
  if (!monitorOn || account.monitor === false) {
    const note = monitorOn ? '已关闭该配置监测' : '此主机未开启流量监测';
    return {hostId, canReset: true, note, history: assigned ? null : account.usage, enforcedSuspended, enforcedReason};
  }
  if (!account.usage) return {hostId, canReset: false, note: '暂时无法确认用量和在线状态', enforcedSuspended, enforcedReason};
  if (account.usage.sample_ok === false) {
    return {hostId, canReset: false, note: '采样未完成，在线状态未知', history: account.usage, enforcedSuspended, enforcedReason};
  }
  return {hostId, canReset: true, usage: account.usage, quotaExceeded: account.quota_exceeded, enforcedSuspended, enforcedReason};
}

function renderPendingDeletion(uid, route, user) {
  const row = element('div', 'user-row');
  const info = element('div', 'user-meta');
  const source = hosts.find(h => h.id === route.source_id);
  const label = user?.name || subscriptionSources.usage_by_host
    ?.find(item => item.host_id === route.host_id)?.users.find(u => u.id === uid)?.name;
  info.append(element('strong', '', label || '配置删除待确认'),
    element('small', '', '订阅已暂停分发。请恢复连接后重试，确认所有受管副本已删除。'));
  const ops = element('div', 'user-actions');
  const retry = element('button', 'text-button danger', '重试删除');
  retry.onclick = () => {
    const subject = label ? '「' + label + '」' : '该待删除配置';
    if (!confirm('继续从「' + (source?.name || '订阅源') + '」及受管副本删除' + subject + '？此操作无法撤销。')) return;
    work('正在核对删除结果', () => updateConfiguration('delete_user', {user_id: uid}), '删除已确认。');
  };
  ops.append(retry);
  row.append(element('span', 'avatar', '!'), info, ops);
  $('users-list').append(row);
}

function syncUserFilterControls() {
  const input = $('user-search-input');
  if (input && input.value !== userSearchQuery) input.value = userSearchQuery;
  const clearBtn = $('user-search-clear');
  if (clearBtn) clearBtn.hidden = !userSearchQuery;
  const group = $('user-status-filter');
  if (group) {
    group.dataset.value = userStatusFilter;
    group.querySelectorAll('[data-user-status]').forEach((btn) => {
      const active = btn.dataset.userStatus === userStatusFilter;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', String(active));
    });
  }
}

function resetUserFilters() {
  userSearchQuery = '';
  userStatusFilter = 'all';
  syncUserFilterControls();
}

function renderUsers() {
  const node = configurationStatus()?.node;
  const users = node?.users || [];
  const totalCount = users.length;
  const enabledCount = users.filter(enabledConfiguration).length;
  $('users-badge').textContent = `${enabledCount}/${totalCount} 份已启用`;
  syncUserFilterControls();
  $('users-list').replaceChildren();
  for (const [uid, route] of Object.entries(hosted && subscriptionSources ? subscriptionSources.routes : {})) {
    if (route.deleting) renderPendingDeletion(uid, route, users.find(u => u.id === uid));
  }
  const activeUsers = users.filter(user => !pendingDeletion(user.id));
  const countEl = $('users-filter-count');
  if (!users.length && !$('users-list').children.length) {
    if (countEl) countEl.textContent = '显示 0 / 0 位用户';
    $('users-list').append(element('p', 'subtitle', hosted && !subscriptionSources
      ? '正在读取公网订阅分配…' : '部署节点后，在这里添加和分享配置。'));
    return;
  }

  const query = userSearchQuery.trim().toLowerCase();
  const entries = activeUsers.map(user => {
    const sub = subscriptionUsage(user);
    const isEnforcedSuspended = Boolean(sub.enforcedSuspended ?? user.enforced_suspended);
    const isOnline = Boolean(user.enabled && !isEnforcedSuspended && sub.usage?.online > 0);
    const isDisabled = !user.enabled;
    const isSuspended = Boolean(user.enabled && isEnforcedSuspended);
    return {user, sub, isEnforcedSuspended, isOnline, isDisabled, isSuspended};
  });
  const filteredEntries = entries.filter(({user, isOnline, isDisabled, isSuspended}) => {
    if (query) {
      const nameHit = String(user.name || '').toLowerCase().includes(query);
      const noteHit = String(user.note || '').toLowerCase().includes(query);
      if (!nameHit && !noteHit) return false;
    }
    if (userStatusFilter === 'online') return isOnline;
    if (userStatusFilter === 'disabled') return isDisabled;
    if (userStatusFilter === 'suspended') return isSuspended;
    return true;
  });
  if (countEl) {
    countEl.textContent = `显示 ${filteredEntries.length} / ${activeUsers.length} 位用户`;
  }
  if (activeUsers.length > 0 && filteredEntries.length === 0) {
    const emptyBox = element('div', 'users-filter-empty');
    emptyBox.append(element('p', 'subtitle', '当前筛选条件下暂无匹配用户'));
    const resetBtn = element('button', 'button secondary', '重置筛选');
    resetBtn.id = 'users-filter-reset';
    resetBtn.onclick = () => {
      resetUserFilters();
      renderUsers();
    };
    emptyBox.append(resetBtn);
    $('users-list').append(emptyBox);
    return;
  }

  filteredEntries.forEach(({user, sub, isEnforcedSuspended}) => {
    const {hostId, canReset, usage, history, note, quotaExceeded, enforcedReason} = sub;
    const suspendReason = enforcedReason || user.enforced_reason || '';
    const totals = usage || history;
    const total = (totals?.uplink || 0) + (totals?.downlink || 0);
    const row = element('div', 'user-row');
    row.append(element('span', 'avatar', [...user.name][0] || '?'));

    const info = element('div', 'user-meta');
    const titleLine = element('div', 'user-title-line');
    titleLine.append(element('strong', '', user.name));
    if (user.note) titleLine.append(element('span', 'user-note-inline', user.note));
    if (!user.enabled) titleLine.append(element('span', 'tag-pill off', '已停用'));
    if (user.enabled && isEnforcedSuspended) {
      titleLine.append(element(
        'span',
        'tag-pill off',
        suspendReason === 'expired' ? '已到期自动熔断' : '已超额自动熔断'
      ));
    }
    if (user.quota_gb > 0) {
      titleLine.append(element('span', 'tag-pill' + (quotaExceeded ? ' off' : ''), `配额 ${user.quota_gb} GB`));
    }
    if (Number(user.max_online_ips || 0) > 0) {
      titleLine.append(element('span', 'tag-pill', `IP 上限 ${Number(user.max_online_ips)}`));
    }
    if (user.expires_at) {
      const remaining = user.expires_at * 1000 - Date.now();
      const days = Math.ceil(remaining / 86400000);
      titleLine.append(element('span', 'tag-pill' + (remaining <= 0 ? ' off' : days <= 7 ? ' warn' : ''),
        remaining <= 0 ? '已到期' : `剩 ${days} 天`));
    }
    if (user.enabled && !isEnforcedSuspended && usage?.online > 0) {
      titleLine.append(element('span', 'tag-pill online', `${usage.online} 设备在线`));
    }
    info.append(titleLine);

    let subText = !user.enabled
      ? '已停用 · 无法建立新连接'
      : (isEnforcedSuspended
        ? `自动熔断中（${suspendReason === 'expired' ? '已到期' : '已超额'}） · 提额、续期或清零用量后自动恢复`
        : '已启用 · 独立凭据');
    if (usage) {
      subText += ` · 总 ${formatBytes(total)}（近 24h ${formatBytes(usage.last_24h_total || 0)} · ↑ ${formatBytes(usage.uplink || 0)} / ↓ ${formatBytes(usage.downlink || 0)}） · 最近活跃：${formatLastSeen(usage.last_seen)}`;
    } else {
      subText += ' · ' + note;
      if (total > 0) subText += ' · 历史累计 ' + formatBytes(total);
    }
    info.append(element('small', '', subText));

    if (hosted) renderSubscriptionVps(info, user);

    const ops = element('div', 'user-actions');
    const share = element('button', 'button secondary', '导入配置');
    share.disabled = !user.enabled;
    share.onclick = () => openShare(user, configurationHostId(user.id));

    const editBtn = element('button', 'text-button', '编辑');
    editBtn.onclick = () => openEditUser(user);

    const onlineIpBtn = element('button', 'text-button', '在线 IP');
    const onlineTargetHostId = hostId || (hosted ? (subscriptionSources?.routes?.[user.id]?.host_id || subscriptionSources?.default_host_id) : selected);
    onlineIpBtn.onclick = () => openOnlineIps(user, onlineTargetHostId);

    const toggle = element('button', 'text-button' + (user.enabled ? ' danger' : ''), user.enabled ? '停用' : '启用');
    toggle.onclick = () => {
      if (user.enabled && !confirm('停用配置「' + user.name + '」？' + (hosted
        ? '所有受管 VPS 上匹配的副本将同步停用。重新启用时只恢复订阅源和当前目标。'
        : '仅停用本机节点上的配置，其他节点需单独核对。'))) return;
      work('正在更新配置状态', async () => {
        const res = await updateConfiguration('toggle_user', {user_id: user.id, enabled: !user.enabled});
        notice('配置状态已更新' + hotReloadSuffix(res) + '。');
      });
    };

    ops.append(share, onlineIpBtn, editBtn);
    if (total > 0 && canReset && hostId) {
      const resetBtn = element('button', 'text-button', '清零');
      resetBtn.onclick = () => {
        const hostName = hosts.find(h => h.id === hostId)?.name || hostId;
        if (!confirm(`确认清零「${hostName}」上配置「${user.name}」的累计与分时流量记录？`)) return;
        work('正在清零该配置用量', async () => {
          const result = await perform('reset_usage', {user_id: user.id}, hostId);
          if (hostId === selected) renderStatus(result);
          if (hosted) await loadSubscriptionSources();
          notice('用量已清零' + hotReloadSuffix(result) + '。');
        });
      };
      ops.append(resetBtn);
    }
    ops.append(toggle);

    if (users.length > 1) {
      const delBtn = element('button', 'text-button danger', '删除');
      delBtn.onclick = () => {
        if (!confirm(`确定永久删除配置「${user.name}」？${hosted ? '所有受管 VPS 上匹配的副本将一并删除。' : '只删除当前节点上的配置。'}此操作无法撤销。`)) return;
        work('正在删除配置并更新服务端', async () => {
          const res = await updateConfiguration('delete_user', {user_id: user.id});
          notice('配置已删除' + hotReloadSuffix(res) + '。');
        });
      };
      ops.append(delBtn);
    }

    row.append(info, ops);
    $('users-list').append(row);
  });
}

async function loadHosts(preferred) {
  const result = await api('/api/hosts', {});
  hosts = result.hosts; pendingEnrollments = result.pending_enrollments || [];
  const prevSelected = selected;
  const savedId = loadSavedSelectedHost();
  const requested = preferred || selected || savedId;
  const nextSelected = hosts.some(h => h.id === requested) ? requested : hosts[0]?.id || '';
  selected = nextSelected;
  if (nextSelected) {
    if (savedId !== nextSelected) saveSelectedHost(nextSelected);
  } else if (savedId) {
    saveSelectedHost('');
  }
  if (prevSelected && prevSelected !== nextSelected) {
    resetUserFilters();
    resetDiagHealthReport();
  }
  renderHosts();
}

// A refresh or dropped SSH must not lose which VPS was mid-enrollment: the marker
// lives on the host record, so re-read live status and rebuild the next step in place.
async function recoverEnrollmentCore() {
  const host = hosts.find(h => h.enrollment?.active);
  if (!host) return;
  enrollmentResult = {id: host.id, firstSite: host.enrollment.role === 'first'};
  enrollStep = 'followup';
  selected = host.id; saveSelectedHost(selected); resetUserFilters(); resetDiagHealthReport(); current = null;
  showHostPane('enroll');
  renderEnrollmentRole();
  showEnrollmentNext('status', '已恢复接入中的 ' + host.name + '，正在重新读取状态。');
  try {
    const status = await perform('status', {}, host.id);
    renderStatus(status);
    await resumeEnrollmentStep(host, status);
  } catch {
    showEnrollmentNext('status', '无法读取 ' + host.name + ' 的状态，请检查管理连接后重试。');
  }
}

function recoverEnrollment() {
  if (!hosts.find(h => h.enrollment?.active)) return;
  work('正在重新读取已接入 VPS 的状态', recoverEnrollmentCore);
}

// Derive the next step from the machine itself, never from a lost page flag.
async function resumeEnrollmentStep(host, status) {
  if (!status.installed) return showEnrollmentNext('install', host.name + ' 尚未安装节点，下一步可部署节点。');
  if (enrollmentResult.firstSite) {
    await detectEnrollmentSites();
    if (enrollmentRole === 'first')
      return showEnrollmentNext('probe', host.name + ' 节点已安装。验证出口后可首次建站。');
  }
  showEnrollmentNext('probe', host.name + ' 节点已安装，可以验证出口。');
}

let refreshRequest = 0;

async function refresh() {
  const hostId = selected;
  if (!hostId) { view('hosts'); availability(); return; }
  const req = ++refreshRequest;
  const tasks = [
    perform('status', {}, hostId),
    perform('measurements', {}, hostId),
  ];
  if (hosted) tasks.push(perform('subscription_sources', {}, hostId));
  const [statusRes, measRes, subRes] = await Promise.allSettled(tasks);
  if (req !== refreshRequest || hostId !== selected) return;
  if (statusRes.status === 'rejected') throw statusRes.reason;
  if (hosted && subRes?.status === 'fulfilled') applySubscriptionSources(subRes.value);
  renderStatus(statusRes.value);
  if (hosted && subRes?.status === 'rejected') throw subRes.reason;
  if (measRes.status === 'rejected') throw measRes.reason;
  const measurements = measRes.value;
  renderSpeed(measurements.measurements);
  const phone = measurements.device_measurements?.slice(-1)[0];
  $('phone-measurement').hidden = !phone;
  if (phone) {
    const phoneFamily = phone.ip_family ? ` · ${String(phone.ip_family).toUpperCase()}` : '';
    $('phone-measurement').textContent = '【手机实测】' + phone.device + phoneFamily + ' · Ookla 实测：下载 ' +
      phone.download_mbps + ' Mbps，空闲延迟 ' + phone.ping_ms + ' ms，下载负载延迟 ' +
      phone.download_latency_ms + ' ms。' + phone.network + '，出口 ' + phone.exit_ip +
      '，测速服务器 ' + phone.server + '。此记录为手机端真实网络样本，与上方服务器/电脑测速分开统计。';
  }
}

function speedSourceLabel(m) {
  if (m.source_label) return m.source_label;
  if (m.source === 'server') return '服务器后台';
  if (m.source === 'desktop') return '管理电脑';
  return (m.scope || '').includes('服务器') ? '服务器后台' : '管理电脑';
}

function speedFamilyLabel(m) {
  const raw = String(m.entry_family || '').toLowerCase();
  if (raw === 'ipv6') return 'IPv6';
  if (raw === 'ipv4') return 'IPv4';
  return (m.exit_ip && m.exit_ip.includes(':')) ? 'IPv6' : 'IPv4';
}

let speedHistoryExpanded = false;

function renderSpeed(history) {
  const list = Array.isArray(history) ? history : [];
  const latest = list[list.length - 1];
  const fmtMbps = (v) => Number.isFinite(Number(v)) ? Number(v).toFixed(2) : '—';
  if (latest) {
    const srcLabel = speedSourceLabel(latest);
    const famLabel = speedFamilyLabel(latest);
    $('speed-download').textContent = fmtMbps(latest.download_parallel_mbps);
    $('speed-upload').textContent = fmtMbps(latest.upload_mbps);
    const connectVal = Number(latest.tcp_connect_ms);
    $('speed-connect').textContent = Number.isFinite(connectVal) ? (connectVal < 1 ? '<1' : String(connectVal)) : '—';
    const ratioNote = Number.isFinite(Number(latest.bytes_ratio)) ? `（实传比例 ${Math.round(Number(latest.bytes_ratio) * 100)}%）` : '';
    const incompleteNote = latest.complete === false
      ? '【不完整样本】' + (latest.incomplete_parts?.length ? latest.incomplete_parts.join('、') + `未传满目标字节${ratioNote}，仅供参考。` : `部分传输未达目标字节${ratioNote}，按已传输字节计算，仅供参考。`)
      : '传输完整。';
    const exitFam = latest.exit_family ? ` (${String(latest.exit_family).toUpperCase()})` : '';
    const sniText = latest.sni ? ` · SNI ${latest.sni}` : '';
    $('speed-detail').textContent = `【${srcLabel} · ${famLabel}】单连接下载 ${latest.download_single_mbps ?? '—'} Mbps · 出口 ${latest.exit_ip || '—'}${exitFam}${sniText} · ` +
      new Date(latest.tested_at * 1000).toLocaleString('zh-CN') + '。' + (latest.scope || '') + '。' + incompleteNote;
  } else {
    for (const id of ['speed-download', 'speed-upload', 'speed-connect']) $(id).textContent = '—';
    $('speed-detail').textContent = '尚未测速。单次约传输 22 MB；短样本用于比较，不代表峰值带宽。';
  }
  const dualBox = $('speed-dual-compare');
  if (dualBox) {
    const latestV4 = [...list].reverse().find(m => speedFamilyLabel(m) === 'IPv4');
    const latestV6 = [...list].reverse().find(m => speedFamilyLabel(m) === 'IPv6');
    if (latestV4 && latestV6) {
      dualBox.hidden = false;
      dualBox.textContent =
        `双栈分项对照：IPv4（${speedSourceLabel(latestV4)}）并行 ${latestV4.download_parallel_mbps} / 上传 ${latestV4.upload_mbps} Mbps（${latestV4.complete === false ? '不完整' : '完整'}）` +
        ` vs IPv6（${speedSourceLabel(latestV6)}）并行 ${latestV6.download_parallel_mbps} / 上传 ${latestV6.upload_mbps} Mbps（${latestV6.complete === false ? '不完整' : '完整'}）。`;
    } else {
      dualBox.hidden = true;
      dualBox.textContent = '';
    }
  }
  const historyBox = $('speed-history');
  historyBox.replaceChildren();
  if (list.length < 1) return;
  const bar = element('div', 'speed-history-bar');
  bar.append(element('span', 'speed-history-count', `测速历史（共 ${list.length} / 50 条）`));
  const barOps = element('div', 'speed-history-ops');
  if (list.length > 10) {
    const toggleBtn = element('button', 'text-button', speedHistoryExpanded ? '收起至最近 10 条' : `展开全部 ${list.length} 条`);
    toggleBtn.onclick = () => {
      speedHistoryExpanded = !speedHistoryExpanded;
      renderSpeed(list);
    };
    barOps.append(toggleBtn);
  }
  const clearBtn = element('button', 'text-button danger', '清空历史');
  clearBtn.id = 'speed-history-clear';
  clearBtn.onclick = () => {
    if (!confirm('确认清空当前主机的全部测速历史记录？此操作不可撤销。')) return;
    work('正在清空测速历史', async () => {
      const res = await perform('clear_measurements', {});
      speedHistoryExpanded = false;
      renderSpeed(res.measurements || []);
    }, '测速历史已清空。');
  };
  barOps.append(clearBtn);
  bar.append(barOps);
  historyBox.append(bar);

  const fullReversed = [...list].reverse();
  const visibleList = speedHistoryExpanded ? fullReversed : fullReversed.slice(0, 10);
  const table = element('table');
  table.append(element('caption', 'sr-only', '最近代理测速历史，单位 Mbps 与毫秒'));
  const headers = ['时间 / 来源 / 目标', 'SNI', '延迟 (ms)', '单连接', '4 连接', '上传', '样本', '操作'];
  const head = element('thead'), header = element('tr');
  for (const name of headers) {
    header.append(element('th', '', name));
  }
  head.append(header); table.append(head);
  const body = element('tbody');
  for (let i = 0; i < visibleList.length; i++) {
    const m = visibleList[i];
    const mFamily = speedFamilyLabel(m);
    const mSource = speedSourceLabel(m);
    let prev = null;
    for (let j = i + 1; j < fullReversed.length; j++) {
      const cand = fullReversed[j];
      if (speedFamilyLabel(cand) === mFamily && speedSourceLabel(cand) === mSource) {
        prev = cand;
        break;
      }
    }
    const row = element('tr');
    const time = new Date(m.tested_at * 1000).toLocaleString('zh-CN', {month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit'});
    const targetName = m.host_name ? ` · ${m.host_name}` : '';
    const meta = `${time} · ${speedSourceLabel(m)} · ${speedFamilyLabel(m)}${targetName}`;
    row.append(element('td', '', meta));
    row.append(element('td', 'speed-sni-cell', m.sni || '—'));

    const latCell = element('td', 'speed-latency-cell');
    const curMs = Number(m.tcp_connect_ms);
    const prevMs = prev ? Number(prev.tcp_connect_ms) : NaN;
    const msText = Number.isFinite(curMs) ? `${curMs < 1 ? '<1' : curMs} ms` : '—';
    latCell.append(element('span', '', msText));
    if (Number.isFinite(curMs) && Number.isFinite(prevMs)) {
      const delta = Math.round(curMs - prevMs);
      if (delta !== 0) {
        const cls = delta < 0 ? 'speed-delta better' : 'speed-delta worse';
        latCell.append(element('span', cls, `${delta > 0 ? '+' : ''}${delta}`));
      }
    }
    row.append(latCell);

    for (const value of [m.download_single_mbps, m.download_parallel_mbps, m.upload_mbps]) {
      row.append(element('td', '', value ?? '—'));
    }
    const statusCell = element('td');
    const badge = element('span', m.complete === false ? 'pill warn speed-sample-pill' : 'pill ready speed-sample-pill',
      m.complete === false ? '不完整' : '完整');
    statusCell.append(badge);
    if (m.note) statusCell.append(element('small', 'speed-note-tag', m.note));
    row.append(statusCell);

    const opCell = element('td');
    const delBtn = element('button', 'text-button danger speed-del-btn', '删除');
    delBtn.onclick = () => {
      const mid = m.id;
      if (!mid) return;
      work('正在删除测速记录', async () => {
        const res = await perform('delete_measurement', {measurement_id: mid});
        renderSpeed(res.measurements || []);
      }, '已删除该条测速记录。');
    };
    opCell.append(delBtn);
    row.append(opCell);
    Array.from(row.cells).forEach((cell, idx) => { cell.dataset.label = headers[idx]; });
    body.append(row);
  }
  table.append(body);
  historyBox.append(table);
}

function resetDiagHealthReport() {
  diagHealthEpoch++;
  diagHealthRunning = false;
  const btn = $('diag-health-check-btn');
  if (btn) {
    btn.textContent = '一键全面体检';
    btn.disabled = !Boolean(current && current.installed);
  }
  const latestOpt = $('diag-health-check-latest');
  if (latestOpt) {
    latestOpt.disabled = !Boolean(current && current.installed);
  }
  const box = $('diag-health-report');
  if (box) {
    box.hidden = true;
    box.replaceChildren();
  }
}

function renderDiagHealthReport(report) {
  const box = $('diag-health-report');
  if (!box) return;
  const levelMap = {
    ok: {cls: 'pill ready', text: '正常'},
    warn: {cls: 'pill warn', text: '关注'},
    error: {cls: 'pill danger', text: '异常'},
    neutral: {cls: 'pill neutral', text: '说明'},
  };
  const overallMap = {
    ok: {cls: 'pill ready', text: '全部正常'},
    warn: {cls: 'pill warn', text: '存在关注项'},
    error: {cls: 'pill danger', text: '发现异常'},
  };
  const overallMeta = overallMap[report.overall] || overallMap.ok;

  const head = element('div', 'diag-health-head');
  const titleWrap = element('div', 'diag-health-title');
  titleWrap.append(
    element('strong', '', '全面体检报告'),
    element('span', overallMeta.cls, overallMeta.text)
  );
  const counts = report.counts || {ok: 0, warn: 0, error: 0};
  const checkedAtText = report.checkedAt || new Date().toLocaleTimeString('zh-CN', {hour12: false});
  const metaText = `正常 ${counts.ok} · 关注 ${counts.warn} · 异常 ${counts.error} · 体检时间 ${checkedAtText}`;
  head.append(titleWrap, element('span', 'diag-health-meta', metaText));

  const grid = element('div', 'diag-health-grid');
  (report.items || []).forEach((item) => {
    const card = element('div', 'diag-health-item');
    card.dataset.healthKey = item.key || '';
    card.dataset.healthLevel = item.level || 'ok';
    const top = element('div', 'diag-health-item-top');
    const badge = levelMap[item.level] || levelMap.ok;
    top.append(
      element('strong', '', item.title || ''),
      element('span', badge.cls, item.badgeText || badge.text)
    );
    card.append(
      top,
      element('p', 'diag-health-summary', item.summary || '—'),
      element('small', 'diag-health-detail', item.detail || '')
    );
    grid.append(card);
  });

  box.replaceChildren(head, grid);
  box.hidden = false;
}

function changeHost(id, openOverview = false) {
  if (!id || busy) {
    for (const selId of ['overview-host-select', 'settings-host-select']) {
      if ($(selId) && selected) $(selId).value = selected;
    }
    return;
  }
  userChangedHost = true;
  if (openOverview) {
    view('overview');
    window.scrollTo(0, 0);
  }
  work('正在连接主机', async () => {
    selected = id;
    saveSelectedHost(id);
    current = null;
    resetUserFilters();
    onlineIpsRequest++;
    activeOnlineIpsTarget = null;
    if ($('online-ips-dialog')?.open) $('online-ips-dialog').close();
    if ($('overview-auto-status')) $('overview-auto-status').textContent = '';
    $('diag-output').hidden = true;
    resetDiagHealthReport();
    if (typeof resetDiagLogState === 'function') {
      resetDiagLogState();
    } else if ($('diag-log-toolbar')) {
      $('diag-log-toolbar').hidden = true;
    }
    $('probe-result').replaceChildren(element('span', 'probe-empty', '尚未测试'),
      element('small', '', '手机网络与晚高峰需分别验证'));
    renderHosts();
    if (typeof syncBillingPlanForm === 'function') syncBillingPlanForm();
    await refresh();
    document.dispatchEvent(new Event('overview-host-change'));
  });
}
for (const selId of ['overview-host-select', 'settings-host-select']) {
  if ($(selId)) $(selId).onchange = e => changeHost(e.target.value, false);
}

function clearShareFeedback() {
  $('copy-status').textContent = '';
  $('share-manual-copy').hidden = true;
  $('share-manual-copy').value = '';
}

async function copyShare(text, success) {
  clearShareFeedback();
  try {
    await navigator.clipboard.writeText(text);
    $('copy-status').textContent = success;
  } catch {
    const field = $('share-manual-copy');
    field.value = text;
    field.hidden = false;
    field.focus();
    field.select();
    $('copy-status').textContent = '自动复制失败，请手动复制上方已选内容。';
  }
}

function selectShareTab(tabName) {
  clearShareFeedback();
  document.querySelectorAll('[data-share-tab]').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.shareTab === tabName);
    btn.setAttribute('aria-pressed', String(btn.dataset.shareTab === tabName));
  });
  document.querySelectorAll('[data-share-panel]').forEach(panel => {
    panel.hidden = panel.dataset.sharePanel !== tabName;
  });
}

function drawQR(containerId, payload, altText) {
  const box = $(containerId);
  if (!box) return;
  try {
    if (typeof qrcode !== 'function') throw new Error('QR library missing');
    if (qrcode.stringToBytesFuncs && qrcode.stringToBytesFuncs['UTF-8']) {
      qrcode.stringToBytes = qrcode.stringToBytesFuncs['UTF-8'];
    }
    const qr = qrcode(0, 'M');
    qr.addData(payload);
    qr.make();
    const img = element('img');
    img.src = qr.createDataURL(5, 16);
    img.alt = altText;
    box.replaceChildren(img);
  } catch {
    box.replaceChildren(element('p', 'subtitle', '二维码生成失败，请改用上方复制链接导入。'));
  }
}

function openPickConfig() {
  const node = configurationStatus()?.node;
  const enabledUsers = (node?.users || []).filter(enabledConfiguration);
  const list = $('pick-config-list');
  list.replaceChildren();
  if (!enabledUsers.length) {
    list.append(element('p', 'subtitle', '暂无已启用的配置，请先在「配置与分发」页面启用或新建。'));
  } else {
    enabledUsers.forEach(u => {
      const btn = element('button', 'pick-config-item');
      btn.type = 'button';
      const {usage, note} = subscriptionUsage(u);
      const metaParts = [];
      if (u.note) metaParts.push(u.note);
      if (usage) {
        const total = (usage.uplink || 0) + (usage.downlink || 0);
        metaParts.push(`累计 ${formatBytes(total)} · 近 24h ${formatBytes(usage.last_24h_total || 0)}`);
        if (usage.online > 0) metaParts.push(`${usage.online} 在线`);
      } else {
        metaParts.push(note);
      }
      const left = element('div');
      left.append(element('strong', '', u.name), element('small', '', metaParts.join(' · ')));
      btn.append(left, element('span', 'pick-arrow', '导入 ↗'));
      btn.onclick = () => {
        $('pick-config-dialog').close();
        openShare(u, configurationHostId(u.id));
      };
      list.append(btn);
    });
  }
  showDialog($('pick-config-dialog'));
}

function updateSubscriptionLinks(token) {
  clearShareFeedback();
  exported.subscription = location.origin + '/sub/' + token;
  exported.rulesUrl = exported.subscription + '?format=sr-rules';
  const subTitle = encodeURIComponent(location.hostname);
  const rocketScheme = shadowrocketSubscription(exported.subscription);
  $('subscription-url').value = exported.subscription;
  $('import-subscription').href = rocketScheme;
  $('import-rocket-rules').href = 'shadowrocket://config/add/' + exported.rulesUrl;
  $('import-mihomo').href = 'clash://install-config?url=' + encodeURIComponent(exported.subscription + '?format=mihomo') + '&name=' + subTitle;
  $('import-singbox').href = 'sing-box://import-remote-profile?url=' + encodeURIComponent(exported.subscription + '?format=singbox') + '#' + subTitle;
  $('import-hiddify').href = 'hiddify://import/' + encodeURIComponent(exported.subscription) + '#' + subTitle;
  drawQR('qr-sub-code', rocketScheme, '导入 ' + exported.userName + ' 的 Shadowrocket 订阅二维码');
}

async function openShare(user, hostId = selected) {
  await work('正在生成配置与二维码', async () => {
    exported = await perform('export', {user_id: user.id}, hostId);
    exported.userName = user.name;
    exported.userId = user.id;
    exported.hostId = hostId;
    $('share-title').textContent = user.name + (user.note ? `（${user.note}）` : '');
    $('share-link').value = exported.uri;

    drawQR('qr-vless-code', exported.uri, '导入 ' + user.name + ' 的 VLESS 节点二维码');

    if (hosted) {
      const subscription = await perform('subscription', {user_id: user.id}, hostId);
      updateSubscriptionLinks(subscription.token);
      selectShareTab('ios');
    } else {
      selectShareTab('desktop');
    }

    const n = exported.node;
    const {usage, note} = subscriptionUsage(user);
    const total = (usage?.uplink || 0) + (usage?.downlink || 0);
    const fmtEndpointFamily = (host, isV6Slot) => {
      if (!host) return '';
      const isV6Lit = host.includes(':');
      const isV4Lit = /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
      const addr = (isV6Lit ? `[${host}]` : host) + `:${n.port}`;
      if (isV6Lit) return `${addr}（IPv6 数字地址）`;
      if (isV4Lit) return `${addr}（IPv4 数字地址）`;
      return `${addr}（${isV6Slot ? 'IPv6 域名' : 'IPv4 域名'}）`;
    };
    const epText = [fmtEndpointFamily(n.endpoint, false), fmtEndpointFamily(n.ipv6_endpoint, true)].filter(Boolean).join(' · ');
    const actualRocketPrimary = n.rocket_endpoint || n.endpoint;
    const actualRocketV6 = n.rocket_ipv6_endpoint || n.ipv6_endpoint;
    const rocketActual = [fmtEndpointFamily(actualRocketPrimary, false), fmtEndpointFamily(actualRocketV6, true)].filter(Boolean).join(' · ');
    const hasNumericRocket = Boolean(n.rocket_endpoint && (n.rocket_endpoint !== n.endpoint || n.rocket_ipv6_endpoint !== n.ipv6_endpoint));
    const summaryBox = $('share-diag-summary');
    summaryBox.replaceChildren(
      element('p', '', `配置状态：${user.enabled ? '已启用' : '已停用'} · 常规入口：${epText}`),
      element('p', '', `Shadowrocket 实际连接地址：${rocketActual}`),
      element('p', '', `伪装域名 (SNI)：${n?.sni || '—'} · 协议：VLESS + REALITY + Vision`),
      element('p', '', n?.monitor_enabled === false ? '此主机未开启流量监测' : usage
        ? `用量详情：历史 ${formatBytes(total)} · 近 24h ${formatBytes(usage.last_24h_total || 0)} · 在线 ${usage.online || 0} 设备 · 最近活跃 ${formatLastSeen(usage.last_seen)}`
        : note)
    );
    const steps = [
      '开启系统时间自动同步，时间偏差可能导致握手失败。',
      hasNumericRocket
        ? `刷新原订阅并重连主节点。Shadowrocket 实际下发 ${rocketActual}。仍失败时，用浏览器打开原订阅，在「备用地址」中复制对应链接对照。`
        : `确认选中主节点（实际地址 ${rocketActual}）并打开连接，实际访问网页验证。`,
      hosted
        ? 'Shadowrocket 需更新并启用远程规则，全局路由选「配置」。Mihomo 和 Sing-box 请检查规则集下载状态。'
        : '重新导入最新配置文件或单节点链接。单节点不含分流规则。',
      n?.ipv6_endpoint
        ? 'Wi-Fi 与蜂窝网络均优先使用主节点；「· IPv6」仅作对照测试，若出现超时或延迟异常，请切回主节点重连。'
        : '切换 Wi-Fi 与蜂窝网络分别测试主节点；若均不可达，请联系管理员核查节点状态。',
    ];
    $('share-checklist').replaceChildren(...steps.map(text => element('li', '', text)));
    showDialog($('share-dialog'));
  });
}

function openEditUser(user) {
  const form = $('edit-user-form');
  form.elements.user_id.value = user.id;
  form.elements.name.value = user.name;
  form.elements.note.value = user.note || '';
  form.elements.quota_gb.value = user.quota_gb || 0;
  form.elements.expires_date.value = unixToDateInput(user.expires_at);
  if (form.elements.max_online_ips) form.elements.max_online_ips.value = Number(user.max_online_ips || 0);
  form.elements.monitor.checked = user.monitor !== false;
  showDialog($('edit-user-dialog'));
}

let activeOnlineIpsTarget = null;
let onlineIpsRequest = 0;

function formatUnixShort(ts) {
  if (!ts) return '—';
  try {
    return new Date(Number(ts) * 1000).toLocaleString('zh-CN', {hour12: false});
  } catch {
    return String(ts);
  }
}

async function fetchOnlineIpsModal() {
  if (!activeOnlineIpsTarget) return;
  const req = ++onlineIpsRequest;
  const {user, hostId} = activeOnlineIpsTarget;
  const hostName = hosts.find(h => h.id === hostId)?.name || hostId || '当前节点';
  const listEl = $('online-ips-list');
  const warnEl = $('online-ips-warning');
  const metaEl = $('online-ips-meta');
  if (warnEl) warnEl.hidden = true;
  if (metaEl) metaEl.textContent = `主机「${hostName}」 · 配置「${user.name}」 · 正在按需查询活跃来源 IP…`;
  if (listEl) listEl.replaceChildren(element('p', 'subtitle', '正在向节点查询实时在线 IP…'));
  try {
    const res = await perform('online_ips', {user_id: user.id}, hostId);
    if (req !== onlineIpsRequest || !activeOnlineIpsTarget || !$('online-ips-dialog')?.open) return;
    if (!res || res.supported === false) {
      if (metaEl) metaEl.textContent = `主机「${hostName}」 · 配置「${user.name}」`;
      if (listEl) listEl.replaceChildren(element('p', 'subtitle', res?.reason || '当前节点暂不支持在线 IP 列表查询。'));
      return;
    }
    const row = (res.users || []).find(item => item.user_id === user.id) || (res.users || [])[0];
    const ips = row?.ips || [];
    const maxIps = Number(row?.max_online_ips ?? user.max_online_ips ?? 0);
    const count = Number(row?.online_ip_count ?? ips.length);
    const limitLabel = maxIps > 0 ? `提醒上限 ${maxIps} 个 IP` : '未设上限';
    if (metaEl) {
      metaEl.textContent = `主机「${hostName}」 · 配置「${user.name}」 · 当前在线 ${count} 个 IP（${limitLabel}） · 查询于 ${formatUnixShort(res.queried_at)}`;
    }
    if (warnEl) {
      if (row?.sharing_warning) {
        warnEl.textContent = `疑似共享告警：当前同时在线 ${count} 个不同 IP，已超过设定的提醒上限（${maxIps} 个）。本系统仅作风险提示，不会自动封禁连接。`;
        warnEl.hidden = false;
      } else {
        warnEl.hidden = true;
      }
    }
    if (!ips.length) {
      listEl.replaceChildren(element('p', 'subtitle', row?.monitor_enabled === false ? '该配置已关闭流量与在线监测。' : '当前无活跃在线 IP。'));
      return;
    }
    const nodes = ips.map(item => {
      const box = element('div', 'security-row');
      const main = element('div', 'security-row-main');
      main.append(element('span', 'online-ip-addr', item.ip));
      main.append(element('span', 'security-row-meta', item.last_seen ? `最近活跃：${formatUnixShort(item.last_seen)}` : '当前在线'));
      box.append(main);
      if (row?.sharing_warning) {
        box.append(element('span', 'tag-pill off', '疑似共享'));
      }
      return box;
    });
    listEl.replaceChildren(...nodes);
  } catch (err) {
    if (req !== onlineIpsRequest || !activeOnlineIpsTarget || !$('online-ips-dialog')?.open) return;
    if (metaEl) metaEl.textContent = `主机「${hostName}」 · 配置「${user.name}」`;
    if (listEl) listEl.replaceChildren(element('p', 'subtitle', err.message || '在线 IP 查询失败，请稍后重试。'));
  }
}

function openOnlineIps(user, hostId) {
  activeOnlineIpsTarget = {user, hostId};
  const titleEl = $('online-ips-title');
  if (titleEl) titleEl.textContent = `实时在线 IP · ${user.name}`;
  showDialog($('online-ips-dialog'));
  fetchOnlineIpsModal();
}

function openEditHost(h) {
  const form = $('edit-host-form');
  form.elements.host_id.value = h.id;
  form.elements.name.value = h.name;
  form.elements.host.value = h.host;
  form.elements.port.value = h.port;
  form.elements.user.value = h.user;
  const pinned = Boolean(hosted || h.local || h.host_key_alias || h.managed_identity);
  $('edit-host-remote-fields').hidden = pinned;
  $('edit-host-local-note').hidden = !pinned;
  $('edit-host-local-note').textContent = h.local ? '网站本机只支持修改名称。' : '此连接已绑定 SSH 主机身份，可修改显示名称。连接参数变化时请核对后重新接入。';
  for (const k of ['host', 'port', 'user']) form.elements[k].disabled = pinned;
  showDialog($('edit-host-dialog'));
}

function syncModalLock() {
  const hasOpen = Boolean(document.querySelector('dialog[open]'));
  document.documentElement.classList.toggle('modal-open', hasOpen);
  document.body.classList.toggle('modal-open', hasOpen);
}

function showDialog(dlg) {
  dlg.showModal();
  dlg.scrollTop = 0;
  syncModalLock();
}

function isOutsideDialog(dlg, e) {
  const r = dlg.getBoundingClientRect();
  return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
}

document.querySelectorAll('dialog').forEach(dlg => {
  dlg.addEventListener('close', () => {
    syncModalLock();
    if (dlg.id === 'share-dialog') {
      clearShareFeedback();
      if ($('share-link')) $('share-link').value = '';
      if ($('subscription-url')) $('subscription-url').value = '';
      if ($('qr-sub-code')) $('qr-sub-code').replaceChildren();
      if ($('qr-vless-code')) $('qr-vless-code').replaceChildren();
      exported = null;
    } else if (dlg.id === 'online-ips-dialog') {
      onlineIpsRequest++;
      activeOnlineIpsTarget = null;
      if ($('online-ips-list')) $('online-ips-list').replaceChildren();
      if ($('online-ips-warning')) $('online-ips-warning').hidden = true;
    }
  });
  dlg.addEventListener('cancel', syncModalLock);
  dlg.addEventListener('click', (e) => {
    if (e.target === dlg && (e.clientX !== 0 || e.clientY !== 0) && isOutsideDialog(dlg, e)) {
      dlg.close();
    }
  });
  dlg.addEventListener('wheel', (e) => {
    if (isOutsideDialog(dlg, e)) {
      e.preventDefault();
      return;
    }
    const scroller = e.target instanceof Element ? e.target.closest('textarea, .tab-bar, .online-ips-list') : null;
    if (scroller && scroller !== dlg && scroller.scrollHeight > scroller.clientHeight) {
      const atInnerTop = scroller.scrollTop <= 0 && e.deltaY < 0;
      const atInnerBottom = scroller.scrollTop + scroller.clientHeight >= scroller.scrollHeight - 1 && e.deltaY > 0;
      if (!atInnerTop && !atInnerBottom) return;
    }
    if (dlg.scrollHeight <= dlg.clientHeight) {
      e.preventDefault();
      return;
    }
    if (scroller && scroller !== dlg) return;
    const atTop = dlg.scrollTop <= 0 && e.deltaY < 0;
    const atBottom = dlg.scrollTop + dlg.clientHeight >= dlg.scrollHeight - 1 && e.deltaY > 0;
    if (atTop || atBottom) e.preventDefault();
  }, {passive: false});
});

function download(name, value, mime = 'text/plain;charset=utf-8') {
  const url = URL.createObjectURL(new Blob([value], {type: mime}));
  const anchor = element('a');
  anchor.href = url; anchor.download = name; anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}


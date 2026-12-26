/* Full-site migration stepper, offsite encrypted disaster backup/restore, subscription sources, and DNSPod UI. */
'use strict';

function renderPendingHandover(pair) {
  const panel = $('pending-handover');
  const source = hosts.find(h => h.id === pair?.source_id);
  const target = hosts.find(h => h.id === pair?.target_id);
  panel.hidden = !source || !target;
  if (panel.hidden) return;
  panel.querySelector('p').textContent = `「${target.name}」已切换，旧站「${source.name}」交接未完成。请等待公网解析生效后复验。`;
  panel.querySelector('button').onclick = () => {
    if (!confirm(`复验「${target.name}」的服务和 DNS？通过后将继续清理旧站「${source.name}」并重新授权节点。`)) return;
    work('正在复验并继续交接', async () => {
      const result = await perform('website_migration_confirm_cutover', {target_id: target.id}, source.id);
      if (!result.handover?.ok) throw new Error(result.handover?.error || '交接未完成，请核对迁移记录。');
      panel.hidden = true;
      await detectEnrollmentSites();
      notice('新旧站交接已完成。');
    });
  };
}

let lastMigrationDns = null;
let lastMigrationFeedback = null;
let migrationInFlight = false;

function resetMigrationPreview() {
  $('website-migration-result').hidden = true;
  $('website-migration-result').replaceChildren();
  websiteMigration = null;
  lastMigrationDns = null;
  lastMigrationFeedback = null;
  clearTimeout(migrationPoll);
  migrationPoll = null;
  $('website-migration').textContent = '开始整站迁移向导';
  $('website-migration').className = 'button primary';
  updateMigrationStepper(null);
}

$('migration-target').onchange = () => {
  resetMigrationPreview();
  availability();
  if (!hosted && migrationSourceHost() && $('migration-target').value) readWebsiteMigration();
};

function updateMigrationStepper(report) {
  const list = $('website-migration-steps');
  if (!list) return;
  const order = ['select', 'backup', 'isolation', 'restore', 'verify', 'cutover'];
  const targetSelected = Boolean($('migration-target')?.value);
  let activeIdx = targetSelected ? 1 : 0;
  let doneBefore = targetSelected ? 1 : 0;
  let mode = report?.state || '';
  if (mode === 'completed') {
    doneBefore = order.length;
    activeIdx = -1;
  } else if (mode === 'awaiting_confirmation') {
    doneBefore = 5;
    activeIdx = 5;
  } else if (report) {
    const phaseMap = {preflight: 1, backup: 1, isolation: 2, restore: 3, verification: 4, confirm_cutover: 5};
    activeIdx = phaseMap[report.phase] ?? 1;
    doneBefore = activeIdx;
  }
  [...list.querySelectorAll('li[data-mig-step]')].forEach((li, idx) => {
    li.classList.remove('is-done', 'is-active', 'is-wait', 'is-error');
    if (idx < doneBefore) {
      li.classList.add('is-done');
    } else if (idx === activeIdx) {
      if (mode === 'failed' || mode === 'interrupted') li.classList.add('is-error');
      else if (mode === 'awaiting_confirmation') li.classList.add('is-wait');
      else if (mode === 'running' || targetSelected) li.classList.add('is-active');
    }
  });
}

function showWebsiteMigration(report, dnsData = null, feedback = null) {
  websiteMigration = report;
  if (!report) {
    lastMigrationDns = null;
    lastMigrationFeedback = null;
  } else {
    if (dnsData) lastMigrationDns = dnsData;
    else if (report.dns) lastMigrationDns = report.dns;
    if (feedback !== null) lastMigrationFeedback = feedback;
    else if (report.state !== 'awaiting_confirmation') lastMigrationFeedback = null;
  }
  updateMigrationStepper(report);
  const summary = $('website-migration-result');
  if (!report) {
    summary.hidden = true;
    summary.replaceChildren();
    $('website-migration').hidden = false;
    $('website-migration').textContent = '开始整站迁移向导';
    $('website-migration').className = 'button primary';
    availability();
    return;
  }
  const incomplete = report.handover?.ok === false;
  const states = {
    running: {text: '迁移进行中', pill: 'neutral'},
    awaiting_confirmation: {text: '待确认 DNS 切换与整站交接', pill: 'warn'},
    completed: incomplete ? {text: 'DNS 已切换 · 整站交接未完成', pill: 'warn'} : {text: 'DNS 切换与整站交接均已完成', pill: 'ready'},
    failed: {text: '迁移未完成，可查看原因后继续', pill: 'danger'},
    interrupted: {text: '任务中断，可继续验证', pill: 'warn'},
  };
  const phaseNames = {
    preflight: '核对源与目标主机条件',
    backup: '创建并校验加密离机备份',
    isolation: '在隔离命名空间演练恢复',
    restore: '部署持久测试站（不改生产 DNS）',
    verification: '核验 HTTPS / 登录 / 订阅 / 443 / 出口',
    confirm_cutover: '已停在确认阶段，等待确认 DNS 切换与整站交接',
    completed: incomplete
      ? 'DNS 已切换至新站，但整站交接（旧站降级/跨机授权）尚未全部完成'
      : 'DNS 切换与整站交接均已完成，新服务器已接管网站与证书续签',
  };
  const st = states[report.state] || {text: report.state || '状态未知', pill: 'neutral'};
  const nodes = [];
  const head = element('div', 'migration-status-head');
  head.append(
    element('strong', '', '当前阶段：' + (phaseNames[report.phase] || report.phase || '准备中')),
    element('span', 'pill ' + st.pill, st.text)
  );
  nodes.push(head);

  if (report.archive) {
    const fileName = report.archive.split(/[\\/]/).pop();
    nodes.push(element('p', 'migration-meta-line', `离机加密归档：${fileName}（已保存至本机 .local 目录）`));
  }

  if (report.checks && typeof report.checks === 'object') {
    const grid = element('div', 'migration-checks-grid');
    const c = report.checks;
    const labels = [
      c.https && '可信 HTTPS',
      c.original_admin && '原管理员登录',
      c.merged_host_page && '公网入口页面',
      typeof c.subscriptions === 'number' && `原订阅（${c.subscriptions} 条）`,
      c.shared_443 && '443 共享分流',
      c.persistent_services && '持久服务已启用',
      (c.vault_alive || c.infra_active) && '密码库与容器健康',
      c.exit_ip && `真实出口 ${c.exit_ip}`,
    ].filter(Boolean);
    labels.forEach(txt => grid.append(element('span', 'migration-check-chip', '✓ ' + txt)));
    if (labels.length) nodes.push(grid);
  }

  if (Array.isArray(report.steps) && report.steps.length) {
    const ul = element('ul', 'migration-steps-log');
    report.steps.forEach(stepText => ul.append(element('li', '', stepText)));
    nodes.push(ul);
  }

  if (report.error) {
    nodes.push(element('div', 'migration-error-box', report.error));
  }

  const sourceId = migrationSourceHost()?.id;
  const targetId = $('migration-target').value;
  const targetHost = hosts.find(h => h.id === targetId);
  const effectiveDns = dnsData || report.dns || lastMigrationDns || null;
  const effectiveFeedback = feedback !== null ? feedback : lastMigrationFeedback;

  if (report.state === 'awaiting_confirmation') {
    const box = element('div', 'migration-cutover-box');
    const targetIp = targetHost?.host || report.checks?.exit_ip || '';
    const autoDnsReady = Boolean(dnspodStatus?.configured);
    const domain = dnspodStatus?.site_domain || dnspodStatus?.domain || effectiveDns?.domain || 'example.com';
    const ipv6 = report.target_ipv6 || effectiveDns?.target_ipv6;
    const dnsNames = Array.isArray(effectiveDns?.records) ? effectiveDns.records.map(r => r?.name).filter(Boolean) : [];
    const infraSubs = Array.isArray(report.infra_subdomains) ? report.infra_subdomains : [];
    const extraFqdns = [];
    const pushFqdn = name => {
      if (name && !extraFqdns.includes(name) && name !== domain && name !== `node.${domain}` && name !== `v6.${domain}`) {
        extraFqdns.push(name);
      }
    };
    infraSubs.forEach(s => {
      const clean = String(s || '').trim().toLowerCase();
      if (clean && !['@', 'node', 'v6'].includes(clean)) pushFqdn(`${clean}.${domain}`);
    });
    dnsNames.forEach(n => pushFqdn(n));
    if (Boolean(current?.infra?.present) && current?.infra?.has_vaultwarden !== false && !extraFqdns.includes(`vault.${domain}`)) {
      extraFqdns.unshift(`vault.${domain}`);
    }
    const aNames = [domain, `node.${domain}`, ...extraFqdns];
    const records = `${aNames.join('、')} 的 A → ${targetIp}` +
      (ipv6 ? `，v6.${domain} 的 AAAA → ${ipv6}` : '');
    box.append(
      element('h3', '', autoDnsReady ? '下一步：执行 DNS 切换与整站交接' : '下一步：完成 DNS 切换并确认整站交接'),
      element(
        'p',
        '',
        autoDnsReady
          ? `步骤分两段执行：① DNS 切换（复验 HTTPS 与持久服务，通过 DNSPod 更新 ${records} 并启用新站证书续签）；② 整站交接（关闭旧站续签、降级旧站并核对跨机授权）。`
          : `步骤分两段：① DNS 切换（先手动修改 ${records} 并等待生效）；② 整站交接（点击确认后启用新站证书续签，并执行旧站降级与跨机授权交接）。也可在下方配置 DNSPod 密钥自动改解析。`
      )
    );
    if (effectiveDns?.records?.length) {
      const dnsList = element('div', 'migration-dns-list');
      effectiveDns.records.forEach(rec => {
        const row = element('div', 'migration-dns-row');
        const val = rec.addresses?.length ? rec.addresses.join(', ') : (rec.error || '未解析');
        const authVal = rec.authoritative_addresses?.length ? `权威 ${rec.authoritative_addresses.join(', ')} · ` : '';
        const pillCls = rec.matched ? 'ready' : (rec.authoritative_matched ? 'ready' : 'warn');
        const pillText = rec.matched ? '已指向新机' : (rec.authoritative_matched ? '权威已切（待 TTL 同步）' : '未匹配目标');
        row.append(
          element('span', '', `${rec.name} → ${authVal}公网 ${val}`),
          element('span', 'pill ' + pillCls, pillText)
        );
        dnsList.append(row);
      });
      box.append(dnsList);
    }
    const actions = element('div', 'migration-cutover-actions');
    const copyIpBtn = element('button', 'button secondary', '复制新服务器 IP');
    copyIpBtn.type = 'button';
    copyIpBtn.onclick = async () => {
      try {
        await navigator.clipboard.writeText(targetIp);
        notice('已复制新服务器 IP：' + targetIp);
      } catch {
        notice('新服务器 IP：' + targetIp + '（请手动复制）');
      }
    };
    const checkDnsBtn = element('button', 'button secondary', '检查 DNS 解析');
    checkDnsBtn.type = 'button';
    checkDnsBtn.id = 'website-migration-check-dns';
    checkDnsBtn.onclick = () => {
      if (!sourceId || !targetId || hosted) return;
      work('正在查询 DNS 解析', async () => {
        const res = await perform('website_migration_cutover_check', {target_id: targetId}, sourceId);
        if (res.dns?.dns_ready || res.dns?.authoritative_ready) {
          showWebsiteMigration(res.migration || report, res.dns, {
            type: 'ok',
            text: res.dns?.dns_ready
              ? `全部所需记录均已指向新服务器，可以确认切换并正式上线。`
              : `DNSPod 权威解析已更新，请等待公网缓存刷新。`,
          });
          notice('DNS 已指向新服务器。');
        } else {
          showWebsiteMigration(res.migration || report, res.dns, {
            type: 'error',
            text: autoDnsReady
              ? `当前解析未匹配目标。请核对上方记录后再切换。`
              : `DNS 尚未全部匹配目标。可在下方配置 DNSPod 密钥开启一键自动改解析，或前往你的 DNS 服务商控制台手动修改解析记录后再查。`,
          });
          notice('DNS 尚未指向新服务器。', true);
        }
      });
    };
    if (!autoDnsReady) {
      const cfgDnsBtn = element('button', 'button secondary', '配置 DNSPod 密钥');
      cfgDnsBtn.type = 'button';
      cfgDnsBtn.id = 'website-migration-config-dnspod';
      cfgDnsBtn.onclick = () => {
        dnspodEditing = true;
        renderDnspodPanel(dnspodStatus);
        $('dnspod-config-panel')?.scrollIntoView({behavior: 'smooth', block: 'center'});
        $('dnspod-secret-id')?.focus();
      };
      actions.append(copyIpBtn, checkDnsBtn, cfgDnsBtn);
    } else {
      actions.append(copyIpBtn, checkDnsBtn);
    }
    const confirmBtn = element('button', 'button primary', autoDnsReady ? '一键切换 DNS 并正式上线' : '确认切换并正式上线');
    confirmBtn.type = 'button';
    confirmBtn.id = 'website-migration-confirm';
    confirmBtn.onclick = () => {
      if (!sourceId || !targetId || hosted) return;
      if (autoDnsReady) {
        if (!confirm(`确认将网站切换至「${targetHost?.name || targetId}」？\n\n${records}\n\n将复验服务、启用新站证书续签，自动更新并核验 DNS，再关闭旧站续签。`)) {
          showWebsiteMigration(report, effectiveDns, {type: 'info', text: '已取消正式切换。'});
          return;
        }
        work('正在自动切换 DNS、启用新站证书续签并执行迁移交接（预计 20–60 秒）', async () => {
          let updated;
          try {
            updated = await perform('website_migration_confirm_cutover', {target_id: targetId}, sourceId);
          } catch (err) {
            const recovered = await perform('website_migration_status', {target_id: targetId}, sourceId).catch(() => null);
            if (recovered?.migration?.state === 'completed') {
              updated = recovered.migration;
            } else {
              throw err;
            }
          }
          showWebsiteMigration(updated, updated.dns || effectiveDns);
          await detectEnrollmentSites();
          loadDnspodStatus();
          renderHosts();
          if (updated.handover?.ok === false) notice('DNS 已切换，迁移交接存在未完成项。', true);
          else notice('DNS 自动切换与正式上线已完成。');
        });
        return;
      }
      work('正在核验公网 DNS 解析', async () => {
        const checkRes = await perform('website_migration_cutover_check', {target_id: targetId}, sourceId);
        if (!checkRes.dns?.dns_ready) {
          showWebsiteMigration(checkRes.migration || report, checkRes.dns, {
            type: 'error',
            text: `生产解析尚未全部匹配。尚未在本机配置 DNSPod 密钥，请先手动核对 ${records}。`,
          });
          notice('DNS 尚未指向新服务器，请配置 DNSPod 自动密钥或手动修改后再切换。', true);
          return;
        }
        showWebsiteMigration(checkRes.migration || report, checkRes.dns);
        if (!confirm(`已核验 ${records}。\n确认将「${targetHost?.name || targetId}」设为新网站服务器并转移证书续签？`)) {
          showWebsiteMigration(checkRes.migration || report, checkRes.dns, {
            type: 'info',
            text: '已取消正式切换。',
          });
          return;
        }
        const updated = await perform('website_migration_confirm_cutover', {target_id: targetId}, sourceId);
        showWebsiteMigration(updated, updated.dns || checkRes.dns);
        await detectEnrollmentSites();
        renderHosts();
        if (updated.handover?.ok === false) notice('DNS 已切换，迁移交接存在未完成项。', true);
        else notice('正式切换已完成，新服务器已启用 HTTPS 域名证书自动续签。');
      });
    };
    actions.append(confirmBtn);
    box.append(actions);
    if (effectiveFeedback?.text) {
      const fbCls = effectiveFeedback.type === 'error' ? ' is-error' : effectiveFeedback.type === 'ok' ? ' is-ok' : '';
      box.append(element('div', 'migration-cutover-feedback' + fbCls, effectiveFeedback.text));
    }
    nodes.push(box);
  } else if (report.state === 'completed') {
    const method = report.dns_auto_switched ? 'DNSPod API 已核验解析' : '已核验公网解析';
    const renewal = report.source_certbot_disabled ? '旧站续签已关闭。' : '请核对旧站续签状态。';
    const splitBox = element('div', 'migration-dns-list');
    const dnsRow = element('div', 'migration-dns-row');
    dnsRow.append(
      element('span', '', `DNS 切换：${method}，新站 HTTPS 域名证书自动续签已启用。${renewal}`),
      element('span', 'pill ready', 'DNS 已切换')
    );
    const handoverRow = element('div', 'migration-dns-row');
    handoverRow.append(
      element('span', '', incomplete
        ? `整站交接：${report.handover.error || '旧站降级或跨机授权存在未完成项，请勿将旧站作为已退役主机清理。'}`
        : '整站交接：旧站降级与跨机受限授权均已核验完成。'),
      element('span', 'pill ' + (incomplete ? 'warn' : 'ready'), incomplete ? '交接未完成' : '交接已完成')
    );
    splitBox.append(dnsRow, handoverRow);
    nodes.push(splitBox);
    if (incomplete) {
      nodes.push(element('div', 'migration-error-box',
        '注意：当前仅完成 DNS 切换，整站交接尚未闭环。请先核对两端现状与原迁移记录后再决定后续处理，保留关联迁移快照。'));
    } else {
      nodes.push(element('div', 'migration-done-box',
        `DNS 切换与整站交接均已完成。${method}，新站 HTTPS 域名证书自动续签已启用。${renewal}`));
    }
  }

  summary.replaceChildren(...nodes);
  summary.hidden = false;
  $('website-migration').textContent = report.state === 'awaiting_confirmation'
    ? '重新核验测试站'
    : report.state === 'completed'
      ? '重新核验新站'
      : report.state === 'running'
        ? '迁移正在运行'
        : '继续整站迁移';
  $('website-migration').className = 'button ' + (
    report.state === 'awaiting_confirmation' || report.state === 'completed' ? 'secondary' : 'primary'
  );
  availability();
}

async function readWebsiteMigration() {
  const source = migrationSourceHost()?.id, target = $('migration-target').value;
  if (hosted || !source || !target || migrationInFlight) return;
  clearTimeout(migrationPoll);
  migrationPoll = null;
  migrationInFlight = true;
  try {
    const result = await api('/api/action', {host_id: source, action: 'website_migration_status', args: {target_id: target}});
    if (source !== migrationSourceHost()?.id || target !== $('migration-target').value) return;
    showWebsiteMigration(result.migration);
    if (result.migration?.state === 'running' && $('main').dataset.activeView === 'migration') {
      migrationPoll = setTimeout(readWebsiteMigration, 4000);
    }
  } catch (error) {
    notice(error.message, true);
  } finally {
    migrationInFlight = false;
  }
}
$('website-migration-refresh').onclick = readWebsiteMigration;
$('bootstrap-website').onclick = () => {
  if (hosted || !confirm('首次部署网站到当前选中的主机？必须已部署节点且 DNS 指向它；已有网站会拒绝操作。')) return;
  work('正在检查并首次部署网站', async () => {
    const result = await perform('bootstrap_website');
    $('bootstrap-result').textContent = result.result + '\n管理员凭据：' + result.credentials;
    $('bootstrap-result').hidden = false;
  }, '首次网站部署完成。请打开公网控制台验收。');
};
$('website-migration').onclick = () => {
  const source = migrationSourceHost()?.id, target = $('migration-target').value;
  if (!source || !target || hosted) return;
  if (!confirm('确认将「' + hosts.find(h => h.id === source)?.name + '」备份并恢复至「' + hosts.find(h => h.id === target)?.name + '」？测试站将保持运行，完成后停留在确认切换阶段。')) return;
  work('正在启动整站迁移向导', async () => {
    showWebsiteMigration(await perform('website_migration', {target_id: target}, source));
    await readWebsiteMigration();
  }, '向导已启动，进度会自动更新。');
};

$('publish-subscription').onclick = () => {
  if (!hosted || !subscriptionSources) return;
  const host = hosts.find(h => h.id === $('subscription-target').value);
  if (!host || !confirm('确认将全站默认订阅 VPS 设为「' + host.name + '」？跟随默认策略的设备需更新订阅，固定分配保持不变，旧节点仍可连接。')) return;
  work('正在核对原凭据并测试所选服务器', async () => {
    await perform('publish_subscription', {target_id: host.id});
    await loadSubscriptionSources();
  }, '订阅来源已保存，请用原订阅链接更新并验收。');
};

function applySubscriptionSources(data) {
  subscriptionSources = data;
  const target = $('subscription-target');
  target.replaceChildren(...hosts.filter(h => subscriptionSources.target_ids.includes(h.id))
    .map(h => new Option(h.name, h.id)));
  target.value = subscriptionSources.default_host_id;
  const name = hosts.find(h => h.id === subscriptionSources.default_host_id)?.name || '不可用';
  $('subscription-source-summary').textContent = '当前默认 VPS ' + name;
}

async function loadSubscriptionSources() {
  applySubscriptionSources(await perform('subscription_sources'));
  renderHosts();
  renderConfiguration();
  availability();
}
$('subscription-target').onchange = availability;

$('offsite-backup').onclick = () => {
  if (hosted) return;
  const source = migrationSourceHost()?.id;
  if (!source) return notice('尚未识别到当前网站服务器。', true);
  const summary = $('offsite-backup-result');
  summary.hidden = true;
  work('正在创建并校验加密离机备份', async () => {
    const result = await perform('offsite_backup', {}, source);
    summary.textContent = '已校验 ' + result.member_count + ' 个归档文件\n' + result.archive;
    summary.hidden = false;
  }, '加密离机备份已验证。');
};

$('close-share').onclick = () => $('share-dialog').close();
$('copy-link').onclick = () => copyShare(exported.uri, 'VLESS 链接已复制');
$('download-mihomo').onclick = () => download('mihomo-mainland.yaml', exported.mihomo);
$('download-singbox').onclick = () => download('singbox-mainland.json', exported.singbox, 'application/json;charset=utf-8');
$('download-rules').onclick = () => download('shadowrocket-mainland.conf', exported.rules);
$('copy-troubleshoot').onclick = () => {
  const guide = [
    `【${exported.userName} 排错自查清单】`,
    ...Array.from($('share-checklist').children, (item, index) => `${index + 1}. ${item.textContent}`),
  ].join('\n');
  return copyShare(guide, '4 步自查清单已复制');
};

function renderDnspodPanel(statusData, records = null) {
  dnspodStatus = statusData;
  const pill = $('dnspod-status-pill');
  const bar = $('dnspod-configured-bar');
  const form = $('dnspod-form');
  const preview = $('dnspod-records-preview');
  if (!pill || !bar || !form) return;
  const configured = Boolean(statusData?.configured);
  pill.className = 'pill ' + (configured ? 'ready' : 'neutral');
  pill.textContent = configured ? '已配置 · 全自动切流' : '未配置';
  bar.hidden = !configured;
  if (configured) {
    $('dnspod-configured-summary').textContent = `已保存腾讯云密钥 ${statusData.secret_id_masked}（主域名 ${statusData.domain || '未填写'}，仅存本机）`;
    if ($('dnspod-domain') && statusData.domain) $('dnspod-domain').value = statusData.domain;
  }
  form.hidden = configured && !dnspodEditing;
  if ($('dnspod-edit')) $('dnspod-edit').textContent = dnspodEditing ? '取消修改' : '更新密钥';
  if (Array.isArray(records) && records.length && preview) {
    preview.replaceChildren();
    records.forEach(rec => {
      const row = element('div', 'migration-dns-row');
      const values = [...(rec.addresses || []), ...(rec.aaaa_addresses || [])];
      const types = [rec.addresses?.length && 'A', rec.aaaa_addresses?.length && 'AAAA'].filter(Boolean);
      const ttl = (rec.a?.[0] || rec.aaaa?.[0])?.TTL;
      row.append(
        element('span', '', `${rec.fqdn} → ${values.join(', ') || '暂无记录'}${ttl ? `（TTL ${ttl}s）` : ''}`),
        element('span', 'pill neutral', types.join(' + ') || '未配置')
      );
      preview.append(row);
    });
    preview.hidden = false;
  } else if (!configured && preview) {
    preview.hidden = true;
    preview.replaceChildren();
  }
  if (websiteMigration) showWebsiteMigration(websiteMigration, lastMigrationDns, lastMigrationFeedback);
}

async function loadDnspodStatus() {
  if (hosted || !token) return;
  try {
    const st = await api('/api/dnspod', {op: 'status'});
    renderDnspodPanel(st);
  } catch (error) {
    renderDnspodPanel(null);
    notice('无法读取 DNSPod 状态，请核对后再切换。' + error.message, true);
  }
}


function disasterHeader(value) {
  return btoa(Array.from(new TextEncoder().encode(value), b => String.fromCharCode(b)).join(''));
}
const DISASTER_EXPORT_DISABLED_TEXT = '当前公网服务端默认关闭在线导出（需接入受控 root 助手后启用）；请通过管理终端本地面板或本地 CLI（backup_offsite.py --disaster）生成整站加密离机备份包。';
const DISASTER_RESTORE_DISABLED_TEXT = '当前公网服务端已开放上传验真（最大 100 MB，不修改服务器状态）；在线恢复默认处于安全关闭态，验真通过后请通过管理终端本地面板或 CLI 执行恢复。';
function setDisasterExportEnabled(enabled) {
  for (const id of ['disaster-export-admin', 'disaster-export-password', 'disaster-export-button']) {
    const el = $(id);
    if (el) el.disabled = !enabled;
  }
}
function refreshDisasterExportCapability() {
  if (!hosted) return;
  return fetch('/panel/api/disaster/export-capability').then(r => r.ok ? r.json() : null).then(reply => {
    const available = reply?.data?.available === true;
    setDisasterExportEnabled(available);
    if ($('disaster-export-availability')) {
      $('disaster-export-availability').textContent = available
        ? '安全采集已就绪，输入当前管理员密码与新备份口令即可在线生成并下载加密备份包。'
        : DISASTER_EXPORT_DISABLED_TEXT;
    }
  }).catch(() => {
    setDisasterExportEnabled(false);
  });
}
function refreshDisasterRestoreCapability() {
  if (!hosted) return;
  return fetch('/panel/api/disaster/restore-capability').then(r => r.ok ? r.json() : null).then(reply => {
    const el = $('disaster-restore-availability');
    if (!el) return;
    if (reply?.data?.available === true) {
      const targetHint = reply.data.target ? `（目标：${reply.data.target}）` : '';
      el.textContent = `支持上传加密备份包验真（最大 100 MB，不修改服务器状态）；在线恢复已就绪${targetHint}，验真通过后可二次确认执行恢复。`;
    } else {
      el.textContent = DISASTER_RESTORE_DISABLED_TEXT;
    }
  }).catch(() => {});
}
refreshDisasterExportCapability();
refreshDisasterRestoreCapability();
$('disaster-export-form').addEventListener('submit', async event => {
  event.preventDefault();
  const button = $('disaster-export-button'), admin = $('disaster-export-admin'), password = $('disaster-export-password');
  if (button.disabled) { admin.value = ''; password.value = ''; return; }
  button.disabled = true;
  $('disaster-export-status').textContent = '正在生成并验真…';
  let headers;
  try {
    headers = {'X-CSRF-Token': token, 'X-Admin-Password': disasterHeader(admin.value),
      'X-Archive-Password': disasterHeader(password.value)};
    admin.value = ''; password.value = '';
    const response = await fetch('/panel/api/disaster/export', {method: 'POST', headers});
    delete headers['X-Admin-Password']; delete headers['X-Archive-Password'];
    if (!response.ok) {
      const reply = await response.json().catch(() => null);
      throw new Error(reply?.error || '导出失败');
    }
    const length = response.headers.get('Content-Length');
    const encoding = response.headers.get('Content-Encoding');
    if (!length || !/^[0-9]+$/.test(length) || (encoding && encoding.toLowerCase() !== 'identity') ||
        !Number.isSafeInteger(Number(length)) || Number(length) < 1 || Number(length) > 100 * 1024 * 1024 || !response.body) {
      await response.body?.cancel();
      throw new Error('备份包长度无效，请重试');
    }
    const expected = Number(length), reader = response.body.getReader(), chunks = [];
    let received = 0;
    try {
      while (true) {
        const {done, value} = await reader.read();
        if (done) break;
        received += value.byteLength;
        if (received > expected) throw new Error('备份包长度超出预期，请重试');
        chunks.push(value);
        const pct = Math.min(100, Math.round((100 * received) / expected));
        $('disaster-export-status').textContent = `正在下载备份包（${pct}%）…`;
      }
      if (received !== expected) throw new Error('备份包传输中断，请重试');
    } catch (error) {
      await reader.cancel().catch(() => {});
      throw error;
    } finally { reader.releaseLock(); }
    const blob = new Blob(chunks, {type: 'application/octet-stream'});
    chunks.length = 0;
    const url = URL.createObjectURL(blob);
    try {
      const link = document.createElement('a'); link.href = url; link.download = 'vps-disaster.tar.gz.enc';
      document.body.append(link); link.click(); link.remove();
    } finally { setTimeout(() => URL.revokeObjectURL(url), 60000); }
    $('disaster-export-status').textContent = '备份包已生成并验真。';
  } catch (error) {
    $('disaster-export-status').textContent = error.message || '导出失败';
  } finally {
    if (headers) { delete headers['X-Admin-Password']; delete headers['X-Archive-Password']; }
    admin.value = ''; password.value = ''; button.disabled = false;
  }
});
let disasterRestoreBinding = null;
function clearDisasterRestore() {
  disasterRestoreBinding = null;
  $('disaster-restore-panel').hidden = true;
  for (const id of ['disaster-restore-target', 'disaster-restore-admin', 'disaster-restore-password']) $(id).value = '';
}
function cancelDisasterRestore() {
  const ticket = disasterRestoreBinding?.ticket;
  clearDisasterRestore();
  if (ticket) fetch('/panel/api/disaster/restore-cancel', {method: 'POST', keepalive: true, headers: {'X-CSRF-Token': token, 'X-Restore-Ticket': ticket}}).catch(() => {});
}
window.addEventListener('pagehide', () => {
  if (disasterRestoreBinding?.ticket) cancelDisasterRestore();
});
$('disaster-file').addEventListener('change', () => {
  cancelDisasterRestore();
  $('disaster-preview').replaceChildren(); $('disaster-preview').hidden = true;
  $('disaster-status').textContent = '';
});
$('disaster-verify-form').addEventListener('submit', event => {
  event.preventDefault();
  const file = $('disaster-file').files[0], admin = $('disaster-admin'), password = $('disaster-passphrase');
  const status = $('disaster-status'), preview = $('disaster-preview'), progress = $('disaster-progress'), button = $('disaster-verify');
  cancelDisasterRestore();
  preview.replaceChildren(); preview.hidden = true; progress.hidden = true; progress.value = 0;
  if (!file || !file.size || file.size > 100 * 1024 * 1024) {
    status.textContent = '请选择不超过 100 MB 的加密备份包。'; admin.value = ''; password.value = ''; return;
  }
  const xhr = new XMLHttpRequest();
  xhr.open('POST', '/panel/api/disaster/verify');
  xhr.setRequestHeader('Content-Type', 'application/octet-stream');
  xhr.setRequestHeader('X-CSRF-Token', token);
  xhr.setRequestHeader('X-Admin-Password', disasterHeader(admin.value));
  xhr.setRequestHeader('X-Archive-Password', disasterHeader(password.value));
  admin.value = ''; password.value = '';
  button.disabled = true; $('disaster-file').disabled = true; progress.hidden = false; status.textContent = '正在上传并验真…';
  xhr.upload.onprogress = e => { if (e.lengthComputable) progress.value = Math.round(100 * e.loaded / e.total); };
  xhr.onload = () => {
    let reply; try { reply = JSON.parse(xhr.responseText); } catch { reply = null; }
    if (xhr.status === 200 && reply?.ok && reply.data?.verified) {
      const d = reply.data;
      preview.textContent = `验真通过 · 文件数 ${d.member_count} · 备份时间 ${d.captured_at_utc || '未知'}`;
      preview.hidden = false; status.textContent = '验真完成，请妥善留存此备份包以备恢复。';
      if (d.restore && $('disaster-file').files[0] === file) {
        disasterRestoreBinding = {ticket: d.restore.ticket, target: d.restore.target, file};
        $('disaster-restore-scope').textContent = `目标：${d.restore.target} · 恢复范围：${d.restore.members.length} 个已验真文件。确认后将替换目标内容。`;
        $('disaster-restore-members').textContent = d.restore.members.join('\n');
        $('disaster-restore-status').textContent = '';
        $('disaster-restore-button').disabled = false;
        $('disaster-restore-panel').hidden = false;
      }
    } else status.textContent = reply?.error || '验真失败，请重新输入密码后重试。';
  };
  xhr.onerror = xhr.onabort = () => { status.textContent = '上传中断，请重新输入密码后重试。'; };
  xhr.onloadend = () => { button.disabled = false; $('disaster-file').disabled = false; admin.value = ''; password.value = ''; };
  xhr.send(file);
});
$('disaster-restore-cancel').onclick = () => {
  cancelDisasterRestore();
};
$('disaster-restore-form').addEventListener('submit', async event => {
  event.preventDefault();
  const binding = disasterRestoreBinding, target = $('disaster-restore-target'), admin = $('disaster-restore-admin'), password = $('disaster-restore-password');
  if (!binding || binding.file !== $('disaster-file').files[0] || target.value !== binding.target) {
    admin.value = ''; password.value = ''; $('disaster-restore-status').textContent = '目标不匹配，请重新确认。'; return;
  }
  if (!confirm(`确认恢复到「${binding.target}」？此操作将替换目标主机上的现有内容。`)) { admin.value = ''; password.value = ''; return; }
  const button = $('disaster-restore-button');
  button.disabled = true; $('disaster-restore-cancel').disabled = true; $('disaster-file').disabled = true; $('disaster-verify').disabled = true;
  let headers;
  try {
    headers = {'Content-Type': 'application/octet-stream', 'X-CSRF-Token': token,
      'X-Admin-Password': disasterHeader(admin.value), 'X-Archive-Password': disasterHeader(password.value),
      'X-Restore-Target': disasterHeader(target.value), 'X-Restore-Ticket': binding.ticket};
    admin.value = ''; password.value = ''; disasterRestoreBinding = null;
    $('disaster-restore-status').textContent = '正在恢复并验活…';
    let response, reply;
    try {
      response = await fetch('/panel/api/disaster/restore', {method: 'POST', headers, body: binding.file});
      reply = await response.json();
    } catch { throw new Error('连接中断或响应无效，恢复结果未知，请先人工核查目标状态，再重新验真。'); }
    if (!response.ok || !reply.ok) throw new Error(reply.error || '恢复未完成');
    $('disaster-restore-status').textContent = ({completed: '恢复完成并验活。', rolled_back: '恢复失败，已回滚并验真。', rollback_failed: '恢复失败，回滚或回滚验真失败，请人工检查目标。'})[reply.data?.state] || '恢复结果未知，请检查目标。';
  } catch (error) { $('disaster-restore-status').textContent = error.message || '恢复未完成'; }
  finally {
    if (headers) { delete headers['X-Admin-Password']; delete headers['X-Archive-Password']; }
    await fetch('/panel/api/disaster/restore-cancel', {method: 'POST', keepalive: true, headers: {'X-CSRF-Token': token, 'X-Restore-Ticket': binding.ticket}}).catch(() => {});
    admin.value = ''; password.value = ''; button.disabled = true; $('disaster-restore-cancel').disabled = false; $('disaster-file').disabled = false; $('disaster-verify').disabled = false;
  }
});

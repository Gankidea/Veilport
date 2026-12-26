/* Multi-VPS usage accounting dashboard, SVG trend chart, and 2x2 filter breakdown. */
'use strict';
function slotMetrics(slot, uid) {
  if (!uid || uid === 'all') {
    return {uplink: slot.uplink || 0, downlink: slot.downlink || 0, total: slot.total || 0};
  }
  const u = (slot.by_user || {})[uid];
  return u ? {uplink: u.uplink || 0, downlink: u.downlink || 0, total: u.total || 0} : {uplink: 0, downlink: 0, total: 0};
}

function getUsageEntries() {
  if (hosted) {
    if (Array.isArray(subscriptionSources?.usage_by_host) && subscriptionSources.usage_by_host.length) {
      return subscriptionSources.usage_by_host;
    }
    const cfg = subscriptionSources?.configuration;
    if (!cfg) return [];
    const defId = subscriptionSources.default_host_id || selected || 'default';
    const defHost = hosts.find(h => h.id === defId);
    return [{
      host_id: defId,
      name: defHost?.name || defId,
      local: Boolean(defHost?.local),
      state: cfg.installed ? (cfg.node?.monitor_enabled ? 'ok' : 'monitor_off') : 'not_installed',
      error: null,
      monitor_enabled: Boolean(cfg.node?.monitor_enabled),
      usage_summary: cfg.usage_summary,
      users: cfg.node?.users || [],
    }];
  }
  if (!current) return [];
  const curHost = hosts.find(h => h.id === selected);
  return [{
    host_id: selected || 'local',
    name: curHost?.name || '当前主机',
    local: Boolean(curHost?.local),
    state: current.installed ? (current.node?.monitor_enabled ? 'ok' : 'monitor_off') : 'not_installed',
    error: null,
    monitor_enabled: Boolean(current.node?.monitor_enabled),
    usage_summary: current.usage_summary,
    users: current.node?.users || [],
  }];
}

function hostStateLabel(entry) {
  if (entry.state === 'ok') return '已开启监测';
  if (entry.state === 'monitor_off') return '未开启监测';
  if (entry.state === 'not_installed') return '未部署节点';
  if (entry.state === 'unauthorized') return '授权不可用';
  if (entry.state === 'unavailable') return '暂时无法连接';
  return '状态未知';
}

function collectKnownUsers(entries) {
  const byId = new Map();
  // 严格以「独立配置列表」作为权威配置清单，避免把节点机初始默认的零流量占位名（如旧版「我的设备」）混入筛选
  const baseUsers = configurationStatus()?.node?.users || [];
  baseUsers.forEach(u => byId.set(u.id, {id: u.id, name: u.name, note: u.note || '', enabled: u.enabled, hostNames: []}));
  entries.forEach(entry => {
    (entry.users || []).forEach(u => {
      const existing = byId.get(u.id);
      if (existing) {
        if (!existing.hostNames.includes(entry.name)) existing.hostNames.push(entry.name);
      } else if (u.usage?.uplink || u.usage?.downlink || u.usage?.online || u.usage?.last_seen) {
        byId.set(u.id, {
          id: u.id,
          name: u.name,
          note: u.note || '',
          enabled: u.enabled,
          extraHost: entry.name,
          hostNames: [entry.name],
        });
      }
    });
  });
  return [...byId.values()];
}

function sampleFailed(entry, u) {
  return entry.usage_summary?.sample_ok === false || u?.usage?.sample_ok === false;
}

function onlineAvailable(entry, u) {
  return entry.monitor_enabled && u.enabled !== false && u.monitor !== false && !sampleFailed(entry, u);
}

function entrySummaryForKnown(entry, knownIds, uid) {
  const users = entry.users || [];
  if (uid && uid !== 'all') {
    const match = users.find(u => u.id === uid);
    if (!match) return {present: false, uplink: 0, downlink: 0, total: 0, online: 0, monitored: false};
    return {
      present: true,
      uplink: match.usage?.uplink || 0,
      downlink: match.usage?.downlink || 0,
      total: (match.usage?.uplink || 0) + (match.usage?.downlink || 0),
      online: onlineAvailable(entry, match) ? (match.usage?.online || 0) : 0,
      monitored: Boolean(onlineAvailable(entry, match)),
    };
  }
  const scoped = users.filter(u => knownIds.has(u.id));
  if (!scoped.length && entry.usage_summary) {
    return {
      present: false,
      uplink: entry.usage_summary.all_time?.uplink || 0,
      downlink: entry.usage_summary.all_time?.downlink || 0,
      total: entry.usage_summary.all_time?.total || 0,
      online: 0,
      monitored: false,
    };
  }
  const uplink = scoped.reduce((acc, u) => acc + (u.usage?.uplink || 0), 0);
  const downlink = scoped.reduce((acc, u) => acc + (u.usage?.downlink || 0), 0);
  const monitored = scoped.filter(u => onlineAvailable(entry, u));
  const online = monitored.reduce((acc, u) => acc + (u.usage?.online || 0), 0);
  return {present: scoped.length > 0, uplink, downlink, total: uplink + downlink, online, monitored: monitored.length > 0};
}

function mergeSeries(entries, field, uid) {
  const slotMap = new Map();
  for (const entry of entries) {
    if (uid && uid !== 'all' && !entry.users?.some(u => u.id === uid)) continue;
    for (const slot of entry.usage_summary?.[field] || []) {
      const acc = slotMap.get(slot.key) || {key: slot.key, label: slot.label, uplink: 0, downlink: 0, total: 0};
      const m = slotMetrics(slot, uid);
      acc.uplink += m.uplink;
      acc.downlink += m.downlink;
      acc.total += m.total;
      slotMap.set(slot.key, acc);
    }
  }
  // 采样跨整点或午夜时，各机返回的窗口可能相差一格。按东八区时间键对齐。
  return [...slotMap.values()].sort((a, b) => a.key.localeCompare(b.key))
    .slice(field === 'series_24h' ? -24 : field === 'series_14d' ? -14 : 0);
}

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
function isValidIsoDate(value) {
  if (typeof value !== 'string' || !ISO_DATE_RE.test(value)) return false;
  const d = new Date(value + 'T00:00:00Z');
  return Number.isFinite(d.getTime()) && d.toISOString().slice(0, 10) === value;
}
function usageToday() { return new Date(Date.now() + 8 * 3600000).toISOString().slice(0, 10); }
function usageShift(date, days) {
  const safe = isValidIsoDate(date) ? date : usageToday();
  const d = new Date(safe + 'T00:00:00Z');
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}
function usageDates() {
  const today = usageToday(), preset = $('usage-date-preset').value;
  let end = today, start = usageShift(today, -6);
  if (preset === '30') start = usageShift(today, -29);
  if (preset === '365') start = usageShift(today, -364);
  if (preset === 'month') start = today.slice(0, 8) + '01';
  if (preset === 'previous') { end = usageShift(today.slice(0, 8) + '01', -1); start = end.slice(0, 8) + '01'; }
  if (preset === 'custom') {
    const rawStart = $('usage-start-date').value;
    const rawEnd = $('usage-end-date').value;
    if (isValidIsoDate(rawStart)) start = rawStart;
    if (isValidIsoDate(rawEnd)) end = rawEnd;
  }
  const min = usageShift(today, -364);
  if (start < min) start = min;
  if (end > today) end = today;
  if (end < min) end = min;
  if (start > today) start = today;
  if (start > end) start = end;
  $('usage-start-date').value = start; $('usage-end-date').value = end;
  $('usage-start-date').min = $('usage-end-date').min = min;
  $('usage-start-date').max = $('usage-end-date').max = today;
  return {start, end, days: Math.round((Date.parse(end + 'T00:00:00Z') - Date.parse(start + 'T00:00:00Z')) / 86400000) + 1};
}
function usageDaily(entries, uid) {
  return mergeSeries(entries.map(e => ({...e, usage_summary: {...e.usage_summary, series_daily: e.usage_summary?.series_daily || e.usage_summary?.series_14d || []}})), 'series_daily', uid);
}
function usageSum(series) { return series.reduce((a, x) => ({uplink:a.uplink+x.uplink, downlink:a.downlink+x.downlink, total:a.total+x.total}), {uplink:0, downlink:0, total:0}); }
function usageCoverage(entries, start, end = start) {
  if (!isValidIsoDate(start) || !isValidIsoDate(end) || start > end) return false;
  const fallbackNow = Date.now() / 1000, fallbackToday = usageToday();
  const from = Date.parse(start + 'T00:00:00+08:00') / 1000;
  return entries.length > 0 && entries.every(e => {
    const r = e.usage_summary?.daily_retention;
    if (e.state !== 'ok' || !Array.isArray(r?.intervals) || !Number.isFinite(r.sample_max_gap)) return false;
    const hasServerNow = Number.isFinite(r.now_ts);
    const refNow = hasServerNow ? r.now_ts : fallbackNow;
    const refToday = isValidIsoDate(r.max_date) ? r.max_date : fallbackToday;
    const isToday = end === refToday;
    const until = isToday ? refNow : Date.parse(usageShift(end, 1) + 'T00:00:00+08:00') / 1000;
    if (isToday && (sampleFailed(e) || e.users?.some(u => u.enabled !== false && u.monitor !== false && sampleFailed(e, u)))) return false;
    const skewGrace = hasServerNow ? 0 : 60;
    return r.intervals.some(([a, b]) => a <= from && (isToday
      ? b >= from && b <= refNow + skewGrace && refNow - b <= r.sample_max_gap : b >= until));
  });
}
function _entryAllocationSpans(rawSpans, uid) {
  if (Array.isArray(rawSpans)) return rawSpans;
  if (!rawSpans || typeof rawSpans !== 'object') return null;
  if (uid && uid !== 'all') {
    const globalSpans = Array.isArray(rawSpans['*']) ? rawSpans['*'] : [];
    const userSpans = Array.isArray(rawSpans[uid]) ? rawSpans[uid] : [];
    return [...globalSpans, ...userSpans];
  }
  const all = [];
  for (const list of Object.values(rawSpans)) {
    if (Array.isArray(list)) all.push(...list);
  }
  return all;
}
function usageAllocationUncertain(entries, start, end, uid = 'all') {
  if (!isValidIsoDate(start) || !isValidIsoDate(end) || start > end) return true;
  return entries.some(e => {
    const retention = e.usage_summary?.daily_retention;
    const spans = _entryAllocationSpans(retention?.allocation_spans, uid);
    return !retention?.allocation_known_from || start < retention.allocation_known_from || spans === null
      || spans.some(([a, b]) => (a === b ? (start <= a && a <= end) : (a <= end && b >= start && !(start <= a && end >= b))));
  });
}
function usageDisplay(total, complete, uncertain = false) {
  return uncertain ? `归属不确定（记录 ${formatBytes(total)}）` : complete ? formatBytes(total) : total ? `≥ ${formatBytes(total)}` : '无记录';
}
function usagePeriod(entries, uid, start, end) { return usageSum(usageDaily(entries, uid).filter(x => x.key >= start && x.key <= end)); }
function usageWeekly(series, selectedEntries = null, uid = 'all') {
  const weeks = [];
  for (let i = 0; i < series.length; i += 7) {
    const chunk = series.slice(i, i + 7);
    const wStart = chunk[0].key, wEnd = chunk[chunk.length - 1].key;
    const missing = Array.isArray(selectedEntries)
      ? (!usageCoverage(selectedEntries, wStart, wEnd) || usageAllocationUncertain(selectedEntries, wStart, wEnd, uid))
      : chunk.some(x => x.missing);
    weeks.push({...usageSum(chunk), missing, key: wStart + ' ~ ' + wEnd, label: chunk[0].label});
  }
  return weeks;
}
function daysInUtcMonth(year, month1Based) {
  return new Date(Date.UTC(year, month1Based, 0)).getUTCDate();
}
function fmtIsoYmd(year, month1Based, day) {
  const pad = (v) => String(v).padStart(2, '0');
  return `${year}-${pad(month1Based)}-${pad(day)}`;
}
function computeBillingCycle(todayIso, resetDay) {
  const safeToday = isValidIsoDate(todayIso) ? todayIso : usageToday();
  const [y, m, d] = safeToday.split('-').map(Number);
  const rd = Math.min(31, Math.max(1, Math.trunc(Number(resetDay) || 1)));
  const curReset = Math.min(rd, daysInUtcMonth(y, m));
  let startY = y, startM = m, startD = curReset;
  let nextY = y, nextM = m;
  if (d >= curReset) {
    nextM = m === 12 ? 1 : m + 1;
    nextY = m === 12 ? y + 1 : y;
  } else {
    startM = m === 1 ? 12 : m - 1;
    startY = m === 1 ? y - 1 : y;
    startD = Math.min(rd, daysInUtcMonth(startY, startM));
  }
  const nextResetD = Math.min(rd, daysInUtcMonth(nextY, nextM));
  const start = fmtIsoYmd(startY, startM, startD);
  const nextReset = fmtIsoYmd(nextY, nextM, nextResetD);
  const end = usageShift(nextReset, -1);
  return {start, end, nextReset};
}
const CSV_FORMULA_PREFIX_RE = /^[\s\u0000-\u001f\u200b\ufeff]*[=+\-@]|^[\t\r\n]/;
function csvSafeCell(value) {
  let text = value === null || value === undefined ? '' : String(value);
  if (typeof value === 'string' && CSV_FORMULA_PREFIX_RE.test(text)) {
    text = "'" + text;
  }
  if (/[",\r\n]/.test(text)) {
    return '"' + text.replace(/"/g, '""') + '"';
  }
  return text;
}
function buildUsageCsv(rows, meta = {}) {
  const headers = ['时间段 (CST)', '主机范围', '配置范围', '上传 (Bytes)', '下载 (Bytes)', '合计 (Bytes)', '展示用量', '数据完整性'];
  const lines = [headers.map(csvSafeCell).join(',')];
  const hostScope = String(meta.hostScope || '全部 VPS');
  const userScope = String(meta.userScope || '全部配置');
  for (const r of rows) {
    const quality = r.uncertain ? '归属待定' : (r.incomplete ? '估算' : '精确');
    const display = r.display || (typeof formatBytes === 'function' ? formatBytes(r.total) : String(r.total));
    const cols = [
      String(r.key || ''),
      hostScope,
      userScope,
      Number(r.uplink || 0),
      Number(r.downlink || 0),
      Number(r.total || 0),
      String(display),
      quality,
    ];
    lines.push(cols.map(csvSafeCell).join(','));
  }
  return '\uFEFF' + lines.join('\r\n') + '\r\n';
}
function renderUsageDashboard() {
  const dash = $('usage-dashboard');
  const entries = getUsageEntries();
  if (!entries.length) {
    dash.hidden = true;
    return;
  }
  dash.hidden = false;

  const hostSelect = $('usage-host-filter');
  if (hosted && hostSelect) {
    if (usageHostFilter !== 'all' && !entries.some(e => e.host_id === usageHostFilter)) {
      usageHostFilter = 'all';
    }
    hostSelect.replaceChildren(new Option('全部 VPS 汇总', 'all'));
    entries.forEach(e => {
      const suffix = e.state === 'ok' ? '' : `（${hostStateLabel(e)}）`;
      hostSelect.append(new Option(e.name + suffix, e.host_id));
    });
    hostSelect.value = usageHostFilter;
  } else {
    usageHostFilter = 'all';
  }

  const allUsers = collectKnownUsers(entries);
  const knownIds = new Set(allUsers.map(u => u.id));
  const filterSelect = $('usage-user-filter');
  if (usageUserFilter !== 'all' && !allUsers.some(u => u.id === usageUserFilter)) {
    usageUserFilter = 'all';
  }
  filterSelect.replaceChildren(new Option('全部配置汇总', 'all'));
  allUsers.forEach(u => {
    const suffix = u.note ? `（${u.note}）` : (u.extraHost ? `（仅 ${u.extraHost}）` : '');
    filterSelect.append(new Option(u.name + suffix, u.id));
  });
  filterSelect.value = usageUserFilter;

  document.querySelectorAll('[data-usage-range]').forEach(btn => {
    const active = btn.dataset.usageRange === usageRange;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-pressed', String(active));
  });
  const dates = usageDates();
  $('usage-window-note').textContent = usageRange === '24h'
    ? '近 24 小时按小时统计（东八区 CST），按主机累计，跨机在线设备未去重。'
    : usageRange === '14d'
      ? '近 14 天按日统计（东八区 CST），按主机累计，跨机在线设备未去重。'
      : `所选周期（${dates.start} 至 ${dates.end}）按${dates.days > 90 ? '周' : '日'}统计（东八区 CST），按主机累计，跨机在线设备未去重。`;
  const selectedEntries = usageHostFilter === 'all' ? entries : entries.filter(e => e.host_id === usageHostFilter);
  const targetUser = usageUserFilter === 'all' ? null : allUsers.find(u => u.id === usageUserFilter);

  const okEntries = selectedEntries.filter(e => e.state === 'ok');
  const offEntries = selectedEntries.filter(e => e.state === 'monitor_off');
  const unavailEntries = selectedEntries.filter(e => e.state === 'unavailable' || e.state === 'unauthorized');
  const notInstalledEntries = selectedEntries.filter(e => e.state === 'not_installed');

  const failedEntries = okEntries.filter(e => sampleFailed(e) ||
    e.users?.some(u => (!targetUser || u.id === targetUser.id) && sampleFailed(e, u)));
  const missingTrend = okEntries.filter(e => !e.usage_summary?.series_24h?.length || !e.usage_summary?.series_14d?.length);
  const statusBar = $('usage-scope-status');
  const statusText = $('usage-scope-status-text');
  const gotoHostsBtn = $('usage-goto-hosts');
  const statusNotes = [];
  const legacy = okEntries.filter(e => !Array.isArray(e.usage_summary?.series_daily));
  const unknownCoverage = okEntries.filter(e => !e.usage_summary?.daily_retention?.coverage_known);
  if (unknownCoverage.length) statusNotes.push(`采样覆盖起点未知，合计仅为已记录用量：${unknownCoverage.map(e => e.name).join('、')}`);
  if (legacy.length) statusNotes.push(`旧版节点仅提供近 14 天记录：${legacy.map(e => e.name).join("、")}`);
  const limited = selectedEntries.filter(e => !usageCoverage([e], dates.start, dates.end));
  const limited30 = selectedEntries.filter(e => !usageCoverage([e], usageShift(usageToday(), -29), usageToday()));
  if (usageAllocationUncertain(selectedEntries, dates.start, dates.end, usageUserFilter)) statusNotes.push('跨日采样流量无法精确归属，所选范围显示记录值');
  if (limited.length) statusNotes.push(`所选范围采样覆盖不完整：${limited.map(e => e.name).join("、")}`);
  if (hosted && okEntries.length > failedEntries.length && (offEntries.length || unavailEntries.length || notInstalledEntries.length)) {
    const sampled = okEntries.filter(e => !failedEntries.includes(e));
    statusNotes.push(`已采集 ${sampled.length} 台（${sampled.map(e => e.name).join('、')}）`);
  }
  if (failedEntries.length) statusNotes.push(`采样不完整，保留历史：${failedEntries.map(e => e.name).join('、')}`);
  if (missingTrend.length) statusNotes.push(`部分时段数据缺失，趋势仅汇总可读记录：${missingTrend.map(e => e.name).join('、')}`);
  if (offEntries.length) statusNotes.push(`未开启监测：${offEntries.map(e => e.name).join('、')}`);
  if (unavailEntries.length) statusNotes.push(`不可用：${unavailEntries.map(e => `${e.name}·${hostStateLabel(e)}`).join('、')}`);
  if (notInstalledEntries.length) statusNotes.push(`未部署节点：${notInstalledEntries.map(e => e.name).join('、')}`);
  if (statusBar) {
    statusBar.hidden = !statusNotes.length;
    statusText.textContent = statusNotes.join('；');
    if (gotoHostsBtn) gotoHostsBtn.hidden = !offEntries.length;
  }

  let allUp = 0, allDown = 0, onlineTotal = 0;
  let monitoredHostsUsed = 0;
  let hostsWithData = 0;
  let userPresentOnAny = false;

  for (const entry of selectedEntries) {
    if (!entry.usage_summary && !entry.users?.length) continue;
    const scoped = entrySummaryForKnown(entry, knownIds, usageUserFilter);
    if (targetUser && !scoped.present) continue;
    if (targetUser) userPresentOnAny = true;
    allUp += scoped.uplink;
    allDown += scoped.downlink;
    if (scoped.monitored) {
      onlineTotal += scoped.online;
      monitoredHostsUsed++;
    }
    if ((entry.state === 'ok' && scoped.monitored) || scoped.total > 0) hostsWithData++;
  }

  const allTotal = allUp + allDown;
  const series24 = mergeSeries(selectedEntries, 'series_24h', usageUserFilter);
  const series14 = mergeSeries(selectedEntries, 'series_14d', usageUserFilter);
  const todayMetrics = series14.length ? series14[series14.length - 1] : {uplink: 0, downlink: 0, total: 0};
  const l24Metrics = series24.reduce((acc, s) => ({
    uplink: acc.uplink + s.uplink, downlink: acc.downlink + s.downlink, total: acc.total + s.total,
  }), {uplink: 0, downlink: 0, total: 0});
  const daily = usageDaily(selectedEntries, usageUserFilter);
  const selectedDaily = daily.filter(x => x.key >= dates.start && x.key <= dates.end);
  const selectedMetrics = usageSum(selectedDaily);
  const thirty = usageSum(daily.filter(x => x.key >= usageShift(usageToday(), -29) && x.key <= usageToday()));

  const hasReadableData = hostsWithData > 0 || allTotal > 0;
  if (!hasReadableData && unavailEntries.length === selectedEntries.length) {
    $('kpi-all-total').textContent = '不可用';
    $('kpi-all-sub').textContent = unavailEntries[0]?.error || '无法读取所选 VPS 状态';
    $('kpi-today-total').textContent = '—';
    $('kpi-today-sub').textContent = '未获取到历史记录';
    $('kpi-24h-total').textContent = '—';
    $('kpi-24h-sub').textContent = '不计为 0';
    $('kpi-7d-total').textContent = '—';
    $('kpi-7d-sub').textContent = '在线状态：不可用';
  } else if (!hasReadableData && offEntries.length > 0 && okEntries.length === 0) {
    $('kpi-all-total').textContent = '未开启';
    $('kpi-all-sub').textContent = '所选 VPS 尚未开启流量监测';
    $('kpi-today-total').textContent = '未开启';
    $('kpi-today-sub').textContent = '开启后将按日累计';
    $('kpi-24h-total').textContent = '未开启';
    $('kpi-24h-sub').textContent = '开启后每 10 分钟采样';
    $('kpi-7d-total').textContent = '未开启';
    $('kpi-7d-sub').textContent = '在线状态：未开启监测';
  } else if (!hasReadableData && notInstalledEntries.length === selectedEntries.length) {
    $('kpi-all-total').textContent = '未部署';
    $('kpi-all-sub').textContent = '该 VPS 尚未部署节点';
    $('kpi-today-total').textContent = '—';
    $('kpi-today-sub').textContent = '部署节点后可用';
    $('kpi-24h-total').textContent = '—';
    $('kpi-24h-sub').textContent = '部署节点后可用';
    $('kpi-7d-total').textContent = '—';
    $('kpi-7d-sub').textContent = '在线状态：未部署';
  } else if (targetUser && !userPresentOnAny && okEntries.length > 0) {
    $('kpi-all-total').textContent = '未使用';
    $('kpi-all-sub').textContent = '该配置尚未分配或同步到此 VPS';
    $('kpi-today-total').textContent = '—';
    $('kpi-today-sub').textContent = '无该配置记录';
    $('kpi-24h-total').textContent = '—';
    $('kpi-24h-sub').textContent = '无该配置记录';
    $('kpi-7d-total').textContent = '—';
    $('kpi-7d-sub').textContent = '在线状态：未在此 VPS 启用';
  } else if (!hasReadableData) {
    const unavailable = failedEntries.length || unavailEntries.length;
    $('kpi-all-total').textContent = unavailable ? '不可用' : '未开启';
    $('kpi-all-sub').textContent = unavailable ? '未获取完整采样' : '所选配置未启用监测';
    for (const window of ['today', '24h', '7d']) {
      $('kpi-' + window + '-total').textContent = '—';
      $('kpi-' + window + '-sub').textContent = '暂无可用数据';
    }
  } else {
    $('kpi-all-total').textContent = formatBytes(allTotal);
    $('kpi-all-sub').textContent = `↑ ${formatBytes(allUp)} · ↓ ${formatBytes(allDown)}`;
    $('kpi-today-total').textContent = series14.length ? usageDisplay(todayMetrics.total, usageCoverage(selectedEntries, usageToday()), usageAllocationUncertain(selectedEntries, usageToday(), usageToday(), usageUserFilter)) : '—';
    $('kpi-today-sub').textContent = !series14.length ? '暂无日记录' : `↑ ${formatBytes(todayMetrics.uplink)} · ↓ ${formatBytes(todayMetrics.downlink)}`;
    $('kpi-24h-total').textContent = series24.length ? formatBytes(l24Metrics.total) : '—';
    $('kpi-24h-sub').textContent = !series24.length ? '暂无小时记录' : `↑ ${formatBytes(l24Metrics.uplink)} · ↓ ${formatBytes(l24Metrics.downlink)}`;
    $('kpi-7d-total').textContent = usageDisplay(selectedMetrics.total, usageCoverage(selectedEntries, dates.start, dates.end), usageAllocationUncertain(selectedEntries, dates.start, dates.end, usageUserFilter));
  }

  const uncertainSelected = usageAllocationUncertain(selectedEntries, dates.start, dates.end, usageUserFilter);
  const uncertain30 = usageAllocationUncertain(selectedEntries, usageShift(usageToday(), -29), usageToday(), usageUserFilter);
  $('usage-online').textContent = monitoredHostsUsed ? `在线 ${onlineTotal}` : '在线状态不可用';
  $('kpi-range-label').textContent = `${dates.start} ~ ${dates.end}`;
  $('kpi-30d-total').textContent = hasReadableData ? usageDisplay(thirty.total, usageCoverage(selectedEntries, usageShift(usageToday(), -29), usageToday()), uncertain30) : '—';
  $('kpi-30d-sub').textContent = hasReadableData ? `↑ ${formatBytes(thirty.uplink)} · ↓ ${formatBytes(thirty.downlink)}${legacy.length || limited30.length || unknownCoverage.length || uncertain30 ? ' · 历史或归属不完整' : ''}` : '暂无可用数据';
  if (hasReadableData) $('kpi-7d-sub').textContent = `↑ ${formatBytes(selectedMetrics.uplink)} · ↓ ${formatBytes(selectedMetrics.downlink)} · ${legacy.length || limited.length || unknownCoverage.length || uncertainSelected ? '可用记录合计，覆盖或归属不完整' : `日均 ${formatBytes(selectedMetrics.total / dates.days)}`}`;
  let rangeSeries = [];
  for (let date = dates.start; date <= dates.end; date = usageShift(date, 1)) rangeSeries.push({... (selectedDaily.find(x => x.key === date) || {key:date, label:date.slice(5), uplink:0, downlink:0, total:0}), missing: !usageCoverage(selectedEntries, date) || usageAllocationUncertain(selectedEntries, date, date, usageUserFilter)});
  if (dates.days > 90) rangeSeries = usageWeekly(rangeSeries, selectedEntries, usageUserFilter);
  const rawSeries = !hasReadableData ? [] : usageRange === '24h' ? series24 : usageRange === '14d' ? series14.map(s => ({...s, missing: !usageCoverage(selectedEntries, s.key) || usageAllocationUncertain(selectedEntries, s.key, s.key, usageUserFilter)})) : rangeSeries;
  if (typeof syncTrafficUnitControl === 'function') syncTrafficUnitControl();
  const points = rawSeries.map(s => ({label: s.label, key: s.key, uplink: s.uplink, downlink: s.downlink, total: s.total, missing: s.missing}));
  renderBillingQuotaCard(selectedEntries);
  renderUsageChart(points, selectedEntries, allUsers);
  renderUsageBreakdown(entries, selectedEntries, allUsers);
}

function renderBillingQuotaCard(selectedEntries) {
  const box = $('usage-billing-card');
  if (!box) return;
  const plans = (typeof panelPrefs === 'object' && panelPrefs?.billing_plans) ? panelPrefs.billing_plans : {};
  box.replaceChildren();
  const matched = selectedEntries.map(entry => ({entry, plan: plans[entry.host_id] || null}));
  const configured = matched.filter(item => item.plan);
  if (!configured.length) {
    box.hidden = false;
    const row = element('div', 'billing-empty-row');
    row.append(
      element('span', 'billing-empty-text', '尚未配置 VPS 月度账单套餐与配额。配置后可自动计算东八区账单周期用量与配额预警。'),
    );
    const goBtn = element('button', 'text-button', '前往设置套餐 →');
    goBtn.onclick = () => {
      if (selectedEntries.length === 1 && selectedEntries[0].host_id && selectedEntries[0].host_id !== selected && typeof changeHost === 'function') {
        changeHost(selectedEntries[0].host_id, false);
      }
      view('settings');
      if (typeof setSettingsTab === 'function') setSettingsTab('billing');
      $('billing-plan-card')?.scrollIntoView({block: 'nearest'});
    };
    row.append(goBtn);
    box.append(row);
    return;
  }

  box.hidden = false;
  const currencySymbol = {USD: '$', CNY: '¥', EUR: '€', HKD: 'HK$', JPY: '¥'};
  const stateLabels = {
    unavailable: '主机离线或暂不可用',
    unauthorized: '尚未授权访问',
    monitor_off: '未开启流量监测',
    not_installed: '尚未部署代理节点',
  };
  configured.forEach(({entry, plan}) => {
    const serverToday = isValidIsoDate(entry.usage_summary?.daily_retention?.max_date)
      ? entry.usage_summary.daily_retention.max_date
      : usageToday();
    const cycle = computeBillingCycle(serverToday, plan.reset_day);
    // Physical quota basis is fixed (1 GB = 1024^3) so switching display unit never mutates quota limits or thresholds.
    const quotaBytes = plan.monthly_quota_gb > 0 ? plan.monthly_quota_gb * (1024 ** 3) : 0;

    if (entry.state !== 'ok') {
      const item = element('div', 'billing-quota-item is-unavailable');
      const head = element('div', 'billing-quota-head');
      const titleWrap = element('div', 'billing-quota-title');
      titleWrap.append(element('strong', '', `${entry.name} · 账单周期 ${cycle.start} ~ ${cycle.end}`));
      if (plan.monthly_cost !== null && plan.monthly_cost !== undefined) {
        const sym = currencySymbol[plan.currency] || `${plan.currency} `;
        titleWrap.append(element('span', 'pill neutral', `${sym}${Number(plan.monthly_cost).toFixed(2)}/月`));
      }
      if (plan.note) titleWrap.append(element('span', 'billing-note-text', plan.note));
      titleWrap.append(element('span', 'pill warn', stateLabels[entry.state] || '用量暂不可读'));
      head.append(titleWrap);
      const quotaDesc = quotaBytes > 0 ? `配额 ${formatTrafficBytes(quotaBytes)}（用量暂不可读，不计为 0%）` : '不限月度配额';
      head.append(element('span', 'billing-quota-nums', quotaDesc));
      item.append(head);
      item.append(element('p', 'billing-hint', `说明：该主机当前处于「${stateLabels[entry.state] || '不可用'}」状态，暂不计算本周期配额使用率。`));
      box.append(item);
      return;
    }

    const periodEnd = serverToday < cycle.end ? serverToday : cycle.end;
    const usedObj = usagePeriod([entry], 'all', cycle.start, periodEnd);
    const usedBytes = usedObj.total;
    const complete = usageCoverage([entry], cycle.start, periodEnd);
    const uncertain = usageAllocationUncertain([entry], cycle.start, periodEnd, 'all');
    const pct = quotaBytes > 0 ? Math.min(999, Math.round((usedBytes / quotaBytes) * 100)) : 0;
    const remainingBytes = quotaBytes > 0 ? Math.max(0, quotaBytes - usedBytes) : 0;
    const warnThreshold = plan.warn_percent || 80;
    const isOver = quotaBytes > 0 && pct >= 100;
    const isWarn = quotaBytes > 0 && pct >= warnThreshold && !isOver;

    const item = element('div', 'billing-quota-item' + (isOver ? ' is-danger' : isWarn ? ' is-warn' : ''));
    const head = element('div', 'billing-quota-head');
    const titleWrap = element('div', 'billing-quota-title');
    titleWrap.append(
      element('strong', '', `${entry.name} · 账单周期 ${cycle.start} ~ ${cycle.end}`),
    );
    if (plan.monthly_cost !== null && plan.monthly_cost !== undefined) {
      const sym = currencySymbol[plan.currency] || `${plan.currency} `;
      titleWrap.append(element('span', 'pill neutral', `${sym}${Number(plan.monthly_cost).toFixed(2)}/月`));
    }
    if (plan.note) titleWrap.append(element('span', 'billing-note-text', plan.note));
    head.append(titleWrap);

    const usedLabel = uncertain
      ? `归属待定（记录 ${formatTrafficBytes(usedBytes)}）`
      : complete
        ? formatTrafficBytes(usedBytes)
        : `≥ ${formatTrafficBytes(usedBytes)}（估算）`;
    const quotaLabel = quotaBytes > 0
      ? `配额 ${formatTrafficBytes(quotaBytes)}（${pct}%，剩余 ${formatTrafficBytes(remainingBytes)}）`
      : '不限月度配额';
    head.append(element('span', 'billing-quota-nums', `本周期已用 ${usedLabel} · ${quotaLabel}`));
    item.append(head);

    if (quotaBytes > 0) {
      const bar = element('progress', 'billing-progress');
      bar.max = 100;
      bar.value = Math.min(100, pct);
      bar.setAttribute('aria-label', `${entry.name} 本账单周期配额使用率 ${pct}%`);
      item.append(bar);
    }

    if (isOver || isWarn) {
      const alertText = isOver
        ? `预警：本周期流量已达到或超过月度配额（${pct}%，阈值 ${warnThreshold}%）${!complete || uncertain ? '，采样或归属不完整，实际可能更高' : ''}。`
        : `预警：本周期流量已达月度配额 ${pct}%（预警阈值 ${warnThreshold}%）${!complete || uncertain ? '，因覆盖不完整仅作下限参考' : ''}。`;
      item.append(element('p', isOver ? 'billing-alert is-danger' : 'billing-alert is-warn', alertText));
    } else if (!complete || uncertain) {
      item.append(element('p', 'billing-hint', '说明：当前账单周期内存在采样覆盖缺失或跨日归属不确定，已用流量标注为估算/记录值。'));
    }
    box.append(item);
  });
}

function exportUsageCsv() {
  const entries = getUsageEntries();
  if (!entries.length) {
    notice('暂无可导出的用量记录。', true);
    return;
  }
  const selectedEntries = usageHostFilter === 'all' ? entries : entries.filter(e => e.host_id === usageHostFilter);
  const readableEntries = selectedEntries.filter(e => e.state === 'ok');
  if (!readableEntries.length) {
    notice('当前筛选范围内主机处于离线、未授权或未开启监测状态，暂无可导出的流量数据。', true);
    return;
  }
  const allUsers = collectKnownUsers(entries);
  const hostScope = usageHostFilter === 'all'
    ? (selectedEntries.length > 1 ? '全部 VPS 汇总' : (selectedEntries[0]?.name || '当前 VPS'))
    : (selectedEntries[0]?.name || usageHostFilter);
  const userScope = usageUserFilter === 'all'
    ? '全部配置汇总'
    : (allUsers.find(u => u.id === usageUserFilter)?.name || usageUserFilter);
  const dates = usageDates();

  let rows = [];
  if (usageRange === '24h') {
    const s24 = mergeSeries(selectedEntries, 'series_24h', usageUserFilter);
    const anyIncomplete = selectedEntries.some(
      e => e.state !== 'ok' || sampleFailed(e) ||
        (e.users || []).some(u => (usageUserFilter === 'all' || u.id === usageUserFilter) && sampleFailed(e, u))
    );
    rows = s24.map(s => ({
      key: s.key,
      uplink: s.uplink,
      downlink: s.downlink,
      total: s.total,
      display: formatTrafficBytes(s.total),
      incomplete: anyIncomplete,
      uncertain: false,
    }));
  } else if (usageRange === '14d') {
    const s14 = mergeSeries(selectedEntries, 'series_14d', usageUserFilter);
    rows = s14.map(s => {
      const complete = usageCoverage(selectedEntries, s.key);
      const uncertain = usageAllocationUncertain(selectedEntries, s.key, s.key, usageUserFilter);
      return {
        key: s.key,
        uplink: s.uplink,
        downlink: s.downlink,
        total: s.total,
        display: usageDisplay(s.total, complete, uncertain),
        incomplete: !complete,
        uncertain,
      };
    });
  } else {
    const daily = usageDaily(selectedEntries, usageUserFilter);
    const byKey = new Map(daily.map(x => [x.key, x]));
    for (let d = dates.start; d <= dates.end; d = usageShift(d, 1)) {
      const rec = byKey.get(d) || {uplink: 0, downlink: 0, total: 0};
      const complete = usageCoverage(selectedEntries, d);
      const uncertain = usageAllocationUncertain(selectedEntries, d, d, usageUserFilter);
      rows.push({
        key: d,
        uplink: rec.uplink,
        downlink: rec.downlink,
        total: rec.total,
        display: usageDisplay(rec.total, complete, uncertain),
        incomplete: !complete,
        uncertain,
      });
    }
  }
  if (!rows.length) {
    notice('当前时间与筛选范围内暂无可导出的流量明细，已取消生成空文件。', true);
    return;
  }
  const csv = buildUsageCsv(rows, {hostScope, userScope});
  const blob = new Blob([csv], {type: 'text/csv;charset=utf-8'});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  const rangeTag = usageRange === 'selected' ? `${dates.start}_${dates.end}` : usageRange;
  a.href = url;
  a.download = `vps-usage-${rangeTag}.csv`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  notice(`已导出 ${rows.length} 条流量明细 CSV（含 UTF-8 BOM 与公式注入防护）。`);
}

// The dashboard is initially hidden and may reflow when the device rotates.
let chartWidth = 0;
let lastChartState = null;
let chartResizeRaf = 0;
new ResizeObserver(([entry]) => {
  const width = entry.target.clientWidth;
  if (!width || width === chartWidth || !lastChartState) return;
  if (chartResizeRaf) return;
  chartResizeRaf = requestAnimationFrame(() => {
    chartResizeRaf = 0;
    if (lastChartState) {
      renderUsageChart(lastChartState.points, lastChartState.selectedEntries, lastChartState.allUsers);
    }
  });
}).observe($('usage-chart'));

function renderUsageChart(points, selectedEntries = [], allUsers = []) {
  lastChartState = {points, selectedEntries, allUsers};
  const wrap = $('usage-chart');
  chartWidth = wrap.clientWidth;
  wrap.replaceChildren();
  const detail = $('usage-chart-detail');
  if (!points.length) {
    const allUnavail = selectedEntries.length && selectedEntries.every(e => e.state === 'unavailable' || e.state === 'unauthorized');
    const allOff = selectedEntries.length && selectedEntries.every(e => e.state === 'monitor_off');
    detail.textContent = allUnavail ? '所选 VPS 暂时不可用，无法读取趋势数据' : allOff ? '所选 VPS 未开启流量监测' : '暂无时段数据';
    wrap.append(element('p', 'subtitle', allUnavail ? '请检查 VPS 在线状态与网站授权后再刷新。' : '开启流量监测后将自动积累时段趋势图。'));
    return;
  }

  const maxVal = Math.max(...points.map(p => p.total), 0);
  const scaleMax = maxVal > 0 ? maxVal * 1.12 : 1024 * 1024;
  const W = Math.min(680, Math.max(290, chartWidth - 28)), H = 196, ML = 64, MR = 10, MT = 16, MB = 28;
  const PW = W - ML - MR, PH = H - MT - MB;
  const svg = svgEl('svg', {viewBox: `0 0 ${W} ${H}`, class: 'usage-svg'});

  [0, 0.5, 1].forEach(ratio => {
    const y = (MT + PH * (1 - ratio)).toFixed(1);
    svg.append(svgEl('line', {x1: ML, y1: y, x2: W - MR, y2: y, class: 'chart-grid'}));
    const lbl = svgEl('text', {x: ML - 8, y: Number(y) + 4, 'text-anchor': 'end', class: 'chart-axis-text'});
    lbl.textContent = ratio === 0 ? '0' : formatBytes(scaleMax * ratio).replace(' ', '');
    svg.append(lbl);
  });

  const average = points.reduce((sum, p) => sum + p.total, 0) / points.length;
  const avgY = MT + PH * (1 - average / scaleMax);
  svg.append(svgEl('line', {x1: ML, y1: avgY, x2: W - MR, y2: avgY, class: 'chart-average'}));
  const step = PW / points.length;
  const barW = Math.max(6, Math.min(26, step * 0.64));
  const hitCols = [];
  const labelStride = Math.ceil(48 / step);
  const hostLabel = usageHostFilter === 'all' ? (selectedEntries.length > 1 ? '全部可用 VPS' : (selectedEntries[0]?.name || '当前 VPS'))
    : (selectedEntries[0]?.name || '当前 VPS');
  const userLabel = usageUserFilter === 'all' ? '全部配置'
    : (allUsers.find(u => u.id === usageUserFilter)?.name || '当前配置');

  const setActive = (idx) => {
    hitCols.forEach((el, i) => el.classList.toggle('is-active', i === idx));
    const p = points[idx];
    if (!p) return;
    detail.textContent = p.missing ? `${hostLabel} · ${userLabel} · ${p.key}：采样覆盖或跨日归属不确定，无记录不代表零用量${p.total ? `；已记录 ${formatBytes(p.total)}` : ''}` : `${hostLabel} · ${userLabel} · ${p.key}（${p.label}）：合计 ${formatBytes(p.total)}（↓ ${formatBytes(p.downlink)} / ↑ ${formatBytes(p.uplink)}）`;
  };

  points.forEach((p, i) => {
    const cx = ML + step * (i + 0.5);
    const x = cx - barW / 2;
    const g = svgEl('g', {
      class: p.total > 0 && p.total === maxVal ? 'chart-col chart-peak' : 'chart-col',
      tabindex: '0',
      role: 'button',
      'aria-label': `${p.key}（${p.label}）合计 ${formatBytes(p.total)}`,
    });

    const totalH = p.total > 0 ? Math.max(2, (p.total / scaleMax) * PH) : 0;
    const downH = p.total > 0 ? totalH * (p.downlink / p.total) : 0;
    const upH = Math.max(0, totalH - downH);

    const hit = svgEl('rect', {x: ML + step * i, y: MT, width: step, height: PH, class: 'chart-hit'});
    g.append(hit);
    hitCols.push(hit);
    if (p.missing) g.append(svgEl('line', {x1: x, y1: MT + PH - 4, x2: x + barW, y2: MT + PH - 4, class: 'chart-missing'}));
    else if (!p.total) g.append(svgEl('circle', {cx, cy: MT + PH - 3, r: 2, class: 'chart-zero'}));

    if (downH > 0) {
      g.append(svgEl('rect', {x: x.toFixed(1), y: (MT + PH - downH).toFixed(1), width: barW.toFixed(1), height: downH.toFixed(1), rx: upH > 0 ? 0 : 3, class: 'bar-down'}));
    }
    if (upH > 0) {
      g.append(svgEl('rect', {x: x.toFixed(1), y: (MT + PH - downH - upH).toFixed(1), width: barW.toFixed(1), height: upH.toFixed(1), rx: 3, class: 'bar-up'}));
    }

    if (i === points.length - 1 || (i % labelStride === 0 && i + labelStride < points.length)) {
      const xt = svgEl('text', {x: Math.min(cx, W - 22).toFixed(1), y: H - 8, 'text-anchor': 'middle', class: 'chart-axis-text'});
      xt.textContent = p.label;
      svg.append(xt);
    }

    g.addEventListener('mouseenter', () => setActive(i));
    g.addEventListener('focus', () => setActive(i));
    g.addEventListener('click', () => setActive(i));
    g.addEventListener('keydown', (event) => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        setActive(i);
      }
    });
    svg.append(g);
  });

  wrap.append(svg);
  if (maxVal > 0) {
    let peakIdx = 0;
    points.forEach((p, idx) => { if (p.total >= points[peakIdx].total) peakIdx = idx; });
    setActive(peakIdx);
  } else {
    detail.textContent = '当前时间窗口暂无增量流量（开启监测且产生新连接后每 10 分钟自动更新）';
  }
}

function buildUsageTable(headers, rowsData) {
  const table = element('table', 'usage-table');
  const head = element('thead'), tr = element('tr');
  for (const h of headers) tr.append(element('th', '', h));
  head.append(tr);
  table.append(head);
  const body = element('tbody');
  for (const row of rowsData) {
    Array.from(row.cells).forEach((cell, i) => { cell.dataset.label = headers[i]; });
    body.append(row);
  }
  table.append(body);
  return table;
}

function shareProgressCell(total, grandTotal) {
  const pct = grandTotal > 0 ? Math.round((total / grandTotal) * 100) : 0;
  const cell = element('td', 'share-cell');
  cell.append(element('div', 'share-val', `${formatBytes(total)} (${pct}%)`));
  const bar = element('div', 'share-bar');
  const fill = element('i');
  fill.style.width = `${pct}%`;
  bar.append(fill);
  cell.append(bar);
  return cell;
}

function renderUsageBreakdown(allEntries, selectedEntries, allUsers) {
  const dates = usageDates();
  const start30 = usageShift(usageToday(), -29);
  const period = (entries, uid) => usagePeriod(entries, uid, dates.start, dates.end).total;
  const month = (entries, uid) => usagePeriod(entries, uid, start30, usageToday()).total;
  const showPeriod = (entries, uid) => usageDisplay(period(entries, uid), usageCoverage(entries, dates.start, dates.end), usageAllocationUncertain(entries, dates.start, dates.end, uid));
  const showMonth = (entries, uid) => usageDisplay(month(entries, uid), usageCoverage(entries, start30, usageToday()), usageAllocationUncertain(entries, start30, usageToday(), uid));
  const box = $('usage-breakdown');
  box.replaceChildren();

  // Case 1: 选了某个具体配置 -> 展示该配置在所选 VPS 上的流量分布/明细
  if (usageUserFilter !== 'all') {
    const uid = usageUserFilter;
    const pickedUser = allUsers.find(item => item.id === uid);
    const hostRows = selectedEntries.map(entry => {
      const u = (entry.users || []).find(item => item.id === uid);
      const up = u?.usage?.uplink || 0;
      const down = u?.usage?.downlink || 0;
      return {entry, u, up, down, total: up + down};
    });
    const grandTotal = hostRows.reduce((acc, r) => acc + r.total, 0);
    const titleText = usageHostFilter !== 'all' && selectedEntries.length === 1
      ? `「${pickedUser?.name || '该配置'}」在「${selectedEntries[0].name}」的流量明细`
      : `「${pickedUser?.name || '该配置'}」在各 VPS 的流量分布`;
    box.append(element('h3', 'usage-subtable-title', titleText));
    const trs = hostRows.map(({entry, u, up, down, total}) => {
      const row = element('tr', usageHostFilter === entry.host_id ? 'is-selected' : '');
      const hostCell = element('td');
      const hostBtn = element('button', 'table-link-btn', entry.name);
      hostBtn.type = 'button';
      hostBtn.title = '筛选该台 VPS 用量明细';
      hostBtn.onclick = () => {
        usageHostFilter = usageHostFilter === entry.host_id ? 'all' : entry.host_id;
        renderConfiguration();
      };
      hostCell.append(hostBtn);
      if (entry.local) hostCell.append(element('span', 'tag-pill', '本机'));

      let stateText = hostStateLabel(entry);
      if (entry.state === 'ok' && !u) stateText = '未在此 VPS 分配';
      else if (entry.state === 'ok' && u && u.monitor === false) stateText = '该配置未监测';
      else if (entry.state === 'monitor_off' && total > 0) stateText = '暂停监测（保留历史）';

      if (u && sampleFailed(entry, u)) stateText = '采样不完整（保留历史）';
      const unavail = entry.state === 'unavailable' || entry.state === 'unauthorized';
      row.append(
        hostCell,
        element('td', '', stateText),
        unavail ? element('td', '', '不可用') : (u || total > 0 ? shareProgressCell(total, grandTotal) : element('td', '', '—')),
        element('td', '', u ? usageDisplay(u.usage?.today_total || 0, usageCoverage([entry], usageToday()), usageAllocationUncertain([entry], usageToday(), usageToday(), uid)) : '—'),
        element('td', '', u ? formatBytes(u.usage?.last_24h_total || 0) : '—'),
        element('td', '', u ? showMonth([entry], uid) : '—'),
        element('td', '', u ? showPeriod([entry], uid) : '—'),
        element('td', '', u ? `↑ ${formatBytes(up)} / ↓ ${formatBytes(down)}` : '—'),
        element('td', '', !entry.monitor_enabled ? (unavail ? '不可用' : '未开启') : (!u ? '—' : sampleFailed(entry, u) ? '不可用' : !onlineAvailable(entry, u) ? '未监测' : `${u.usage?.online || 0}`)),
        element('td', '', u ? formatLastSeen(u.usage?.last_seen) : '—'),
      );
      return row;
    });
    box.append(buildUsageTable(['VPS 节点', '采集状态', '历史总计与占比', '今日 (CST)', '近 24h', '近 30 天', '所选周期', '↑ 上传 / ↓ 下载', '在线', '最近活跃'], trs));
    return;
  }

  // Case 2: 公网多台 VPS 且选「全部 VPS 汇总」-> 展示 按 VPS 汇总表 + 按配置汇总表
  const knownIds = new Set(allUsers.map(u => u.id));
  if (hosted && usageHostFilter === 'all' && allEntries.length > 1) {
    box.append(element('h3', 'usage-subtable-title', '按 VPS 统计总流量'));
    const entryStats = allEntries.map(entry => ({
      entry,
      scoped: entrySummaryForKnown(entry, knownIds, 'all'),
      s24: mergeSeries([entry], 'series_24h', 'all'),
      s14: mergeSeries([entry], 'series_14d', 'all'),
    }));
    const hostGrand = entryStats.reduce((acc, item) => acc + item.scoped.total, 0);
    const hostTrs = entryStats.map(({entry, scoped, s24, s14}) => {
      const s = entry.usage_summary;
      const up = scoped.uplink;
      const down = scoped.downlink;
      const total = scoped.total;
      const todayTotal = s14.length ? s14[s14.length - 1].total : 0;
      const l24Total = s24.reduce((acc, x) => acc + x.total, 0);
      const unavail = entry.state === 'unavailable' || entry.state === 'unauthorized';
      const row = element('tr');
      const hostCell = element('td');
      const btn = element('button', 'table-link-btn', entry.name);
      btn.type = 'button';
      btn.title = '查看该 VPS 的总流量与配置明细';
      btn.onclick = () => {
        usageHostFilter = entry.host_id;
        renderConfiguration();
      };
      hostCell.append(btn);
      if (entry.local) hostCell.append(element('span', 'tag-pill', '本机'));

      const stateText = sampleFailed(entry) ? '采样不完整（保留历史）' : entry.state === 'monitor_off' && total > 0 ? '暂停监测（保留历史）' : hostStateLabel(entry);
      row.append(
        hostCell,
        element('td', '', stateText),
        unavail ? element('td', '', '不可用') : (s ? shareProgressCell(total, hostGrand) : element('td', '', '—')),
        element('td', '', s14.length ? usageDisplay(todayTotal, usageCoverage([entry], usageToday()), usageAllocationUncertain([entry], usageToday(), usageToday())) : '—'),
        element('td', '', s24.length ? formatBytes(l24Total) : '—'),
        element('td', '', s ? showMonth([entry], 'all') : '—'),
        element('td', '', s ? showPeriod([entry], 'all') : '—'),
        element('td', '', s ? `↑ ${formatBytes(up)} / ↓ ${formatBytes(down)}` : '—'),
        element('td', '', !entry.monitor_enabled ? (unavail ? '不可用' : '未开启') : sampleFailed(entry) ? '不可用' : `${scoped.online}`),
      );
      return row;
    });
    box.append(buildUsageTable(['VPS 节点', '监测状态', '历史总计与占比', '今日 (CST)', '近 24h', '近 30 天', '所选周期', '↑ 上传 / ↓ 下载', '在线'], hostTrs));
  }

  // Case 3: 按配置汇总（单台 VPS 或多台汇总后的每份配置总表）
  if (!allUsers.length) return;
  const perUserRows = [];
  for (const userMeta of allUsers) {
    let up = 0, down = 0, today = 0, l24 = 0, online = 0, lastSeen = null;
    let monitoredOnAny = false, foundOnAny = false;
    let failed = false;
    for (const entry of selectedEntries) {
      const u = (entry.users || []).find(item => item.id === userMeta.id);
      if (!u) continue;
      foundOnAny = true;
      up += u.usage?.uplink || 0;
      down += u.usage?.downlink || 0;
      today += u.usage?.today_total || 0;
      l24 += u.usage?.last_24h_total || 0;
      if (onlineAvailable(entry, u)) {
        online += u.usage?.online || 0;
        monitoredOnAny = true;
      }
      if (u.usage?.last_seen && (!lastSeen || u.usage.last_seen > lastSeen)) lastSeen = u.usage.last_seen;
      if (sampleFailed(entry, u)) failed = true;
    }
    if (!foundOnAny) continue;
    perUserRows.push({userMeta, up, down, total: up + down, today, l24, online, lastSeen, monitoredOnAny, failed});
  }
  if (!perUserRows.length) return;

  if (hosted && usageHostFilter === 'all' && allEntries.length > 1) {
    box.append(element('h3', 'usage-subtable-title', '按配置汇总（跨 VPS 累计，点击配置名称查看分布）'));
  } else if (hosted && usageHostFilter !== 'all' && selectedEntries.length === 1) {
    box.append(element('h3', 'usage-subtable-title', `「${selectedEntries[0].name}」上各配置的流量明细`));
  }
  const grandTotal = perUserRows.reduce((acc, r) => acc + r.total, 0);
  const trs = perUserRows.map(r => {
    const u = r.userMeta;
    const row = element('tr', usageUserFilter === u.id ? 'is-selected' : '');
    const nameCell = element('td');
    const filterBtn = element('button', 'table-link-btn', u.name);
    filterBtn.type = 'button';
    filterBtn.title = '查看该配置在各 VPS 的流量分布与趋势';
    filterBtn.onclick = () => {
      usageUserFilter = usageUserFilter === u.id ? 'all' : u.id;
      renderUsageDashboard();
    };
    nameCell.append(filterBtn);
    if (!u.enabled) nameCell.append(element('span', 'tag-pill off', '已停用'));

    row.append(
      nameCell,
      shareProgressCell(r.total, grandTotal),
      element('td', '', usageDisplay(r.today, usageCoverage(selectedEntries, usageToday()), usageAllocationUncertain(selectedEntries, usageToday(), usageToday(), u.id))),
      element('td', '', formatBytes(r.l24)),
      element('td', '', showMonth(selectedEntries, u.id)),
      element('td', '', showPeriod(selectedEntries, u.id)),
      element('td', '', `↑ ${formatBytes(r.up)} / ↓ ${formatBytes(r.down)}`),
      element('td', '', r.monitoredOnAny ? `${r.online}` : r.failed ? '不可用' : '未监测'),
      element('td', '', formatLastSeen(r.lastSeen)),
    );
    return row;
  });
  box.append(buildUsageTable(['配置名称', '历史总计与占比', '今日 (CST)', '近 24h', '近 30 天', '所选周期', '↑ 上传 / ↓ 下载', '在线', '最近活跃'], trs));
}


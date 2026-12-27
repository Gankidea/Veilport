/* Core shared state, enrollment wizard/terminal helpers, API client, notices, and host ordering. */
/* Credentials are shared only with the selected trusted management backend. */
'use strict';
const $ = (id) => document.getElementById(id);
const fromWebsite = location.search === '?enroll=website';
const incomingToken = new URLSearchParams(location.hash.slice(1)).get('token');
if (incomingToken) {
  sessionStorage.setItem('vps-token', incomingToken);
  history.replaceState(null, '', location.pathname + (fromWebsite ? '?enroll=website#enroll' : location.search === '?enroll=1' ? '#enroll' : ''));
}
const hosted = document.body.dataset.hosted === 'true';
let token = hosted ? '' : sessionStorage.getItem('vps-token') || '';
let hosts = [], selected = '', current = null, exported = null, busy = false, statusEpoch = 0;
let websiteMigration = null;
let migrationPoll = null;
let subscriptionSources = null;
let pendingEnrollments = [];
let usageRange = '24h', usageUserFilter = 'all', usageHostFilter = 'all';
let userSearchQuery = '', userStatusFilter = 'all';
let diagHealthEpoch = 0, diagHealthRunning = false;
let panelPrefs = null;
let homeUiConfig = null;
let alertConfig = null;
let dnspodStatus = null;
let dnspodEditing = false;

const viewNames = {
  overview: '运行概览',
  users: '配置与分发',
  hosts: '主机管理',
  migration: '备份与迁移',
  settings: '系统与安全',
};

function element(tag, className, text) {
  const e = document.createElement(tag);
  if (tag === 'button') e.type = 'button';
  if (className) e.className = className;
  if (text !== undefined) e.textContent = text;
  return e;
}

const clientPlatform = navigator.userAgentData?.platform || navigator.platform;
const hostPaneHashes = {inventory: '#hosts', enroll: '#enroll'};
let hostPane = Object.keys(hostPaneHashes).find(key => hostPaneHashes[key] === location.hash);

let enrollmentRole = hosted ? 'add' : 'checking';
let detectedSites = [], detectionRequest = 0, enrollmentResult = null;
let userChangedHost = false;

function showHostPane(pane) {
  if (pane !== 'enroll' && webTermAlive) stopWebTermSession();
  hostPane = pane;
  document.querySelectorAll('[data-host-pane]').forEach(button => {
    button.setAttribute('aria-pressed', String(button.dataset.hostPane === pane));
  });
  document.querySelectorAll('[data-host-panel]').forEach(panel => { panel.hidden = panel.dataset.hostPanel !== pane; });
  if (pane === 'enroll') {
    if (!hosted && !enrollmentResult) detectEnrollmentSites();
    renderEnrollmentRole();
    const system = document.querySelector('[data-guide-system][aria-pressed="true"]').dataset.guideSystem;
    updateGuideVerifyCommand(system);
  }
  if ($('main').dataset.activeView === 'hosts' && location.hash !== hostPaneHashes[pane]) {
    history.replaceState(null, '', location.pathname + location.search + hostPaneHashes[pane]);
  }
}

// 接入向导:准备 → 填写并接入（或公网本机命令与已授权诊断） → 部署与验证（或公网核对已授权 VPS）。
let enrollStep = 'prepare';
function showEnrollWizard() {
  const phase = ['first', 'add'].includes(enrollmentRole) ? enrollStep : null;
  document.querySelectorAll('[data-enroll-step]').forEach(panel => {
    panel.hidden = panel.dataset.enrollStep !== phase;
  });
  document.querySelectorAll('[data-wizard-step]').forEach(li => {
    if (li.dataset.wizardStep === phase) li.setAttribute('aria-current', 'step');
    else li.removeAttribute('aria-current');
  });
  document.querySelectorAll('[data-wizard-jump]').forEach(btn => {
    btn.setAttribute('aria-pressed', String(btn.dataset.wizardJump === phase));
  });
  const localFollowupBtn = $('wizard-to-followup-local');
  if (localFollowupBtn) localFollowupBtn.hidden = hosted || !enrollmentResult;
  if (!hosted && phase === 'followup') {
    const hasResult = Boolean(enrollmentResult);
    if ($('local-followup-empty')) $('local-followup-empty').hidden = hasResult;
    if ($('enrollment-progress')) $('enrollment-progress').hidden = !hasResult;
    if ($('enrollment-next')) $('enrollment-next').hidden = !hasResult || enrollmentResult?.step === 'done';
  }
}
document.querySelectorAll('[data-wizard-jump]').forEach(btn => {
  btn.onclick = async () => {
    if (enrollStep === 'terminal' && webTermAlive) {
      if (webTermTimer) { clearInterval(webTermTimer); webTermTimer = null; }
      webTermAlive = false;
      try { await api('/api/terminal/stop', {}); } catch {}
    }
    enrollStep = btn.dataset.wizardJump;
    showEnrollWizard();
  };
});
const wizardToConnect = $('wizard-to-connect');
if (wizardToConnect) wizardToConnect.onclick = () => { enrollStep = 'connect'; showEnrollWizard(); };
const wizardHostedDiag = $('wizard-hosted-diag');
if (wizardHostedDiag) wizardHostedDiag.onclick = () => {
  enrollStep = 'connect';
  showEnrollWizard();
  $('hosted-enroll-panel')?.scrollIntoView({block: 'nearest'});
};
const wizardBackPrepare = $('wizard-back-prepare');
if (wizardBackPrepare) wizardBackPrepare.onclick = () => { enrollStep = 'prepare'; showEnrollWizard(); };
const wizardToFollowup = $('wizard-to-followup');
if (wizardToFollowup) wizardToFollowup.onclick = () => { enrollStep = 'followup'; showEnrollWizard(); };
const wizardToFollowupLocal = $('wizard-to-followup-local');
if (wizardToFollowupLocal) wizardToFollowupLocal.onclick = () => { enrollStep = 'followup'; showEnrollWizard(); };
const wizardBackConnect = $('wizard-back-connect');
if (wizardBackConnect) wizardBackConnect.onclick = () => { enrollStep = 'connect'; showEnrollWizard(); };
const wizardBackConnectLocal = $('wizard-back-connect-local');
if (wizardBackConnectLocal) wizardBackConnectLocal.onclick = () => { enrollStep = 'connect'; showEnrollWizard(); };
const hostedRefreshAuth = $('hosted-refresh-authorized');
if (hostedRefreshAuth) hostedRefreshAuth.onclick = () => work('正在刷新已授权 VPS', async () => {
  await loadHosts(selected);
  if (hosted) await loadSubscriptionSources();
}, '已刷新网站主机清单。');
const hostedBackInventory = $('hosted-back-inventory');
if (hostedBackInventory) hostedBackInventory.onclick = () => showHostPane('inventory');
const hostedGotoUsers = $('hosted-goto-users');
if (hostedGotoUsers) hostedGotoUsers.onclick = () => view('users');

// 网页内嵌终端:跑 enroll.py 向导,左侧终端 + 右侧实时步骤指引。
const webTermGuide = {
  '①': '输入 SSH 地址或粘贴开通资料，回车后核对信息，输入 y 确认。',
  '②': '已预置公钥请选 2。允许初始密码登录时，macOS 或 Linux 可选 1 自动安装密钥。',
  '③': '核对 SSH 指纹与地址，确认无误后输入 y 表示首次信任。',
  '④': '正在连接并登记主机，预计需要 30 秒。',
  '⑤': '输入 y 部署节点并核对出口，输入 n 跳过。',
  '⑥': '输入 y 授权公网网站管理此 VPS 的订阅，输入 n 跳过。授权限制来源 IP，长期有效。',
};
let webTermOffset = 0, webTermTimer = null, webTermText = '', webTermLastOutput = 0, webTermAlive = false;
let webTermSending = false;
const WEB_TERM_PWD_RE = /密码|password|passphrase/i;

function webTermActiveField() {
  const pwd = $('web-term-password');
  return pwd && !pwd.hidden ? pwd : $('web-term-input');
}

function setWebTermPasswordMode(isPwd) {
  const input = $('web-term-input');
  const pwd = $('web-term-password');
  if (!input || !pwd) return;
  const wasPwd = !pwd.hidden;
  if (isPwd === wasPwd) return;
  if (isPwd) {
    pwd.value = '';
    pwd.hidden = false;
    pwd.disabled = !webTermAlive;
    input.hidden = true;
    input.disabled = true;
    if (webTermAlive) pwd.focus();
  } else {
    pwd.value = '';
    pwd.hidden = true;
    pwd.disabled = true;
    input.hidden = false;
    input.disabled = !webTermAlive;
    if (webTermAlive) input.focus();
  }
}

function stopWebTermSession() {
  if (webTermTimer) { clearInterval(webTermTimer); webTermTimer = null; }
  webTermAlive = false;
  webTermSending = false;
  setWebTermPasswordMode(false);
  if ($('web-term-input')) $('web-term-input').disabled = true;
  if ($('web-term-password')) { $('web-term-password').value = ''; $('web-term-password').disabled = true; }
  if ($('web-term-send')) $('web-term-send').disabled = true;
  if ($('web-term-start')) $('web-term-start').disabled = false;
  if ($('web-term-stop')) $('web-term-stop').disabled = true;
  api('/api/terminal/stop', {}).catch(() => {});
}

function webTermUpdateGuide() {
  let step = null;
  for (const mark of ['⑥', '⑤', '④', '③', '②', '①']) {
    if (webTermText.includes(mark)) { step = mark; break; }
  }
  const body = $('web-term-guide-body');
  if (/(?:^|\n)完成。/.test(webTermText)) {
    const p = element('p');
    p.append(element('strong', '', '接入完成。'), '请核对节点部署和出口验证结果。首次建站前需将 DNS 指向该机。');
    body.replaceChildren(p);
  } else if (step) {
    const p1 = element('p');
    p1.append(element('strong', '', '第 ' + step + ' 步'));
    body.replaceChildren(p1, element('p', '', webTermGuide[step]));
  }
  setWebTermPasswordMode(WEB_TERM_PWD_RE.test(webTermLastLine()));
}
function webTermLastLine() { const l = webTermText.split('\n').filter(x => x.trim()); return l[l.length - 1] || ''; }
function webTermWaiting() { const last = webTermLastLine(); return /(: |：)\s*$/.test(last) || /回车/.test(last); }
function webTermRefreshStatus() {
  if (!webTermAlive) return;
  const status = $('web-term-status');
  if (webTermWaiting()) {
    const pwd = WEB_TERM_PWD_RE.test(webTermLastLine());
    status.textContent = pwd ? '等待输入系统密码（在下方输入并回车，输入不回显）' : '等待终端输入（在下方输入并回车）';
    return;
  }
  status.textContent = Date.now() - webTermLastOutput > 1500 ? '正在连接并配置密钥（预计约 30 秒）…' : '运行中';
}
let webTermPolling = false;
async function webTermPoll() {
  if (webTermPolling) return;
  webTermPolling = true;
  try {
    const r = await api('/api/terminal/poll', {offset: webTermOffset});
    if (r.output) {
      webTermText += r.output;
      if (webTermText.length > 262144) webTermText = webTermText.slice(-262144);
      webTermOffset = r.offset;
      webTermLastOutput = Date.now();
      const out = $('web-term-output');
      out.append(document.createTextNode(r.output));
      if (out.textContent.length > 262144) out.textContent = webTermText;
      out.scrollTop = out.scrollHeight;
      webTermUpdateGuide();
    }
    webTermRefreshStatus();
    if (!r.alive) {
      webTermAlive = false;
      setWebTermPasswordMode(false);
      $('web-term-status').textContent = '会话已结束';
      $('web-term-input').disabled = $('web-term-send').disabled = true;
      $('web-term-start').disabled = false;
      $('web-term-stop').disabled = true;
      clearInterval(webTermTimer); webTermTimer = null;
    }
  } catch (e) { $('web-term-status').textContent = '轮询出错: ' + e.message; }
  finally { webTermPolling = false; }
}
const openWebTerm = $('open-web-terminal');
if (openWebTerm) openWebTerm.onclick = () => { enrollStep = 'terminal'; showEnrollWizard(); };
const webTermBack = $('web-term-back');
if (webTermBack) webTermBack.onclick = async () => {
  stopWebTermSession();
  enrollStep = 'prepare'; showEnrollWizard();
};
const webTermStart = $('web-term-start');
if (webTermStart) webTermStart.onclick = async () => {
  try {
    try { await api('/api/terminal/start', {}); }
    catch (e) {
      // 上次会话残留 / 卡住时:自动停止再重开,免得用户手动点停止
      if (/已在运行/.test(e.message)) {
        try { await api('/api/terminal/stop', {}); } catch {}
        await new Promise(r => setTimeout(r, 300));
        await api('/api/terminal/start', {});
      } else { throw e; }
    }
    webTermOffset = 0; webTermText = ''; webTermLastOutput = Date.now(); webTermAlive = true; webTermSending = false;
    setWebTermPasswordMode(false);
    $('web-term-output').textContent = '';
    $('web-term-status').textContent = '运行中';
    $('web-term-input').disabled = $('web-term-send').disabled = false;
    webTermStart.disabled = true; $('web-term-stop').disabled = false;
    $('web-term-input').focus();
    if (webTermTimer) clearInterval(webTermTimer);
    webTermTimer = setInterval(webTermPoll, 350);
  } catch (e) { $('web-term-status').textContent = e.message; }
};
const webTermStop = $('web-term-stop');
if (webTermStop) webTermStop.onclick = async () => {
  stopWebTermSession();
  $('web-term-status').textContent = '已停止';
};
async function webTermSend() {
  if (!webTermAlive || webTermSending) return;
  const field = webTermActiveField();
  if (!field || field.disabled) return;
  webTermSending = true;
  const sendBtn = $('web-term-send');
  if (sendBtn) sendBtn.disabled = true;
  const data = field.value + '\n';
  try {
    await api('/api/terminal/input', {data});
    field.value = '';
    webTermLastOutput = Date.now();
    webTermPoll();  // 立即拉一次,不等 350ms
  } catch (err) { $('web-term-status').textContent = err.message; }
  finally {
    webTermSending = false;
    if (sendBtn) sendBtn.disabled = !webTermAlive;
  }
}
const webTermForm = $('web-term-input-form');
if (webTermForm) webTermForm.onsubmit = e => { e.preventDefault(); webTermSend(); };
const webTermInput = $('web-term-input');
if (webTermInput) webTermInput.addEventListener('keydown', e => {
  // 回车发送;Shift+回车换行(便于粘贴多行资料后整段发送)
  if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); webTermSend(); }
});
const guideSystems = [...document.querySelectorAll('[data-guide-system]')];
function updateGuideVerifyCommand(system) {
  const form = $('host-form')?.elements;
  const address = form?.host.value.trim() || '';
  const host = /^[A-Za-z0-9][A-Za-z0-9.:-]*$/.test(address) ? address : '203.0.113.10';
  const account = form?.user.value.trim() || '';
  const user = /^[a-z_][a-z0-9_-]*$/.test(account) ? account : 'root';
  const number = Number(form?.port.value);
  const port = Number.isInteger(number) && number > 0 && number <= 65535 ? number : 22;
  const windows = system === 'windows';
  const entered = form?.identity?.value.trim();
  const identity = entered ? '"' + entered + '"'
    : (windows ? '"$HOME\\.ssh\\vps_ed25519"' : '"$HOME/.ssh/vps_ed25519"');
  $('guide-verify-command').textContent = `ssh -i ${identity} -o IdentitiesOnly=yes -o PreferredAuthentications=publickey -p ${port} ${user}@${host}`;
}
function showGuideSystem(system) {
  guideSystems.forEach(button => button.setAttribute('aria-pressed', String(button.dataset.guideSystem === system)));
  document.querySelectorAll('[data-system-content]').forEach(panel => { panel.hidden = panel.dataset.systemContent !== system; });
  const windows = system === 'windows';
  const autoStart = (extra = '') => windows
    ? `$p=Get-ChildItem -Path $PWD,"$HOME\\Documents","$HOME\\Desktop","$HOME\\Downloads" -Filter app.py -Recurse -Depth 5 -ErrorAction SilentlyContinue | Where-Object { $_.DirectoryName -like '*\\outputs\\vps-control' } | Select-Object -First 1 -ExpandProperty FullName; if ($p) { python -X utf8 $p${extra} } else { Write-Host '未找到 outputs\\vps-control\\app.py，请先进入项目目录' }`
    : `p=$(find "$PWD" "$HOME/Documents" "$HOME/Desktop" "$HOME/Downloads" -maxdepth 5 -path '*/outputs/vps-control/app.py' 2>/dev/null | head -n 1); [ -n "$p" ] && python3 -X utf8 "$p"${extra} || echo "未找到 outputs/vps-control/app.py，请先进入项目目录"`;
  $('guide-start-command').textContent = autoStart(' --enroll --from-website');
  if ($('migration-local-command')) $('migration-local-command').textContent = autoStart('');
  $('guide-key-shell').textContent = windows ? '在 Windows 的 PowerShell 中运行。' : '在 ' + (system === 'mac' ? 'macOS' : 'Linux') + ' 的本机终端运行。';
  $('guide-key-command').textContent = windows ? [
    'New-Item -ItemType Directory -Force "$HOME\\.ssh" | Out-Null',
    'ssh-keygen -t ed25519 -f "$HOME\\.ssh\\vps_ed25519"',
    'Get-Content "$HOME\\.ssh\\vps_ed25519.pub"',
  ].join('\n') : 'mkdir -p "$HOME/.ssh"\nssh-keygen -t ed25519 -f "$HOME/.ssh/vps_ed25519"\ncat "$HOME/.ssh/vps_ed25519.pub"';
  updateGuideVerifyCommand(system);
  $('guide-key-copy-status').hidden = true;
}
guideSystems.forEach(button => button.onclick = () => showGuideSystem(button.dataset.guideSystem));
showGuideSystem(/^win/i.test(clientPlatform) ? 'windows' : /linux/i.test(clientPlatform) && !/android/i.test(navigator.userAgent) ? 'linux' : 'mac');

function svgEl(tag, attrs = {}) {
  const e = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, String(v));
  return e;
}

let noticeTimer = null;

function notice(message, error = false, {persist = false} = {}) {
  clearTimeout(noticeTimer);
  noticeTimer = null;
  const box = $('notice');
  box.hidden = !message;
  box.className = 'notice' + (error ? ' error' : '');
  box.replaceChildren();
  if (!message) return;
  box.append(element('span', '', message));
  if (!persist) {
    const close = element('button', 'notice-close', '×');
    close.type = 'button';
    close.setAttribute('aria-label', '关闭提示');
    close.onclick = () => notice('');
    box.append(close);
  }
  if (!error && !persist) {
    noticeTimer = setTimeout(() => notice(''), 4500);
  }
}

function shadowrocketSubscription(url) {
  const bytes = new TextEncoder().encode(url);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  const encoded = btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return 'sub://' + encoded + '?remark=' + encodeURIComponent(new URL(url).hostname);
}

async function api(path, body) {
  const response = await fetch((hosted ? '/panel' : '') + path, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(hosted ? {'X-CSRF-Token': token} : {Authorization: 'Bearer ' + token}),
    },
    body: JSON.stringify(body),
  });
  if (hosted && response.status === 401) {
    location.assign('/panel/login');
    throw Object.assign(new Error('登录已过期，正在跳转到登录页…'), {inline: true, code: 'unauthorized'});
  }
  const raw = await response.text();
  let reply = null;
  try { reply = JSON.parse(raw); } catch {}
  if (!response.ok || !reply?.ok) {
    throw Object.assign(new Error(reply?.error || `服务暂时不可用（HTTP ${response.status}）`), {code: reply?.code, status: response.status});
  }
  return reply.data;
}

async function apiGet(path) {
  const response = await fetch((hosted ? '/panel' : '') + path, {
    method: 'GET',
    headers: hosted ? {} : {Authorization: 'Bearer ' + token},
  });
  if (hosted && response.status === 401) {
    location.assign('/panel/login');
    throw Object.assign(new Error('登录已过期，正在跳转到登录页…'), {inline: true, code: 'unauthorized'});
  }
  const raw = await response.text();
  let reply = null;
  try { reply = JSON.parse(raw); } catch {}
  if (!response.ok || !reply?.ok) {
    throw Object.assign(new Error(reply?.error || `服务暂时不可用（HTTP ${response.status}）`), {code: reply?.code, status: response.status});
  }
  return reply.data;
}

function perform(action, args = {}, hostId = selected) {
  if (action !== 'status_readonly') statusEpoch++;
  return api('/api/action', {host_id: hostId, action, args});
}

function configurationStatus() {
  return hosted ? subscriptionSources?.configuration : current;
}

function configurationHostId(userId) {
  return hosted ? (subscriptionSources?.routes[userId]?.source_id || subscriptionSources?.default_host_id) : selected;
}

function pendingDeletion(userId) {
  return hosted && subscriptionSources?.routes[userId]?.deleting;
}

function enabledConfiguration(user) {
  return user.enabled && !pendingDeletion(user.id);
}

function hotReloadSuffix(result) {
  if (result && result.hot_reloaded === true) return '（已热更新生效，不断流）';
  if (result && result.hot_reloaded === false) return '（已重启节点生效）';
  return '';
}

async function updateConfiguration(action, args) {
  const hostId = configurationHostId(args.user_id);
  let result;
  try {
    result = await perform(action, args, hostId);
  } catch (error) {
    // An interrupted deletion may already have removed the source user.
    if (hosted && action === 'delete_user') await loadSubscriptionSources().catch(() => {});
    throw error;
  }
  if (hostId === selected) renderStatus(result);
  if (hosted) await loadSubscriptionSources();
  return result;
}

async function work(message, fn, success) {
  if (busy) return;
  busy = true;
  statusEpoch++;
  document.body.dataset.busy = 'true';
  let seconds = 0;
  const controls = [...document.querySelectorAll('button, input, select, textarea')];
  const lockedByWork = [];
  controls.forEach(e => {
    if (!e.disabled) {
      e.disabled = true;
      e.dataset.workDisabled = '1';
      lockedByWork.push(e);
    }
  });
  notice(message, false, {persist: true});
  const timer = setInterval(() => {
    seconds++;
    notice(message + ' · ' + seconds + ' 秒', false, {persist: true});
  }, 1000);
  try {
    await fn();
    if (success !== undefined) {
      notice(success || '');
    } else if ($('notice').textContent.startsWith(message)) {
      notice('');
    }
  } catch (error) {
    if (error.inline) notice('');
    else notice(error.message, true);
  } finally {
    clearInterval(timer);
    lockedByWork.forEach(e => {
      if (e.dataset.workDisabled === '1') {
        e.disabled = false;
        delete e.dataset.workDisabled;
      }
    });
    busy = false;
    delete document.body.dataset.busy;
    availability();
  }
}

function availability() {
  const installed = Boolean(current && current.installed);
  $('deploy').hidden = installed;
  $('deploy').disabled = !selected;
  $('overview-share').hidden = !installed;
  $('overview-share').disabled = !configurationStatus()?.node?.users.some(enabledConfiguration);
  $('test-link').disabled = !installed || !current.active;
  for (const id of ['measure-speed', 'check-tls', 'view-logs', 'restart-service']) {
    $(id).disabled = !installed;
  }
  if ($('diag-health-check-btn')) {
    $('diag-health-check-btn').disabled = !installed || diagHealthRunning;
  }
  if ($('diag-health-check-latest')) {
    $('diag-health-check-latest').disabled = !installed || diagHealthRunning;
  }
  const migSource = migrationSourceHost();
  const targetId = $('migration-target').value;
  const targetHost = hosts.find(h => h.id === targetId);
  const migDoneClean = websiteMigration?.state === 'completed' && !websiteMigration?.error;
  $('website-migration').hidden = migDoneClean;
  $('website-migration').disabled = hosted || !migSource || !targetId || websiteMigration?.state === 'running' || migDoneClean;
  $('website-migration-refresh').disabled = hosted || !migSource || !targetId;
  if ($('website-migration-check-dns')) $('website-migration-check-dns').disabled = hosted || !migSource || !targetId;
  if ($('website-migration-confirm')) $('website-migration-confirm').disabled = hosted || !migSource || !targetId || websiteMigration?.state === 'running';
  updateMigrationStepper(websiteMigration);
  if ($('migration-action-hint')) {
    $('migration-action-hint').textContent = !targetId
      ? '请先在上方选择目标服务器（如尚未接入新机，请先在「主机管理」添加 VPS）。'
      : websiteMigration?.state === 'running'
        ? '整站迁移正在后台运行，进度会自动刷新。'
        : websiteMigration?.state === 'awaiting_confirmation'
          ? (dnspodStatus?.configured
              ? '测试站已通过全项验证。已检测到本机 DNSPod 密钥，点击下方「一键切换 DNS 并正式上线」即可全自动上线。'
              : '测试站已通过全项验证。请先切换生产 DNS，再在下方检查解析并确认切换。')
          : migDoneClean
            ? (websiteMigration.handover?.ok === false
                ? 'DNS 已切换，交接未完成，请核对迁移记录。'
                : '正式切换已完成，新服务器已承载网站并启用 HTTPS 域名证书自动续签。')
            : `已选中目标「${targetHost?.name || targetId}」，可直接点击「开始整站迁移向导」；验证通过后会停在「确认切换」，不会改动生产 DNS。`;
  }
  $('publish-subscription').disabled = !hosted || !subscriptionSources || !$('subscription-target').value ||
    Object.values(subscriptionSources.routes).some(route => route.deleting);
  $('offsite-backup').disabled = !migSource;
  $('bootstrap-website').disabled = hosted || !installed || !current.active;
  $('optimize').disabled = !installed || current?.network?.congestion_control === 'bbr';
  $('revert-network').hidden = !current?.network?.can_revert;
  if (hosted && $('hosted-diag-host')) {
    const hasDiagHost = Boolean($('hosted-diag-host').value);
    $('hosted-diag-host').disabled = !hasDiagHost;
    if ($('hosted-diag-status')) $('hosted-diag-status').disabled = !hasDiagHost;
    if ($('hosted-diag-probe')) $('hosted-diag-probe').disabled = !hasDiagHost;
  }
  for (const e of $('node-form').elements) e.disabled = !installed;
  const autoForm = $('node-automation-form');
  if (autoForm) {
    for (const e of autoForm.elements) e.disabled = !installed;
    if ($('automation-policy-note')) {
      $('automation-policy-note').textContent = installed
        ? '保存后即时生效，无需重启节点。'
        : '当前主机尚未部署代理节点，部署后可配置自动化策略。';
    }
  }
  const outboundForm = $('outbound-routing-form');
  if (outboundForm) {
    for (const e of outboundForm.elements) e.disabled = !installed;
    if ($('outbound-routing-note')) {
      $('outbound-routing-note').textContent = installed
        ? '保存后将校验配置并重载节点核心（异常自动回滚）；WARP 私钥仅存于节点本地且接口绝不回传明文。'
        : '当前主机尚未部署代理节点，部署后可配置服务端出站分流与 WARP。';
    }
  }
  if ($('xray-check-latest-btn')) $('xray-check-latest-btn').disabled = !installed;
  if ($('xray-upgrade-btn')) $('xray-upgrade-btn').disabled = !installed;
  if ($('xray-rollback-btn')) {
    const cacheHasBak = (typeof xrayVersionCache === 'object' && xrayVersionCache && typeof xrayVersionCache.has_backup === 'boolean')
      ? xrayVersionCache.has_backup
      : Boolean(current?.xray_backup?.has_backup || current?.node?.xray_backup?.has_backup);
    $('xray-rollback-btn').disabled = !installed || !cacheHasBak;
  }
  if ($('log-copy-btn')) {
    $('log-copy-btn').disabled = !(typeof lastDiagLogsText === 'string' && lastDiagLogsText.length > 0);
  }
  if ($('xray-core-note')) {
    $('xray-core-note').textContent = installed
      ? '升级前强制校验官方 SHA-256 摘要、ELF 架构与配置预检，启动失败自动回滚。'
      : '当前主机尚未部署代理节点，部署后可检查内核版本或执行升级回滚。';
  }
  for (const e of $('user-form').elements) e.disabled = !Boolean(configurationStatus()?.installed);
}

function view(name) {
  if (name !== 'hosts' && webTermAlive) stopWebTermSession();
  if (name !== 'migration' && migrationPoll) { clearTimeout(migrationPoll); migrationPoll = null; }
  for (const key of Object.keys(viewNames)) $('view-' + key).hidden = key !== name;
  document.querySelectorAll('[data-view]').forEach(button => {
    button.classList.toggle('selected', button.dataset.view === name);
    if (button.dataset.view === name) button.setAttribute('aria-current', 'page');
    else button.removeAttribute('aria-current');
  });
  $('page-title').textContent = $('breadcrumb').textContent = viewNames[name];
  $('main').dataset.activeView = name;
  if ($('overview-auto-refresh-wrap')) $('overview-auto-refresh-wrap').hidden = name !== 'overview';
  document.dispatchEvent(new Event('overview-view-change'));
  if (name === 'hosts') {
    showHostPane(hostPane || (hosts.length || pendingEnrollments.length ? 'inventory' : 'enroll'));
  } else {
    if (name === 'migration' && !hosted) {
      loadDnspodStatus();
      if (!websiteServerHost() && enrollmentRole !== 'checking') detectEnrollmentSites();
      if (websiteMigration?.state === 'running' && !migrationPoll) readWebsiteMigration();
    }
    if (Object.values(hostPaneHashes).includes(location.hash)) {
      history.replaceState(null, '', location.pathname + location.search);
    }
  }
}

const TRAFFIC_UNIT_KEY = 'vps-traffic-unit';
const SELECTED_HOST_KEY = 'veilport-selected-host';

function loadSavedSelectedHost() {
  try {
    return localStorage.getItem(SELECTED_HOST_KEY) || '';
  } catch {
    return '';
  }
}

function saveSelectedHost(id) {
  try {
    if (id) localStorage.setItem(SELECTED_HOST_KEY, String(id));
    else localStorage.removeItem(SELECTED_HOST_KEY);
  } catch {}
}
let trafficUnit = 'auto';
try {
  const savedUnit = localStorage.getItem(TRAFFIC_UNIT_KEY);
  if (savedUnit === 'auto' || savedUnit === 'gib' || savedUnit === 'gb') trafficUnit = savedUnit;
} catch {}

function getTrafficUnit() {
  return trafficUnit;
}

function syncTrafficUnitControl() {
  const box = $('usage-unit-select');
  if (!box) return;
  box.dataset.value = trafficUnit;
  box.querySelectorAll('[data-traffic-unit]').forEach((btn) => {
    const active = btn.dataset.trafficUnit === trafficUnit;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-pressed', String(active));
  });
}

function setTrafficUnit(unit, {persist = true} = {}) {
  const normalized = (unit === 'gib' || unit === 'gb') ? unit : 'auto';
  trafficUnit = normalized;
  if (persist) {
    try { localStorage.setItem(TRAFFIC_UNIT_KEY, normalized); } catch {}
  }
  syncTrafficUnitControl();
}

function formatStorageBytes(n) {
  const val = Number(n);
  if (!Number.isFinite(val) || val <= 0) return '0 MB';
  if (val >= 1024 ** 4) return (val / 1024 ** 4).toFixed(2) + ' TB';
  if (val >= 1024 ** 3) return (val / 1024 ** 3).toFixed(2) + ' GB';
  if (val >= 1024 ** 2) return (val / 1024 ** 2).toFixed(1) + ' MB';
  return Math.max(1, Math.round(val / 1024)) + ' KB';
}

function formatTrafficBytes(n, unitOverride) {
  const val = Number(n);
  const unit = unitOverride || trafficUnit;
  if (unit === 'gib') {
    if (!Number.isFinite(val) || val <= 0) return '0.00 GiB';
    return (val / (1024 ** 3)).toFixed(2) + ' GiB';
  }
  if (unit === 'gb') {
    if (!Number.isFinite(val) || val <= 0) return '0.00 GB';
    return (val / 1e9).toFixed(2) + ' GB';
  }
  return formatStorageBytes(val);
}

function formatBytes(n, unitOverride) {
  return formatTrafficBytes(n, unitOverride);
}

function syncTrafficUnitViews() {
  if (typeof renderStatus === 'function' && current) {
    renderStatus(current);
  } else {
    if (typeof renderUsageDashboard === 'function') renderUsageDashboard();
    if (typeof renderConfiguration === 'function') renderConfiguration();
    else if (typeof renderUsers === 'function') renderUsers();
  }
}

function bindSegGroupKeyboard(container, itemSelector, onActivate) {
  if (!container) return;
  const buttons = [...container.querySelectorAll(itemSelector)];
  if (!buttons.length) return;
  buttons.forEach((btn, idx) => {
    btn.addEventListener('keydown', (e) => {
      let next = -1;
      if (e.key === 'ArrowRight') next = (idx + 1) % buttons.length;
      else if (e.key === 'ArrowLeft') next = (idx - 1 + buttons.length) % buttons.length;
      else if (e.key === 'Home') next = 0;
      else if (e.key === 'End') next = buttons.length - 1;
      if (next >= 0) {
        e.preventDefault();
        buttons[next].focus();
        if (typeof onActivate === 'function') onActivate(buttons[next]);
        else buttons[next].click();
      }
    });
  });
}

window.addEventListener('storage', (event) => {
  if (event.key !== TRAFFIC_UNIT_KEY && event.key !== null) return;
  let next = event.newValue;
  if (event.key === null) {
    try { next = localStorage.getItem(TRAFFIC_UNIT_KEY); } catch { next = 'auto'; }
  }
  setTrafficUnit(next === 'gib' || next === 'gb' ? next : 'auto', {persist: false});
  syncTrafficUnitViews();
});

function formatUptime(sec) {
  if (!sec) return '运行时间 —';
  const days = Math.floor(sec / 86400);
  const hours = Math.floor((sec % 86400) / 3600);
  if (days > 0) return `已连续运行 ${days} 天 ${hours} 小时`;
  const mins = Math.floor((sec % 3600) / 60);
  return `已连续运行 ${hours} 小时 ${mins} 分`;
}

function formatLastSeen(ts) {
  if (!ts) return '尚无记录';
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - ts);
  if (diff < 120) return '刚刚活跃';
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`;
  return new Date(ts * 1000).toLocaleDateString('zh-CN');
}

function dateInputToUnix(dateStr) {
  if (!dateStr) return null;
  const parts = dateStr.split('-').map(Number);
  if (parts.length !== 3 || parts.some(v => !Number.isFinite(v))) return null;
  const [y, m, d] = parts;
  // Interpret YYYY-MM-DD end-of-day consistently in CST (UTC+8)
  return Math.floor((Date.UTC(y, m - 1, d, 23, 59, 59) - 8 * 3600 * 1000) / 1000);
}

function unixToDateInput(ts) {
  if (!ts) return '';
  const d = new Date(ts * 1000 + 8 * 3600 * 1000);
  const pad = (v) => String(v).padStart(2, '0');
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
}

function syncEnrollmentGrant() {
  if (hosted) return;
  const grantPicker = $('enrollment-grant-panel');
  const grantPanel = grantPicker.value;
  const address = $('host-form').elements.host.value.trim();
  grantPicker.replaceChildren(new Option('仅接入本地面板', ''));
  const sources = (detectedSites || [])
    .map(id => hosts.find(h => h.id === id))
    .filter(h => h && h.host !== address);
  sources.forEach(h => grantPicker.append(new Option('授权网站：' + h.name + ' · ' + h.host, h.id)));
  grantPicker.value = [...grantPicker.options].some(o => o.value === grantPanel) ? grantPanel : '';
  $('enrollment-grant').hidden = grantPicker.options.length === 1 || enrollmentRole === 'first';
  const note = $('enrollment-grant-note');
  const chosen = sources.find(h => h.id === grantPicker.value);
  if (chosen) {
    note.textContent = '授权网站：' + chosen.name + ' · ' + chosen.host + ' → 目标：' +
      (address || '新接入的 VPS') + '。仅限该网站来源 IP，长期有效，可在本机撤销。先保存本机连接，再验证网站授权。';
  } else if (fromWebsite && !sources.length) {
    note.textContent = '从网站进入，但这台电脑的清单里没有已检测到的网站来源。先完成本机接入；需要网站管理时，请先在网站所在电脑登记并核实来源。';
  } else {
    note.textContent = '先保存本地连接，再验证网站独立授权。网站授权仅限来源 IP，长期有效。';
  }
}

function websiteServerHost() {
  const localHost = hosts.find(h => h.local);
  if (localHost) return localHost;
  for (const id of (detectedSites || [])) {
    const found = hosts.find(h => h.id === id);
    if (found) return found;
  }
  return null;
}

function orderedHosts() {
  const primaryId = websiteServerHost()?.id || null;
  if (!primaryId) return [...hosts];
  const primary = hosts.find(h => h.id === primaryId);
  if (!primary) return [...hosts];
  return [primary, ...hosts.filter(h => h.id !== primaryId)];
}

function migrationSourceHost() {
  return websiteServerHost() || hosts.find(h => h.id === selected) || hosts[0] || null;
}

let detectRetryTimer = null;
let detectAutoRetried = false;

async function detectEnrollmentSites() {
  const request = ++detectionRequest;
  if (detectRetryTimer) { clearTimeout(detectRetryTimer); detectRetryTimer = null; }
  enrollmentRole = 'checking';
  renderEnrollmentRole();
  try {
    const result = await api('/api/enrollment-sites', {});
    if (!['add', 'first', 'unknown'].includes(result.role) || !Array.isArray(result.sites)) throw Error('网站检测响应无效');
    if (request !== detectionRequest) return;
    enrollmentRole = fromWebsite ? 'add' : result.role;
    detectedSites = result.sites;
    if (!hosted) renderPendingHandover(result.pending_handover);
    if (result.sites.length) detectAutoRetried = false;
  } catch {
    if (request !== detectionRequest) return;
    enrollmentRole = fromWebsite ? 'add' : 'unknown';
  }
  const primary = !hosted ? websiteServerHost() : null;
  if (!primary && enrollmentRole === 'unknown' && !detectAutoRetried && !hosted) {
    detectAutoRetried = true;
    detectRetryTimer = setTimeout(() => {
      if (!hosted && !websiteServerHost() && enrollmentRole !== 'checking') detectEnrollmentSites();
    }, 3000);
  }
  const switchedPrimary = Boolean(
    primary && !userChangedHost && !hosts.some(h => h.enrollment?.active) && selected !== primary.id
  );
  if (switchedPrimary) selected = primary.id;
  renderHosts();
  availability();
  if (switchedPrimary && !busy) {
    current = null;
    refresh().catch(() => {});
  }
}
function renderEnrollmentRole() {
  const labels = {
    checking: ['正在检测网站', '正在通过已固定指纹的管理连接检查已登记主机。'],
    unknown: ['网站状态待核对', '部分主机无法核实或存在未完成的安装。请检查连接后重新检测。'],
    first: ['接入首台网站服务器', '已登记主机中未发现网站。依次完成 SSH 接入、节点验证和首次建站。'],
    add: ['为已有网站添加 VPS', '接入新增 VPS 并验证节点出口；如需公网面板管理，可单独授予受限权限。'],
  };
  const [title, purpose] = labels[enrollmentRole] || labels.unknown;
  $('enrollment-title').textContent = title;
  $('enrollment-purpose').textContent = purpose;
  $('retry-enrollment-sites').hidden = enrollmentRole !== 'unknown';
  if ($('bootstrap-website-card')) $('bootstrap-website-card').hidden = hosted || detectedSites.length > 0;
  showEnrollWizard();
}
$('retry-enrollment-sites').onclick = detectEnrollmentSites;
const grantPanelPicker = $('enrollment-grant-panel');
if (grantPanelPicker) grantPanelPicker.onchange = syncEnrollmentGrant;
$('enrollment-another').onclick = () => {
  const done = enrollmentResult?.id;
  enrollmentResult = null;
  enrollStep = 'prepare';
  showHostPane('enroll');
  if (done) dismissEnrollment(done);
};
// Clear the in-progress marker on the host record once enrollment settles.
function dismissEnrollment(id) {
  api('/api/hosts', {op: 'enrollment_dismiss', host_id: id})
    .then(result => { hosts = result.hosts; pendingEnrollments = result.pending_enrollments || []; })
    .catch(() => {});
}
function showEnrollmentNext(step, message) {
  enrollmentResult.step = step;
  $('enrollment-progress').textContent = message;
  $('enrollment-next').hidden = step === 'done';
  $('enrollment-next').textContent = {status:'读取节点状态', install:'部署节点', probe:'验证节点出口', website:'确认首次建站'}[step] || '';
  if (step === 'done') dismissEnrollment(enrollmentResult.id);
}
$('enrollment-next').onclick = () => {
  const {id, step} = enrollmentResult;
  if (step === 'website' && !confirm('确认在刚接入的 VPS 首次建站？需已确认站点域名指向该机。')) return;
  work('正在处理已接入的 VPS', async () => {
    const result = await api('/api/action', {host_id:id, action:step === 'website' ? 'bootstrap_website' : step});
    if (step === 'probe') {
      if (result.ok === false) {
        const failed = result.paths.filter(p => !p.ok).map(p => p.label).join('、');
        return showEnrollmentNext('probe', failed + '未通过验证。请在运行概览检查各入口及预期出口后重试。');
      }
      if (result.exit_matches === false) {
        return showEnrollmentNext('probe',
          '观察出口 ' + result.exit_ip + ' 与预期目标 ' + result.expected_exit +
          ' 不一致。可能是 NAT、多地址或节点配置有误。请核对后重试验证出口。');
      }
      await detectEnrollmentSites();
      const first = enrollmentResult.firstSite && enrollmentRole === 'first';
      const exitNote = result.paths ? result.paths.length + ' 个入口均已通过出口验证' : '已验证出口 ' + result.exit_ip;
      showEnrollmentNext(first ? 'website' : enrollmentRole === 'unknown' ? 'probe' : 'done',
        exitNote + (first ? '。确认域名指向目标后，可首次建站。' : enrollmentRole === 'unknown' ? '。请恢复管理连接后重新验证网站状态。' : '。新增节点接入完成。'));
    } else if (step === 'website') {
      showEnrollmentNext('done', '网站部署完成。管理员凭据位置：' + result.credentials);
    } else {
      showEnrollmentNext(result.installed ? 'probe' : 'install', result.installed ? '节点已安装，可以验证出口。' : '该主机尚未部署节点。');
    }
  });
};
function hostAccessStatusText(h) {
  if (h.local) return '网站服务器本机（长期有效）';
  if (h.revocation) return '正在撤销或未确认，暂不可用';
  if (h.key_expires_at && h.key_expires_at * 1000 <= Date.now()) return '网站授权已到期，请在管理电脑续期';
  if (h.key_expires_at) return '授权到期：' + new Date(h.key_expires_at * 1000).toLocaleString();
  return '已获网站长期独立受限授权';
}


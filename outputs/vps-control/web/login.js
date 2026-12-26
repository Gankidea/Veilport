'use strict';
const form = document.getElementById('login-form');
const error = document.getElementById('login-error');
const toggleBtn = document.getElementById('toggle-password');
const totpField = document.getElementById('totp-field');
const totpInput = document.getElementById('login-totp-code');
const rememberInput = document.getElementById('remember');
const passkeySection = document.getElementById('passkey-login-section');
const passkeyBtn = document.getElementById('passkey-login-btn');
const passkeyLabel = document.getElementById('passkey-login-label');

function b64urlToBytes(str) {
  const clean = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
  const padded = clean + '='.repeat((4 - (clean.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64url(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function showLoginError(message) {
  error.textContent = message;
  error.hidden = false;
}

if (toggleBtn) {
  const pwdInput = form.elements.password;
  toggleBtn.setAttribute('aria-pressed', 'false');
  toggleBtn.onclick = () => {
    const show = pwdInput.type === 'password';
    pwdInput.type = show ? 'text' : 'password';
    toggleBtn.textContent = show ? '隐藏' : '显示';
    toggleBtn.setAttribute('aria-label', show ? '隐藏密码' : '显示密码');
    toggleBtn.setAttribute('aria-pressed', String(show));
    pwdInput.focus();
  };
}

form.onsubmit = async event => {
  event.preventDefault();
  const button = form.querySelector('button[type="submit"]');
  const arrow = document.createElement('span');
  arrow.setAttribute('aria-hidden', 'true');
  arrow.textContent = '→';
  button.disabled = true;
  if (passkeyBtn) passkeyBtn.disabled = true;
  button.replaceChildren('正在登录…');
  error.hidden = true;
  try {
    const payload = {
      username: form.elements.username.value,
      password: form.elements.password.value,
      remember: Boolean(rememberInput?.checked),
    };
    if (totpField && !totpField.hidden && totpInput && totpInput.value.trim()) {
      payload.totp_code = totpInput.value.trim();
    }
    const response = await fetch('/panel/api/login', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload)
    });
    const raw = await response.text();
    let result = null;
    try { result = JSON.parse(raw); } catch {}
    if (!response.ok || !result?.ok) {
      if (result?.totp_required && totpField && totpInput) {
        const wasHidden = totpField.hidden;
        totpField.hidden = false;
        totpInput.required = true;
        if (wasHidden) totpInput.value = '';
        setTimeout(() => totpInput.focus(), 0);
      }
      throw new Error(result?.error || `登录服务暂时不可用（HTTP ${response.status}）`);
    }
    location.assign('/panel/');
  } catch (reason) {
    showLoginError(reason.message);
  } finally {
    button.disabled = false;
    if (passkeyBtn) passkeyBtn.disabled = false;
    button.replaceChildren('登录控制台', arrow);
  }
};

async function initPasskeyLogin() {
  if (!passkeySection || !passkeyBtn) return;
  if (!window.PublicKeyCredential || !window.isSecureContext || !navigator.credentials?.get) return;
  try {
    const resp = await fetch('/panel/api/passkeys/available', {credentials: 'same-origin'});
    if (!resp.ok) return;
    const data = await resp.json();
    if (data?.ok && data?.available === true) {
      passkeySection.hidden = false;
    }
  } catch {}
}

if (passkeyBtn) {
  passkeyBtn.onclick = async () => {
    const submitBtn = form.querySelector('button[type="submit"]');
    passkeyBtn.disabled = true;
    if (submitBtn) submitBtn.disabled = true;
    if (passkeyLabel) passkeyLabel.textContent = '正在验证通行密钥…';
    error.hidden = true;
    try {
      const optResp = await fetch('/panel/api/passkeys/login/options', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: '{}',
      });
      const optRaw = await optResp.text();
      let optJson = null;
      try { optJson = JSON.parse(optRaw); } catch {}
      if (!optResp.ok || !optJson?.ok || !optJson?.data?.publicKey) {
        throw new Error(optJson?.error || `通行密钥服务暂时不可用（HTTP ${optResp.status}）`);
      }
      const {challenge_id: challengeId, publicKey: pk} = optJson.data;
      const requestOptions = {
        challenge: b64urlToBytes(pk.challenge),
        rpId: pk.rpId,
        timeout: pk.timeout || 60000,
        userVerification: pk.userVerification || 'required',
        allowCredentials: Array.isArray(pk.allowCredentials)
          ? pk.allowCredentials.map(item => ({
              type: item.type || 'public-key',
              id: b64urlToBytes(item.id),
            }))
          : [],
      };
      const assertion = await navigator.credentials.get({publicKey: requestOptions});
      if (!assertion || !assertion.response) {
        throw new Error('未获取到有效的通行密钥凭据，请重试');
      }
      const verifyPayload = {
        challenge_id: challengeId,
        remember: Boolean(rememberInput?.checked),
        credential: {
          id: assertion.id,
          rawId: bytesToB64url(assertion.rawId),
          type: assertion.type,
          response: {
            clientDataJSON: bytesToB64url(assertion.response.clientDataJSON),
            authenticatorData: bytesToB64url(assertion.response.authenticatorData),
            signature: bytesToB64url(assertion.response.signature),
            userHandle: assertion.response.userHandle ? bytesToB64url(assertion.response.userHandle) : null,
          },
        },
      };
      const verResp = await fetch('/panel/api/passkeys/login/verify', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(verifyPayload),
      });
      const verRaw = await verResp.text();
      let verJson = null;
      try { verJson = JSON.parse(verRaw); } catch {}
      if (!verResp.ok || !verJson?.ok) {
        throw new Error(verJson?.error || `通行密钥验证失败（HTTP ${verResp.status}）`);
      }
      location.assign('/panel/');
    } catch (reason) {
      if (reason && (reason.name === 'NotAllowedError' || reason.name === 'AbortError')) {
        showLoginError('已取消通行密钥验证，可使用密码登录');
      } else {
        showLoginError(reason?.message || '通行密钥验证失败，请使用密码登录');
      }
    } finally {
      passkeyBtn.disabled = false;
      if (submitBtn) submitBtn.disabled = false;
      if (passkeyLabel) passkeyLabel.textContent = '使用通行密钥登录（Touch ID / Face ID）';
    }
  };
}

initPasskeyLogin();

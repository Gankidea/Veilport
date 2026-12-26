'use strict';
const form = document.getElementById('login-form');
const error = document.getElementById('login-error');
const toggleBtn = document.getElementById('toggle-password');
const totpField = document.getElementById('totp-field');
const totpInput = document.getElementById('login-totp-code');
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
  button.replaceChildren('正在登录…');
  error.hidden = true;
  try {
    const payload = {
      username: form.elements.username.value,
      password: form.elements.password.value,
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
    error.textContent = reason.message;
    error.hidden = false;
  } finally {
    button.disabled = false;
    button.replaceChildren('登录控制台', arrow);
  }
};

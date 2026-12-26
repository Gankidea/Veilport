'use strict';
(() => {
  const STORAGE_KEY = 'veilport-theme';
  const VALID_MODES = ['light', 'dark', 'system'];
  const media = matchMedia('(prefers-color-scheme: dark)');

  function readMode() {
    try {
      const saved = localStorage.getItem(STORAGE_KEY) || 'system';
      return VALID_MODES.includes(saved) ? saved : 'system';
    } catch {
      return 'system';
    }
  }

  function syncThemeColorMetas(mode) {
    document.querySelectorAll('meta[name="theme-color"]').forEach((el) => {
      if (mode === 'dark' || mode === 'light') {
        el.content = mode === 'dark' ? '#0e1014' : '#f5f5f7';
      } else {
        const m = el.getAttribute('media') || '';
        if (m.includes('dark')) el.content = '#0e1014';
        else if (m.includes('light')) el.content = '#f5f5f7';
        else el.content = media.matches ? '#0e1014' : '#f5f5f7';
      }
    });
  }

  function apply(mode = readMode()) {
    const normalized = VALID_MODES.includes(mode) ? mode : 'system';
    if (normalized === 'system') delete document.documentElement.dataset.theme;
    else document.documentElement.dataset.theme = normalized;
    syncThemeColorMetas(normalized);

    document.querySelectorAll('[data-theme-switcher]').forEach((group) => {
      group.dataset.mode = normalized;
      group.querySelectorAll('[data-theme-value]').forEach((btn) => {
        const active = btn.dataset.themeValue === normalized;
        btn.classList.toggle('is-active', active);
        btn.setAttribute('aria-pressed', String(active));
      });
    });
  }

  function commit(mode) {
    const normalized = VALID_MODES.includes(mode) ? mode : 'system';
    try {
      if (normalized === 'system') localStorage.removeItem(STORAGE_KEY);
      else localStorage.setItem(STORAGE_KEY, normalized);
    } catch { /* ignore storage restrictions */ }
    apply(normalized);
  }

  document.querySelectorAll('[data-theme-switcher]').forEach((group) => {
    const buttons = [...group.querySelectorAll('[data-theme-value]')];
    buttons.forEach((btn, idx) => {
      btn.addEventListener('click', () => commit(btn.dataset.themeValue));
      btn.addEventListener('keydown', (e) => {
        let next = -1;
        if (e.key === 'ArrowRight') next = (idx + 1) % buttons.length;
        else if (e.key === 'ArrowLeft') next = (idx - 1 + buttons.length) % buttons.length;
        else if (e.key === 'Home') next = 0;
        else if (e.key === 'End') next = buttons.length - 1;
        if (next >= 0) {
          e.preventDefault();
          buttons[next].focus();
          commit(buttons[next].dataset.themeValue);
        }
      });
    });
  });

  media.addEventListener('change', () => apply());
  window.addEventListener('storage', (e) => {
    if (e.key === STORAGE_KEY || e.key === null) apply();
  });
  apply();
})();

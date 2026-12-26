'use strict';
(() => {
  try {
    const m = localStorage.getItem('veilport-theme');
    if (m === 'light' || m === 'dark') {
      document.documentElement.dataset.theme = m;
      const c = m === 'dark' ? '#0e1014' : '#f5f5f7';
      document.querySelectorAll('meta[name="theme-color"]').forEach((el) => el.setAttribute('content', c));
    }
  } catch { /* ignore storage restrictions */ }
})();

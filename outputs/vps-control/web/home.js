/* Zero-dependency 60fps GPU motion, race-safe FLIP filter, WAI-ARIA tablist, and tri-state theme toggle. */
'use strict';

(() => {
  const STORAGE_KEY = 'veilport-theme';
  const MODES = ['system', 'light', 'dark'];
  const MODE_LABELS = { system: '跟随系统', light: '浅色模式', dark: '深色模式' };
  const FILTER_LABELS = { all: '全部', public: '核心架构', private: '运维模块' };
  const OUT = 'cubic-bezier(0.22, 1, 0.36, 1)';
  const GRID_STEP = 26;
  const LIT_RADIUS = 180;
  const SPOT_RADIUS = 220;

  const motionQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
  const colorQuery = window.matchMedia('(prefers-color-scheme: dark)');
  const finePointerQuery = window.matchMedia('(pointer: fine)');
  const reducedMotion = () => motionQuery.matches;

  /* ---------- Tri-state theme toggle + native theme-color sync ---------- */
  function readSavedTheme() {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      return MODES.includes(saved) ? saved : 'system';
    } catch {
      return 'system';
    }
  }

  function syncThemeColorMetas(mode) {
    const metas = document.querySelectorAll('meta[name="theme-color"]');
    if (!metas.length) return;
    if (mode === 'light' || mode === 'dark') {
      const color = mode === 'dark' ? '#0e1014' : '#f5f5f7';
      metas.forEach((m) => m.setAttribute('content', color));
      return;
    }
    metas.forEach((m) => {
      const media = m.getAttribute('media') || '';
      if (media.includes('dark')) m.setAttribute('content', '#0e1014');
      else if (media.includes('light')) m.setAttribute('content', '#f5f5f7');
      else m.setAttribute('content', colorQuery.matches ? '#0e1014' : '#f5f5f7');
    });
  }

  function applyTheme(mode, persist = false) {
    const root = document.documentElement;
    if (mode === 'light' || mode === 'dark') {
      root.dataset.theme = mode;
    } else {
      delete root.dataset.theme;
    }
    syncThemeColorMetas(mode);

    const btn = document.getElementById('theme-toggle');
    const tip = document.getElementById('theme-tip');
    if (btn) {
      btn.dataset.mode = mode;
      const label = MODE_LABELS[mode] || MODE_LABELS.system;
      btn.setAttribute('aria-label', `主题：${label}（点击切换）`);
      btn.setAttribute('title', `当前：${label}（点击切换）`);
      if (tip) tip.textContent = label;
    }
    if (persist) {
      try {
        if (mode === 'system') localStorage.removeItem(STORAGE_KEY);
        else localStorage.setItem(STORAGE_KEY, mode);
      } catch { /* ignore storage restrictions */ }
    }
  }

  let currentTheme = readSavedTheme();
  applyTheme(currentTheme);

  colorQuery.addEventListener('change', () => {
    if (currentTheme === 'system') applyTheme('system');
  });

  window.addEventListener('storage', (e) => {
    if (e.key === STORAGE_KEY || e.key === null) {
      currentTheme = readSavedTheme();
      applyTheme(currentTheme);
    }
  });

  function initThemeToggle() {
    const btn = document.getElementById('theme-toggle');
    if (!btn) return;
    applyTheme(currentTheme);
    btn.addEventListener('click', () => {
      currentTheme = MODES[(MODES.indexOf(currentTheme) + 1) % MODES.length];
      applyTheme(currentTheme, true);
    });
  }

  /* ---------- Scroll progress + frosted header ---------- */
  function initScrollChrome() {
    const bar = document.getElementById('scroll-progress');
    const header = document.getElementById('site-header');
    let ticking = false;

    const update = () => {
      const y = window.scrollY;
      const maxScroll = document.documentElement.scrollHeight - window.innerHeight;
      if (bar) {
        const ratio = maxScroll > 0 ? Math.min(1, Math.max(0, y / maxScroll)) : 0;
        bar.style.transform = `scaleX(${ratio})`;
      }
      if (header) {
        header.classList.toggle('is-scrolled', y > 16);
      }
      ticking = false;
    };

    window.addEventListener('scroll', () => {
      if (!ticking) {
        ticking = true;
        requestAnimationFrame(update);
      }
    }, { passive: true });
    window.addEventListener('resize', update, { passive: true });
    update();
  }

  /* ---------- GPU-composited blueprint spotlight + self-cleaning kinetic title ---------- */
  function initHeroAndSpotlight() {
    const title = document.getElementById('hero-title');
    if (title && !reducedMotion()) {
      const chars = title.querySelectorAll('.kch');
      chars.forEach((ch, idx) => {
        ch.classList.add('is-animating');
        const release = () => ch.classList.remove('is-animating');
        const anim = ch.animate(
          [
            { opacity: 0, transform: 'translateY(22px)' },
            { opacity: 1, transform: 'none' },
          ],
          { duration: 520, delay: 70 + idx * 38, easing: OUT, fill: 'backwards' }
        );
        anim.onfinish = release;
        anim.oncancel = release;
        window.setTimeout(release, 900 + idx * 40);
      });
    }

    const backdrop = document.getElementById('page-backdrop');
    const litWrap = document.getElementById('page-grid-lit-wrap');
    const litDots = document.getElementById('page-grid-lit-dots');
    const spotOrb = document.getElementById('page-spotlight-orb');
    if (!backdrop || !litWrap || !litDots || !spotOrb) return;

    let tx = -440;
    let ty = -440;
    let cx = -440;
    let cy = -440;
    let raf = 0;
    let active = false;

    const renderSpot = (x, y) => {
      const ox = x - LIT_RADIUS;
      const oy = y - LIT_RADIUS;
      const sx = x - SPOT_RADIUS;
      const sy = y - SPOT_RADIUS;
      // Counter-translate dots by exact 26px phase remainder so lit dots stay pixel-locked to .page-grid.
      const dx = -(((ox % GRID_STEP) + GRID_STEP) % GRID_STEP);
      const dy = -(((oy % GRID_STEP) + GRID_STEP) % GRID_STEP);
      litWrap.style.transform = `translate3d(${ox.toFixed(1)}px, ${oy.toFixed(1)}px, 0)`;
      litDots.style.transform = `translate3d(${dx.toFixed(2)}px, ${dy.toFixed(2)}px, 0)`;
      spotOrb.style.transform = `translate3d(${sx.toFixed(1)}px, ${sy.toFixed(1)}px, 0)`;
    };

    const stopSpotlight = () => {
      active = false;
      if (raf) {
        cancelAnimationFrame(raf);
        raf = 0;
      }
      backdrop.classList.remove('has-pointer');
    };

    const tick = () => {
      if (reducedMotion() || !finePointerQuery.matches) {
        stopSpotlight();
        return;
      }
      cx += (tx - cx) * 0.18;
      cy += (ty - cy) * 0.18;
      renderSpot(cx, cy);
      if (active && (Math.abs(tx - cx) > 0.35 || Math.abs(ty - cy) > 0.35)) {
        raf = requestAnimationFrame(tick);
      } else {
        if (active) {
          cx = tx;
          cy = ty;
          renderSpot(cx, cy);
        }
        raf = 0;
      }
    };

    window.addEventListener('pointermove', (e) => {
      if (reducedMotion() || !finePointerQuery.matches || e.pointerType === 'touch') return;
      tx = e.clientX;
      ty = e.clientY;
      if (!active) {
        cx = tx;
        cy = ty;
        active = true;
        renderSpot(cx, cy);
        backdrop.classList.add('has-pointer');
      }
      if (!raf) raf = requestAnimationFrame(tick);
    }, { passive: true });

    document.documentElement.addEventListener('pointerleave', stopSpotlight);
    window.addEventListener('blur', stopSpotlight);
    motionQuery.addEventListener('change', () => {
      if (reducedMotion()) stopSpotlight();
    });
  }

  /* ---------- Works staggered pop-in + race-safe FLIP filter + WAI-ARIA tablist ---------- */
  function createFlip(grid) {
    const section = grid.closest('section');
    const footer = document.querySelector('.entry-footer');
    const running = new Set();
    let generation = 0;
    let before = null;

    const cleanupCard = (el) => {
      if (el.dataset.leaving !== undefined) {
        el.hidden = true;
        delete el.dataset.leaving;
      }
      el.inert = false;
      for (const prop of ['left', 'top', 'width', 'height', 'transform', 'opacity']) {
        el.style[prop] = '';
      }
    };

    const snapshot = () => {
      const map = new Map();
      for (const el of grid.children) {
        if (el.hidden && el.dataset.leaving === undefined) continue;
        map.set(el, {
          box: el.getBoundingClientRect(),
          art: el.querySelector('.work-art')?.getBoundingClientRect() || null,
        });
      }
      return {
        map,
        grid: grid.getBoundingClientRect(),
        below: footer?.getBoundingClientRect().top ?? section?.nextElementSibling?.getBoundingClientRect().top ?? null,
      };
    };

    const run = (el, frames, timing, done, gen) => {
      if (!el) return;
      const anim = el.animate(frames, { easing: OUT, fill: 'backwards', ...timing });
      const job = { anim, done, gen };
      running.add(job);
      const settle = () => {
        if (!running.delete(job)) return;
        anim.onfinish = null;
        anim.oncancel = null;
        if (done) done(gen === generation, anim);
      };
      anim.onfinish = settle;
      anim.oncancel = settle;
    };

    const stopAll = () => {
      for (const job of [...running]) {
        running.delete(job);
        job.anim.cancel();
      }
      for (const el of grid.children) {
        delete el.dataset.wait;
        el.getAnimations({ subtree: true }).forEach((a) => {
          if (!(a instanceof CSSAnimation || a instanceof CSSTransition)) a.cancel();
        });
        cleanupCard(el);
      }
    };

    return {
      capture() {
        generation += 1;
        before = snapshot();
        stopAll();
      },
      play() {
        const currentGen = generation;
        if (!before || reducedMotion()) {
          stopAll();
          before = null;
          return;
        }
        const after = snapshot();
        let fresh = 0;

        for (const [el, now] of after.map) {
          const old = before.map.get(el);
          if (!old) {
            run(
              el,
              [{ opacity: 0, transform: 'scale(0.88) translateY(12px)' }, { opacity: 1, transform: 'none' }],
              { duration: 360, delay: 80 + fresh++ * 36 },
              null,
              currentGen
            );
            continue;
          }
          const dx = old.box.left - now.box.left;
          const dy = old.box.top - now.box.top;
          if (Math.abs(dx) > 0.5 || Math.abs(dy) > 0.5) {
            run(el, [{ transform: `translate(${dx}px, ${dy}px)` }, { transform: 'none' }], { duration: 460 }, null, currentGen);
          }
          const resized = Math.abs(old.box.width - now.box.width) > 1 || Math.abs(old.box.height - now.box.height) > 1;
          if (!resized) continue;
          const bg = el.querySelector('.work-bg');
          if (bg && now.box.width > 0 && now.box.height > 0) {
            run(
              bg,
              [{ transform: `scale(${old.box.width / now.box.width}, ${old.box.height / now.box.height})` }, { transform: 'none' }],
              { duration: 460 },
              null,
              currentGen
            );
          }
          const body = el.querySelector('.work-body');
          if (body) run(body, [{ opacity: 0.35 }, { opacity: 1 }], { duration: 240, delay: 110 }, null, currentGen);
          const art = el.querySelector('.work-art');
          if (art) run(art, [{ opacity: 0 }, { opacity: 1 }], { duration: 260, delay: 180 }, null, currentGen);
        }

        for (const [el, old] of before.map) {
          if (after.map.has(el)) continue;
          Object.assign(el.style, {
            left: `${old.box.left - before.grid.left}px`,
            top: `${old.box.top - before.grid.top}px`,
            width: `${old.box.width}px`,
            height: `${old.box.height}px`,
          });
          el.hidden = false;
          el.dataset.leaving = '';
          el.inert = true;
          run(
            el,
            [{ opacity: 1, transform: 'none' }, { opacity: 0, transform: 'scale(0.92)' }],
            { duration: 170, easing: 'ease-in', fill: 'both' },
            (isCurrent, anim) => {
              if (!isCurrent) return;
              // Apply hidden state BEFORE cancelling the fill:'both' animation to eliminate any 1-frame flash.
              el.hidden = true;
              delete el.dataset.leaving;
              el.inert = false;
              for (const prop of ['left', 'top', 'width', 'height']) el.style[prop] = '';
              anim.cancel();
            },
            currentGen
          );
        }

        if (before.below !== null && after.below !== null && footer) {
          const shift = before.below - after.below;
          if (Math.abs(shift) > 1) {
            run(footer, [{ transform: `translateY(${shift}px)` }, { transform: 'none' }], { duration: 460 }, null, currentGen);
          }
        }
        before = null;
      },
      reset: stopAll,
    };
  }

  function syncSpanBalance(cards) {
    const visible = cards.filter((c) => !c.hidden);
    cards.forEach((c) => c.classList.remove('is-span-wide'));
    if (visible.length % 2 === 1 && visible.length > 0) {
      visible[visible.length - 1].classList.add('is-span-wide');
    }
    return visible.length;
  }

  function initWorks() {
    const grid = document.getElementById('works-grid');
    if (!grid) return;
    const cards = [...grid.querySelectorAll('.work-card')];
    const statusEl = document.getElementById('filter-status');
    syncSpanBalance(cards);

    const popCard = (card, delay) => {
      delete card.dataset.wait;
      if (reducedMotion()) return;
      card.animate(
        [{ opacity: 0, transform: 'translateY(20px) scale(0.97)' }, { opacity: 1, transform: 'none' }],
        { delay, duration: 440, easing: OUT, fill: 'backwards' }
      );
      const art = card.querySelector('.work-art');
      if (art) {
        const turn = card.dataset.flip === undefined ? -10 : 10;
        art.animate(
          [
            { opacity: 0, transform: `scale(1.24) rotate(${turn}deg)`, easing: 'cubic-bezier(0.5, 0, 0.9, 0.6)' },
            { opacity: 1, transform: 'scale(0.96) rotate(0deg)', offset: 0.64, easing: 'ease-out' },
            { opacity: 1, transform: 'none' },
          ],
          { delay: delay + 110, duration: 410, fill: 'backwards' }
        );
      }
    };

    if (!reducedMotion() && 'IntersectionObserver' in window) {
      cards.forEach((c) => { c.dataset.wait = ''; });
      const io = new IntersectionObserver((entries) => {
        const hits = entries.filter((e) => e.isIntersecting).map((e) => e.target);
        let idx = 0;
        for (const el of hits) {
          io.unobserve(el);
          if (el.dataset.wait === undefined) continue;
          const alreadyAbove = el.getBoundingClientRect().bottom < 0;
          popCard(el, alreadyAbove ? 0 : idx++ * 60);
        }
      }, { rootMargin: '100000px 0px -48px 0px' });
      cards.forEach((c) => io.observe(c));
    }

    const bar = document.getElementById('project-filters');
    const indicator = document.getElementById('filter-indicator');
    const tabs = bar ? [...bar.querySelectorAll('.filter-tab')] : [];
    const flip = createFlip(grid);

    motionQuery.addEventListener('change', () => {
      if (reducedMotion()) flip.reset();
    });

    const placeIndicator = (activeTab) => {
      if (!bar || !indicator || !activeTab) return;
      indicator.style.width = `${activeTab.offsetWidth}px`;
      indicator.style.transform = `translate3d(${activeTab.offsetLeft}px, 0, 0)`;
      bar.classList.add('has-indicator');
    };

    const activateTab = (tab, { focus = false } = {}) => {
      if (!tab) return;
      if (focus) tab.focus();
      if (tab.classList.contains('is-active')) return;
      const filter = tab.dataset.filter || 'all';
      tabs.forEach((t) => {
        const selected = t === tab;
        t.classList.toggle('is-active', selected);
        t.setAttribute('aria-selected', String(selected));
        t.setAttribute('tabindex', selected ? '0' : '-1');
      });
      if (tab.id) {
        grid.setAttribute('aria-labelledby', tab.id);
      }
      placeIndicator(tab);
      flip.capture();
      cards.forEach((card) => {
        const match = filter === 'all' || card.dataset.kind === filter;
        card.hidden = !match;
      });
      const visibleCount = syncSpanBalance(cards);
      flip.play();
      if (statusEl) {
        const label = FILTER_LABELS[filter] || FILTER_LABELS.all;
        statusEl.textContent = filter === 'all'
          ? `已显示全部 ${visibleCount} 项能力`
          : `已显示 ${visibleCount} 项${label}能力`;
      }
    };

    if (tabs.length) {
      const initial = tabs.find((t) => t.classList.contains('is-active')) || tabs[0];
      placeIndicator(initial);
      const syncActiveIndicator = () => {
        const active = tabs.find((t) => t.classList.contains('is-active'));
        if (active) placeIndicator(active);
      };
      window.addEventListener('resize', syncActiveIndicator, { passive: true });
      if (document.fonts && document.fonts.ready) {
        document.fonts.ready.then(syncActiveIndicator).catch(() => {});
      }

      tabs.forEach((tab, index) => {
        tab.addEventListener('click', () => activateTab(tab));
        tab.addEventListener('keydown', (e) => {
          let nextIdx = -1;
          if (e.key === 'ArrowRight') nextIdx = (index + 1) % tabs.length;
          else if (e.key === 'ArrowLeft') nextIdx = (index - 1 + tabs.length) % tabs.length;
          else if (e.key === 'Home') nextIdx = 0;
          else if (e.key === 'End') nextIdx = tabs.length - 1;
          if (nextIdx >= 0) {
            e.preventDefault();
            activateTab(tabs[nextIdx], { focus: true });
          }
        });
      });
    }
  }

  /* ---------- Public home_ui safe presentation renderer (textContent + strict URL allowlist) ---------- */
  function isSafeHomeUrl(raw) {
    if (typeof raw !== 'string') return false;
    const url = raw.trim();
    if (!url || url.length > 200 || /[\x00-\x1f\x7f\s]/.test(url)) return false;
    if (url.startsWith('/')) return !url.startsWith('//') && !url.includes('\\');
    try {
      const parsed = new URL(url);
      return parsed.protocol === 'https:' && Boolean(parsed.hostname) && !parsed.username && !parsed.password;
    } catch {
      return false;
    }
  }

  function applyHomeUiConfig() {
    const dataEl = document.getElementById('home-ui-data');
    if (!dataEl) return;
    let cfg;
    try {
      cfg = JSON.parse(dataEl.textContent || '{}');
    } catch {
      return;
    }
    if (!cfg || typeof cfg !== 'object') return;

    const brand = typeof cfg.brand_name === 'string' ? cfg.brand_name.trim() : '';
    const heroTitle = typeof cfg.hero_title === 'string' ? cfg.hero_title.trim() : '';
    const heroSubtitle = typeof cfg.hero_subtitle === 'string' ? cfg.hero_subtitle.trim() : '';
    const bio = typeof cfg.bio === 'string' ? cfg.bio.trim() : '';
    const footerNote = typeof cfg.footer_note === 'string' ? cfg.footer_note.trim() : '';

    if (brand) {
      const mark = document.querySelector('.brand-mark');
      const link = document.querySelector('.brand');
      if (mark) mark.textContent = brand;
      if (link) link.setAttribute('aria-label', `${brand} 主页`);
      document.title = `${brand} · 主页`;
    }
    if (heroTitle) {
      const titleEl = document.getElementById('hero-title');
      if (titleEl) {
        titleEl.setAttribute('aria-label', heroTitle);
        titleEl.replaceChildren();
        for (const ch of Array.from(heroTitle)) {
          const span = document.createElement('span');
          span.className = 'kch';
          span.textContent = ch;
          titleEl.appendChild(span);
        }
      }
    }
    if (heroSubtitle) {
      const subEl = document.querySelector('.hero-subtitle');
      if (subEl) subEl.textContent = heroSubtitle;
    }
    if (bio) {
      const bioEl = document.querySelector('.hero-bio');
      if (bioEl) bioEl.textContent = bio;
    }
    if (footerNote) {
      const fEl = document.getElementById('home-footer-note') || document.querySelector('.entry-footer span:last-child');
      if (fEl) fEl.textContent = footerNote;
    }

    if (cfg.show_panel_entry === false) {
      const consoleLink = document.querySelector('.console-link');
      if (consoleLink) consoleLink.hidden = true;
      document.querySelectorAll('.hero-cta[href="/panel/"]').forEach((el) => { el.hidden = true; });
      document.querySelectorAll('.work-sub-link[href="/panel/"]').forEach((el) => { el.hidden = true; });
      document.querySelectorAll('.work-primary-link[href="/panel/"]').forEach((link) => {
        const card = link.closest('.work-card');
        if (card) {
          card.classList.add('is-static');
          const arrow = card.querySelector('.work-arrow');
          if (arrow) arrow.hidden = true;
        }
        link.replaceWith(document.createTextNode(link.textContent || ''));
      });
    }

    const baseHost = (location.hostname && !/^(127\.0\.0\.1|localhost|\[?::1\]?)$/.test(location.hostname))
      ? location.hostname.replace(/^(www|node|v6)\./, '')
      : 'example.com';
    const entries = [];
    if (cfg.show_vault_entry === true) {
      entries.push({ label: '密码库', url: `https://vault.${baseHost}`, note: '自托管 Vaultwarden 密码保险箱' });
    }
    if (cfg.show_notify_entry === true) {
      entries.push({ label: '通知服务', url: `https://notify.${baseHost}`, note: '私有 ntfy 实时告警与推送中心' });
    }
    if (cfg.show_stats_entry === true) {
      entries.push({ label: '站点统计', url: `https://stats.${baseHost}`, note: '无痕 GoatCounter 访问统计' });
    }
    if (Array.isArray(cfg.custom_links)) {
      for (const item of cfg.custom_links.slice(0, 8)) {
        if (!item || typeof item !== 'object') continue;
        const label = typeof item.label === 'string' ? item.label.trim() : '';
        const url = typeof item.url === 'string' ? item.url.trim() : '';
        const note = typeof item.note === 'string' ? item.note.trim() : '';
        if (label && isSafeHomeUrl(url)) {
          entries.push({ label, url, note });
        }
      }
    }

    const section = document.getElementById('home-quick-links');
    const grid = document.getElementById('home-quick-links-grid');
    if (section && grid) {
      grid.replaceChildren();
      if (!entries.length) {
        section.hidden = true;
      } else {
        for (const item of entries) {
          const card = document.createElement('a');
          card.className = 'quick-link-card';
          card.href = item.url;
          if (/^https:\/\//i.test(item.url)) {
            card.target = '_blank';
            card.rel = 'noopener noreferrer';
          }
          const head = document.createElement('div');
          head.className = 'quick-link-head';
          const titleSpan = document.createElement('span');
          titleSpan.textContent = item.label;
          const arrowSpan = document.createElement('span');
          arrowSpan.className = 'quick-link-arrow';
          arrowSpan.setAttribute('aria-hidden', 'true');
          arrowSpan.textContent = '↗';
          head.append(titleSpan, arrowSpan);
          card.appendChild(head);
          if (item.note) {
            const p = document.createElement('p');
            p.className = 'quick-link-note';
            p.textContent = item.note;
            card.appendChild(p);
          }
          grid.appendChild(card);
        }
        section.hidden = false;
      }
    }
  }

  function syncDynamicHostname() {
    if (location.hostname && !/^(127\.0\.0\.1|localhost|\[?::1\]?)$/.test(location.hostname)) {
      const domainEl = document.getElementById('home-brand-domain');
      if (domainEl) domainEl.textContent = location.hostname;
      const footerHost = document.getElementById('home-footer-host');
      if (footerHost) footerHost.textContent = location.hostname;
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    syncDynamicHostname();
    applyHomeUiConfig();
    initThemeToggle();
    initScrollChrome();
    initHeroAndSpotlight();
    initWorks();
  });
})();

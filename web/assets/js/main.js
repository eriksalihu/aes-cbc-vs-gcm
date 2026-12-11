// Boot: language and theme switches, navigation, copy buttons, shared data loading, lazy sections,
// the build line and the self-test. Heavy sections load their module when they near the viewport.
import { el, mount } from './dom.js';
import { addStrings, getLang, onLang, setLang, t } from './i18n.js';

const REPO = 'https://github.com/eriksalihu/aes-cbc-vs-gcm';
const root = document.documentElement;
const hasCrypto = Boolean(globalThis.crypto?.subtle) && window.isSecureContext;

// Each interactive section is a module with init(section, ctx); listed here as it is built.
const SECTIONS = {
  benchmark: () => import('./explorer.js'),
  attacks: () => import('./attack-lab.js'),
  lab: () => import('./lab.js'),
  playground: () => import('./playground.js'),
  measure: () => import('./measure.js'),
};
// Sections that need WebCrypto; without it they show a notice instead (the benchmark charts still load).
const NEEDS_CRYPTO = new Set(['attacks', 'lab', 'playground', 'measure']);

// ---- shared data -------------------------------------------------------------------------------
const cache = new Map();
const url = (path) => new URL(path, document.baseURI).href;
function fetchOnce(path, type = 'json') {
  if (!cache.has(path)) {
    cache.set(
      path,
      fetch(url(path), { cache: 'no-cache' }).then((r) => {
        if (!r.ok) throw new Error(`${path}: HTTP ${r.status}`);
        return type === 'json' ? r.json() : r.text();
      }),
    );
  }
  return cache.get(path);
}

export const data = {
  bench: () => fetchOnce('data/benchmark.json'),
  env: () => fetchOnce('data/environment.json'),
  openssl: () => fetchOnce('data/openssl_speed.txt', 'text'),
  run1: () => fetchOnce('assets/data/run1.json'),
  vectors: () => fetchOnce('assets/data/vectors.json'),
  build: () => fetchOnce('data/build.json').catch(() => null),
};

// Link to the exact data file used, at the commit the site was built from (not environment.github_sha,
// which is the commit the benchmark ran on and predates the results commit).
export async function dataFileUrl(file) {
  const build = await data.build();
  return `${REPO}/blob/${build?.sha || 'main'}/results/${file}`;
}

export function loadError(container, what, error) {
  console.warn(error);
  mount(
    container,
    el(
      'p',
      { class: 'notice notice-warn' },
      `${t('load.fail', { what })} ${t('load.fallback')} `,
      el('a', { href: `${REPO}/tree/main/results` }, 'results/'),
    ),
  );
}

export const ctx = { data, dataFileUrl, loadError, hasCrypto, REPO };

// ---- language and theme --------------------------------------------------------------------------
function initLanguage() {
  setLang(getLang(), { save: false, updateUrl: false });
  const buttons = document.querySelectorAll('[data-set-lang]');
  for (const b of buttons) b.addEventListener('click', () => setLang(b.dataset.setLang));
  onLang(() => {
    for (const b of buttons) b.setAttribute('aria-pressed', String(b.dataset.setLang === getLang()));
    // Static elements that show an interface string, such as the Copy buttons in the HTML.
    for (const node of document.querySelectorAll('[data-i18n]')) node.textContent = t(node.dataset.i18n);
  });
}

const THEMES = ['system', 'light', 'dark'];
function initTheme() {
  const button = document.getElementById('theme-toggle');
  if (!button) return;
  const label = button.querySelector('.btn-label');
  const render = () => {
    const current = THEMES.includes(root.dataset.theme) ? root.dataset.theme : 'system';
    const next = THEMES[(THEMES.indexOf(current) + 1) % THEMES.length];
    button.dataset.mode = current;
    const text = t('theme.next', { current: t(`theme.${current}`), next: t(`theme.short.${next}`) });
    button.setAttribute('aria-label', text);
    button.title = text;
    if (label) label.textContent = t(`theme.short.${current}`);
  };
  button.addEventListener('click', () => {
    const current = THEMES.includes(root.dataset.theme) ? root.dataset.theme : 'system';
    const next = THEMES[(THEMES.indexOf(current) + 1) % THEMES.length];
    root.dataset.theme = next;
    try {
      localStorage.setItem('theme', next);
    } catch {
      // storage unavailable: the theme still applies until reload
    }
    render();
  });
  onLang(render);
}

// ---- navigation ----------------------------------------------------------------------------------
function initNav() {
  const toggle = document.getElementById('nav-toggle');
  const nav = document.getElementById('site-nav');
  if (!toggle || !nav) return;
  const set = (open) => {
    toggle.setAttribute('aria-expanded', String(open));
    nav.classList.toggle('open', open);
    toggle.setAttribute('aria-label', t(open ? 'nav.close' : 'nav.open'));
  };
  toggle.addEventListener('click', () => set(toggle.getAttribute('aria-expanded') !== 'true'));
  nav.addEventListener('click', (e) => {
    if (e.target.closest('a')) set(false);
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && toggle.getAttribute('aria-expanded') === 'true') {
      set(false);
      toggle.focus();
    }
  });
  onLang(() => set(toggle.getAttribute('aria-expanded') === 'true'));

  // Mark the section in view as the current one in the navigation.
  const links = new Map([...nav.querySelectorAll('a[href^="#"]')].map((a) => [a.hash.slice(1), a]));
  const spy = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        for (const a of links.values()) a.removeAttribute('aria-current');
        links.get(entry.target.id)?.setAttribute('aria-current', 'true');
      }
    },
    { rootMargin: '-45% 0px -50% 0px' },
  );
  for (const id of links.keys()) {
    const section = document.getElementById(id);
    if (section) spy.observe(section);
  }
}

// ---- copy buttons --------------------------------------------------------------------------------
export async function copyText(text, button) {
  let ok = true;
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    ok = false;
  }
  if (button) {
    const label = button.querySelector('.btn-label') || button;
    const before = label.textContent;
    label.textContent = ok ? t('copy.done') : t('copy.fail');
    button.classList.toggle('copied', ok);
    setTimeout(() => {
      label.textContent = before;
      button.classList.remove('copied');
    }, 1600);
  }
  return ok;
}

function initCopyButtons() {
  document.addEventListener('click', (e) => {
    const button = e.target.closest('[data-copy]');
    if (!button) return;
    const target = document.getElementById(button.dataset.copy);
    if (target) copyText(target.textContent.replace(/\n$/, ''), button);
  });
}

// ---- comparison table: one card per scheme on narrow screens -----------------------------------
function initCompareCards() {
  for (const table of document.querySelectorAll('table.compare')) {
    const header = [...table.tHead.rows[0].cells];
    const rows = [...table.tBodies[0].rows];
    const cards = el('div', { class: 'compare-cards' });
    for (let col = 1; col < header.length; col++) {
      const list = el('dl', {});
      for (const row of rows) {
        const dt = el('dt', {});
        dt.append(...[...row.cells[0].childNodes].map((n) => n.cloneNode(true)));
        const dd = el('dd', {});
        dd.append(...[...row.cells[col].childNodes].map((n) => n.cloneNode(true)));
        list.append(dt, dd);
      }
      cards.append(el('article', { class: `card scheme-card mode-${col}` }, el('h4', {}, header[col].textContent), list));
    }
    table.closest('.table-wrap').after(cards);
  }
}

// ---- build line ----------------------------------------------------------------------------------
async function initBuildInfo() {
  const line = document.getElementById('build-info');
  const build = await data.build();
  if (!line || !build?.sha) return;
  const short = build.sha.slice(0, 7);
  const render = () => {
    const date = (build.built_at || '').slice(0, 10);
    const parts = t('build.line', { sha: '\u0000', run: '\u0001', date }).split(/(\u0000|\u0001)/);
    mount(
      line,
      parts.map((p) =>
        p === '\u0000'
          ? el('a', { href: `${REPO}/commit/${build.sha}` }, short)
          : p === '\u0001'
            ? el('a', { href: `${REPO}/actions/runs/${build.run_id}` }, build.run_id)
            : p,
      ),
    );
    line.hidden = false;
  };
  onLang(render);
}

// ---- lazy sections ---------------------------------------------------------------------------------
function noCryptoNotice() {
  for (const mountPoint of document.querySelectorAll('[data-needs-crypto]')) {
    mount(mountPoint, el('p', { class: 'notice notice-warn', role: 'status' }, t('nocrypto')));
  }
}

function initLazySections() {
  const started = new Set();
  const start = async (id) => {
    if (started.has(id)) return;
    started.add(id);
    const section = document.getElementById(id);
    try {
      const module = await SECTIONS[id]();
      await module.init(section, ctx);
    } catch (error) {
      console.error(error);
      section.querySelector('[data-mount]')?.replaceChildren(el('p', { class: 'notice notice-warn' }, String(error)));
    }
  };
  const io = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) {
          io.unobserve(entry.target);
          start(entry.target.id);
        }
      }
    },
    { rootMargin: '800px 0px' },
  );
  for (const id of Object.keys(SECTIONS)) {
    const section = document.getElementById(id);
    if (section && (hasCrypto || !NEEDS_CRYPTO.has(id))) io.observe(section);
  }
}

// ---- boot ----------------------------------------------------------------------------------------------
addStrings({ en: {}, sq: {} });
initLanguage();
initTheme();
initNav();
initCopyButtons();
initCompareCards();
initBuildInfo();

import('./hero.js').then((m) => m.init(ctx)).catch((e) => console.error(e));

if (hasCrypto) {
  const idle = window.requestIdleCallback || ((fn) => setTimeout(fn, 1200));
  idle(() => import('./verify.js').then((m) => m.init(ctx)).catch((e) => console.error(e)));
} else {
  noCryptoNotice();
}
initLazySections();

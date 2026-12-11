// Hero: stat cards computed from results/ and the "blob anatomy" (the three formats drawn to scale).
import { el, mount } from './dom.js';
import { addStrings, getLang, onLang, t } from './i18n.js';
import { MIB, fmtPercent, fmtRatio, headline } from './claims.js';
import { AesCbc, AesCbcHmac, AesGcm, GCM_TAG_SIZE, HMAC_TAG_SIZE, IV_SIZE, NONCE_SIZE } from './schemes.js';

// Raw benchmark values use the rounding of Python's format(x, ',.Nf') in results/benchmark.md:
// toFixed rounds the exact binary value, while Intl rounds the shortest decimal string (so 1398.55,
// stored as 1398.5499…, would print as 1,398.6 instead of 1,398.5).
export function fmtFixed(x, digits = 1) {
  const [int, frac] = Math.abs(x).toFixed(digits).split('.');
  return `${x < 0 ? '-' : ''}${int.replace(/\B(?=(\d{3})+(?!\d))/g, ',')}${frac ? `.${frac}` : ''}`;
}

addStrings({
  en: {
    'stat.gcm': 'faster encryption with GCM than CBC at 1 MiB (AES-128; {b256} with AES-256)',
    'stat.cbcdec': 'CBC decrypts faster than it encrypts at 1 MiB (AES-128)',
    'stat.hmac': 'of plain CBC’s encryption speed for CBC-HMAC at 1 MiB; slowest in {count} of {total} comparisons',
    'stat.small': 'to encrypt 64 bytes with GCM ({cbc} µs CBC, {hmac} µs CBC-HMAC; AES-128)',
    'stat.overhead': 'bytes added per message: GCM, CBC, CBC-HMAC',
    'stat.foot': 'Benchmark run {run} · {cpu} · {date}',
    'anat.title': 'One message, three formats (drawn to scale)',
    'anat.length': 'Plaintext length: {n} bytes',
    'anat.iv': 'IV',
    'anat.nonce': 'nonce',
    'anat.ct': 'ciphertext',
    'anat.pad': 'padding',
    'anat.tag': 'tag',
    'anat.total': '{total} bytes ({added} added)',
    'anat.parts': '{head} {headN} · ciphertext {ct} ({n} + {pad} padding){tag} = {total} bytes',
    'anat.partsGcm': 'nonce {head} · ciphertext {n} · tag {tag} = {total} bytes',
    'anat.saw': 'Bytes added by plaintext length (the padding sawtooth)',
    'anat.sawX': 'plaintext length (bytes)',
    'anat.sawY': 'bytes added',
  },
  sq: {
    'stat.gcm': 'enkriptim më i shpejtë me GCM se me CBC në 1 MiB (AES-128; {b256} me AES-256)',
    'stat.cbcdec': 'CBC dekripton më shpejt se sa enkripton në 1 MiB (AES-128)',
    'stat.hmac': 'e shpejtësisë së enkriptimit të CBC-së së thjeshtë për CBC-HMAC në 1 MiB; më i ngadalti në {count} nga {total} krahasime',
    'stat.small': 'për të enkriptuar 64 bajtë me GCM ({cbc} µs me CBC, {hmac} µs me CBC-HMAC; AES-128)',
    'stat.overhead': 'bajtë të shtuar për çdo mesazh: GCM, CBC, CBC-HMAC',
    'stat.foot': 'Matja e performancës {run} · {cpu} · {date}',
    'anat.title': 'Një mesazh, tri formate (në shkallë)',
    'anat.length': 'Gjatësia e tekstit të hapur: {n} bajtë',
    'anat.iv': 'IV',
    'anat.nonce': 'nonce',
    'anat.ct': 'teksti i shifruar',
    'anat.pad': 'mbushja',
    'anat.tag': 'etiketa',
    'anat.total': '{total} bajtë ({added} të shtuar)',
    'anat.parts': '{head} {headN} · teksti i shifruar {ct} ({n} + {pad} mbushje){tag} = {total} bajtë',
    'anat.partsGcm': 'nonce {head} · teksti i shifruar {n} · etiketa {tag} = {total} bajtë',
    'anat.saw': 'Bajtët e shtuar sipas gjatësisë së tekstit të hapur (dhëmbët e sharrës së mbushjes)',
    'anat.sawX': 'gjatësia e tekstit të hapur (bajtë)',
    'anat.sawY': 'bajtë të shtuar',
  },
});

const RUN_URL = 'https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/runs/';

export function cpuShort(model) {
  return String(model || '').replace(/\s+\d+-Core Processor$/i, '');
}

export function runDate(iso) {
  return new Intl.DateTimeFormat(getLang() === 'sq' ? 'sq' : 'en-GB', {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
    timeZone: 'UTC',
  }).format(new Date(iso));
}

function statCard(value, text, mode) {
  return el('div', { class: `stat ${mode ? `mode-${mode}` : ''}`, role: 'listitem' }, el('span', { class: 'stat-value' }, value), el('span', { class: 'stat-text' }, text));
}

async function renderStats(ctx) {
  const box = document.getElementById('hero-stats');
  const foot = document.getElementById('hero-foot');
  if (!box) return;
  let bench, env;
  try {
    [bench, env] = await Promise.all([ctx.data.bench(), ctx.data.env()]);
  } catch (error) {
    ctx.loadError(box, 'results/benchmark.json', error);
    return;
  }
  const hl = headline(bench.results);
  const us = (x) => fmtFixed(x, 2);
  onLang(() => {
    const cards = [];
    const g = hl.gcmVsCbcEncrypt[MIB];
    if (g?.[128]) cards.push(statCard(fmtRatio(g[128]), t('stat.gcm', { b256: g[256] ? fmtRatio(g[256]) : '–' }), 'gcm'));
    if (hl.cbcDecryptVsEncrypt1MiB[128]) cards.push(statCard(fmtRatio(hl.cbcDecryptVsEncrypt1MiB[128]), t('stat.cbcdec'), 'cbc'));
    if (hl.hmacVsCbc1MiB.encrypt)
      cards.push(statCard(fmtPercent(hl.hmacVsCbc1MiB.encrypt), t('stat.hmac', hl.hmacSlowest), 'hmac'));
    const lat = hl.latency64us;
    if (lat.GCM) cards.push(statCard(`${us(lat.GCM)} µs`, t('stat.small', { cbc: us(lat.CBC), hmac: us(lat['CBC-HMAC-SHA256']) }), 'gcm'));
    const o = hl.overheadBytes;
    cards.push(statCard(`${o.GCM} / ${o.CBC} / ${o['CBC-HMAC-SHA256']}`, t('stat.overhead')));
    mount(box, cards);
    if (foot) {
      const parts = t('stat.foot', { run: '\u0000', cpu: cpuShort(env.cpu_model), date: runDate(env.timestamp_utc) }).split('\u0000');
      mount(foot, parts[0], el('a', { href: RUN_URL + env.github_run_id }, env.github_run_id), parts[1]);
    }
  });
}

// ---- blob anatomy -------------------------------------------------------------------------------------
// overhead() does not touch the key, so formats can be computed from key-less instances.
const SCHEMES = [
  { mode: 'cbc', name: 'AES-CBC', head: IV_SIZE, headKey: 'anat.iv', tag: 0, scheme: new AesCbc(null, 128) },
  { mode: 'hmac', name: 'AES-CBC-HMAC-SHA256', head: IV_SIZE, headKey: 'anat.iv', tag: HMAC_TAG_SIZE, scheme: new AesCbcHmac(null, null, 128) },
  { mode: 'gcm', name: 'AES-GCM', head: NONCE_SIZE, headKey: 'anat.nonce', tag: GCM_TAG_SIZE, scheme: new AesGcm(null, 128) },
];
const MAX_LEN = 100;
const SCALE = Math.max(...SCHEMES.map((s) => MAX_LEN + s.scheme.overhead(MAX_LEN)));

function layoutOf(s, n) {
  const added = s.scheme.overhead(n);
  const ct = n + added - s.head - s.tag; // ciphertext bytes, padding included for CBC
  return { added, total: n + added, ct, pad: ct - n };
}

function segment(cls, bytes, label) {
  const seg = el('span', { class: `seg seg-${cls}`, title: `${label}: ${bytes}` }, bytes >= 6 ? String(bytes) : '');
  seg.style.flexGrow = String(bytes);
  return seg;
}

function sawtooth(n) {
  const W = 320;
  const H = 142;
  const pad = { l: 30, r: 14, t: 20, b: 38 };
  const x = (v) => pad.l + (v / MAX_LEN) * (W - pad.l - pad.r);
  const y = (v) => H - pad.b - (v / 70) * (H - pad.t - pad.b);
  const lines = SCHEMES.map((s) => {
    const pts = [];
    for (let i = 0; i <= MAX_LEN; i++) pts.push(`${x(i).toFixed(1)},${y(s.scheme.overhead(i)).toFixed(1)}`);
    return el('polyline', { class: `line line-${s.mode}`, points: pts.join(' '), fill: 'none' });
  });
  const ticks = [0, 25, 50, 75, 100].map((v) =>
    el('text', { x: x(v), y: H - pad.b + 15, 'text-anchor': 'middle', class: 'tick' }, String(v)),
  );
  const titles = [
    el('text', { x: pad.l, y: 11, class: 'axis-title' }, t('anat.sawY')),
    el('text', { x: W - pad.r, y: H - 3, 'text-anchor': 'end', class: 'axis-title' }, t('anat.sawX')),
  ];
  const yt = [0, 32, 64].map((v) => [
    el('line', { x1: pad.l, x2: W - pad.r, y1: y(v), y2: y(v), class: 'grid' }),
    el('text', { x: pad.l - 6, y: y(v) + 4, 'text-anchor': 'end', class: 'tick' }, String(v)),
  ]);
  const marker = el('line', { x1: x(n), x2: x(n), y1: pad.t, y2: H - pad.b, class: 'cursor' });
  return el(
    'svg',
    { viewBox: `0 0 ${W} ${H}`, class: 'saw', role: 'img', 'aria-label': `${t('anat.saw')}. ${SCHEMES.map((s) => `${s.name}: ${s.scheme.overhead(n)}`).join(', ')}` },
    yt,
    ticks,
    titles,
    lines,
    marker,
  );
}

// Renders the anatomy into `container`; returns { set(n) }. Reused by the benchmark explorer.
export function anatomy(container, { length = 35, id = 'anat' } = {}) {
  let n = length;
  const slider = el('input', { type: 'range', min: '0', max: String(MAX_LEN), value: String(n), id: `${id}-len` });
  const label = el('label', { for: `${id}-len`, class: 'slider-label' });
  const bars = el('div', { class: 'anat-bars' });
  const saw = el('figure', { class: 'saw-fig' });
  const render = () => {
    label.textContent = t('anat.length', { n });
    mount(
      bars,
      SCHEMES.map((s) => {
        const L = layoutOf(s, n);
        const bar = el(
          'div',
          { class: 'anat-bar' },
          segment('iv', s.head, t(s.headKey)),
          segment('ct', n, t('anat.ct')),
          L.pad ? segment('pad', L.pad, t('anat.pad')) : null,
          s.tag ? segment('tag', s.tag, t('anat.tag')) : null,
        );
        bar.style.width = `${((L.total / SCALE) * 100).toFixed(2)}%`;
        const parts =
          s.mode === 'gcm'
            ? t('anat.partsGcm', { head: s.head, n, tag: s.tag, total: L.total })
            : t('anat.parts', {
                head: t(s.headKey),
                headN: s.head,
                ct: L.ct,
                n,
                pad: L.pad,
                tag: s.tag ? ` · ${t('anat.tag')} ${s.tag}` : '',
                total: L.total,
              });
        return el(
          'div',
          { class: `anat-row mode-${s.mode}` },
          el('div', { class: 'anat-name' }, el('strong', {}, s.name), el('span', {}, t('anat.total', { total: L.total, added: L.added }))),
          bar,
          el('div', { class: 'anat-parts mono' }, parts),
        );
      }),
    );
    mount(saw, sawtooth(n), el('figcaption', {}, t('anat.saw')));
  };
  slider.addEventListener('input', () => {
    n = Number(slider.value);
    render();
  });
  mount(
    container,
    el('div', { class: 'anat-legend', 'aria-hidden': 'true' },
      ['iv', 'ct', 'pad', 'tag'].map((c) => el('span', { class: `key key-${c}` }, '')),
    ),
    label,
    slider,
    bars,
    saw,
  );
  onLang(() => {
    const legend = container.querySelector('.anat-legend');
    mount(
      legend,
      [
        ['iv', `${t('anat.iv')} / ${t('anat.nonce')}`],
        ['ct', t('anat.ct')],
        ['pad', t('anat.pad')],
        ['tag', t('anat.tag')],
      ].map(([c, text]) => el('span', { class: `key key-${c}` }, text)),
    );
    render();
  });
  return {
    set(value) {
      n = value;
      slider.value = String(value);
      render();
    },
  };
}

export async function init(ctx) {
  renderStats(ctx);
  const box = document.getElementById('anatomy');
  if (box) anatomy(box, { length: 35, id: 'hero-anat' });
}

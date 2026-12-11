// "Measure in your browser": runs bench-core.js in a module worker on WebCrypto and draws the result
// next to the CI numbers. Never starts on its own.
import { el, mount } from './dom.js';
import { addStrings, onLang, t } from './i18n.js';
import { lineChart, tableToggle } from './charts.js';
import { chartOptions, chartTable } from './explorer.js';
import { fmtRatio } from './claims.js';
import { segmented } from './ui.js';
import { copyText } from './main.js';

addStrings({
  en: {
    'ms.sizes': 'Message sizes',
    'ms.big': '16 MiB (slow; may make the page unresponsive for a while)',
    'ms.keys': 'Key sizes',
    'ms.repeats': 'Samples (measured rounds after one warm-up round)',
    'ms.minTime': 'Minimum time per sample (s)',
    'ms.seed': 'Seed',
    'ms.start': 'Start the measurement',
    'ms.phase.calibrate': 'Calibrating {done} of {total} cases',
    'ms.phase.warm-up': 'Warm-up round: {done} of {total} cases',
    'ms.phase.measure': 'Round {round} of {repeats}: {done} of {total} cases',
    'ms.eta': 'about {s} s left',
    'ms.done': 'Done: {n} rows in {s} s.',
    'ms.failed': 'The measurement failed: {msg}',
    'ms.env': 'Measured with WebCrypto in this browser, not with the Python cryptography package: {ua} · {cores} logical CPUs reported.',
    'ms.compare': 'Compare with CI',
    'ms.ci': '(CI)',
    'ms.here': '(this browser)',
    'ms.json': 'Download JSON',
    'ms.copyMd': 'Copy as Markdown',
    'ms.ratios': 'Ratios within each run (absolute numbers are not comparable across environments)',
    'ms.r.gcm': 'GCM ÷ CBC encryption at {size}, AES-{bits}: {here} in your browser, {ci} in CI',
    'ms.r.dec': 'CBC decryption ÷ encryption at {size}, AES-{bits}: {here} in your browser, {ci} in CI',
    'ms.r.hmac': 'CBC-HMAC ÷ CBC encryption at {size}, AES-{bits}: {here} in your browser, {ci} in CI',
    'ms.method': 'How this compares with benchmark.py',
    'ms.m1': 'Same method: calibrated samples, interleaved rounds in a seeded random order, a discarded warm-up round, the median and IQR with inclusive quartiles, and a fresh random IV or nonce in every encrypt call.',
    'ms.m2': 'WebCrypto is asynchronous and every call has a large fixed cost, so small messages look much slower than in Python.',
    'ms.m3': 'The browser’s timer is coarse because the page is not cross-origin isolated.',
    'ms.m4': 'CBC-HMAC needs one extra copy, because WebCrypto’s HMAC does not stream.',
    'ms.m5': 'So compare results only within one run.',
    'ms.op': 'Operation',
    'ms.metric': 'Metric',
    'ms.none': 'Pick at least one size and one key size.',
  },
  sq: {
    'ms.sizes': 'Madhësitë e mesazheve',
    'ms.big': '16 MiB (e ngadaltë; faqja mund të mos përgjigjet për pak kohë)',
    'ms.keys': 'Madhësitë e çelësit',
    'ms.repeats': 'Mostrat (raunde të matura pas një raundi ngrohjeje)',
    'ms.minTime': 'Koha minimale për mostër (s)',
    'ms.seed': 'Fara (seed)',
    'ms.start': 'Nis matjen',
    'ms.phase.calibrate': 'Kalibrimi: {done} nga {total} raste',
    'ms.phase.warm-up': 'Raundi i ngrohjes: {done} nga {total} raste',
    'ms.phase.measure': 'Raundi {round} nga {repeats}: {done} nga {total} raste',
    'ms.eta': 'rreth {s} s të mbetura',
    'ms.done': 'Përfundoi: {n} rreshta për {s} s.',
    'ms.failed': 'Matja dështoi: {msg}',
    'ms.env': 'E matur me WebCrypto në këtë shfletues, jo me paketën cryptography të Python-it: {ua} · {cores} CPU logjike të raportuara.',
    'ms.compare': 'Krahaso me CI-në',
    'ms.ci': '(CI)',
    'ms.here': '(ky shfletues)',
    'ms.json': 'Shkarko JSON',
    'ms.copyMd': 'Kopjo si Markdown',
    'ms.ratios': 'Raportet brenda secilit ekzekutim (numrat absolutë nuk krahasohen mes mjediseve të ndryshme)',
    'ms.r.gcm': 'Enkriptimi GCM ÷ CBC në {size}, AES-{bits}: {here} në shfletuesin tuaj, {ci} në CI',
    'ms.r.dec': 'Dekriptimi ÷ enkriptimi CBC në {size}, AES-{bits}: {here} në shfletuesin tuaj, {ci} në CI',
    'ms.r.hmac': 'Enkriptimi CBC-HMAC ÷ CBC në {size}, AES-{bits}: {here} në shfletuesin tuaj, {ci} në CI',
    'ms.method': 'Si krahasohet me benchmark.py',
    'ms.m1': 'E njëjta metodë: mostra të kalibruara, raunde të ndërthurura në renditje të rastësishme me farë, një raund ngrohjeje i hedhur poshtë, mediana dhe IQR me kuartile gjithëpërfshirëse, dhe një IV ose nonce i ri i rastësishëm në çdo thirrje enkriptimi.',
    'ms.m2': 'WebCrypto është asinkron dhe çdo thirrje ka një kosto fikse të madhe, prandaj mesazhet e vogla duken shumë më të ngadalta se në Python.',
    'ms.m3': 'Kohëmatësi i shfletuesit është i trashë, sepse faqja nuk është e izoluar nga origjinat e tjera (cross-origin isolated).',
    'ms.m4': 'CBC-HMAC ka nevojë për një kopje shtesë, sepse HMAC-u i WebCrypto nuk punon me rrjedhë (streaming).',
    'ms.m5': 'Prandaj krahasoni rezultatet vetëm brenda të njëjtit ekzekutim.',
    'ms.op': 'Operacioni',
    'ms.metric': 'Metrika',
    'ms.none': 'Zgjidhni të paktën një madhësi dhe një madhësi çelësi.',
  },
});

const WORKER_URL = new URL('./bench-worker.js', import.meta.url).href;
const workerPolicy = globalThis.trustedTypes?.createPolicy('aes-compare-worker', {
  createScriptURL(url) {
    if (url !== WORKER_URL) throw new TypeError(`unexpected worker URL: ${url}`);
    return url;
  },
});

export function startWorker(options, { onProgress, onDone, onError }) {
  const worker = new Worker(workerPolicy ? workerPolicy.createScriptURL(WORKER_URL) : WORKER_URL, { type: 'module' });
  worker.onmessage = ({ data }) => {
    if (data.type === 'progress') onProgress(data);
    else if (data.type === 'done') {
      onDone(data.rows);
      worker.terminate();
    } else if (data.type === 'error') {
      onError(data.message);
      worker.terminate();
    }
  };
  worker.onerror = (e) => {
    onError(e.message || 'worker error');
    worker.terminate();
  };
  worker.postMessage({ type: 'start', options }); // { sizes, keyBits, repeats, minTime, seed }
  return worker; // Stop = worker.terminate()
}

const SIZES = [
  [64, '64 B', true],
  [1024, '1 KiB', true],
  [16384, '16 KiB', true],
  [262144, '256 KiB', true],
  [1048576, '1 MiB', true],
];
function toMarkdown(rows) {
  const head = ['| Variant | Operation | Size | Median µs/op | IQR µs | MiB/s | Iterations × samples |', '|:---|:---|---:|---:|---:|---:|---:|'];
  const body = rows.map((r) => `| ${r.variant} | ${r.op} | ${r.size_label} | ${(r.median_ns / 1000).toFixed(2)} | ${(r.iqr_ns / 1000).toFixed(2)} | ${r.throughput_mib_s.toFixed(1)} | ${r.iterations} × ${r.samples} |`);
  return [...head, ...body].join('\n') + '\n';
}

// Within-run ratios (never absolute numbers across environments), here and in the CI run.
function ratioLines(rows, ciRows) {
  const thr = (list, mode, bits, op, size) => list.find((r) => r.mode === mode && r.key_bits === bits && r.op === op && r.size_bytes === size)?.throughput_mib_s;
  const sizes = [...new Set(rows.map((r) => r.size_bytes))];
  const size = sizes.includes(1048576) ? 1048576 : Math.max(...sizes);
  const label = rows.find((r) => r.size_bytes === size)?.size_label;
  const out = [];
  for (const bits of [...new Set(rows.map((r) => r.key_bits))].sort((a, b) => a - b)) {
    const pairs = [
      ['ms.r.gcm', ['GCM', 'encrypt'], ['CBC', 'encrypt']],
      ['ms.r.dec', ['CBC', 'decrypt'], ['CBC', 'encrypt']],
      ['ms.r.hmac', ['CBC-HMAC-SHA256', 'encrypt'], ['CBC', 'encrypt']],
    ];
    for (const [key, [m1, o1], [m2, o2]] of pairs) {
      const here = thr(rows, m1, bits, o1, size) / thr(rows, m2, bits, o2, size);
      const ci = thr(ciRows, m1, bits, o1, size) / thr(ciRows, m2, bits, o2, size);
      if (Number.isFinite(here)) out.push(t(key, { size: label, bits, here: fmtRatio(here), ci: Number.isFinite(ci) ? fmtRatio(ci) : '–' }));
    }
  }
  return out;
}

function check(id, label, checked) {
  const input = el('input', { type: 'checkbox', id, checked });
  return { input, wrap: el('label', { class: 'check', for: id }, input, el('span', {}, label)) };
}

export async function init(section, ctx) {
  const box = section.querySelector('[data-mount]');
  if (!box) return;
  const sizeChecks = SIZES.map(([size, label, on]) => ({ size, ...check(`ms-size-${size}`, label, on) }));
  const big = { size: 16777216, ...check('ms-size-16m', '', false) };
  const keyChecks = [128, 256].map((bits) => ({ bits, ...check(`ms-key-${bits}`, `AES-${bits}`, true) }));
  const repeats = el('input', { type: 'number', id: 'ms-repeats', min: '1', max: '9', step: '1', value: '5' });
  const minTime = el('input', { type: 'number', id: 'ms-mintime', min: '0.02', max: '0.2', step: '0.01', value: '0.05' });
  const seed = el('input', { type: 'number', id: 'ms-seed', min: '0', step: '1', value: '42' });
  const start = el('button', { type: 'button', class: 'btn btn-primary' });
  const stop = el('button', { type: 'button', class: 'btn', disabled: true });
  const progress = el('progress', { max: '1', value: '0', hidden: true });
  const status = el('p', { class: 'demo-status', role: 'status', 'aria-live': 'polite' });
  const results = el('div', { class: 'measure-results', hidden: true });
  const lbl = {};
  for (const k of ['sizes', 'keys', 'repeats', 'minTime', 'seed']) lbl[k] = el(k === 'sizes' || k === 'keys' ? 'legend' : 'label', k === 'repeats' ? { for: 'ms-repeats' } : k === 'minTime' ? { for: 'ms-mintime' } : k === 'seed' ? { for: 'ms-seed' } : {});
  let worker = null;
  let rows = null;
  let lastOptions = null;
  let redrawResults = null; // re-renders the latest results' text on a language change
  let lastJsonUrl = null;
  const method = el('details', { class: 'method-note' });
  const drawMethod = () => mount(method, el('summary', {}, t('ms.method')), el('ul', { class: 'small' }, ['ms.m1', 'ms.m2', 'ms.m3', 'ms.m4', 'ms.m5'].map((k) => el('li', {}, t(k)))));
  let ciRows = [];
  try {
    ciRows = (await ctx.data.bench()).results;
  } catch {
    ciRows = [];
  }

  mount(
    box,
    el(
      'form',
      { class: 'measure-form', onsubmit: (e) => e.preventDefault() },
      el('fieldset', {}, lbl.sizes, el('div', { class: 'checks' }, sizeChecks.map((c) => c.wrap), big.wrap)),
      el('fieldset', {}, lbl.keys, el('div', { class: 'checks' }, keyChecks.map((c) => c.wrap))),
      el('div', { class: 'num-fields' }, el('div', { class: 'field' }, lbl.repeats, repeats), el('div', { class: 'field' }, lbl.minTime, minTime), el('div', { class: 'field' }, lbl.seed, seed)),
      el('div', { class: 'btn-row' }, start, stop),
    ),
    method,
    progress,
    status,
    results,
  );

  const labels = () => {
    lbl.sizes.textContent = t('ms.sizes');
    lbl.keys.textContent = t('ms.keys');
    lbl.repeats.textContent = t('ms.repeats');
    lbl.minTime.textContent = t('ms.minTime');
    lbl.seed.textContent = t('ms.seed');
    big.wrap.lastChild.textContent = t('ms.big');
    start.textContent = t('ms.start');
    stop.textContent = t('common.stop');
    drawMethod();
    redrawResults?.();
  };
  onLang(labels);

  const view = { op: 'encrypt', metric: 'throughput', compare: true };
  let chart = null;
  let tableCtl = null;
  const viewOptions = () => {
    const keys = [...new Set(rows.map((r) => r.key_bits))];
    const key = keys.length > 1 ? 'both' : String(keys[0]);
    const mine = chartOptions(rows, { op: view.op, key, metric: view.metric });
    mine.series.forEach((s) => { s.name = `${s.name} ${t('ms.here')}`; });
    if (view.compare && ciRows.length) {
      const sizes = new Set(rows.map((r) => r.size_bytes));
      const ci = chartOptions(ciRows.filter((r) => sizes.has(r.size_bytes)), { op: view.op, key, metric: view.metric });
      ci.series.forEach((s) => { s.id = `ci-${s.id}`; s.name = `${s.name} ${t('ms.ci')}`; s.ghost = true; });
      mine.series.push(...ci.series);
    }
    return mine;
  };

  function showResults(seconds) {
    results.hidden = false;
    const ua = navigator.userAgentData ? `${navigator.userAgentData.brands.map((b) => `${b.brand} ${b.version}`).join(', ')} · ${navigator.userAgentData.platform}` : navigator.userAgent;
    const markdown = toMarkdown(rows);
    const report = { engine: 'WebCrypto', userAgent: navigator.userAgent, hardwareConcurrency: navigator.hardwareConcurrency || null, options: lastOptions, timestamp: new Date().toISOString(), rows };
    if (lastJsonUrl) URL.revokeObjectURL(lastJsonUrl);
    const jsonUrl = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2) + '\n'], { type: 'application/json' }));
    lastJsonUrl = jsonUrl;
    const chartBox = el('div', { class: 'chart-box' });
    const controls = el('div', { class: 'bench-controls' });
    const envLine = el('p', { class: 'small muted' });
    const ratioBox = el('div', { class: 'ratios' });
    const links = el('div', { class: 'btn-row' });
    mount(results, envLine, ratioBox, controls, chartBox, links);
    const drawControls = () => mount(
      controls,
      segmented(t('ms.op'), [['encrypt', t('ex.encrypt')], ['decrypt', t('ex.decrypt')]], view.op, (v) => { view.op = v; chart.update(viewOptions()); tableCtl.redraw(); }),
      segmented(t('ms.metric'), [['throughput', t('ex.throughput')], ['time', t('ex.time')]], view.metric, (v) => { view.metric = v; chart.update(viewOptions()); tableCtl.redraw(); }),
      ciRows.length ? segmented(t('ms.compare'), [[true, `${t('ms.compare')}: ✓`], [false, `${t('ms.compare')}: ✗`]], view.compare, (v) => { view.compare = v; chart.update(viewOptions()); }) : null,
    );
    chart = lineChart(chartBox, viewOptions());
    tableCtl = tableToggle(chartBox, () => chartTable(rows, { op: view.op, key: 'both', metric: view.metric }));
    const drawText = () => {
      envLine.textContent = t('ms.env', { ua, cores: navigator.hardwareConcurrency || '?' });
      status.textContent = t('ms.done', { n: rows.length, s: seconds.toFixed(1) });
      const lines = ratioLines(rows, ciRows);
      mount(ratioBox, lines.length ? [el('p', { class: 'viz-caption' }, t('ms.ratios')), el('ul', { class: 'small' }, lines.map((l) => el('li', {}, l)))] : null);
      mount(
        links,
        el('button', { type: 'button', class: 'btn btn-small', onclick: (e) => copyText(markdown, e.currentTarget) }, el('span', { class: 'btn-label' }, t('ms.copyMd'))),
        el('a', { class: 'btn btn-small', href: jsonUrl, download: 'browser-benchmark.json' }, t('ms.json')),
      );
      drawControls();
      chart.update(viewOptions());
    };
    redrawResults = drawText;
    drawText();
  }

  start.addEventListener('click', () => {
    const sizes = [...sizeChecks, big].filter((c) => c.input.checked).map((c) => c.size);
    const keyBits = keyChecks.filter((c) => c.input.checked).map((c) => c.bits);
    if (!sizes.length || !keyBits.length) {
      status.textContent = t('ms.none');
      return;
    }
    const options = {
      sizes,
      keyBits,
      repeats: Math.min(9, Math.max(1, Math.round(Number(repeats.value) || 5))),
      minTime: Math.min(0.2, Math.max(0.02, Number(minTime.value) || 0.05)),
      seed: Math.max(0, Math.round(Number(seed.value) || 42)),
    };
    lastOptions = options;
    const began = performance.now();
    const casesPerRound = sizes.length * keyBits.length * 6;
    const totalUnits = casesPerRound * (options.repeats + 2); // calibration + warm-up + measured rounds
    start.disabled = true;
    stop.disabled = false;
    progress.hidden = false;
    progress.value = 0;
    status.textContent = t('common.running');
    worker = startWorker(options, {
      onProgress: ({ phase, done, total, round }) => {
        const unitsDone = phase === 'calibrate' ? done : casesPerRound * (round + 1) + done;
        progress.value = unitsDone / totalUnits;
        const elapsed = (performance.now() - began) / 1000;
        const eta = unitsDone > casesPerRound ? (elapsed / unitsDone) * (totalUnits - unitsDone) : null;
        status.textContent = `${t(`ms.phase.${phase}`, { done, total, round, repeats: options.repeats })}${eta !== null ? ` · ${t('ms.eta', { s: Math.max(1, Math.round(eta)) })}` : ''}`;
      },
      onDone: (out) => {
        rows = out;
        start.disabled = false;
        stop.disabled = true;
        progress.value = 1;
        showResults((performance.now() - began) / 1000);
      },
      onError: (message) => {
        start.disabled = false;
        stop.disabled = true;
        progress.hidden = true;
        status.textContent = t('ms.failed', { msg: message });
      },
    });
  });
  stop.addEventListener('click', () => {
    worker?.terminate();
    worker = null;
    start.disabled = false;
    stop.disabled = true;
    progress.hidden = true;
    status.textContent = t('common.stopped');
  });
}

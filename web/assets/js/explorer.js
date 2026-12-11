// Benchmark explorer: every figure is computed in the browser from results/ (benchmark.json,
// environment.json, openssl_speed.txt) or taken from run1.json (run 1 numbers copied from the README).
import { el, mount } from './dom.js';
import { addStrings, onLang, t } from './i18n.js';
import { MIB, fmtPercent, fmtRatio, headline, indexRows, parseOpensslSpeed, pythonVsNative } from './claims.js';
import { MODE_CLASS, bars, lineChart, sortableTable, tableToggle, whiskers } from './charts.js';
import { anatomy, cpuShort, fmtFixed } from './hero.js';
import { segmented } from './ui.js';

addStrings({
  en: {
    'ex.env.cpu': 'CPU',
    'ex.env.cpus': '{n} logical CPUs',
    'ex.env.flags': 'CPU flags',
    'ex.env.python': 'Python',
    'ex.env.crypto': 'cryptography',
    'ex.env.withSsl': '{v}, with {ssl}',
    'ex.env.sysSsl': 'System OpenSSL (openssl speed)',
    'ex.env.platform': 'Platform',
    'ex.env.when': 'Run (UTC)',
    'ex.env.run': 'Workflow run {run}, commit {sha}',
    'ex.env.config': 'Config',
    'ex.env.configText': 'sizes {sizes} · repeats {repeats} · min_time {min} s · seed {seed}',
    'ex.op': 'Operation',
    'ex.key': 'Key',
    'ex.metric': 'Metric',
    'ex.encrypt': 'encrypt',
    'ex.decrypt': 'decrypt',
    'ex.both': 'both',
    'ex.throughput': 'throughput (MiB/s)',
    'ex.time': 'time per operation (µs)',
    'ex.xTitle': 'message size (log scale)',
    'ex.yThroughput': 'MiB/s (median, log scale)',
    'ex.yTime': 'µs per operation (median, log scale)',
    'ex.chartLabel': '{metric} by message size for {op}, {keys}. {summary}',
    'ex.legend': 'Series: select to show or hide',
    'ex.tip.op': '{op} · {size}',
    'ex.tip.thr': 'median throughput {v} MiB/s',
    'ex.tip.time': 'median time {v} µs per operation',
    'ex.tip.iqr': 'IQR {v} µs',
    'ex.tip.ops': '{v} operations/s',
    'ex.tip.iter': '{it} iterations × {n} samples',
    'ex.caption': 'Data: {file} from the Benchmark workflow (run {run}).',
    'ex.col.variant': 'Variant',
    'ex.col.op': 'Operation',
    'ex.col.size': 'Size',
    'ex.col.thr': 'MiB/s',
    'ex.col.time': 'µs/op',
    'ex.col.iqr': 'IQR µs',
    'ex.col.q1': 'Q1 µs',
    'ex.col.q3': 'Q3 µs',
    'ex.col.ops': 'ops/s',
    'ex.col.overhead': 'Added B',
    'ex.col.iter': 'Iterations',
    'ex.col.samples': 'Samples',
    'ex.speed.gcm': 'GCM ÷ CBC',
    'ex.speed.hmac': 'CBC-HMAC ÷ CBC',
    'ex.speed.label': 'Throughput ratios to plain CBC for {op}, by size. Above 1× is faster than CBC.',
    'ex.speed.row': '{ratio} · AES-{bits} · {size}',
    'ex.lat.label': 'Median µs per {op} with the interquartile range, at {size}.',
    'ex.ov.label': 'Bytes added per message for each mode.',
    'ex.nat.py': 'Python wrapper',
    'ex.nat.native': 'openssl speed (native C)',
    'ex.nat.label': 'Encryption throughput at 16 KiB: Python wrapper vs native openssl speed.',
    'ex.nat.ratio': '{v} of native',
    'ex.runs.metric': 'Metric',
    'ex.runs.r1': 'Run 1: {cpu} (README)',
    'ex.runs.r2': 'Run 2: {cpu} (results/)',
    'ex.status.confirmed': 'Confirmed',
    'ex.status.partly': 'Partly confirmed',
    'ex.status.not': 'Not confirmed',
    'ex.h.run2': 'Run 2 ({cpu})',
    'ex.h.run1': 'Run 1 ({cpu})',
    'ex.h1.v': 'GCM ÷ CBC encryption: {a} (AES-128) and {b} (AES-256) at 1 MiB; {c} and {d} at 16 MiB. GCM is the fastest encryption in {fc} of {ft} key × size comparisons',
    'ex.h1.r1': '{a} and {b} at 1 MiB; {c} and {d} at 16 MiB',
    'ex.h2.v': 'CBC decryption ÷ encryption at 1 MiB: {a} (AES-128), {b} (AES-256)',
    'ex.h2.r1': '{a} and {b}',
    'ex.h3.v': 'CBC-HMAC is the slowest variant in {count} of {total} key × operation × size comparisons; at 1 MiB it runs at {enc} of CBC’s encryption speed and {dec} of its decryption speed',
    'ex.h4.v': 'AES-256 ÷ AES-128 at 1 MiB (encryption): {cbc} (CBC), {gcm} (GCM); at 64 B the ratio runs from {min} to {max}',
    'ex.h4.r1': '{cbc} (CBC), {gcm} (GCM) at 1 MiB; GCM encryption at 64 B: {g64}',
    'ex.h5.v': 'Time added from 64 B to 1 KiB (AES-128 encryption): CBC {cbc}, CBC-HMAC {hmac}, GCM {gcm}; 64 B latency: GCM {lg} µs, CBC {lc} µs, CBC-HMAC {lh} µs',
    'ex.h5.r1': '64 B encryption latency: GCM {lg} µs, CBC {lc} µs',
    'ex.h6.v': 'Python wrapper ÷ native openssl speed at 16 KiB: {list}',
    'ex.h6.r1': '{v} of native',
    'ex.tableRows': '{n} rows for the current filters',
  },
  sq: {
    'ex.env.cpu': 'Procesori',
    'ex.env.cpus': '{n} CPU logjike',
    'ex.env.flags': 'Flamujt e CPU-së',
    'ex.env.python': 'Python',
    'ex.env.crypto': 'cryptography',
    'ex.env.withSsl': '{v}, me {ssl}',
    'ex.env.sysSsl': 'OpenSSL i sistemit (openssl speed)',
    'ex.env.platform': 'Platforma',
    'ex.env.when': 'Ekzekutimi (UTC)',
    'ex.env.run': 'Ekzekutimi i workflow-it {run}, commit {sha}',
    'ex.env.config': 'Konfigurimi',
    'ex.env.configText': 'madhësitë {sizes} · përsëritje {repeats} · min_time {min} s · farë (seed) {seed}',
    'ex.op': 'Operacioni',
    'ex.key': 'Çelësi',
    'ex.metric': 'Metrika',
    'ex.encrypt': 'enkriptimi',
    'ex.decrypt': 'dekriptimi',
    'ex.both': 'të dy',
    'ex.throughput': 'shpejtësia e përpunimit (MiB/s)',
    'ex.time': 'koha për operacion (µs)',
    'ex.xTitle': 'madhësia e mesazhit (shkallë logaritmike)',
    'ex.yThroughput': 'MiB/s (mediana, shkallë logaritmike)',
    'ex.yTime': 'µs për operacion (mediana, shkallë logaritmike)',
    'ex.chartLabel': '{metric} sipas madhësisë së mesazhit për {op}, {keys}. {summary}',
    'ex.legend': 'Seritë: zgjidhni për t’i shfaqur ose fshehur',
    'ex.tip.op': '{op} · {size}',
    'ex.tip.thr': 'shpejtësia mediane {v} MiB/s',
    'ex.tip.time': 'koha mediane {v} µs për operacion',
    'ex.tip.iqr': 'IQR {v} µs',
    'ex.tip.ops': '{v} operacione/s',
    'ex.tip.iter': '{it} iteracione × {n} mostra',
    'ex.caption': 'Të dhënat: {file} nga workflow-i Benchmark (ekzekutimi {run}).',
    'ex.col.variant': 'Varianti',
    'ex.col.op': 'Operacioni',
    'ex.col.size': 'Madhësia',
    'ex.col.thr': 'MiB/s',
    'ex.col.time': 'µs/op',
    'ex.col.iqr': 'IQR µs',
    'ex.col.q1': 'Q1 µs',
    'ex.col.q3': 'Q3 µs',
    'ex.col.ops': 'op/s',
    'ex.col.overhead': 'Bajtë shtesë',
    'ex.col.iter': 'Iteracione',
    'ex.col.samples': 'Mostra',
    'ex.speed.gcm': 'GCM ÷ CBC',
    'ex.speed.hmac': 'CBC-HMAC ÷ CBC',
    'ex.speed.label': 'Raportet e shpejtësisë ndaj CBC-së së thjeshtë për {op}, sipas madhësisë. Mbi 1× do të thotë më shpejt se CBC.',
    'ex.speed.row': '{ratio} · AES-{bits} · {size}',
    'ex.lat.label': 'Mediana në µs për {op} me gamën ndërkuartilore, në {size}.',
    'ex.ov.label': 'Bajtët e shtuar për çdo mesazh sipas mënyrës.',
    'ex.nat.py': 'Mbështjellësi Python',
    'ex.nat.native': 'openssl speed (C native)',
    'ex.nat.label': 'Shpejtësia e enkriptimit në 16 KiB: mbështjellësi Python kundrejt openssl speed native.',
    'ex.nat.ratio': '{v} e native',
    'ex.runs.metric': 'Metrika',
    'ex.runs.r1': 'Ekzekutimi 1: {cpu} (README)',
    'ex.runs.r2': 'Ekzekutimi 2: {cpu} (results/)',
    'ex.status.confirmed': 'E konfirmuar',
    'ex.status.partly': 'E konfirmuar pjesërisht',
    'ex.status.not': 'E pakonfirmuar',
    'ex.h.run2': 'Ekzekutimi 2 ({cpu})',
    'ex.h.run1': 'Ekzekutimi 1 ({cpu})',
    'ex.h1.v': 'Enkriptimi GCM ÷ CBC: {a} (AES-128) dhe {b} (AES-256) në 1 MiB; {c} dhe {d} në 16 MiB. GCM është enkriptimi më i shpejtë në {fc} nga {ft} krahasime çelës × madhësi',
    'ex.h1.r1': '{a} dhe {b} në 1 MiB; {c} dhe {d} në 16 MiB',
    'ex.h2.v': 'Dekriptimi ÷ enkriptimi CBC në 1 MiB: {a} (AES-128), {b} (AES-256)',
    'ex.h2.r1': '{a} dhe {b}',
    'ex.h3.v': 'CBC-HMAC është varianti më i ngadaltë në {count} nga {total} krahasime çelës × operacion × madhësi; në 1 MiB arrin {enc} të shpejtësisë së enkriptimit dhe {dec} të shpejtësisë së dekriptimit të CBC-së',
    'ex.h4.v': 'AES-256 ÷ AES-128 në 1 MiB (enkriptim): {cbc} (CBC), {gcm} (GCM); në 64 B raporti shkon nga {min} në {max}',
    'ex.h4.r1': '{cbc} (CBC), {gcm} (GCM) në 1 MiB; enkriptimi GCM në 64 B: {g64}',
    'ex.h5.v': 'Koha e shtuar nga 64 B në 1 KiB (enkriptim AES-128): CBC {cbc}, CBC-HMAC {hmac}, GCM {gcm}; vonesa në 64 B: GCM {lg} µs, CBC {lc} µs, CBC-HMAC {lh} µs',
    'ex.h5.r1': 'Vonesa e enkriptimit në 64 B: GCM {lg} µs, CBC {lc} µs',
    'ex.h6.v': 'Mbështjellësi Python ÷ openssl speed native në 16 KiB: {list}',
    'ex.h6.r1': '{v} e native',
    'ex.tableRows': '{n} rreshta për filtrat aktualë',
  },
});

const MODES = ['CBC', 'CBC-HMAC-SHA256', 'GCM'];
const us = (ns) => ns / 1000;
export const fmtUs = (v) => fmtFixed(v, v < 100 ? 2 : 1);
const thr = (v) => fmtFixed(v, 1);

function envCard(box, env, config) {
  onLang(() => {
    const flags = Object.entries(env.cpu_flags || {});
    const row = (k, v) => [el('dt', {}, k), el('dd', {}, v)];
    const run = t('ex.env.run', { run: '\u0000', sha: '\u0001' }).split(/(\u0000|\u0001)/).map((p) =>
      p === '\u0000'
        ? el('a', { href: `https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/runs/${env.github_run_id}` }, env.github_run_id)
        : p === '\u0001'
          ? el('a', { href: `https://github.com/eriksalihu/aes-cbc-vs-gcm/commit/${env.github_sha}`, class: 'mono' }, String(env.github_sha).slice(0, 7))
          : p,
    );
    mount(
      box,
      el(
        'dl',
        { class: 'env' },
        row(t('ex.env.cpu'), `${env.cpu_model} · ${t('ex.env.cpus', { n: env.cpu_count })}`),
        row(t('ex.env.flags'), el('span', { class: 'chips' }, flags.map(([f, on]) => el('span', { class: `chip ${on ? 'chip-ok' : 'chip-no'}` }, `${on ? '✓' : '✗'} ${f}`)))),
        row(t('ex.env.python'), `${env.python} (${env.python_implementation})`),
        row(t('ex.env.crypto'), t('ex.env.withSsl', { v: env.cryptography, ssl: env.openssl_cryptography })),
        row(t('ex.env.sysSsl'), env.openssl_python_ssl),
        row(t('ex.env.platform'), env.platform),
        row(t('ex.env.when'), [`${env.timestamp_utc} · `, ...run]),
        row(t('ex.env.config'), t('ex.env.configText', { sizes: (config.sizes || []).map(sizeLabelOf).join(', '), repeats: config.repeats, min: config.min_time, seed: config.seed })),
      ),
    );
  });
}

function sizeLabelOf(size) {
  if (size >= MIB && size % MIB === 0) return `${size / MIB} MiB`;
  if (size >= 1024 && size % 1024 === 0) return `${size / 1024} KiB`;
  return `${size} B`;
}

export function seriesFrom(rows, { op, keys, metric }) {
  const out = [];
  for (const bits of keys) {
    for (const mode of MODES) {
      const pts = rows
        .filter((r) => r.mode === mode && r.key_bits === bits && r.op === op)
        .sort((a, b) => a.size_bytes - b.size_bytes)
        .map((r) => ({ x: r.size_bytes, y: metric === 'time' ? us(r.median_ns) : r.throughput_mib_s, row: r }));
      if (pts.length) out.push({ id: `${bits}-${mode}`, name: `AES-${bits}-${mode}`, mode, dashed: bits === 256, points: pts });
    }
  }
  return out;
}

export function tooltipLines(s, p) {
  const r = p.row;
  return [
    r.variant,
    t('ex.tip.op', { op: t(`ex.${r.op}`), size: r.size_label }),
    t('ex.tip.thr', { v: thr(r.throughput_mib_s) }),
    t('ex.tip.time', { v: fmtUs(us(r.median_ns)) }),
    t('ex.tip.iqr', { v: fmtUs(us(r.iqr_ns)) }),
    t('ex.tip.ops', { v: fmtFixed(r.ops_per_s, 0) }),
    t('ex.tip.iter', { it: r.iterations.toLocaleString('en-US'), n: r.samples }),
  ];
}

export function chartOptions(rows, state) {
  const keys = state.key === 'both' ? [128, 256] : [Number(state.key)];
  const series = seriesFrom(rows, { op: state.op, keys, metric: state.metric });
  const xs = [...new Set(rows.map((r) => r.size_bytes))].sort((a, b) => a - b);
  const labels = new Map(rows.map((r) => [r.size_bytes, r.size_label]));
  const last = series.map((s) => `${s.name}: ${state.metric === 'time' ? `${fmtUs(s.points.at(-1).y)} µs` : `${thr(s.points.at(-1).y)} MiB/s`} at ${s.points.at(-1).row.size_label}`).join('; ');
  return {
    label: t('ex.chartLabel', { metric: t(state.metric === 'time' ? 'ex.time' : 'ex.throughput'), op: t(`ex.${state.op}`), keys: keys.map((b) => `AES-${b}`).join(', '), summary: last }),
    legendLabel: t('ex.legend'),
    xTitle: t('ex.xTitle'),
    yTitle: t(state.metric === 'time' ? 'ex.yTime' : 'ex.yThroughput'),
    xs,
    xLabel: (v) => labels.get(v) || sizeLabelOf(v),
    series,
    tooltip: tooltipLines,
  };
}

export function chartTable(rows, state) {
  const keys = state.key === 'both' ? [128, 256] : [Number(state.key)];
  const list = rows.filter((r) => r.op === state.op && keys.includes(r.key_bits));
  return {
    columns: [t('ex.col.variant'), t('ex.col.size'), state.metric === 'time' ? t('ex.col.time') : t('ex.col.thr'), t('ex.col.iqr')],
    numeric: [2, 3],
    rows: list.map((r) => [r.variant, r.size_label, state.metric === 'time' ? fmtUs(us(r.median_ns)) : thr(r.throughput_mib_s), fmtUs(us(r.iqr_ns))]),
  };
}

function statusOf(code) {
  return el('span', { class: `badge badge-${code}` }, t(`ex.status.${code}`));
}

function hypotheses(section, hl, rows, native, run1, envCpu) {
  const r1 = run1.hypotheses || {};
  const pvn = pythonVsNative(rows, native);
  const pvnValues = Object.values(pvn).filter((v) => v !== null);
  const at64 = hl.aes256VsAes128At64;
  const status = {
    H1: [MIB, 16 * MIB].every((s) => Object.values(hl.gcmVsCbcEncrypt[s] || {}).every((v) => v > 1)) ? 'confirmed' : 'not',
    H2: Object.values(hl.cbcDecryptVsEncrypt1MiB).every((v) => v > 1) ? 'confirmed' : 'not',
    H3: hl.hmacSlowest.count === hl.hmacSlowest.total ? 'confirmed' : hl.hmacSlowest.count ? 'partly' : 'not',
    H4: Object.values(hl.aes256VsAes128Encrypt1MiB).every((v) => v < 1) ? (at64 && at64.max >= 1 ? 'partly' : 'confirmed') : 'not',
    H5: Object.values(hl.growth64To1KiB).every((g) => g !== null && g < 1) ? 'confirmed' : 'not',
    H6: pvnValues.every((v) => v < 0.6) ? 'confirmed' : pvnValues.some((v) => v < 0.6) ? 'partly' : 'not',
  };
  const R = fmtRatio;
  const r1cpu = cpuShort(run1.cpu_model);
  const r1v = (variant, op, size) => run1.rows?.find((x) => x.variant === variant && x.op === op && x.size_bytes === size)?.value;
  onLang(() => {
    const g = hl.gcmVsCbcEncrypt;
    const lines = {
      H1: [t('ex.h1.v', { a: R(g[MIB][128]), b: R(g[MIB][256]), c: R(g[16 * MIB][128]), d: R(g[16 * MIB][256]), fc: hl.gcmFastestEncrypt.count, ft: hl.gcmFastestEncrypt.total }),
        r1.H1_gcm_vs_cbc_encrypt && t('ex.h1.r1', { a: R(r1.H1_gcm_vs_cbc_encrypt['1 MiB'][0]), b: R(r1.H1_gcm_vs_cbc_encrypt['1 MiB'][1]), c: R(r1.H1_gcm_vs_cbc_encrypt['16 MiB'][0]), d: R(r1.H1_gcm_vs_cbc_encrypt['16 MiB'][1]) })],
      H2: [t('ex.h2.v', { a: R(hl.cbcDecryptVsEncrypt1MiB[128]), b: R(hl.cbcDecryptVsEncrypt1MiB[256]) }),
        r1.H2_cbc_decrypt_vs_encrypt_1MiB && t('ex.h2.r1', { a: R(r1.H2_cbc_decrypt_vs_encrypt_1MiB[0]), b: R(r1.H2_cbc_decrypt_vs_encrypt_1MiB[1]) })],
      H3: [t('ex.h3.v', { ...hl.hmacSlowest, enc: fmtPercent(hl.hmacVsCbc1MiB.encrypt), dec: fmtPercent(hl.hmacVsCbc1MiB.decrypt) }), null],
      H4: [t('ex.h4.v', { cbc: hl.aes256VsAes128Encrypt1MiB.CBC.toFixed(3), gcm: hl.aes256VsAes128Encrypt1MiB.GCM.toFixed(3), min: at64?.min.toFixed(3), max: at64?.max.toFixed(3) }),
        r1.H4_aes256_vs_aes128_encrypt_1MiB && t('ex.h4.r1', { cbc: r1.H4_aes256_vs_aes128_encrypt_1MiB.CBC.toFixed(3), gcm: r1.H4_aes256_vs_aes128_encrypt_1MiB.GCM.toFixed(3), g64: r1.H4_gcm_encrypt_64B_aes256_vs_aes128?.toFixed(3) })],
      H5: [t('ex.h5.v', { cbc: fmtPercent(hl.growth64To1KiB.CBC, 1), hmac: fmtPercent(hl.growth64To1KiB['CBC-HMAC-SHA256'], 1), gcm: fmtPercent(hl.growth64To1KiB.GCM, 1), lg: fmtUs(hl.latency64us.GCM), lc: fmtUs(hl.latency64us.CBC), lh: fmtUs(hl.latency64us['CBC-HMAC-SHA256']) }),
        r1v('AES-128-GCM', 'encrypt', 64) && t('ex.h5.r1', { lg: fmtUs(r1v('AES-128-GCM', 'encrypt', 64)), lc: fmtUs(r1v('AES-128-CBC', 'encrypt', 64)) })],
      H6: [t('ex.h6.v', { list: Object.entries(pvn).map(([k, v]) => `${v === null ? '–' : fmtPercent(v)} ${k}`).join(', ') }),
        r1.H6_python_vs_openssl_speed_16KiB && t('ex.h6.r1', { v: r1.H6_python_vs_openssl_speed_16KiB.replace('-', '–') })],
    };
    for (const [id, [run2, run1line]] of Object.entries(lines)) {
      const badge = section.querySelector(`[data-hypo-badge="${id}"]`);
      const nums = section.querySelector(`[data-hypo-numbers="${id}"]`);
      if (badge) mount(badge, statusOf(status[id]));
      if (nums)
        mount(nums, el('dt', {}, t('ex.h.run2', { cpu: envCpu })), el('dd', {}, run2), run1line ? [el('dt', {}, t('ex.h.run1', { cpu: r1cpu })), el('dd', {}, run1line)] : null);
    }
  });
}

export async function init(section, ctx) {
  let bench, env, opensslText, run1;
  const mainBox = section.querySelector('#chart-main');
  try {
    [bench, env, opensslText, run1] = await Promise.all([ctx.data.bench(), ctx.data.env(), ctx.data.openssl(), ctx.data.run1()]);
  } catch (error) {
    ctx.loadError(mainBox || section.querySelector('[data-mount]'), 'results/', error);
    return;
  }
  const rows = bench.results;
  const hl = headline(rows);
  const native = parseOpensslSpeed(opensslText);
  const get = indexRows(rows);
  const cpu = cpuShort(env.cpu_model);
  const jsonUrl = await ctx.dataFileUrl('benchmark.json');
  const state = { op: 'encrypt', key: '128', metric: 'throughput' };
  let dataTable = null;
  let runsTable = null;

  // Environment
  const envBox = section.querySelector('#env-card');
  if (envBox) envCard(envBox, env, bench.config || {});

  // Main chart, its controls and caption
  const controls = section.querySelector('#bench-controls');
  let chart = null;
  let mainTable = null;
  const redrawAll = () => {
    chart?.update(chartOptions(rows, state));
    mainTable?.redraw();
    drawSpeedup();
    drawLatency();
    dataTable?.redraw();
    const count = section.querySelector('#data-count');
    if (count) count.textContent = t('ex.tableRows', { n: filteredRows().length });
  };
  const filteredRows = () => rows.filter((r) => r.op === state.op && (state.key === 'both' || r.key_bits === Number(state.key)));
  if (controls) {
    onLang(() =>
      mount(
        controls,
        segmented(t('ex.op'), [['encrypt', t('ex.encrypt')], ['decrypt', t('ex.decrypt')]], state.op, (v) => { state.op = v; redrawAll(); }),
        segmented(t('ex.key'), [['128', 'AES-128'], ['256', 'AES-256'], ['both', t('ex.both')]], state.key, (v) => { state.key = v; redrawAll(); }),
        segmented(t('ex.metric'), [['throughput', t('ex.throughput')], ['time', t('ex.time')]], state.metric, (v) => { state.metric = v; redrawAll(); }),
      ),
    );
  }
  if (mainBox) {
    mount(mainBox);
    chart = lineChart(mainBox, chartOptions(rows, state));
    mainTable = tableToggle(mainBox, () => chartTable(rows, state));
    document.addEventListener('langchange', () => chart.update(chartOptions(rows, state)));
  }
  for (const cap of section.querySelectorAll('[data-caption]')) {
    onLang(() => {
      const parts = t('ex.caption', { file: '\u0000', run: env.github_run_id }).split('\u0000');
      mount(cap, parts[0], el('a', { href: jsonUrl, class: 'mono' }, 'results/benchmark.json'), parts[1]);
    });
  }

  // Speed-up ratios to CBC, on a log scale about 1×
  const speedBox = section.querySelector('#chart-speedup');
  let speed = null;
  let speedTable = null;
  const speedRows = () => {
    const keys = state.key === 'both' ? [128, 256] : [Number(state.key)];
    const out = [];
    for (const size of hl.sizes) {
      for (const bits of keys) {
        const base = get(`AES-${bits}-CBC`, state.op, size);
        for (const [mode, key] of [['GCM', 'ex.speed.gcm'], ['CBC-HMAC-SHA256', 'ex.speed.hmac']]) {
          const r = get(`AES-${bits}-${mode}`, state.op, size);
          if (base && r) {
            const value = r.throughput_mib_s / base.throughput_mib_s;
            out.push({ label: t('ex.speed.row', { ratio: t(key), bits, size: r.size_label }), value, mode: MODE_CLASS[mode], text: fmtRatio(value), group: mode === 'GCM' });
          }
        }
      }
    }
    return out;
  };
  function drawSpeedup() {
    if (!speedBox) return;
    const opts = { label: t('ex.speed.label', { op: t(`ex.${state.op}`) }), rows: speedRows(), log: true, min: 0.05, max: 30, base: 1 };
    if (!speed) {
      speed = bars(speedBox, opts);
      speedTable = tableToggle(speedBox, () => ({ columns: [t('ex.col.variant'), '×'], numeric: [1], rows: speedRows().map((r) => [r.label, r.text]) }));
    } else {
      speed.update(opts);
      speedTable.redraw();
    }
  }

  // Small-message latency with IQR whiskers
  const latBox = section.querySelector('#chart-latency');
  const lat = {};
  function drawLatency() {
    if (!latBox) return;
    const keys = state.key === 'both' ? [128, 256] : [Number(state.key)];
    for (const size of [64, 1024]) {
      const list = rows.filter((r) => r.size_bytes === size && r.op === state.op && keys.includes(r.key_bits));
      if (!list.length) continue;
      const max = Math.max(...rows.filter((r) => [64, 1024].includes(r.size_bytes) && r.op === state.op).map((r) => us(r.q3_ns))) * 1.08;
      const opts = {
        label: t('ex.lat.label', { op: t(`ex.${state.op}`), size: list[0].size_label }),
        max,
        rows: list.map((r) => ({ label: r.variant, mode: MODE_CLASS[r.mode], median: us(r.median_ns), q1: us(r.q1_ns), q3: us(r.q3_ns), text: `${fmtUs(us(r.median_ns))} µs (IQR ${fmtUs(us(r.iqr_ns))})` })),
      };
      if (!lat[size]) {
        const panel = el('div', { class: 'lat-panel' }, el('h4', { class: 'mono' }, list[0].size_label));
        latBox.append(panel);
        lat[size] = { chart: whiskers(panel, opts), panel };
        lat[size].table = tableToggle(panel, () => lat[size].tableData);
      } else lat[size].chart.update(opts);
      lat[size].tableData = { columns: [t('ex.col.variant'), t('ex.col.time'), t('ex.col.q1'), t('ex.col.q3')], numeric: [1, 2, 3], rows: list.map((r) => [r.variant, fmtUs(us(r.median_ns)), fmtUs(us(r.q1_ns)), fmtUs(us(r.q3_ns))]) };
      lat[size].table.redraw();
    }
  }

  // Overhead: bytes added, plus the length slider from the hero
  const ovBox = section.querySelector('#chart-overhead');
  if (ovBox) {
    const ovRows = () => MODES.map((m) => ({ label: m, value: hl.overheadBytes[m], mode: MODE_CLASS[m], text: t('common.bytes', { n: hl.overheadBytes[m] }) })).sort((a, b) => a.value - b.value);
    const ov = bars(ovBox, { label: t('ex.ov.label'), rows: ovRows(), max: 64 });
    tableToggle(ovBox, () => ({ columns: [t('ex.col.variant'), t('ex.col.overhead')], numeric: [1], rows: ovRows().map((r) => [r.label, String(r.value)]) }));
    document.addEventListener('langchange', () => ov.update({ label: t('ex.ov.label'), rows: ovRows(), max: 64 }));
    const anat = section.querySelector('#overhead-anatomy');
    if (anat) anatomy(anat, { length: 35, id: 'bench-anat' });
  }

  // Native baseline at 16 KiB
  const natBox = section.querySelector('#chart-native');
  if (natBox) {
    const natRows = () => {
      const out = [];
      for (const [name, mibs] of Object.entries(native)) {
        const r = get(name, 'encrypt', 16384);
        const mode = name.endsWith('GCM') ? 'gcm' : 'cbc';
        if (r) out.push({ label: `${name} · ${t('ex.nat.py')}`, value: r.throughput_mib_s, mode, text: `${thr(r.throughput_mib_s)} MiB/s · ${t('ex.nat.ratio', { v: fmtPercent(r.throughput_mib_s / mibs) })}` });
        out.push({ label: `${name} · ${t('ex.nat.native')}`, value: mibs, mode, hatch: true, text: `${thr(mibs)} MiB/s` });
      }
      return out;
    };
    const nat = bars(natBox, { label: t('ex.nat.label'), rows: natRows() });
    tableToggle(natBox, () => ({ columns: [t('ex.col.variant'), 'MiB/s'], numeric: [1], rows: natRows().map((r) => [r.label, r.text]) }));
    document.addEventListener('langchange', () => nat.update({ label: t('ex.nat.label'), rows: natRows() }));
  }

  // Two runs, two CPUs
  const runsBox = section.querySelector('#two-runs');
  if (runsBox) {
    runsTable = sortableTable(runsBox, () => ({
      columns: [t('ex.runs.metric'), t('ex.runs.r1', { cpu: cpuShort(run1.cpu_model) }), t('ex.runs.r2', { cpu })],
      numeric: [1, 2],
      rows: run1.rows.map((r1) => {
        const r2 = get(r1.variant, r1.op, r1.size_bytes);
        const v2 = r2 ? (r1.unit === 'µs' ? `${fmtUs(us(r2.median_ns))} µs` : `${thr(r2.throughput_mib_s)} MiB/s`) : '–';
        return [`${r1.variant} ${t(`ex.${r1.op}`)}, ${sizeLabelOf(r1.size_bytes)}`, `${r1.unit === 'µs' ? fmtUs(r1.value) : thr(r1.value)} ${r1.unit}`, v2];
      }),
    }), { sortable: false });
    document.addEventListener('langchange', () => runsTable.redraw());
  }

  // Hypotheses
  hypotheses(section, hl, rows, native, run1, cpu);

  // Data table
  const tableBox = section.querySelector('#data-table');
  if (tableBox) {
    dataTable = sortableTable(tableBox, () => ({
      columns: [t('ex.col.variant'), t('ex.col.op'), t('ex.col.size'), t('ex.col.time'), t('ex.col.q1'), t('ex.col.q3'), t('ex.col.iqr'), t('ex.col.thr'), t('ex.col.ops'), t('ex.col.overhead'), t('ex.col.iter'), t('ex.col.samples')],
      numeric: [3, 4, 5, 6, 7, 8, 9, 10, 11],
      rows: filteredRows().map((r) => [r.variant, t(`ex.${r.op}`), r.size_label, fmtUs(us(r.median_ns)), fmtUs(us(r.q1_ns)), fmtUs(us(r.q3_ns)), fmtUs(us(r.iqr_ns)), thr(r.throughput_mib_s), fmtFixed(r.ops_per_s, 0), String(r.overhead_bytes), r.iterations.toLocaleString('en-US'), String(r.samples)]),
    }));
  }
  drawSpeedup();
  drawLatency();
  document.addEventListener('langchange', redrawAll);
  redrawAll();
}

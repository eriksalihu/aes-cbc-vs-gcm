// Headline numbers computed from results/benchmark.json and results/openssl_speed.txt (no DOM).
// Every number on the page comes from here or straight from the rows: nothing is hard-coded.
// A function returns null when the data it needs is missing (e.g. a run with other sizes).

export const MIB = 1024 * 1024;
const MODES = ['CBC', 'CBC-HMAC-SHA256', 'GCM'];

export function indexRows(rows) {
  const map = new Map(rows.map((r) => [`${r.variant}|${r.op}|${r.size_bytes}`, r]));
  return (variant, op, size) => map.get(`${variant}|${op}|${size}`) ?? null;
}

const variant = (bits, mode) => `AES-${bits}-${mode}`;

// Throughput of A divided by throughput of B (both MiB/s), or null.
function speedRatio(get, a, b, op, size) {
  const ra = get(a, op, size);
  const rb = get(b, op, size);
  return ra && rb ? ra.throughput_mib_s / rb.throughput_mib_s : null;
}

export function headline(rows) {
  const get = indexRows(rows);
  const sizes = [...new Set(rows.map((r) => r.size_bytes))].sort((a, b) => a - b);
  const bitsList = [...new Set(rows.map((r) => r.key_bits))].sort((a, b) => a - b);
  const groups = new Map();
  for (const r of rows) {
    const key = `${r.key_bits}|${r.op}|${r.size_bytes}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(r);
  }
  const slowestIs = (mode, list) =>
    list.reduce((a, b) => (b.throughput_mib_s < a.throughput_mib_s ? b : a)).mode === mode;
  const fastestIs = (mode, list) =>
    list.reduce((a, b) => (b.throughput_mib_s > a.throughput_mib_s ? b : a)).mode === mode;
  const encryptGroups = [...groups.values()].filter((g) => g[0].op === 'encrypt');

  const at64 = [];
  for (const mode of MODES) {
    for (const op of ['encrypt', 'decrypt']) {
      const r = speedRatio(get, variant(256, mode), variant(128, mode), op, 64);
      if (r !== null) at64.push(r);
    }
  }
  const growth = {};
  const latency64 = {};
  for (const mode of MODES) {
    const small = get(variant(128, mode), 'encrypt', 64);
    const kib = get(variant(128, mode), 'encrypt', 1024);
    growth[mode] = small && kib ? kib.median_ns / small.median_ns - 1 : null;
    latency64[mode] = small ? small.median_ns / 1000 : null;
  }
  const overhead = {};
  for (const mode of MODES) {
    const r = rows.find((x) => x.mode === mode && x.size_bytes === sizes[0]);
    overhead[mode] = r ? r.overhead_bytes : null;
  }
  const byBits = (fn) => Object.fromEntries(bitsList.map((bits) => [bits, fn(bits)]));
  return {
    sizes,
    gcmVsCbcEncrypt: Object.fromEntries(
      [MIB, 16 * MIB].map((size) => [
        size,
        byBits((b) => speedRatio(get, variant(b, 'GCM'), variant(b, 'CBC'), 'encrypt', size)),
      ]),
    ),
    cbcDecryptVsEncrypt1MiB: byBits((b) => {
      const dec = get(variant(b, 'CBC'), 'decrypt', MIB);
      const enc = get(variant(b, 'CBC'), 'encrypt', MIB);
      return dec && enc ? dec.throughput_mib_s / enc.throughput_mib_s : null;
    }),
    hmacVsCbc1MiB: {
      encrypt: speedRatio(get, variant(128, 'CBC-HMAC-SHA256'), variant(128, 'CBC'), 'encrypt', MIB),
      decrypt: speedRatio(get, variant(128, 'CBC-HMAC-SHA256'), variant(128, 'CBC'), 'decrypt', MIB),
    },
    hmacSlowest: {
      count: [...groups.values()].filter((g) => slowestIs('CBC-HMAC-SHA256', g)).length,
      total: groups.size,
    },
    gcmFastestEncrypt: {
      count: encryptGroups.filter((g) => fastestIs('GCM', g)).length,
      total: encryptGroups.length,
    },
    aes256VsAes128Encrypt1MiB: {
      CBC: speedRatio(get, variant(256, 'CBC'), variant(128, 'CBC'), 'encrypt', MIB),
      GCM: speedRatio(get, variant(256, 'GCM'), variant(128, 'GCM'), 'encrypt', MIB),
    },
    aes256VsAes128At64: at64.length ? { min: Math.min(...at64), max: Math.max(...at64) } : null,
    growth64To1KiB: growth,
    latency64us: latency64,
    overheadBytes: overhead,
  };
}

// "AES-128-CBC    1596358.66k" (openssl speed: thousands of bytes per second) -> MiB/s per variant.
export function parseOpensslSpeed(text) {
  const out = {};
  for (const [, name, k] of text.matchAll(/^(AES-\d+-(?:CBC|GCM))\s+([\d.]+)k\s*$/gm)) {
    out[name] = (Number(k) * 1000) / MIB;
  }
  return out;
}

// Python wrapper throughput at `size` as a fraction of native `openssl speed` (encryption).
export function pythonVsNative(rows, native, size = 16384) {
  const get = indexRows(rows);
  return Object.fromEntries(
    Object.entries(native).map(([name, mibs]) => {
      const r = get(name, 'encrypt', size);
      return [name, r ? r.throughput_mib_s / mibs : null];
    }),
  );
}

// Formatting: numbers keep the English format in both languages, as in README.sq.md.
export const fmtNumber = (x, digits = 1) =>
  x.toLocaleString('en-US', { minimumFractionDigits: digits, maximumFractionDigits: digits });
export const fmtRatio = (x) => `${fmtNumber(x, 1)}×`;
export const fmtPercent = (fraction, digits = 0) => `${fmtNumber(100 * fraction, digits)}%`;

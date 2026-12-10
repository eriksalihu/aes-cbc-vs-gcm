// In-browser benchmark engine (no DOM): the method of src/aes_compare/benchmark.py on WebCrypto.
// Rows use the same fields as results/benchmark.json, so the same charts can draw both.
import { AesCbc, AesCbcHmac, AesGcm } from './schemes.js';
import { randomBytes } from './bytes.js';

export const MIB = 1024 * 1024;
export const DEFAULT_SIZES = [64, 1024, 16 * 1024, 256 * 1024, 1024 * 1024];
export const KEY_BITS = [128, 256];
export const MODES = { CBC: AesCbc, 'CBC-HMAC-SHA256': AesCbcHmac, GCM: AesGcm };
export const OPERATIONS = ['encrypt', 'decrypt'];

// 64 -> '64 B', 16384 -> '16 KiB', 16777216 -> '16 MiB' (benchmark.size_label)
export function sizeLabel(size) {
  for (const [unit, factor] of [
    ['MiB', MIB],
    ['KiB', 1024],
  ]) {
    if (size >= factor && size % factor === 0) return `${size / factor} ${unit}`;
  }
  return `${size} B`;
}

// Small seeded PRNG for test data and case order (Python uses random.Random(seed)).
export function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function seededBytes(rng, n) {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = Math.floor(rng() * 256);
  return out;
}

function shuffle(array, rng) {
  for (let i = array.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [array[i], array[j]] = [array[j], array[i]];
  }
}

// Every case is prepared and round-trip checked before any timing.
export async function buildCases({ sizes = DEFAULT_SIZES, keyBits = KEY_BITS, seed = 42 } = {}) {
  const rng = mulberry32(seed);
  const plaintexts = new Map(sizes.map((size) => [size, seededBytes(rng, size)]));
  const cases = [];
  for (const bits of keyBits) {
    for (const [mode, Scheme] of Object.entries(MODES)) {
      const scheme = await Scheme.create(randomBytes(bits / 8));
      for (const size of sizes) {
        const plaintext = plaintexts.get(size);
        const blob = await scheme.encrypt(plaintext);
        const back = await scheme.decrypt(blob);
        if (back.length !== size || back.some((b, i) => b !== plaintext[i])) {
          throw new Error(`round trip failed: ${scheme.name}, ${size} bytes`);
        }
        const overhead = scheme.overhead(size);
        if (blob.length - size !== overhead)
          throw new Error(`overhead mismatch: ${scheme.name}, ${size} bytes`);
        const common = {
          variant: scheme.name,
          mode,
          keyBits: bits,
          size,
          overhead,
          iterations: 1,
          samples: [],
        };
        // A fresh random IV / nonce per encrypt() call is part of the measured cost, as in Python.
        cases.push({ ...common, op: 'encrypt', func: () => scheme.encrypt(plaintext), samples: [] });
        cases.push({ ...common, op: 'decrypt', func: () => scheme.decrypt(blob), samples: [] });
      }
    }
  }
  return cases;
}

async function timeMs(func, iterations) {
  const start = performance.now();
  for (let i = 0; i < iterations; i++) await func();
  return performance.now() - start;
}

// Smallest count from 1, 2, 5, 10, 20, 50, ... for which one sample lasts >= minTimeMs.
export async function calibrate(func, minTimeMs) {
  for (let base = 1; ; base *= 10) {
    for (const factor of [1, 2, 5]) {
      if ((await timeMs(func, base * factor)) >= minTimeMs) return base * factor;
    }
  }
}

// Interleaved rounds: outer loop over rounds, inner loop over all cases in a seeded random order.
// Round 0 is a warm-up and is discarded. onProgress({ phase, done, total, round }) may be async.
export async function measure(cases, { repeats = 5, minTime = 0.05, seed = 42, signal, onProgress } = {}) {
  const minTimeMs = minTime * 1000;
  for (const [i, c] of cases.entries()) {
    signal?.throwIfAborted();
    c.iterations = await calibrate(c.func, minTimeMs);
    await onProgress?.({ phase: 'calibrate', done: i + 1, total: cases.length, round: 0 });
  }
  const order = cases.map((_, i) => i);
  const rng = mulberry32(seed);
  for (let round = 0; round <= repeats; round++) {
    shuffle(order, rng);
    for (const [k, i] of order.entries()) {
      signal?.throwIfAborted();
      const c = cases[i];
      const elapsed = await timeMs(c.func, c.iterations);
      if (round) c.samples.push((elapsed * 1e6) / c.iterations); // ns per operation
      await onProgress?.({ phase: round ? 'measure' : 'warm-up', done: k + 1, total: cases.length, round });
    }
  }
}

export function median(values) {
  const s = [...values].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
}

// Quartiles like Python's statistics.quantiles(values, n=4, method="inclusive").
export function quartiles(values) {
  const s = [...values].sort((a, b) => a - b);
  if (s.length < 2) return [s[0], s[0]];
  const at = (p) => {
    const pos = (s.length - 1) * p;
    const lo = Math.floor(pos);
    return s[lo] + (s[Math.min(lo + 1, s.length - 1)] - s[lo]) * (pos - lo);
  };
  return [at(0.25), at(0.75)];
}

const round = (x, digits) => Math.round(x * 10 ** digits) / 10 ** digits;

// One tidy row, same fields as results/benchmark.csv.
export function summarize(c) {
  const med = median(c.samples);
  const [q1, q3] = quartiles(c.samples);
  return {
    variant: c.variant,
    mode: c.mode,
    key_bits: c.keyBits,
    op: c.op,
    size_bytes: c.size,
    size_label: sizeLabel(c.size),
    median_ns: round(med, 1),
    q1_ns: round(q1, 1),
    q3_ns: round(q3, 1),
    iqr_ns: round(q3 - q1, 1),
    throughput_mib_s: round(c.size / MIB / (med / 1e9), 2),
    ops_per_s: round(1e9 / med, 1),
    overhead_bytes: c.overhead,
    iterations: c.iterations,
    samples: c.samples.length,
  };
}

export async function runBenchmark(options = {}) {
  const cases = await buildCases(options);
  await measure(cases, options);
  const modeOrder = Object.keys(MODES);
  cases.sort(
    (a, b) =>
      a.keyBits - b.keyBits ||
      modeOrder.indexOf(a.mode) - modeOrder.indexOf(b.mode) ||
      OPERATIONS.indexOf(a.op) - OPERATIONS.indexOf(b.op) ||
      a.size - b.size,
  );
  return cases.map(summarize);
}

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  MIB,
  fmtPercent,
  fmtRatio,
  headline,
  parseOpensslSpeed,
  pythonVsNative,
} from '../assets/js/claims.js';

const read = (path) => readFileSync(new URL(path, import.meta.url), 'utf8');
const bench = JSON.parse(read('../../results/benchmark.json'));
const PINNED_RUN = '48173908221'; // the exact values below belong to this Benchmark run only

test('headline numbers are computed from results/ and match the README', (t) => {
  if (bench.environment.github_run_id !== PINNED_RUN) {
    t.skip(
      `results/ now holds run ${bench.environment.github_run_id}; exact values are pinned to ${PINNED_RUN}`,
    );
    return;
  }
  const hl = headline(bench.results);
  assert.equal(fmtRatio(hl.gcmVsCbcEncrypt[MIB][128]), '10.6×');
  assert.equal(fmtRatio(hl.gcmVsCbcEncrypt[MIB][256]), '13.1×');
  assert.equal(fmtRatio(hl.gcmVsCbcEncrypt[16 * MIB][128]), '8.9×');
  assert.equal(fmtRatio(hl.gcmVsCbcEncrypt[16 * MIB][256]), '10.8×');
  assert.equal(fmtRatio(hl.cbcDecryptVsEncrypt1MiB[128]), '9.9×');
  assert.equal(fmtRatio(hl.cbcDecryptVsEncrypt1MiB[256]), '11.9×');
  assert.equal(fmtPercent(hl.hmacVsCbc1MiB.encrypt), '58%');
  assert.equal(fmtPercent(hl.hmacVsCbc1MiB.decrypt), '12%');
  assert.deepEqual(hl.hmacSlowest, { count: 24, total: 24 });
  assert.deepEqual(hl.gcmFastestEncrypt, { count: 12, total: 12 });
  assert.equal(hl.aes256VsAes128Encrypt1MiB.CBC.toFixed(3), '0.746');
  assert.equal(hl.aes256VsAes128Encrypt1MiB.GCM.toFixed(3), '0.920');
  assert.equal(hl.aes256VsAes128At64.min.toFixed(3), '0.984');
  assert.equal(hl.aes256VsAes128At64.max.toFixed(3), '1.033');
  assert.deepEqual(
    Object.values(hl.growth64To1KiB).map((g) => fmtPercent(g, 1)),
    ['21.5%', '20.1%', '25.9%'], // CBC, CBC-HMAC-SHA256, GCM
  );
  assert.deepEqual(
    Object.values(hl.latency64us).map((us) => us.toFixed(2)),
    ['3.81', '5.60', '0.65'],
  );
  assert.deepEqual(hl.overheadBytes, { CBC: 32, 'CBC-HMAC-SHA256': 64, GCM: 28 });
  const native = parseOpensslSpeed(read('../../results/openssl_speed.txt'));
  assert.deepEqual(
    Object.fromEntries(
      Object.entries(pythonVsNative(bench.results, native)).map(([k, v]) => [k, fmtPercent(v)]),
    ),
    { 'AES-128-CBC': '70%', 'AES-256-CBC': '77%', 'AES-128-GCM': '49%', 'AES-256-GCM': '52%' },
  );
});

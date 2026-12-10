import { test } from 'node:test';
import assert from 'node:assert/strict';
import { median, quartiles, runBenchmark, sizeLabel } from '../assets/js/bench-core.js';

test('size labels and statistics match the Python benchmark', () => {
  assert.deepEqual([64, 1024, 16384, 262144, 1048576, 16777216, 1000].map(sizeLabel), [
    '64 B',
    '1 KiB',
    '16 KiB',
    '256 KiB',
    '1 MiB',
    '16 MiB',
    '1000 B',
  ]);
  // Expected values from Python: statistics.median and statistics.quantiles(n=4, method="inclusive").
  assert.equal(median([5]), 5);
  assert.deepEqual(quartiles([5]), [5, 5]);
  assert.deepEqual(quartiles([3, 1]), [1.5, 2.5]);
  assert.deepEqual(quartiles([1, 2, 3, 4, 5, 6, 7]), [2.5, 5.5]);
  const [q1, q3] = quartiles([10.5, 3.2, 8.8, 1.1, 7.7, 2.9, 6.4, 9.9]);
  assert.ok(Math.abs(q1 - 3.125) < 1e-9 && Math.abs(q3 - 9.075) < 1e-9);
  assert.ok(Math.abs(median([10.5, 3.2, 8.8, 1.1, 7.7, 2.9, 6.4, 9.9]) - 7.05) < 1e-9);
});

test('a tiny benchmark run produces 24 tidy rows', async () => {
  const rows = await runBenchmark({ sizes: [64, 1024], repeats: 1, minTime: 0.001, seed: 1 });
  assert.equal(rows.length, 24); // 6 variants x 2 operations x 2 sizes
  assert.equal(new Set(rows.map((r) => r.variant)).size, 6);
  assert.ok(rows.every((r) => r.throughput_mib_s > 0 && r.samples === 1));
  assert.deepEqual(Object.keys(rows[0]), [
    'variant',
    'mode',
    'key_bits',
    'op',
    'size_bytes',
    'size_label',
    'median_ns',
    'q1_ns',
    'q3_ns',
    'iqr_ns',
    'throughput_mib_s',
    'ops_per_s',
    'overhead_bytes',
    'iterations',
    'samples',
  ]);
  assert.deepEqual(
    rows
      .filter((r) => r.key_bits === 128 && r.op === 'encrypt' && r.size_bytes === 64)
      .map((r) => [r.mode, r.overhead_bytes]),
    [
      ['CBC', 32],
      ['CBC-HMAC-SHA256', 64],
      ['GCM', 28],
    ],
  );
});

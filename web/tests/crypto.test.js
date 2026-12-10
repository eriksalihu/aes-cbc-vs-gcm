import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { bytesToHex, equal, fromUtf8, hexToBytes, pyRepr, randomBytes } from '../assets/js/bytes.js';
import { AesCbc, AesCbcHmac, AesGcm, InvalidTag } from '../assets/js/schemes.js';
import { AesBlock, gfMult, inc32, pkcs7Pad, pkcs7Unpad } from '../assets/js/scratch.js';
import { runSelfTest } from '../assets/js/selftest.js';

const vectors = JSON.parse(readFileSync(new URL('../assets/data/vectors.json', import.meta.url), 'utf8'));
const h = hexToBytes;

test('the in-page self-test passes: official vectors, Python interop, from scratch vs WebCrypto', async () => {
  const results = await runSelfTest(vectors, { randomCases: 16 });
  assert.equal(results.length, 2 * 2 + 8 * 2 + vectors.interop.length + 1);
  assert.deepEqual(
    results.filter((r) => !r.ok),
    [],
  );
});

test('AAD rules and fresh IVs, as in tests/test_schemes.py', async () => {
  for (const Scheme of [AesCbcHmac, AesGcm]) {
    const scheme = await Scheme.create(randomBytes(32));
    const blob = await scheme.encrypt(fromUtf8('secret'), fromUtf8('header-1'));
    await assert.rejects(scheme.decrypt(blob, fromUtf8('header-2')), InvalidTag);
    await assert.rejects(scheme.decrypt(blob), InvalidTag);
    await assert.rejects(
      (await Scheme.create(randomBytes(32))).decrypt(blob, fromUtf8('header-1')),
      InvalidTag,
    );
  }
  const cbc = await AesCbc.create(randomBytes(32));
  await assert.rejects(cbc.encrypt(fromUtf8('x'), fromUtf8('aad')), RangeError); // no silent AAD
  const [a, b] = [await cbc.encrypt(fromUtf8('same')), await cbc.encrypt(fromUtf8('same'))];
  assert.ok(!equal(a.subarray(0, 16), b.subarray(0, 16)));
  assert.deepEqual(
    [0, 1, 15, 16, 17].map((n) => cbc.overhead(n)),
    [32, 31, 17, 32, 31],
  );
});

test('the raw AES block function built from WebCrypto (E_K and D_K)', async () => {
  const { iv, plaintext, cases } = vectors.nist_sp800_38a_f2;
  const aes = await AesBlock.create(h(cases[0].key));
  const first = h(plaintext)
    .subarray(0, 16)
    .map((x, i) => x ^ h(iv)[i]);
  const c1 = await aes.encrypt(first);
  assert.equal(bytesToHex(c1), cases[0].ciphertext.slice(0, 32));
  const back = await aes.decrypt(c1);
  assert.equal(back.length, 16);
  assert.ok(equal(back, first));
});

test('GF(2^128), inc32, PKCS#7 and pyRepr edge cases', () => {
  const one = 1n << 127n; // leftmost bit = coefficient of x^0 in GCM's bit order
  const a = 0x0123456789abcdef0011223344556677n;
  const b = 0xfedcba98765432108899aabbccddeeffn;
  assert.equal(gfMult(a, one), a);
  assert.equal(gfMult(a, b), gfMult(b, a));
  assert.equal(gfMult(a, 0n), 0n);
  const prefix = [...new Array(11).fill(0), 1];
  assert.deepEqual([...inc32(Uint8Array.from([...prefix, 0xff, 0xff, 0xff, 0xff]))], [...prefix, 0, 0, 0, 0]);
  for (let n = 0; n <= 32; n++) {
    const data = Uint8Array.from({ length: n }, (_, i) => i);
    assert.ok(equal(pkcs7Unpad(pkcs7Pad(data)), data));
  }
  for (const bad of [
    '',
    '41'.repeat(15) + '00',
    '41'.repeat(15) + '11',
    '41'.repeat(14) + '0302',
    '10'.repeat(15) + '11',
  ]) {
    assert.throws(() => pkcs7Unpad(h(bad)));
  }
  assert.equal(pyRepr(h('706c61696e74657874070707')), "b'plaintext\\x07\\x07\\x07'");
  assert.equal(pyRepr(fromUtf8("it's")), 'b"it\'s"');
});

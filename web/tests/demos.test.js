import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex, equal, pyRepr } from '../assets/js/bytes.js';
import {
  bitFlipping,
  nonceReuse,
  NR,
  paddingOracle,
  PO_SECRET,
  tamperMatrix,
  TM,
} from '../assets/js/demos.js';
import {
  formatBitFlipping,
  formatNonceReuse,
  formatPaddingOracle,
  formatTamperMatrix,
} from '../assets/js/cli.js';

test('demo 1: bit flipping forges AES-CBC; CBC-HMAC and GCM detect it', async () => {
  const r = await bitFlipping();
  assert.ok(r.cbc.accepted);
  assert.equal(pyRepr(r.cbc.forgedPlaintext), "b'role=admin__;uid=1042;course=crypto'");
  assert.ok(r.propagation.block1BitsChanged > 0);
  assert.equal(bytesToHex(r.propagation.block2Diff), '00010000000000000000000000000000');
  assert.ok(r.cbcHmac.detected && r.gcm.detected);
  const out = formatBitFlipping(r);
  assert.match(out, /^AES-CBC decrypts to {2}: b'role=admin__;uid=1042;course=crypto' {2}<- no error$/m);
  assert.match(out, /^ {2}plaintext block 2 {2}: b'=1042;course=cry' -> b'=0042;course=cry'$/m);
  assert.match(out, /^AES-GCM {14}: InvalidTag - tampering detected, nothing decrypted$/m);
});

test('demo 2: padding oracle recovers the secret; no signal from CBC-HMAC or GCM', async () => {
  let bytes = 0;
  const r = await paddingOracle({ onByte: () => void bytes++ });
  assert.ok(r.cbc.success && equal(r.cbc.recovered, PO_SECRET));
  assert.equal(bytes, 64);
  assert.equal(r.cbc.blocks, 4);
  assert.deepEqual(r.cbcHmac, { success: false, recoveredBytes: 0, queries: 256 });
  assert.ok(r.signal['AES-256-CBC'] >= 1);
  assert.equal(r.signal['AES-256-CBC-HMAC-SHA256'], 0);
  assert.equal(r.signal['AES-256-GCM'], 0);
  const out = formatPaddingOracle(r);
  assert.match(out, /^ {2}block 4: b'plaintext\\x07\\x07\\x07\\x07\\x07\\x07\\x07' {2}\([\d,]+ queries\)$/m);
  assert.match(out, /^ {2}AES-256-CBC-HMAC-SHA256 {3}: {3}0 {2}\(no signal: MAC\/tag checked first\)$/m);
  assert.match(
    out,
    /^Same attack against AES-256-CBC-HMAC-SHA256: failed after 256 queries, 0 bytes recovered$/m,
  );
  console.log(
    `  ${r.cbc.queries} queries (${r.cbc.queriesPerByte.toFixed(1)} per byte) in ${r.cbc.seconds.toFixed(2)} s`,
  );
});

test('demo 2: the attack can be stopped', async () => {
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(paddingOracle({ signal: controller.signal }), { name: 'AbortError' });
});

test('demo 3: GCM nonce reuse leaks P2; CBC IV reuse leaks only identical leading blocks', async () => {
  const r = await nonceReuse();
  assert.ok(r.gcm.ciphertextXorEqualsPlaintextXor && r.gcm.success && equal(r.gcm.recovered, NR.SECRET));
  assert.equal(r.cbc.blocks, 3);
  assert.equal(r.cbc.sameFirstBlockIdentical, 1);
  assert.equal(r.cbc.differentFirstBlockIdentical, 0);
  assert.match(
    formatNonceReuse(r),
    /^P2 = \(C1 XOR C2\) XOR P1 {3}: b'exam=crypto;room=B-204;password=blue-folder-777'$/m,
  );
});

test('demo 4: tamper matrix', async () => {
  const r = await tamperMatrix(TM.TRIALS);
  const cbc = r.matrix['AES-256-CBC'];
  assert.equal(cbc['IV / nonce'], TM.ACCEPTED);
  assert.equal(cbc['first ciphertext byte'], TM.ACCEPTED);
  assert.ok([TM.PADDING_ERROR, TM.ACCEPTED].includes(cbc['last ciphertext byte']));
  assert.equal(cbc.tag, TM.NOT_APPLICABLE);
  for (const name of ['AES-256-CBC-HMAC-SHA256', 'AES-256-GCM']) {
    assert.deepEqual(new Set(Object.values(r.matrix[name])), new Set([TM.DETECTED]));
  }
  assert.ok(r.paddingCheck.rate < 0.05);
  const out = formatTamperMatrix(r);
  assert.match(out, /^\| Bit flipped in \| AES-256-CBC \| AES-256-CBC-HMAC-SHA256 \| AES-256-GCM \|$/m);
  assert.match(
    out,
    /^passed the padding check in \d+ of 4096 trials \(\d+\.\d\d%; expected about 1\/255 = 0\.39%\)\.$/m,
  );
});

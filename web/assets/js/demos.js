// The four security demos as pure functions (no DOM). Each mirrors run() in src/aes_compare/demos/
// and returns the same fields in camelCase. Keys are random on every run, like the Python demos.
import { EMPTY, equal, fromUtf8, randomBytes, xor } from './bytes.js';
import { attack, makeOracle, signalTest } from './attacks.js';
import { pkcs7Unpad } from './scratch.js';
import {
  AesCbc,
  AesCbcHmac,
  AesGcm,
  BLOCK_SIZE,
  GCM_TAG_SIZE,
  HMAC_TAG_SIZE,
  IV_SIZE,
  InvalidTag,
  NONCE_SIZE,
} from './schemes.js';

const newKey = () => randomBytes(32); // AES-256, as in the Python demos
const bitCount = (bytes) => bytes.reduce((n, b) => n + b.toString(2).replaceAll('0', '').length, 0);

async function rejected(scheme, blob) {
  try {
    await scheme.decrypt(blob);
    return false;
  } catch (e) {
    if (e instanceof InvalidTag) return true;
    throw e;
  }
}

// --- Demo 1: bit flipping (bit_flipping.py) ---------------------------------------------------
export const BF = {
  MESSAGE: fromUtf8('role=student;uid=1042;course=crypto'),
  ORIGINAL: fromUtf8('student'),
  REPLACEMENT: fromUtf8('admin__'),
  OFFSET: 5, // MESSAGE.index(ORIGINAL): the attack touches IV bytes 5-11
  FLIP_BYTE: 1,
  FLIP_MASK: 0x01,
};
BF.EXPECTED = fromUtf8('role=admin__;uid=1042;course=crypto');

export function inject(blob, start) {
  const forged = blob.slice();
  xor(BF.ORIGINAL, BF.REPLACEMENT).forEach((delta, i) => (forged[start + i] ^= delta));
  return forged;
}

export async function bitFlipping() {
  const cbc = await AesCbc.create(newKey());
  const blob = await cbc.encrypt(BF.MESSAGE);
  const forgedPlaintext = await cbc.decrypt(inject(blob, BF.OFFSET));

  const tampered = blob.slice();
  tampered[IV_SIZE + BF.FLIP_BYTE] ^= BF.FLIP_MASK;
  const garbled = await cbc.decrypt(tampered);
  const block1 = [BF.MESSAGE.subarray(0, 16), garbled.subarray(0, 16)];
  const block2 = [BF.MESSAGE.subarray(16, 32), garbled.subarray(16, 32)];

  const hmac = await AesCbcHmac.create(newKey());
  const gcm = await AesGcm.create(newKey());
  return {
    message: BF.MESSAGE,
    cbc: { forgedPlaintext, accepted: equal(forgedPlaintext, BF.EXPECTED) },
    propagation: {
      flipByte: BF.FLIP_BYTE,
      flipMask: BF.FLIP_MASK,
      block1Before: block1[0],
      block1After: block1[1],
      block1BitsChanged: bitCount(xor(...block1)),
      block2Before: block2[0],
      block2After: block2[1],
      block2Diff: xor(...block2),
    },
    cbcHmac: { detected: await rejected(hmac, inject(await hmac.encrypt(BF.MESSAGE), BF.OFFSET)) },
    // GCM's CTR ciphertext is malleable too: XOR the same difference into the bytes that encrypt "student".
    gcm: { detected: await rejected(gcm, inject(await gcm.encrypt(BF.MESSAGE), NONCE_SIZE + BF.OFFSET)) },
  };
}

// --- Demo 2: padding oracle (padding_oracle.py) -------------------------------------------------
export const PO_SECRET = fromUtf8('student=1042;grade=A+;note=padding oracles leak plaintext');

export async function paddingOracle(hooks = {}) {
  const cbc = await AesCbc.create(newKey());
  const blob = await cbc.encrypt(PO_SECRET);
  const result = await attack(makeOracle(cbc), blob, EMPTY, hooks);
  const recovered = result.complete ? pkcs7Unpad(result.paddedPlaintext) : EMPTY;

  // Against CBC-HMAC the attacker must keep the original tag: the server checks the MAC first.
  const hmac = await AesCbcHmac.create(newKey());
  const hmacBlob = await hmac.encrypt(PO_SECRET);
  const cut = hmacBlob.length - HMAC_TAG_SIZE;
  const hmacResult = await attack(makeOracle(hmac), hmacBlob.subarray(0, cut), hmacBlob.subarray(cut), {
    signal: hooks.signal,
  });

  const gcm = await AesGcm.create(newKey());
  const gcmBlob = await gcm.encrypt(PO_SECRET);
  const blocksText = [];
  for (let i = 0; i < result.paddedPlaintext.length; i += BLOCK_SIZE) {
    blocksText.push(result.paddedPlaintext.subarray(i, i + BLOCK_SIZE));
  }
  return {
    secret: PO_SECRET,
    cbc: {
      success: equal(recovered, PO_SECRET),
      recovered,
      blocks: blob.length / BLOCK_SIZE - 1,
      queries: result.queries,
      queriesPerByte: result.queries / Math.max(result.paddedPlaintext.length, 1),
      seconds: result.seconds,
      blockQueries: result.blockQueries,
      blocksText,
    },
    cbcHmac: {
      success: hmacResult.complete,
      recoveredBytes: hmacResult.paddedPlaintext.length,
      queries: hmacResult.queries,
    },
    signal: {
      [cbc.name]: await signalTest(makeOracle(cbc), blob, 0),
      [hmac.name]: await signalTest(makeOracle(hmac), hmacBlob, HMAC_TAG_SIZE),
      [gcm.name]: await signalTest(makeOracle(gcm), gcmBlob, GCM_TAG_SIZE),
    },
  };
}

// --- Demo 3: nonce reuse (nonce_reuse.py) -------------------------------------------------------
export const NR = {
  KNOWN: fromUtf8('Lecture 7 slides: GCM nonces must never repeat.'), // public or guessable
  SECRET: fromUtf8('exam=crypto;room=B-204;password=blue-folder-777'), // same length as KNOWN
  CBC_A: fromUtf8('role=student;uid=1042;course=crypto'),
  CBC_B: fromUtf8('role=student;uid=7777;course=crypto'), // same first block as CBC_A
  CBC_C: fromUtf8('role=teacher;uid=1042;course=crypto'), // different first block
};

function identicalLeadingBlocks(c1, c2) {
  let count = 0;
  for (let i = 0; i < Math.min(c1.length, c2.length); i += BLOCK_SIZE) {
    if (!equal(c1.subarray(i, i + BLOCK_SIZE), c2.subarray(i, i + BLOCK_SIZE))) break;
    count++;
  }
  return count;
}

export async function nonceReuse() {
  const gcm = await AesGcm.create(newKey());
  const nonce = randomBytes(NONCE_SIZE); // generated once and then REUSED below: that is the bug
  const strip = (blob) => blob.subarray(NONCE_SIZE, blob.length - GCM_TAG_SIZE);
  const c1 = strip(await gcm.encryptWithNonce(nonce, NR.KNOWN));
  const c2 = strip(await gcm.encryptWithNonce(nonce, NR.SECRET));
  const xorC = xor(c1, c2);
  const recovered = xor(xorC, NR.KNOWN); // (P1 ⊕ P2) ⊕ P1 = P2

  const cbc = await AesCbc.create(newKey());
  const iv = randomBytes(IV_SIZE); // the IV is also reused below
  const ct = async (m) => (await cbc.encryptWithIv(iv, m)).subarray(IV_SIZE);
  const [ca, cb, cc] = [await ct(NR.CBC_A), await ct(NR.CBC_B), await ct(NR.CBC_C)];
  return {
    gcm: {
      c1,
      c2,
      ciphertextXorEqualsPlaintextXor: equal(xorC, xor(NR.KNOWN, NR.SECRET)),
      xor: xorC,
      recovered,
      success: equal(recovered, NR.SECRET),
    },
    cbc: {
      ca,
      cb,
      cc,
      blocks: ca.length / BLOCK_SIZE,
      sameFirstBlockIdentical: identicalLeadingBlocks(ca, cb),
      differentFirstBlockIdentical: identicalLeadingBlocks(ca, cc),
    },
  };
}

// --- Demo 4: tamper matrix (tamper_matrix.py) ---------------------------------------------------
export const TM = {
  MESSAGE: fromUtf8('Tamper matrix demo: flip one bit per region!'), // 3 AES blocks after padding
  REGIONS: ['IV / nonce', 'first ciphertext byte', 'last ciphertext byte', 'tag'],
  DETECTED: 'detected',
  ACCEPTED: 'accepted, corrupted plaintext',
  PADDING_ERROR: 'padding error',
  NOT_APPLICABLE: 'n/a',
  TRIALS: 4096,
};
let expected = 0;
for (let p = 1; p <= 16; p++) expected += 256 ** -p; // ≈ 1/255 for a random block
TM.EXPECTED_PADDING_PASS_RATE = expected;

export function flipBit(blob, index, mask = 0x01) {
  const out = blob.slice();
  out[index] ^= mask;
  return out;
}

export function layout(scheme, blob) {
  const [head, tag] =
    scheme instanceof AesGcm
      ? [NONCE_SIZE, GCM_TAG_SIZE]
      : scheme instanceof AesCbcHmac
        ? [IV_SIZE, HMAC_TAG_SIZE]
        : [IV_SIZE, 0];
  const end = blob.length - tag; // one past the last ciphertext byte
  return {
    'IV / nonce': 0,
    'first ciphertext byte': head,
    'last ciphertext byte': end - 1,
    tag: tag ? end : null,
  };
}

export async function classify(scheme, blob, original) {
  try {
    const plaintext = await scheme.decrypt(blob);
    return equal(plaintext, original) ? 'accepted, plaintext unchanged' : TM.ACCEPTED;
  } catch (e) {
    return e instanceof InvalidTag ? TM.DETECTED : TM.PADDING_ERROR;
  }
}

// hooks.onTrial({ done, passed }) is awaited every 256 trials; hooks.signal is an optional AbortSignal.
export async function tamperMatrix(trials = TM.TRIALS, hooks = {}) {
  const schemes = [
    await AesCbc.create(newKey()),
    await AesCbcHmac.create(newKey()),
    await AesGcm.create(newKey()),
  ];
  const matrix = {};
  for (const scheme of schemes) {
    const blob = await scheme.encrypt(TM.MESSAGE);
    const row = {};
    for (const [region, index] of Object.entries(layout(scheme, blob))) {
      row[region] =
        index === null ? TM.NOT_APPLICABLE : await classify(scheme, flipBit(blob, index), TM.MESSAGE);
    }
    matrix[scheme.name] = row;
  }
  const cbc = schemes[0];
  let passed = 0;
  for (let i = 0; i < trials; i++) {
    hooks.signal?.throwIfAborted();
    const blob = await cbc.encrypt(TM.MESSAGE); // fresh IV every time
    if ((await classify(cbc, flipBit(blob, blob.length - 1), TM.MESSAGE)) === TM.ACCEPTED) passed++;
    if ((i + 1) % 256 === 0) await hooks.onTrial?.({ done: i + 1, passed });
  }
  return {
    matrix,
    paddingCheck: { trials, passed, rate: passed / trials, expectedRate: TM.EXPECTED_PADDING_PASS_RATE },
  };
}

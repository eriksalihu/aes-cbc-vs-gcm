// From-scratch CBC + PKCS#7 and GCM (GCTR + GHASH over GF(2^128)), mirroring
// src/aes_compare/educational/. Educational only: not constant-time, slow.
import { EMPTY, concat, xor } from './bytes.js';
import { InvalidTag, PaddingError } from './schemes.js';

const subtle = globalThis.crypto.subtle;
const ZERO16 = new Uint8Array(16);
const PAD16 = new Uint8Array(16).fill(0x10);

// The raw AES block function E_K / D_K, built from WebCrypto AES-CBC (WebCrypto has no ECB).
export class AesBlock {
  static async create(keyBytes) {
    const key = await subtle.importKey('raw', keyBytes, 'AES-CBC', false, ['encrypt', 'decrypt']);
    return new AesBlock(key);
  }
  constructor(key) {
    this.key = key;
  }
  // E_K(block): CBC with a zero IV encrypts block ⊕ 0 first; the second output block is padding.
  async encrypt(block) {
    if (block.length !== 16) throw new RangeError('the AES block function takes exactly 16 bytes');
    const out = new Uint8Array(await subtle.encrypt({ name: 'AES-CBC', iv: ZERO16 }, this.key, block));
    return out.slice(0, 16);
  }
  // D_K(block): append T = E_K(block ⊕ 0x10…10) (first block of CBC-encrypting sixteen 0x10 bytes
  // under IV = block). Decrypting block ‖ T with a zero IV gives D_K(block) ‖ 0x10…10; WebCrypto
  // strips that full padding block and returns exactly D_K(block).
  async decrypt(block) {
    if (block.length !== 16) throw new RangeError('the AES block function takes exactly 16 bytes');
    const t = new Uint8Array(await subtle.encrypt({ name: 'AES-CBC', iv: block }, this.key, PAD16)).slice(
      0,
      16,
    );
    return new Uint8Array(await subtle.decrypt({ name: 'AES-CBC', iv: ZERO16 }, this.key, concat(block, t)));
  }
}

export function pkcs7Pad(data) {
  const n = 16 - (data.length % 16);
  const out = new Uint8Array(data.length + n).fill(n);
  out.set(data);
  return out;
}

export function pkcs7Unpad(data) {
  if (!data.length || data.length % 16)
    throw new PaddingError('padded data must be a positive multiple of 16 bytes');
  const n = data[data.length - 1];
  if (n < 1 || n > 16) throw new PaddingError();
  for (let i = data.length - n; i < data.length; i++) if (data[i] !== n) throw new PaddingError();
  return data.slice(0, data.length - n);
}

// C_0 = IV, C_i = E_K(P_i ⊕ C_{i-1}); `trace` (optional array) receives one step per block.
export async function cbcEncrypt(keyBytes, iv, plaintext, { pad = true, trace } = {}) {
  const data = pad ? pkcs7Pad(plaintext) : plaintext;
  if (data.length % 16)
    throw new RangeError('plaintext length must be a multiple of 16 bytes when pad=false');
  const aes = await AesBlock.create(keyBytes);
  let previous = iv;
  const out = [];
  for (let i = 0; i < data.length; i += 16) {
    const p = data.subarray(i, i + 16);
    const x = xor(p, previous);
    const c = await aes.encrypt(x);
    trace?.push({ index: i / 16, p, previous, x, c });
    out.push(c);
    previous = c;
  }
  return concat(...out);
}

// P_i = D_K(C_i) ⊕ C_{i-1}
export async function cbcDecrypt(keyBytes, iv, ciphertext, { unpad = true } = {}) {
  if (ciphertext.length % 16) throw new RangeError('ciphertext length must be a multiple of 16 bytes');
  const aes = await AesBlock.create(keyBytes);
  let previous = iv;
  const out = [];
  for (let i = 0; i < ciphertext.length; i += 16) {
    const c = ciphertext.subarray(i, i + 16);
    out.push(xor(await aes.decrypt(c), previous));
    previous = c;
  }
  const padded = concat(...out);
  return unpad ? pkcs7Unpad(padded) : padded;
}

// --- GCM (NIST SP 800-38D), 96-bit IVs only ------------------------------------------------
const R = 0xe1n << 120n; // 11100001 ‖ 0^120

export const toBig = (bytes) => bytes.reduce((v, b) => (v << 8n) | BigInt(b), 0n);
export function fromBig(v) {
  const out = new Uint8Array(16);
  for (let i = 15; i >= 0; i--, v >>= 8n) out[i] = Number(v & 0xffn);
  return out;
}

// GF(2^128) multiplication as GCM defines it (SP 800-38D, Algorithm 1). Bit 127 of the
// big-endian integer is the leftmost bit of the block, the coefficient of x^0.
export function gfMult(x, y) {
  let z = 0n;
  let v = y;
  for (let i = 127n; i >= 0n; i--) {
    if ((x >> i) & 1n) z ^= v;
    v = v & 1n ? (v >> 1n) ^ R : v >> 1n;
  }
  return z;
}

// Y_0 = 0, Y_i = (Y_{i-1} ⊕ X_i) • H; `trace` receives every Y_i.
export function ghash(h, data, trace) {
  if (data.length % 16) throw new RangeError('GHASH input must be a multiple of 16 bytes');
  let y = 0n;
  for (let i = 0; i < data.length; i += 16) {
    y = gfMult(y ^ toBig(data.subarray(i, i + 16)), h);
    trace?.push(y);
  }
  return y;
}

export function inc32(block) {
  const out = block.slice();
  const view = new DataView(out.buffer, out.byteOffset, 16);
  view.setUint32(12, (view.getUint32(12) + 1) >>> 0);
  return out;
}

export async function gctr(aes, icb, data) {
  const out = new Uint8Array(data.length);
  let cb = icb;
  for (let i = 0; i < data.length; i += 16) {
    const chunk = data.subarray(i, i + 16);
    const ks = await aes.encrypt(cb);
    out.set(xor(chunk, ks.subarray(0, chunk.length)), i);
    cb = inc32(cb);
  }
  return out;
}

const zeroPad = (d) => concat(d, new Uint8Array((16 - (d.length % 16)) % 16));

async function setup(keyBytes, iv) {
  if (iv.length !== 12) throw new RangeError('only 96-bit (12-byte) IVs are supported');
  const aes = await AesBlock.create(keyBytes);
  const h = toBig(await aes.encrypt(new Uint8Array(16)));
  const j0 = concat(iv, Uint8Array.of(0, 0, 0, 1));
  return { aes, h, j0 };
}

async function tagOf({ aes, h, j0 }, aad, ciphertext, trace) {
  const lengths = new Uint8Array(16);
  const view = new DataView(lengths.buffer);
  view.setBigUint64(0, BigInt(aad.length) * 8n);
  view.setBigUint64(8, BigInt(ciphertext.length) * 8n);
  const s = ghash(h, concat(zeroPad(aad), zeroPad(ciphertext), lengths), trace);
  return gctr(aes, j0, fromBig(s));
}

export async function gcmEncrypt(keyBytes, iv, plaintext, aad = EMPTY, trace) {
  const ctx = await setup(keyBytes, iv);
  const ciphertext = await gctr(ctx.aes, inc32(ctx.j0), plaintext);
  return { ciphertext, tag: await tagOf(ctx, aad, ciphertext, trace) };
}

export async function gcmDecrypt(keyBytes, iv, ciphertext, tag, aad = EMPTY) {
  const ctx = await setup(keyBytes, iv);
  const expected = await tagOf(ctx, aad, ciphertext);
  let diff = expected.length ^ tag.length;
  for (let i = 0; i < Math.min(expected.length, tag.length); i++) diff |= expected[i] ^ tag[i];
  if (diff) throw new InvalidTag(); // checked before any plaintext is produced
  return gctr(ctx.aes, inc32(ctx.j0), ciphertext);
}

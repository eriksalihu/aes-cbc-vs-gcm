// WebCrypto ports of AesCbc, AesCbcHmac and AesGcm from src/aes_compare (same blob formats).
import { EMPTY, concat, fromUtf8, randomBytes } from './bytes.js';

const subtle = globalThis.crypto.subtle;
export const BLOCK_SIZE = 16;
export const IV_SIZE = 16;
export const NONCE_SIZE = 12;
export const HMAC_TAG_SIZE = 32;
export const GCM_TAG_SIZE = 16;
const INFO_ENC = 'aes-compare/v1 AES-CBC-HMAC-SHA256 encryption key';
const INFO_MAC = 'aes-compare/v1 AES-CBC-HMAC-SHA256 MAC key';

export class InvalidTag extends Error {
  constructor() {
    super('InvalidTag');
    this.name = 'InvalidTag';
  }
}
export class PaddingError extends Error {
  constructor(message = 'invalid padding') {
    super(message);
    this.name = 'PaddingError';
  }
}

function checkKey(key) {
  if (!(key instanceof Uint8Array) || ![16, 24, 32].includes(key.length)) {
    throw new RangeError('AES key must be 16, 24 or 32 bytes long');
  }
}

export class AesCbc {
  static async create(keyBytes) {
    checkKey(keyBytes);
    const key = await subtle.importKey('raw', keyBytes, 'AES-CBC', false, ['encrypt', 'decrypt']);
    return new AesCbc(key, keyBytes.length * 8);
  }
  constructor(key, bits) {
    this.key = key;
    this.keyBits = bits;
    this.name = `AES-${bits}-CBC`;
  }
  async encrypt(plaintext, aad = EMPTY) {
    if (aad.length) throw new RangeError('AES-CBC cannot authenticate associated data');
    return this.encryptWithIv(randomBytes(IV_SIZE), plaintext);
  }
  // Tests and demos only: a caller-chosen IV.
  async encryptWithIv(iv, plaintext) {
    const ct = await subtle.encrypt({ name: 'AES-CBC', iv }, this.key, plaintext);
    return concat(iv, new Uint8Array(ct));
  }
  async decrypt(blob, aad = EMPTY) {
    if (aad.length) throw new RangeError('AES-CBC cannot authenticate associated data');
    if (blob.length < IV_SIZE + BLOCK_SIZE || (blob.length - IV_SIZE) % BLOCK_SIZE) {
      throw new PaddingError('invalid AES-CBC blob length');
    }
    try {
      const iv = blob.subarray(0, IV_SIZE);
      return new Uint8Array(await subtle.decrypt({ name: 'AES-CBC', iv }, this.key, blob.subarray(IV_SIZE)));
    } catch {
      throw new PaddingError(); // WebCrypto reports bad PKCS#7 padding as an OperationError
    }
  }
  overhead(n) {
    return IV_SIZE + BLOCK_SIZE - (n % BLOCK_SIZE);
  }
}

export class AesCbcHmac {
  static async create(keyBytes) {
    checkKey(keyBytes);
    const base = await subtle.importKey('raw', keyBytes, 'HKDF', false, ['deriveBits']);
    // salt: empty == pyca's salt=None (RFC 5869: HashLen zero bytes; HMAC pads keys with zeros).
    const derive = async (len, info) =>
      new Uint8Array(
        await subtle.deriveBits(
          { name: 'HKDF', hash: 'SHA-256', salt: EMPTY, info: fromUtf8(info) },
          base,
          len * 8,
        ),
      );
    const encKey = await subtle.importKey('raw', await derive(keyBytes.length, INFO_ENC), 'AES-CBC', false, [
      'encrypt',
      'decrypt',
    ]);
    const macKey = await subtle.importKey(
      'raw',
      await derive(HMAC_TAG_SIZE, INFO_MAC),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign', 'verify'],
    );
    return new AesCbcHmac(encKey, macKey, keyBytes.length * 8);
  }
  constructor(encKey, macKey, bits) {
    this.encKey = encKey;
    this.macKey = macKey;
    this.keyBits = bits;
    this.name = `AES-${bits}-CBC-HMAC-SHA256`;
  }
  // HMAC input: len(aad) as 8 bytes big-endian ‖ aad ‖ iv ‖ ciphertext
  static macInput(aad, iv, ct) {
    const len = new Uint8Array(8);
    new DataView(len.buffer).setBigUint64(0, BigInt(aad.length));
    return concat(len, aad, iv, ct);
  }
  async encrypt(plaintext, aad = EMPTY) {
    return this.encryptWithIv(randomBytes(IV_SIZE), plaintext, aad);
  }
  async encryptWithIv(iv, plaintext, aad = EMPTY) {
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-CBC', iv }, this.encKey, plaintext));
    const tag = new Uint8Array(await subtle.sign('HMAC', this.macKey, AesCbcHmac.macInput(aad, iv, ct)));
    return concat(iv, ct, tag);
  }
  async decrypt(blob, aad = EMPTY) {
    const n = blob.length;
    if (n < IV_SIZE + BLOCK_SIZE + HMAC_TAG_SIZE || (n - IV_SIZE - HMAC_TAG_SIZE) % BLOCK_SIZE) {
      throw new InvalidTag();
    }
    const iv = blob.subarray(0, IV_SIZE);
    const ct = blob.subarray(IV_SIZE, n - HMAC_TAG_SIZE);
    const tag = blob.subarray(n - HMAC_TAG_SIZE);
    // Verify BEFORE decrypting: tampered input never reaches the padding check.
    if (!(await subtle.verify('HMAC', this.macKey, tag, AesCbcHmac.macInput(aad, iv, ct)))) {
      throw new InvalidTag();
    }
    try {
      return new Uint8Array(await subtle.decrypt({ name: 'AES-CBC', iv }, this.encKey, ct));
    } catch {
      throw new InvalidTag(); // unreachable for blobs produced by encrypt()
    }
  }
  overhead(n) {
    return IV_SIZE + BLOCK_SIZE - (n % BLOCK_SIZE) + HMAC_TAG_SIZE;
  }
}

export class AesGcm {
  static async create(keyBytes) {
    checkKey(keyBytes);
    const key = await subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
    return new AesGcm(key, keyBytes.length * 8);
  }
  constructor(key, bits) {
    this.key = key;
    this.keyBits = bits;
    this.name = `AES-${bits}-GCM`;
  }
  async encrypt(plaintext, aad = EMPTY) {
    return this.encryptWithNonce(randomBytes(NONCE_SIZE), plaintext, aad);
  }
  // Tests and demos only: a caller-chosen nonce (this is how nonce reuse happens).
  async encryptWithNonce(nonce, plaintext, aad = EMPTY) {
    const out = await subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
      this.key,
      plaintext,
    );
    return concat(nonce, new Uint8Array(out)); // nonce ‖ ciphertext ‖ tag
  }
  async decrypt(blob, aad = EMPTY) {
    if (blob.length < NONCE_SIZE + GCM_TAG_SIZE) throw new InvalidTag();
    try {
      const params = {
        name: 'AES-GCM',
        iv: blob.subarray(0, NONCE_SIZE),
        additionalData: aad,
        tagLength: 128,
      };
      return new Uint8Array(await subtle.decrypt(params, this.key, blob.subarray(NONCE_SIZE)));
    } catch {
      throw new InvalidTag();
    }
  }
  overhead() {
    return NONCE_SIZE + GCM_TAG_SIZE;
  }
}

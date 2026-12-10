// Known-answer and agreement checks that the page runs live in the visitor's browser.
// CI runs the same function under Node (web/tests/crypto.test.js). No DOM access.
import { bytesToHex, equal, fromUtf8, hexToBytes, randomBytes } from './bytes.js';
import { AesCbc, AesCbcHmac, AesGcm, InvalidTag } from './schemes.js';
import { cbcDecrypt, cbcEncrypt, gcmDecrypt, gcmEncrypt } from './scratch.js';

const h = hexToBytes;
const CLASSES = { AesCbc, AesCbcHmac, AesGcm };

// Returns [{ group, id, ok, detail }]. `vectors` is assets/data/vectors.json.
export async function runSelfTest(vectors, { randomCases = 32 } = {}) {
  const results = [];
  const check = async (group, id, fn) => {
    try {
      const ok = await fn();
      results.push({ group, id, ok: ok === true, detail: ok === true ? '' : String(ok) });
    } catch (e) {
      results.push({ group, id, ok: false, detail: `${e.name}: ${e.message}` });
    }
  };

  const { iv, plaintext, cases } = vectors.nist_sp800_38a_f2;
  for (const c of cases) {
    await check('NIST SP 800-38A F.2', `${c.id} (WebCrypto)`, async () => {
      const blob = await (await AesCbc.create(h(c.key))).encryptWithIv(h(iv), h(plaintext));
      return blob.length === 96 && bytesToHex(blob.subarray(16, 80)) === c.ciphertext; // PKCS#7 adds one block
    });
    await check('NIST SP 800-38A F.2', `${c.id} (from scratch)`, async () => {
      const ct = await cbcEncrypt(h(c.key), h(iv), h(plaintext), { pad: false });
      const pt = await cbcDecrypt(h(c.key), h(iv), h(c.ciphertext), { unpad: false });
      return bytesToHex(ct) === c.ciphertext && bytesToHex(pt) === plaintext;
    });
  }

  for (const c of vectors.mcgrew_viega_gcm) {
    await check('McGrew–Viega GCM', `${c.id} (WebCrypto)`, async () => {
      const gcm = await AesGcm.create(h(c.key));
      const blob = await gcm.encryptWithNonce(h(c.iv), h(c.plaintext), h(c.aad));
      return (
        bytesToHex(blob.subarray(12)) === c.ciphertext + c.tag &&
        equal(await gcm.decrypt(blob, h(c.aad)), h(c.plaintext))
      );
    });
    await check('McGrew–Viega GCM', `${c.id} (from scratch)`, async () => {
      const { ciphertext, tag } = await gcmEncrypt(h(c.key), h(c.iv), h(c.plaintext), h(c.aad));
      const back = await gcmDecrypt(h(c.key), h(c.iv), ciphertext, tag, h(c.aad));
      return bytesToHex(ciphertext) + bytesToHex(tag) === c.ciphertext + c.tag && equal(back, h(c.plaintext));
    });
  }

  for (const c of vectors.interop) {
    await check('Python interop', c.id, async () => {
      const scheme = await CLASSES[c.scheme].create(h(c.key));
      const pt = fromUtf8(c.plaintext_utf8);
      const aad = fromUtf8(c.aad_utf8);
      const blob =
        c.scheme === 'AesGcm'
          ? await scheme.encryptWithNonce(h(c.nonce), pt, aad)
          : c.scheme === 'AesCbc'
            ? await scheme.encryptWithIv(h(c.iv), pt)
            : await scheme.encryptWithIv(h(c.iv), pt, aad);
      if (bytesToHex(blob) !== c.blob || !equal(await scheme.decrypt(h(c.blob), aad), pt)) return false;
      if (c.scheme === 'AesCbc') return true;
      const tampered = h(c.blob);
      tampered[tampered.length - 1] ^= 0x01;
      try {
        await scheme.decrypt(tampered, aad);
        return 'tampered blob was accepted';
      } catch (e) {
        return e instanceof InvalidTag;
      }
    });
  }

  await check(
    'From scratch vs WebCrypto',
    `${randomCases} random CBC + ${randomCases} random GCM inputs`,
    async () => {
      for (let i = 0; i < randomCases; i++) {
        const key = randomBytes(i % 2 ? 32 : 16);
        const [cbcIv, nonce, pt, aad] = [
          randomBytes(16),
          randomBytes(12),
          randomBytes(i * 3),
          randomBytes(i % 7),
        ];
        const lib = (await (await AesCbc.create(key)).encryptWithIv(cbcIv, pt)).subarray(16);
        if (!equal(await cbcEncrypt(key, cbcIv, pt), lib)) return `CBC case ${i} differs`;
        const { ciphertext, tag } = await gcmEncrypt(key, nonce, pt, aad);
        const libGcm = (await (await AesGcm.create(key)).encryptWithNonce(nonce, pt, aad)).subarray(12);
        if (bytesToHex(ciphertext) + bytesToHex(tag) !== bytesToHex(libGcm)) return `GCM case ${i} differs`;
      }
      return true;
    },
  );
  return results;
}

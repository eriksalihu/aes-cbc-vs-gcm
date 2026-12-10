// Terminal text identical in format to `python -m aes_compare demo <name>` (main() in each demo).
// Program output stays in English in both languages, as in README.sq.md.
import { bytesToHex, pyRepr } from './bytes.js';
import { BF, NR, TM } from './demos.js';

const RULE = '='.repeat(76);
const int = (n) => n.toLocaleString('en-US');
const header = (title) => [RULE, title, RULE];
const pct = (x) => `${(100 * x).toFixed(2)}%`;

export function formatBitFlipping(r) {
  const p = r.propagation;
  const verdict = (ok) => (ok ? 'InvalidTag - tampering detected, nothing decrypted' : 'ACCEPTED');
  const end = BF.OFFSET + BF.ORIGINAL.length - 1;
  return [
    ...header('Demo 1 - Bit flipping: AES-CBC is malleable'),
    `Plaintext            : ${pyRepr(r.message)}`,
    `Attacker XORs        : ${pyRepr(BF.ORIGINAL)} ^ ${pyRepr(BF.REPLACEMENT)} into IV bytes ${BF.OFFSET}-${end} (no key needed)`,
    `AES-CBC decrypts to  : ${pyRepr(r.cbc.forgedPlaintext)}  <- no error`,
    '',
    `One bit flipped in ciphertext block 1 (byte ${p.flipByte}, mask 0x${p.flipMask.toString(16).padStart(2, '0')}):`,
    `  plaintext block 1  : ${p.block1BitsChanged}/128 bits changed (garbled: ${bytesToHex(p.block1After)})`,
    `  plaintext block 2  : ${pyRepr(p.block2Before)} -> ${pyRepr(p.block2After)}`,
    '',
    `AES-CBC-HMAC-SHA256  : ${verdict(r.cbcHmac.detected)}`,
    `AES-GCM              : ${verdict(r.gcm.detected)}`,
    '',
    'Takeaway: CBC gives confidentiality only. Integrity needs Encrypt-then-MAC or an AEAD mode.',
  ].join('\n');
}

export function formatPaddingOracle(r) {
  const c = r.cbc;
  const h = r.cbcHmac;
  const lines = [
    ...header('Demo 2 - Padding oracle attack on AES-CBC (Vaudenay 2002)'),
    'Server  : decrypts AES-CBC and reveals only "padding valid?" (True/False)',
    `Target  : IV + ${c.blocks} ciphertext blocks; the attacker never uses the key`,
    ...c.blocksText.map(
      (text, i) => `  block ${i + 1}: ${pyRepr(text)}  (${int(c.blockQueries[i])} queries)`,
    ),
    `Recovered plaintext: ${pyRepr(c.recovered)}`,
    `Exact match: ${c.success ? 'True' : 'False'} | ${int(c.queries)} queries (${c.queriesPerByte.toFixed(1)} per byte) | ${c.seconds.toFixed(2)} s`,
    '',
    'Signal test - one ciphertext byte set to its 255 other values; inputs accepted:',
    ...Object.entries(r.signal).map(
      ([name, n]) =>
        `  ${name.padEnd(26)}: ${String(n).padStart(3)}  (${n ? 'leaks padding validity' : 'no signal: MAC/tag checked first'})`,
    ),
    '',
    `Same attack against AES-256-CBC-HMAC-SHA256: ${
      h.success ? 'succeeded' : `failed after ${h.queries} queries, ${h.recoveredBytes} bytes recovered`
    }`,
    '',
    'Takeaway: never let unauthenticated CBC padding errors be observable. Verify a MAC first, or use AEAD.',
  ];
  return lines.join('\n');
}

export function formatNonceReuse(r) {
  const g = r.gcm;
  const c = r.cbc;
  return [
    ...header('Demo 3 - Nonce reuse: AES-GCM with the same key AND nonce twice'),
    `P1 (known to the attacker): ${pyRepr(NR.KNOWN)}`,
    'P2 (secret)               : <unknown to the attacker>',
    `C1 XOR C2 == P1 XOR P2    : ${g.ciphertextXorEqualsPlaintextXor ? 'True' : 'False'}`,
    `P2 = (C1 XOR C2) XOR P1   : ${pyRepr(g.recovered)}`,
    `Recovered without the key : ${g.success ? 'True' : 'False'}`,
    '',
    'Not implemented, but worse: two tags under one nonce reveal the GHASH key H,',
    'which lets the attacker forge tags for arbitrary messages (Joux 2006).',
    'Böck et al. (2016) found real TLS servers that repeated GCM nonces.',
    '',
    'Contrast - AES-CBC with a repeated IV (3-block messages):',
    `  ${pyRepr(NR.CBC_A)} vs ${pyRepr(NR.CBC_B)}`,
    `    -> identical leading ciphertext blocks: ${c.sameFirstBlockIdentical} of ${c.blocks}`,
    `  ${pyRepr(NR.CBC_A)} vs ${pyRepr(NR.CBC_C)}`,
    `    -> identical leading ciphertext blocks: ${c.differentFirstBlockIdentical} of ${c.blocks}`,
    '  A repeated CBC IV only reveals whether messages share identical leading blocks.',
    '',
    'Takeaway: never reuse a GCM nonce under one key. Use random 96-bit nonces',
    '(at most 2^32 messages per key) or a counter, or a misuse-resistant mode such as AES-GCM-SIV.',
  ].join('\n');
}

export function tamperMarkdown(matrix) {
  const names = Object.keys(matrix);
  return [
    `| Bit flipped in | ${names.join(' | ')} |`,
    `|---|${'---|'.repeat(names.length)}`,
    ...TM.REGIONS.map((region) => `| ${region} | ${names.map((n) => matrix[n][region]).join(' | ')} |`),
  ].join('\n');
}

export function formatTamperMatrix(r) {
  const s = r.paddingCheck;
  return [
    ...header('Demo 4 - Tamper matrix: one flipped bit per region'),
    `Message: ${pyRepr(TM.MESSAGE)}`,
    '',
    tamperMarkdown(r.matrix),
    '',
    'A padding error is not integrity protection. Flipping a bit of the last CBC',
    'ciphertext byte garbles the whole last block, and that random block still',
    `passed the padding check in ${s.passed} of ${s.trials} trials (${pct(s.rate)}; expected about 1/255 = ${pct(s.expectedRate)}).`,
    '',
    'Takeaway: only CBC-HMAC and GCM detect every modification, before decrypting.',
  ].join('\n');
}

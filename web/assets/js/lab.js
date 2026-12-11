// Mode lab: step through AES-CBC and AES-GCM block by block with the from-scratch code (scratch.js),
// cross-checked against WebCrypto and the official vectors in vectors.json. Educational only.
import { el, mount } from './dom.js';
import { addStrings, onLang, t } from './i18n.js';
import { bytesToHex, concat, equal, fromUtf8, hexToBytes, randomBytes, xor } from './bytes.js';
import { AesCbc, AesGcm } from './schemes.js';
import { AesBlock, cbcEncrypt, fromBig, gcmEncrypt, ghash, inc32, pkcs7Pad, pkcs7Unpad, toBig } from './scratch.js';
import { hex2, hexGrid, regionLegend, segmented } from './ui.js';

addStrings({
  en: {
    'lab.key': 'Key (hex, 16 or 32 bytes)',
    'lab.iv': 'IV (hex, 16 bytes)',
    'lab.nonce': 'Nonce (hex, 12 bytes)',
    'lab.aad': 'Associated data',
    'lab.pt': 'Plaintext',
    'lab.text': 'text',
    'lab.hex': 'hex',
    'lab.pkcs7': 'PKCS#7 padding',
    'lab.random': 'Random key and IV',
    'lab.randomN': 'Random key and nonce',
    'lab.nist': 'NIST SP 800-38A F.2.5 (AES-256, no padding)',
    'lab.tc': 'McGrew–Viega Test Case {n} (AES-{bits})',
    'lab.back': 'Back',
    'lab.step': 'Step',
    'lab.play': 'Play',
    'lab.pause': 'Pause',
    'lab.reset': 'Reset',
    'lab.stepOf': 'Step {i} of {n}: {title}',
    'lab.bad': 'Check the input: {msg}',
    'lab.badHex': '{field} is not valid hex',
    'lab.badLen': '{field} must be {n} bytes (it is {got})',
    'lab.badKey': 'the key must be 16 or 32 bytes (it is {got})',
    'lab.badBlocks': 'without padding, the plaintext must be a multiple of 16 bytes (it is {got})',
    'lab.match': '✓ identical to WebCrypto {name}',
    'lab.nomatch': '✗ differs from WebCrypto {name}',
    'lab.vecNist': '✓ matches NIST SP 800-38A F.2.5',
    'lab.vecTc': '✓ matches the official test vector (Test Case {n})',
    'lab.vecBad': '✗ does not match the official test vector',
    'cbc.dir': 'Direction',
    'cbc.enc': 'Encrypt: one block at a time',
    'cbc.dec': 'Decrypt: every block at once',
    'cbc.step': 'Block {i}: C{i} = E_K(P{i} ⊕ C{prev})',
    'cbc.prev0': 'C0 is the IV',
    'cbc.padNote': 'PKCS#7 added {n} padding bytes of value 0x{v} to the last block',
    'cbc.flip': 'Flip one bit in this block',
    'cbc.unflip': 'Undo the bit flip',
    'cbc.flipped': 'Bit 0 of byte 0 in plaintext block {i} is flipped: ciphertext blocks {list} changed (this block and every later one).',
    'cbc.chain': 'The chain so far',
    'cbc.decNote': 'Every D_K(Cᵢ) needs only ciphertext, and all of it is known before decryption starts, so the AES unit can work on every block at once. Encryption cannot: Cᵢ needs Cᵢ₋₁ first. This is why CBC decryption is so much faster than CBC encryption in the benchmark (H2).',
    'cbc.decRow': 'Block {i}: P{i} = D_K(C{i}) ⊕ C{prev}',
    'cbc.decOut': 'The plaintext, with the PKCS#7 padding removed',
    'gcm.h': 'Hash key H = E_K(0¹²⁸)',
    'gcm.j0': 'J0 = nonce ‖ 00000001 (the first counter block, used for the tag)',
    'gcm.ctr': 'Counter block {i}: C{i} = P{i} ⊕ E_K(inc32 counter)',
    'gcm.input': 'GHASH input: A and C, each zero-padded to whole blocks, then len(A) ‖ len(C)',
    'gcm.ghash': 'GHASH block {i}: Y{i} = (Y{prev} ⊕ X{i}) • H in GF(2¹²⁸)',
    'gcm.tag': 'Tag T = E_K(J0) ⊕ S, where S is the last GHASH value',
    'gcm.xkind.aad': 'X{i} is associated data (zero-padded)',
    'gcm.xkind.ct': 'X{i} is ciphertext (zero-padded)',
    'gcm.xkind.len': 'X{i} = len(A) ‖ len(C) in bits, 64 bits each',
    'gcm.r.aad': 'A, zero-padded',
    'gcm.r.ct': 'C, zero-padded',
    'gcm.r.len': 'len(A) ‖ len(C)',
    'gcm.reuse': 'Reuse this nonce',
    'gcm.reuseNote': 'Encrypting a second message under this key and nonce reuses every keystream block above: see what that leaks in the nonce-reuse demo.',
    'lab.counter': 'counter',
    'lab.keystream': 'keystream E_K(counter)',
  },
  sq: {
    'lab.key': 'Çelësi (hex, 16 ose 32 bajtë)',
    'lab.iv': 'IV (hex, 16 bajtë)',
    'lab.nonce': 'Nonce (hex, 12 bajtë)',
    'lab.aad': 'Të dhënat shoqëruese',
    'lab.pt': 'Teksti i hapur',
    'lab.text': 'tekst',
    'lab.hex': 'hex',
    'lab.pkcs7': 'Mbushja PKCS#7',
    'lab.random': 'Çelës dhe IV të rastësishëm',
    'lab.randomN': 'Çelës dhe nonce të rastësishëm',
    'lab.nist': 'NIST SP 800-38A F.2.5 (AES-256, pa mbushje)',
    'lab.tc': 'McGrew–Viega, rasti i testimit {n} (AES-{bits})',
    'lab.back': 'Mbrapa',
    'lab.step': 'Hapi tjetër',
    'lab.play': 'Luaj',
    'lab.pause': 'Pauzë',
    'lab.reset': 'Rivendos',
    'lab.stepOf': 'Hapi {i} nga {n}: {title}',
    'lab.bad': 'Kontrolloni hyrjen: {msg}',
    'lab.badHex': '{field} nuk është hex i vlefshëm',
    'lab.badLen': '{field} duhet të ketë {n} bajtë (ka {got})',
    'lab.badKey': 'çelësi duhet të ketë 16 ose 32 bajtë (ka {got})',
    'lab.badBlocks': 'pa mbushje, teksti i hapur duhet të jetë shumëfish i 16 bajtëve (ka {got})',
    'lab.match': '✓ identik me WebCrypto {name}',
    'lab.nomatch': '✗ ndryshon nga WebCrypto {name}',
    'lab.vecNist': '✓ përputhet me NIST SP 800-38A F.2.5',
    'lab.vecTc': '✓ përputhet me vektorin zyrtar të testimit (rasti {n})',
    'lab.vecBad': '✗ nuk përputhet me vektorin zyrtar të testimit',
    'cbc.dir': 'Drejtimi',
    'cbc.enc': 'Enkriptimi: një bllok në një kohë',
    'cbc.dec': 'Dekriptimi: të gjitha blloqet njëherësh',
    'cbc.step': 'Blloku {i}: C{i} = E_K(P{i} ⊕ C{prev})',
    'cbc.prev0': 'C0 është IV-ja',
    'cbc.padNote': 'PKCS#7 shtoi {n} bajtë mbushjeje me vlerë 0x{v} në bllokun e fundit',
    'cbc.flip': 'Ndrysho një bit në këtë bllok',
    'cbc.unflip': 'Anulo ndryshimin e bitit',
    'cbc.flipped': 'Biti 0 i bajtit 0 në bllokun {i} të tekstit të hapur është ndryshuar: ndryshuan blloqet {list} të tekstit të shifruar (ky bllok dhe çdo bllok pas tij).',
    'cbc.chain': 'Zinxhiri deri tani',
    'cbc.decNote': 'Çdo D_K(Cᵢ) ka nevojë vetëm për tekstin e shifruar, i cili dihet i tëri para se të nisë dekriptimi, prandaj njësia AES mund të punojë me të gjitha blloqet njëherësh. Enkriptimi nuk mundet: Cᵢ ka nevojë më parë për Cᵢ₋₁. Kjo është arsyeja pse dekriptimi CBC është shumë më i shpejtë se enkriptimi CBC në matjen e performancës (H2).',
    'cbc.decRow': 'Blloku {i}: P{i} = D_K(C{i}) ⊕ C{prev}',
    'cbc.decOut': 'Teksti i hapur, pa mbushjen PKCS#7',
    'gcm.h': 'Çelësi i hash-it H = E_K(0¹²⁸)',
    'gcm.j0': 'J0 = nonce ‖ 00000001 (blloku i parë i numëruesit, për etiketën)',
    'gcm.ctr': 'Blloku i numëruesit {i}: C{i} = P{i} ⊕ E_K(numëruesi inc32)',
    'gcm.input': 'Hyrja e GHASH: A dhe C, secila e plotësuar me zero deri në blloqe të plota, pastaj len(A) ‖ len(C)',
    'gcm.ghash': 'Blloku GHASH {i}: Y{i} = (Y{prev} ⊕ X{i}) • H në GF(2¹²⁸)',
    'gcm.tag': 'Etiketa T = E_K(J0) ⊕ S, ku S është vlera e fundit e GHASH',
    'gcm.xkind.aad': 'X{i} janë të dhëna shoqëruese (të plotësuara me zero)',
    'gcm.xkind.ct': 'X{i} është tekst i shifruar (i plotësuar me zero)',
    'gcm.xkind.len': 'X{i} = len(A) ‖ len(C) në bit, nga 64 bit secila',
    'gcm.r.aad': 'A, e plotësuar me zero',
    'gcm.r.ct': 'C, e plotësuar me zero',
    'gcm.r.len': 'len(A) ‖ len(C)',
    'gcm.reuse': 'Ripërdore këtë nonce',
    'gcm.reuseNote': 'Enkriptimi i një mesazhi të dytë me këtë çelës dhe nonce ripërdor çdo bllok të rrjedhës së çelësit më sipër: shihni çfarë zbulon kjo te demonstrimi i ripërdorimit të nonce-it.',
    'lab.counter': 'numëruesi',
    'lab.keystream': 'rrjedha e çelësit E_K(numëruesi)',
  },
});

const DEMO_TEXT = 'Meet me at the old library at noon. Bring the blue folder.';

// A labelled input with an optional text/hex switch. read() returns bytes or throws a readable error.
function field(id, labelKey, value, { format, len } = {}) {
  const input = el('input', { id, type: 'text', value, spellcheck: 'false', autocomplete: 'off', class: 'mono' });
  const label = el('label', { for: id });
  let fmt = format;
  const switcher = format ? el('span', { class: 'fmt' }) : null;
  const wrap = el('div', { class: 'field' }, el('div', { class: 'field-head' }, label, switcher), input);
  const drawSwitch = () =>
    mount(switcher, segmented(t(labelKey), [['text', t('lab.text')], ['hex', t('lab.hex')]], fmt, (v) => { fmt = v; input.dispatchEvent(new Event('input', { bubbles: true })); }));
  onLang(() => {
    label.textContent = t(labelKey);
    if (switcher) drawSwitch();
  });
  return {
    wrap,
    input,
    get hex() {
      return fmt === 'text' ? bytesToHex(fromUtf8(input.value)) : input.value.replace(/\s+/g, '').toLowerCase();
    },
    set(v, f) {
      input.value = v;
      if (f && switcher) {
        fmt = f;
        drawSwitch();
      }
    },
    read() {
      const name = t(labelKey);
      if (fmt === 'text') return fromUtf8(input.value);
      let bytes;
      try {
        bytes = hexToBytes(input.value.replace(/\s+/g, ''));
      } catch {
        throw new Error(t('lab.badHex', { field: name }));
      }
      if (len && bytes.length !== len) throw new Error(t('lab.badLen', { field: name, n: len, got: bytes.length }));
      return bytes;
    },
  };
}

// 16- or 32-byte keys only: Chromium's WebCrypto rejects 192-bit AES keys.
function readKey(f) {
  const k = f.read();
  if (![16, 32].includes(k.length)) throw new Error(t('lab.badKey', { got: k.length }));
  return k;
}

// Back / Step / Play / Reset over a list of steps [{ title(), body() }].
function stepper(host, { onChange } = {}) {
  let steps = [];
  let i = 0;
  let timer = null;
  const live = el('p', { class: 'step-title', 'aria-live': 'polite' });
  const body = el('div', { class: 'step-body' });
  const back = el('button', { type: 'button', class: 'btn' });
  const next = el('button', { type: 'button', class: 'btn btn-primary' });
  const play = el('button', { type: 'button', class: 'btn' });
  const reset = el('button', { type: 'button', class: 'btn' });
  const stopPlay = () => {
    clearInterval(timer);
    timer = null;
  };
  const draw = () => {
    back.textContent = t('lab.back');
    next.textContent = t('lab.step');
    play.textContent = t(timer ? 'lab.pause' : 'lab.play');
    reset.textContent = t('lab.reset');
    back.disabled = i <= 0;
    next.disabled = i >= steps.length - 1;
    if (!steps.length) {
      live.textContent = '';
      mount(body);
      return;
    }
    live.textContent = t('lab.stepOf', { i: i + 1, n: steps.length, title: steps[i].title() });
    mount(body, steps[i].body());
    onChange?.(i);
  };
  back.addEventListener('click', () => { stopPlay(); i = Math.max(0, i - 1); draw(); });
  next.addEventListener('click', () => { stopPlay(); i = Math.min(steps.length - 1, i + 1); draw(); });
  reset.addEventListener('click', () => { stopPlay(); i = 0; draw(); });
  play.addEventListener('click', () => {
    if (timer) stopPlay();
    else {
      if (i >= steps.length - 1) i = 0;
      timer = setInterval(() => {
        if (i >= steps.length - 1) stopPlay();
        else i += 1;
        draw();
      }, 1100);
    }
    draw();
  });
  host.append(el('div', { class: 'step-nav' }, back, next, play, reset), live, body);
  onLang(draw);
  return {
    set(list, keep = false) {
      steps = list;
      if (!keep) i = 0;
      i = Math.min(i, Math.max(0, steps.length - 1));
      draw();
    },
    stop() {
      stopPlay();
      draw();
    },
    get index() {
      return i;
    },
  };
}

const row = (label, bytes, opts = {}) => el('div', { class: 'op-row' }, el('span', { class: 'op-label mono' }, label), hexGrid(bytes, { label, ...opts }));
const opSign = (s) => el('div', { class: 'op-sign', 'aria-hidden': 'true' }, s);
const setResult = (node, ok, text) => {
  node.textContent = text;
  node.className = `xcheck ${ok ? 'ok' : 'bad'}`;
  node.hidden = false;
};

// ---- CBC ------------------------------------------------------------------------------------------------
function initCbc(box, vectors) {
  const nist = vectors?.nist_sp800_38a_f2;
  const f25 = nist?.cases?.find((c) => c.id.startsWith('F.2.5'));
  const key = field('cbc-key', 'lab.key', bytesToHex(randomBytes(16)));
  const iv = field('cbc-iv', 'lab.iv', bytesToHex(randomBytes(16)), { len: 16 });
  const pt = field('cbc-pt', 'lab.pt', DEMO_TEXT, { format: 'text' });
  const padBox = el('input', { type: 'checkbox', id: 'cbc-pad', checked: true });
  const padLabel = el('span', {});
  const error = el('p', { class: 'notice notice-warn', hidden: true, role: 'alert' });
  const check = el('p', { class: 'xcheck', role: 'status' });
  const vec = el('p', { class: 'xcheck', hidden: true });
  const flipBtn = el('button', { type: 'button', class: 'btn' });
  const extra = el('div', { class: 'lab-extra', 'aria-live': 'polite' });
  const chain = el('div', { class: 'chain' });
  const dirHost = el('div', { class: 'demo-controls' });
  const decHost = el('div', { class: 'dec-view', hidden: true });
  let dir = 'enc';
  let flip = null; // block index whose first bit is flipped
  let base = null; // trace without the flip
  let current = null;
  let last = null; // inputs of the last successful update, for the decryption view
  let result = null; // { ok, vector: null | true | false } of the last update
  const renderResult = () => {
    if (!result) return;
    setResult(check, result.ok, t(result.ok ? 'lab.match' : 'lab.nomatch', { name: 'AES-CBC' }));
    if (result.vector === null) {
      vec.hidden = true;
      vec.textContent = '';
    } else setResult(vec, result.vector, t(result.vector ? 'lab.vecNist' : 'lab.vecBad'));
  };
  const random = el('button', { type: 'button', class: 'btn btn-small', onclick: () => { key.set(bytesToHex(randomBytes(key.hex.length === 64 ? 32 : 16))); iv.set(bytesToHex(randomBytes(16))); flip = null; update(); } });
  const preset = el('button', { type: 'button', class: 'btn btn-small', hidden: !f25, onclick: () => { key.set(f25.key); iv.set(nist.iv); pt.set(nist.plaintext, 'hex'); padBox.checked = false; flip = null; update(); } });
  const stepHost = el('div', { class: 'stepper' });
  const steps = stepper(stepHost, { onChange: () => drawExtras() });
  const encHost = el('div', { class: 'enc-view' }, stepHost, el('div', { class: 'btn-row' }, flipBtn), chain, extra);

  function drawChain(trace, active, changed = new Set()) {
    mount(
      chain,
      el('p', { class: 'small muted' }, t('cbc.chain')),
      el('div', { class: 'chain-row' }, trace.map((s, k) => el('span', { class: `chain-block${k === active ? ' active' : ''}${changed.has(k) ? ' changed' : ''}${k > active ? ' future' : ''}`, title: `C${k + 1}` }, `C${k + 1}`, el('span', { class: 'mono small' }, bytesToHex(s.c).slice(0, 8) + '…')))),
    );
  }

  function drawExtras() {
    if (!current) return;
    const i = steps.index;
    flipBtn.textContent = t(flip === null ? 'cbc.flip' : 'cbc.unflip');
    const changed = new Set();
    if (flip !== null && base) current.trace.forEach((s, k) => { if (!equal(s.c, base.trace[k]?.c ?? new Uint8Array())) changed.add(k); });
    drawChain(current.trace, i, changed);
    mount(extra, flip !== null ? el('p', {}, t('cbc.flipped', { i: flip + 1, list: [...changed].map((k) => `C${k + 1}`).join(', ') })) : null);
  }

  // Decryption: every D_K(C_i) at once (Promise.all), then P_i = D_K(C_i) ⊕ C_(i-1).
  async function drawDecrypt() {
    if (!last) return mount(decHost);
    const { k, v, ct, padOn } = last;
    const aes = await AesBlock.create(k);
    const blocks = [];
    for (let i = 0; i < ct.length; i += 16) blocks.push(ct.subarray(i, i + 16));
    const decrypted = await Promise.all(blocks.map((c) => aes.decrypt(c)));
    const plain = decrypted.map((d, i) => xor(d, i ? blocks[i - 1] : v));
    let unpadded = null;
    if (padOn) {
      try {
        unpadded = pkcs7Unpad(concat(...plain));
      } catch {
        unpadded = null;
      }
    }
    return mount(
      decHost,
      el('p', { class: 'small' }, t('cbc.decNote')),
      regionLegend([['ct', t('r.ct')], ['iv', t('r.iv')], ['pt', t('r.pt')]]),
      blocks.map((c, i) =>
        el(
          'div',
          { class: 'op dec-block' },
          el('p', { class: 'step-title' }, t('cbc.decRow', { i: i + 1, prev: i })),
          row(`C${i + 1}`, c, { region: () => 'ct' }),
          opSign('D_K ↓'),
          row(`D_K(C${i + 1})`, decrypted[i], { region: () => 'x' }),
          opSign(`⊕ ${i ? `C${i}` : 'IV'} =`),
          row(`P${i + 1}`, plain[i], { text: true, region: () => 'pt' }),
        ),
      ),
      unpadded ? [el('p', { class: 'viz-caption' }, t('cbc.decOut')), hexGrid(unpadded, { label: t('cbc.decOut'), text: true, region: () => 'recovered' })] : null,
    );
  }

  async function update({ keepStep = false } = {}) {
    error.hidden = true;
    vec.hidden = true;
    let k, v, p;
    const padOn = padBox.checked;
    try {
      k = readKey(key);
      v = iv.read();
      p = pt.read();
      if (!padOn && p.length % 16) throw new Error(t('lab.badBlocks', { got: p.length }));
    } catch (e) {
      error.textContent = t('lab.bad', { msg: e.message });
      error.hidden = false;
      check.textContent = '';
      vec.textContent = '';
      result = null;
      last = null;
      steps.set([]);
      mount(chain);
      mount(extra);
      mount(decHost);
      return;
    }
    const data = padOn ? pkcs7Pad(p) : p;
    const padLen = data.length - p.length;
    const build = async (bytes) => {
      const trace = [];
      const ct = await cbcEncrypt(k, v, bytes, { pad: false, trace });
      return { trace, ct };
    };
    base = await build(data);
    if (flip !== null && flip * 16 < data.length) {
      const changedPt = data.slice();
      changedPt[flip * 16] ^= 0x01;
      current = await build(changedPt);
    } else {
      flip = null;
      current = base;
    }
    last = { k, v, ct: base.ct, padOn };
    // WebCrypto always pads; without padding, its first p.length bytes are the unpadded CBC output.
    const lib = (await (await AesCbc.create(k)).encryptWithIv(v, p)).subarray(16);
    const ok = padOn ? equal(lib, base.ct) : equal(lib.subarray(0, p.length), base.ct);
    const isPreset = f25 && !padOn && key.hex === f25.key && iv.hex === nist.iv && bytesToHex(p) === nist.plaintext;
    result = { ok, vector: isPreset ? bytesToHex(base.ct) === f25.ciphertext : null };
    renderResult();
    const n = current.trace.length;
    steps.set(
      current.trace.map((s) => ({
        title: () => t('cbc.step', { i: s.index + 1, prev: s.index }),
        body: () => {
          const isLast = s.index === n - 1;
          const region = (j) => (isLast && j >= 16 - padLen ? 'pad' : 'pt');
          return el(
            'div',
            { class: 'op' },
            regionLegend([['pt', t('r.pt')], ['pad', t('r.pad')], ['iv', t('r.iv')], ['ct', t('r.ct')]]),
            row(`P${s.index + 1}`, s.p, { text: true, region }),
            opSign('⊕'),
            row(s.index ? `C${s.index}` : 'IV = C0', s.previous, { region: () => (s.index ? 'ct' : 'iv') }),
            opSign('='),
            row('X', s.x, { region: () => 'x' }),
            opSign('E_K ↓'),
            row(`C${s.index + 1}`, s.c, { region: () => 'ct', changed: flip !== null && s.index >= flip ? new Set([...Array(16).keys()]) : new Set() }),
            isLast && padLen && flip === null ? el('p', { class: 'small muted' }, t('cbc.padNote', { n: padLen, v: hex2(padLen) })) : null,
            s.index === 0 ? el('p', { class: 'small muted' }, t('cbc.prev0')) : null,
          );
        },
      })),
      keepStep,
    );
    if (dir === 'dec') await drawDecrypt();
  }

  function setDir(d) {
    dir = d;
    steps.stop();
    encHost.hidden = d !== 'enc';
    decHost.hidden = d !== 'dec';
    if (d === 'dec') drawDecrypt();
  }

  flipBtn.addEventListener('click', () => {
    flip = flip === null ? steps.index : null;
    update({ keepStep: true });
  });
  for (const f of [key, iv, pt]) f.input.addEventListener('input', () => { flip = null; update(); });
  padBox.addEventListener('change', () => { flip = null; update(); });
  onLang(() => {
    random.textContent = t('lab.random');
    preset.textContent = t('lab.nist');
    padLabel.textContent = t('lab.pkcs7');
    renderResult();
    mount(dirHost, el('span', { class: 'ctl-label' }, t('cbc.dir')), segmented(t('cbc.dir'), [['enc', t('cbc.enc')], ['dec', t('cbc.dec')]], dir, setDir));
    if (current) drawExtras();
    if (dir === 'dec') drawDecrypt();
  });
  mount(
    box,
    el('div', { class: 'lab-inputs' }, key.wrap, iv.wrap, pt.wrap, el('label', { class: 'check' }, padBox, padLabel), el('div', { class: 'btn-row' }, random, preset)),
    error,
    check,
    vec,
    dirHost,
    encHost,
    decHost,
  );
  update();
}

// ---- GCM ------------------------------------------------------------------------------------------------
function initGcm(box, vectors) {
  const cases = Object.fromEntries((vectors?.mcgrew_viega_gcm || []).map((c) => [c.id, c]));
  const tc4 = cases.TC4;
  const tc16 = cases.TC16;
  const key = field('gcm-key', 'lab.key', tc4 ? tc4.key : bytesToHex(randomBytes(16)));
  const nonce = field('gcm-nonce', 'lab.nonce', tc4 ? tc4.iv : bytesToHex(randomBytes(12)), { len: 12 });
  const aad = field('gcm-aad', 'lab.aad', tc4 ? tc4.aad : 'course=crypto', { format: tc4 ? 'hex' : 'text' });
  const pt = field('gcm-pt', 'lab.pt', tc4 ? tc4.plaintext : DEMO_TEXT, { format: tc4 ? 'hex' : 'text' });
  const error = el('p', { class: 'notice notice-warn', hidden: true, role: 'alert' });
  const check = el('p', { class: 'xcheck', role: 'status' });
  const vec = el('p', { class: 'xcheck', hidden: true });
  const presets = el('span', { class: 'btn-row' });
  const reuse = el('a', { href: '#demo-nonce', class: 'btn' });
  const reuseNote = el('p', { class: 'small muted' });
  const stepHost = el('div', { class: 'stepper' });
  const steps = stepper(stepHost);
  let result = null; // { ok, match: null | { n, same } } of the last update
  const renderResult = () => {
    if (!result) return;
    setResult(check, result.ok, t(result.ok ? 'lab.match' : 'lab.nomatch', { name: 'AES-GCM' }));
    if (!result.match) {
      vec.hidden = true;
      vec.textContent = '';
    } else setResult(vec, result.match.same, result.match.same ? t('lab.vecTc', { n: result.match.n }) : t('lab.vecBad'));
  };

  async function update() {
    error.hidden = true;
    vec.hidden = true;
    let k, n, a, p;
    try {
      k = readKey(key);
      n = nonce.read();
      a = aad.read();
      p = pt.read();
    } catch (e) {
      error.textContent = t('lab.bad', { msg: e.message });
      error.hidden = false;
      check.textContent = '';
      vec.textContent = '';
      result = null;
      steps.set([]);
      return;
    }
    const aes = await AesBlock.create(k);
    const h = await aes.encrypt(new Uint8Array(16));
    const j0 = concat(n, Uint8Array.of(0, 0, 0, 1));
    const list = [];
    list.push({ title: () => t('gcm.h'), body: () => el('div', { class: 'op' }, row('0¹²⁸', new Uint8Array(16), { region: () => 'x' }), opSign('E_K ↓'), row('H', h, { region: () => 'key' })) });
    list.push({ title: () => t('gcm.j0'), body: () => el('div', { class: 'op' }, row('nonce', n, { region: () => 'iv' }), opSign('‖ 00000001 ='), row('J0', j0, { region: () => 'iv' })) });
    let cb = j0;
    const ctParts = [];
    for (let i = 0; i < p.length; i += 16) {
      cb = inc32(cb);
      const counter = cb;
      const ks = await aes.encrypt(counter);
      const block = p.subarray(i, i + 16);
      const c = xor(block, ks.subarray(0, block.length));
      ctParts.push(c);
      const idx = i / 16 + 1;
      list.push({ title: () => t('gcm.ctr', { i: idx }), body: () => el('div', { class: 'op' }, row(t('lab.counter'), counter, { region: () => 'iv' }), opSign('E_K ↓'), row(t('lab.keystream'), ks, { region: () => 'x' }), opSign('⊕'), row(`P${idx}`, block, { region: () => 'pt' }), opSign('='), row(`C${idx}`, c, { region: () => 'ct' })) });
    }
    const ct = concat(...ctParts);
    const zeroPad = (d) => concat(d, new Uint8Array((16 - (d.length % 16)) % 16));
    const lengths = new Uint8Array(16);
    const view = new DataView(lengths.buffer);
    view.setBigUint64(0, BigInt(a.length) * 8n);
    view.setBigUint64(8, BigInt(ct.length) * 8n);
    const aLen = zeroPad(a).length;
    const cLen = zeroPad(ct).length;
    const ghIn = concat(zeroPad(a), zeroPad(ct), lengths);
    const inputRegion = (j) => (j < aLen ? 'aad' : j < aLen + cLen ? 'ct' : 'len');
    list.push({
      title: () => t('gcm.input'),
      body: () => el('div', { class: 'op' }, regionLegend([['aad', t('gcm.r.aad')], ['ct', t('gcm.r.ct')], ['len', t('gcm.r.len')]]), hexGrid(ghIn, { label: t('gcm.input'), region: inputRegion })),
    });
    const ys = [];
    ghash(toBig(h), ghIn, ys);
    const aadBlocks = aLen / 16;
    const ctBlocks = cLen / 16;
    ys.forEach((y, k2) => {
      const x = ghIn.subarray(k2 * 16, k2 * 16 + 16);
      const kind = k2 < aadBlocks ? 'aad' : k2 < aadBlocks + ctBlocks ? 'ct' : 'len';
      const prev = k2 ? fromBig(ys[k2 - 1]) : new Uint8Array(16);
      list.push({ title: () => t('gcm.ghash', { i: k2 + 1, prev: k2 }), body: () => el('div', { class: 'op' }, el('p', { class: 'small muted' }, t(`gcm.xkind.${kind}`, { i: k2 + 1 })), row(`Y${k2}`, prev, { region: () => 'x' }), opSign('⊕'), row(`X${k2 + 1}`, x, { region: () => kind }), opSign('• H ='), row(`Y${k2 + 1}`, fromBig(y), { region: () => 'x' })) });
    });
    const s = fromBig(ys.at(-1));
    const ekj0 = await aes.encrypt(j0);
    const tag = xor(ekj0, s);
    list.push({ title: () => t('gcm.tag'), body: () => el('div', { class: 'op' }, row('E_K(J0)', ekj0, { region: () => 'x' }), opSign('⊕'), row('S', s, { region: () => 'x' }), opSign('='), row('T', tag, { region: () => 'tag' })) });
    steps.set(list);
    const scratch = await gcmEncrypt(k, n, p, a);
    const lib = (await (await AesGcm.create(k)).encryptWithNonce(n, p, a)).subarray(12);
    const ok = equal(lib, concat(ct, tag)) && equal(scratch.ciphertext, ct) && equal(scratch.tag, tag);
    const match = Object.values(cases).find((c) => c.key === key.hex && c.iv === nonce.hex && c.aad === bytesToHex(a) && c.plaintext === bytesToHex(p));
    result = { ok, match: match ? { n: match.id.slice(2), same: bytesToHex(ct) === match.ciphertext && bytesToHex(tag) === match.tag } : null };
    renderResult();
  }

  const random = el('button', { type: 'button', class: 'btn btn-small', onclick: () => { key.set(bytesToHex(randomBytes(key.hex.length === 64 ? 32 : 16))); nonce.set(bytesToHex(randomBytes(12))); update(); } });
  const presetButton = (c, bits) =>
    c ? el('button', { type: 'button', class: 'btn btn-small', 'data-case': c.id, onclick: () => { key.set(c.key); nonce.set(c.iv); aad.set(c.aad, 'hex'); pt.set(c.plaintext, 'hex'); update(); } }, t('lab.tc', { n: c.id.slice(2), bits })) : null;
  for (const f of [key, nonce, aad, pt]) f.input.addEventListener('input', update);
  onLang(() => {
    random.textContent = t('lab.randomN');
    mount(presets, presetButton(tc4, 128), presetButton(tc16, 256));
    reuse.textContent = t('gcm.reuse');
    reuseNote.textContent = t('gcm.reuseNote');
    renderResult();
  });
  mount(box, el('div', { class: 'lab-inputs' }, key.wrap, nonce.wrap, aad.wrap, pt.wrap, el('div', { class: 'btn-row' }, random, presets)), error, check, vec, stepHost, el('div', { class: 'btn-row' }, reuse), reuseNote);
  update();
}

export async function init(section, ctx) {
  let vectors = null;
  try {
    vectors = await ctx.data.vectors();
  } catch (error) {
    console.warn(error);
  }
  const cbc = section.querySelector('#lab-cbc [data-mount]');
  const gcm = section.querySelector('#lab-gcm [data-mount]');
  if (cbc) initCbc(cbc, vectors);
  if (gcm) initGcm(gcm, vectors);
}

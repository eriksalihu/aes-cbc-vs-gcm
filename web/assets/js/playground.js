// Playground: encrypt with any scheme, flip bits by clicking bytes, decrypt, see what happens; or
// decrypt a blob made by the Python package. Keys stay in this page's memory only.
import { el, mount } from './dom.js';
import { addStrings, onLang, t } from './i18n.js';
import { bytesToHex, equal, fromUtf8, hexToBytes, pyRepr, randomBytes } from './bytes.js';
import { AesCbc, AesCbcHmac, AesGcm, GCM_TAG_SIZE, HMAC_TAG_SIZE, IV_SIZE, InvalidTag, NONCE_SIZE, PaddingError } from './schemes.js';
import { hexGrid, regionLegend, segmented } from './ui.js';
import { copyText } from './main.js';

addStrings({
  en: {
    'pg.mode': 'Mode',
    'pg.modeEnc': 'Encrypt and tamper',
    'pg.modePy': 'Decrypt a blob from Python',
    'pg.scheme': 'Scheme',
    'pg.keysize': 'Key size',
    'pg.key': 'Key (hex, demo only)',
    'pg.newKey': 'Generate',
    'pg.badKey': 'The key must be 16 or 32 bytes of hex (it is {got}).',
    'pg.pt': 'Plaintext (UTF-8)',
    'pg.aad': 'Associated data (UTF-8, authenticated, not encrypted)',
    'pg.noAad': 'AesCbc refuses associated data (it raises ValueError rather than silently ignoring it), so this field is off for AES-CBC.',
    'pg.encrypt': 'Encrypt',
    'pg.decrypt': 'Decrypt',
    'pg.resetBits': 'Reset',
    'pg.bit': 'Bit to flip',
    'pg.blob': 'Blob: click a byte to flip the chosen bit',
    'pg.layout': '{n} bytes: {head} {headName} + {ct} ciphertext{tagPart}; {added} bytes added to the plaintext',
    'pg.tagPart': ' + {tag} tag',
    'pg.flips': '{n} byte(s) modified',
    'pg.copyBlob': 'Copy hex',
    'pg.pyBlob': 'Blob (hex), as printed by blob.hex() in Python',
    'pg.pyExample': 'Load the example {id} from vectors.json',
    'pg.badBlob': 'The blob is not valid hex.',
    'pg.ok': 'Accepted: {pt}',
    'pg.okChanged': 'Accepted without any error, but the plaintext changed: {pt}',
    'pg.invalid': 'InvalidTag: tampering detected, nothing was decrypted.',
    'pg.padding': 'Padding error: AES-CBC noticed only that the padding was invalid. Some modifications pass this check.',
    'pg.error': 'Error: {msg}',
    'pg.encFirst': 'Encrypt something first.',
    'pg.py': 'Python interop: decrypt this exact blob with the aes_compare package',
    'pg.pyNote': 'Demo only: never paste a real key into a web page or a snippet.',
    'pg.copyPy': 'Copy snippet',
  },
  sq: {
    'pg.mode': 'Mënyra',
    'pg.modeEnc': 'Enkripto dhe ndërhy',
    'pg.modePy': 'Dekripto një blob nga Python',
    'pg.scheme': 'Skema',
    'pg.keysize': 'Madhësia e çelësit',
    'pg.key': 'Çelësi (hex, vetëm për demonstrim)',
    'pg.newKey': 'Krijo',
    'pg.badKey': 'Çelësi duhet të jetë 16 ose 32 bajtë hex (ka {got}).',
    'pg.pt': 'Teksti i hapur (UTF-8)',
    'pg.aad': 'Të dhëna shoqëruese (UTF-8, të autentikuara, jo të enkriptuara)',
    'pg.noAad': 'AesCbc i refuzon të dhënat shoqëruese (ngre ValueError në vend që t’i injorojë në heshtje), prandaj kjo fushë është e çaktivizuar për AES-CBC.',
    'pg.encrypt': 'Enkripto',
    'pg.decrypt': 'Dekripto',
    'pg.resetBits': 'Rivendos',
    'pg.bit': 'Biti që ndryshohet',
    'pg.blob': 'Blob-i: klikoni një bajt për të ndryshuar bitin e zgjedhur',
    'pg.layout': '{n} bajtë: {head} {headName} + {ct} tekst i shifruar{tagPart}; {added} bajtë të shtuar te teksti i hapur',
    'pg.tagPart': ' + {tag} etiketë',
    'pg.flips': '{n} bajt(e) të ndryshuar',
    'pg.copyBlob': 'Kopjo hex-in',
    'pg.pyBlob': 'Blob-i (hex), siç e shtyp blob.hex() në Python',
    'pg.pyExample': 'Ngarko shembullin {id} nga vectors.json',
    'pg.badBlob': 'Blob-i nuk është hex i vlefshëm.',
    'pg.ok': 'U pranua: {pt}',
    'pg.okChanged': 'U pranua pa asnjë gabim, por teksti i hapur ndryshoi: {pt}',
    'pg.invalid': 'InvalidTag: ndërhyrja u zbulua, asgjë nuk u dekriptua.',
    'pg.padding': 'Gabim mbushjeje: AES-CBC vuri re vetëm se mbushja ishte e pavlefshme. Disa modifikime e kalojnë këtë kontroll.',
    'pg.error': 'Gabim: {msg}',
    'pg.encFirst': 'Fillimisht enkriptoni diçka.',
    'pg.py': 'Ndërveprimi me Python: dekriptojeni pikërisht këtë blob me paketën aes_compare',
    'pg.pyNote': 'Vetëm për demonstrim: mos ngjitni kurrë një çelës të vërtetë në një faqe interneti ose në një copëz kodi.',
    'pg.copyPy': 'Kopjo copëzën',
  },
});

const SCHEMES = {
  AesCbc: { cls: AesCbc, name: 'AES-CBC', head: IV_SIZE, headName: 'IV', tag: 0, aad: false },
  AesCbcHmac: { cls: AesCbcHmac, name: 'AES-CBC-HMAC-SHA256', head: IV_SIZE, headName: 'IV', tag: HMAC_TAG_SIZE, aad: true },
  AesGcm: { cls: AesGcm, name: 'AES-GCM', head: NONCE_SIZE, headName: 'nonce', tag: GCM_TAG_SIZE, aad: true },
};
const EXAMPLES = ['AesGcm-256', 'AesCbcHmac-256'];

export async function init(section, ctx) {
  const box = section.querySelector('[data-mount]');
  if (!box) return;
  let vectors = null;
  try {
    vectors = await ctx.data.vectors();
  } catch (error) {
    console.warn(error);
  }
  const state = { mode: 'enc', scheme: 'AesGcm', bits: 256, bit: 0, blob: null, original: null, flips: new Set(), plaintext: null, aad: new Uint8Array() };
  const modeBox = el('div', { class: 'pg-controls' });
  const schemeBox = el('div', {});
  const bitsBox = el('div', {});
  const keyLabel = el('label', { for: 'pg-key' });
  const keyIn = el('input', { id: 'pg-key', type: 'text', class: 'mono', spellcheck: 'false', autocomplete: 'off', value: bytesToHex(randomBytes(32)) });
  const newKey = el('button', { type: 'button', class: 'btn btn-small' });
  const ptLabel = el('label', { for: 'pg-pt' });
  const pt = el('textarea', { id: 'pg-pt', rows: '2', spellcheck: 'false' });
  pt.value = 'role=student;uid=1042;course=crypto';
  const aadLabel = el('label', { for: 'pg-aad' });
  const aad = el('input', { id: 'pg-aad', type: 'text', value: 'student=1042', spellcheck: 'false', autocomplete: 'off' });
  const aadNote = el('p', { class: 'small muted', hidden: true });
  const pyBlobLabel = el('label', { for: 'pg-blob' });
  const pyBlob = el('textarea', { id: 'pg-blob', rows: '3', class: 'mono', spellcheck: 'false', autocomplete: 'off' });
  const examples = el('div', { class: 'btn-row' });
  const enc = el('button', { type: 'button', class: 'btn btn-primary' });
  const dec = el('button', { type: 'button', class: 'btn' });
  const resetBits = el('button', { type: 'button', class: 'btn' });
  const copyBlob = el('button', { type: 'button', class: 'btn btn-small' }, el('span', { class: 'btn-label' }));
  const bitBox = el('div', { class: 'pg-controls' });
  const bitWrap = el('div', { class: 'pg-bits', hidden: true }, bitBox);
  const blobHead = el('p', { class: 'viz-caption' });
  const blobInfo = el('p', { class: 'small muted' });
  const blobBox = el('div', { class: 'blob' });
  const outcome = el('p', { class: 'outcome', role: 'status', 'aria-live': 'polite' });
  const pyHead = el('p', { class: 'viz-caption' });
  const pyCode = el('code', { id: 'pg-py' });
  const pyCopy = el('button', { type: 'button', class: 'btn btn-small', 'data-copy': 'pg-py' }, el('span', { class: 'btn-label' }));
  const pyNote = el('p', { class: 'small muted' });
  const pyBox = el('div', { class: 'py', hidden: true }, el('div', { class: 'code-head' }, pyHead, pyCopy), el('pre', { class: 'code', tabindex: '0' }, pyCode), pyNote);
  const encOnly = el('div', { class: 'pg-enc' });
  const pyOnly = el('div', { class: 'pg-pyin', hidden: true });

  const spec = () => SCHEMES[state.scheme];
  let lastSay = null; // { cls, key, vars } of the outcome shown, re-rendered on a language switch
  const say = (cls, key, vars = {}) => {
    lastSay = { cls, key, vars };
    outcome.className = `outcome ${cls}`;
    outcome.textContent = t(key, vars);
  };
  const unsay = () => {
    lastSay = null;
    outcome.textContent = '';
  };
  const region = (i) => {
    const s = spec();
    if (i < s.head) return 'iv';
    if (s.tag && i >= state.blob.length - s.tag) return 'tag';
    return 'ct';
  };
  function readKey() {
    let key;
    try {
      key = hexToBytes(keyIn.value.replace(/\s+/g, ''));
    } catch {
      key = null;
    }
    if (!key || ![16, 32].includes(key.length)) {
      const error = new Error(t('pg.badKey', { got: key ? key.length : '?' }));
      error.i18n = ['pg.badKey', { got: key ? key.length : '?' }];
      throw error;
    }
    return key;
  }
  const readAad = () => (spec().aad ? fromUtf8(aad.value) : new Uint8Array());
  const forget = () => {
    state.blob = null;
    state.original = null;
    state.flips.clear();
    unsay();
  };

  function drawBlob() {
    copyBlob.hidden = !state.blob;
    resetBits.disabled = !state.flips.size;
    bitWrap.hidden = !state.blob || state.mode !== 'enc';
    if (!state.blob || state.mode !== 'enc') {
      mount(blobBox);
      blobHead.textContent = '';
      blobInfo.textContent = '';
      pyBox.hidden = true;
      return;
    }
    const s = spec();
    const n = state.blob.length;
    blobHead.textContent = `${t('pg.blob')}${state.flips.size ? ` · ${t('pg.flips', { n: state.flips.size })}` : ''}`;
    blobInfo.textContent = t('pg.layout', { n, head: s.head, headName: s.headName, ct: n - s.head - s.tag, tagPart: s.tag ? t('pg.tagPart', { tag: s.tag }) : '', added: n - (state.plaintext ? state.plaintext.length : 0) });
    mount(
      blobBox,
      regionLegend([['iv', t('r.iv')], ['ct', t('r.ct')], s.tag ? ['tag', t('r.tag')] : null, ['changed', t('r.flipped')]].filter(Boolean)),
      hexGrid(state.blob, {
        label: t('pg.blob'),
        region,
        changed: state.flips,
        onClick: (i) => {
          state.blob[i] ^= 1 << state.bit;
          if (state.blob[i] === state.original[i]) state.flips.delete(i);
          else state.flips.add(i);
          unsay();
          drawBlob();
          blobBox.querySelector(`[data-i="${i}"]`)?.focus();
        },
      }),
    );
    const aadArg = s.aad && state.aad.length ? `, aad=${pyRepr(state.aad)}` : '';
    pyCode.textContent = [
      `from aes_compare import ${state.scheme}`,
      '',
      `key = bytes.fromhex("${bytesToHex(state.key)}")  # demo key only`,
      `blob = bytes.fromhex("${bytesToHex(state.blob)}")`,
      `print(${state.scheme}(key).decrypt(blob${aadArg}))`,
    ].join('\n');
    pyBox.hidden = false;
  }

  function drawControls() {
    mount(modeBox, el('span', { class: 'ctl-label' }, t('pg.mode')), segmented(t('pg.mode'), [['enc', t('pg.modeEnc')], ['py', t('pg.modePy')]], state.mode, (v) => { state.mode = v; forget(); drawControls(); drawBlob(); }));
    mount(schemeBox, el('span', { class: 'ctl-label' }, t('pg.scheme')), segmented(t('pg.scheme'), Object.entries(SCHEMES).map(([k, s]) => [k, s.name]), state.scheme, (v) => { state.scheme = v; forget(); drawControls(); drawBlob(); }));
    mount(bitsBox, el('span', { class: 'ctl-label' }, t('pg.keysize')), segmented(t('pg.keysize'), [[128, 'AES-128'], [256, 'AES-256']], state.bits, (v) => { state.bits = v; keyIn.value = bytesToHex(randomBytes(v / 8)); forget(); drawBlob(); }));
    mount(bitBox, el('span', { class: 'ctl-label' }, t('pg.bit')), segmented(t('pg.bit'), [0, 1, 2, 3, 4, 5, 6, 7].map((b) => [b, String(b)]), state.bit, (v) => { state.bit = v; }));
    const interop = vectors?.interop || [];
    mount(examples, EXAMPLES.map((id) => interop.find((x) => x.id === id)).filter(Boolean).map((x) =>
      el('button', { type: 'button', class: 'btn btn-small', 'data-example': x.id, onclick: () => {
        state.scheme = x.scheme;
        state.bits = x.key.length * 4;
        keyIn.value = x.key;
        aad.value = x.aad_utf8 || '';
        pyBlob.value = x.blob;
        forget();
        drawControls();
      } }, t('pg.pyExample', { id: x.id }))));
    aad.disabled = !spec().aad;
    aadNote.hidden = spec().aad;
    encOnly.hidden = state.mode !== 'enc';
    pyOnly.hidden = state.mode !== 'py';
    enc.hidden = state.mode !== 'enc';
    resetBits.hidden = state.mode !== 'enc';
  }

  function labels() {
    keyLabel.textContent = t('pg.key');
    newKey.textContent = t('pg.newKey');
    ptLabel.textContent = t('pg.pt');
    aadLabel.textContent = t('pg.aad');
    aadNote.textContent = t('pg.noAad');
    pyBlobLabel.textContent = t('pg.pyBlob');
    enc.textContent = t('pg.encrypt');
    dec.textContent = t('pg.decrypt');
    resetBits.textContent = t('pg.resetBits');
    copyBlob.firstChild.textContent = t('pg.copyBlob');
    pyHead.textContent = t('pg.py');
    pyCopy.firstChild.textContent = t('pg.copyPy');
    pyNote.textContent = t('pg.pyNote');
    if (lastSay) say(lastSay.cls, lastSay.key, lastSay.vars);
    drawControls();
    drawBlob();
  }

  newKey.addEventListener('click', () => {
    keyIn.value = bytesToHex(randomBytes(state.bits / 8));
    forget();
    drawBlob();
  });
  keyIn.addEventListener('input', () => {
    forget();
    drawBlob();
  });
  enc.addEventListener('click', async () => {
    try {
      state.key = readKey();
      state.plaintext = fromUtf8(pt.value);
      state.aad = readAad();
      state.blob = await (await spec().cls.create(state.key)).encrypt(state.plaintext, state.aad);
      state.original = state.blob.slice();
      state.flips.clear();
      unsay();
      drawBlob();
    } catch (e) {
      if (e.i18n) say('bad', ...e.i18n);
      else say('bad', 'pg.error', { msg: e.message });
    }
  });
  dec.addEventListener('click', async () => {
    let key, blob, aadBytes, expected;
    try {
      key = readKey();
      if (state.mode === 'py') {
        try {
          blob = hexToBytes(pyBlob.value.replace(/\s+/g, ''));
        } catch {
          return say('bad', 'pg.badBlob');
        }
        aadBytes = readAad();
        expected = null;
      } else {
        if (!state.blob) return say('', 'pg.encFirst');
        blob = state.blob;
        aadBytes = state.aad;
        expected = state.plaintext;
      }
    } catch (e) {
      return e.i18n ? say('bad', ...e.i18n) : say('bad', 'pg.error', { msg: e.message });
    }
    try {
      const out = await (await spec().cls.create(key)).decrypt(blob, aadBytes);
      const same = !expected || equal(out, expected);
      say(same ? 'ok' : 'bad', same ? 'pg.ok' : 'pg.okChanged', { pt: pyRepr(out) });
    } catch (e) {
      if (e instanceof InvalidTag) say('ok', 'pg.invalid');
      else if (e instanceof PaddingError) say('warn', 'pg.padding');
      else say('bad', 'pg.error', { msg: e.message });
    }
  });
  resetBits.addEventListener('click', () => {
    if (state.original) state.blob = state.original.slice();
    state.flips.clear();
    unsay();
    drawBlob();
  });
  copyBlob.addEventListener('click', (e) => state.blob && copyText(bytesToHex(state.blob), e.currentTarget));

  encOnly.append(el('div', { class: 'field' }, ptLabel, pt));
  pyOnly.append(el('div', { class: 'field' }, pyBlobLabel, pyBlob), examples);
  mount(
    box,
    modeBox,
    el('div', { class: 'pg-controls' }, schemeBox, bitsBox),
    el('div', { class: 'field' }, el('div', { class: 'field-head' }, keyLabel, newKey), keyIn),
    encOnly,
    el('div', { class: 'field' }, aadLabel, aad, aadNote),
    pyOnly,
    el('div', { class: 'btn-row' }, enc, dec, resetBits, copyBlob),
    outcome,
    blobHead,
    blobInfo,
    bitWrap,
    blobBox,
    pyBox,
  );
  onLang(labels);
}

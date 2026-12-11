// Attack lab: the four security demos from demos.js, run live with WebCrypto, with a visual view
// and terminal output in the exact format of `python -m aes_compare demo <name>` (cli.js).
// Educational: every attack targets functions on this page only.
import { el, mount } from './dom.js';
import { addStrings, onLang, t } from './i18n.js';
import { equal, pyRepr, xor } from './bytes.js';
import { AesCbc, AesCbcHmac, AesGcm, IV_SIZE } from './schemes.js';
import { BF, NR, PO_SECRET, TM, bitFlipping, classify, flipBit, inject, layout, nonceReuse, paddingOracle } from './demos.js';
import { formatBitFlipping, formatNonceReuse, formatPaddingOracle, formatTamperMatrix } from './cli.js';
import { hex2, hexGrid, regionLegend, segmented } from './ui.js';
import { copyText } from './main.js';

addStrings({
  en: {
    'al.terminal': 'Terminal output (same format as the Python CLI)',
    'al.copyOut': 'Copy output',
    'al.live': 'Live in your browser with WebCrypto. Keys are random, so query counts and garbled bytes differ from the CI log.',
    'al.accepted': 'accepted',
    'al.detected': 'detected (InvalidTag)',
    'bf.sent': 'What the sender transmits: IV ‖ C1 ‖ C2 ‖ C3',
    'bf.edit': 'The attacker XORs {delta} (student ⊕ admin__) into IV bytes 5–11; no key needed',
    'bf.got': 'What AES-CBC decrypts, with no error',
    'bf.flip': 'One bit flipped in ciphertext block 1 (byte 1, mask 0x01)',
    'bf.block1': 'Plaintext block 1 becomes random: {n}/128 bits changed',
    'bf.block2': 'Plaintext block 2 changes in exactly that bit:',
    'bf.verdicts': 'The same edit against the three schemes',
    'po.speed': 'Speed',
    'po.real': 'Real time',
    'po.slow': 'Slow motion',
    'po.queries': 'Queries',
    'po.perByte': 'Per byte',
    'po.elapsed': 'Elapsed (s)',
    'po.block': 'Block {i}',
    'po.explain': 'Block {b}, byte {j}: X[{j}] = 0x{x} gives valid padding p = 0x{p}, so I[{j}] = X[{j}] ⊕ p = 0x{i}, and P[{j}] = I[{j}] ⊕ C{prev}[{j}] = 0x{i} ⊕ 0x{c} = 0x{v} ({ch}).',
    'po.signal': 'Signal test: one ciphertext byte set to its 255 other values; inputs accepted',
    'po.leaks': 'leaks padding validity',
    'po.noSignal': 'no signal: MAC/tag checked first',
    'po.hmac': 'Same attack against AES-256-CBC-HMAC-SHA256: failed after {q} queries, {n} bytes recovered.',
    'po.done': 'Recovered {n} bytes with {q} queries in {s} s.',
    'nr.p1': 'P1, known to the attacker',
    'nr.c1': 'C1 = P1 ⊕ keystream',
    'nr.c2': 'C2 = P2 ⊕ the same keystream',
    'nr.x': 'C1 ⊕ C2 = P1 ⊕ P2 (the keystream cancels out): {ok}',
    'nr.p2': 'P2 = (C1 ⊕ C2) ⊕ P1, recovered without the key',
    'nr.cbc': 'Contrast: AES-CBC with a repeated IV (three-block messages)',
    'nr.same': '{a} vs {b}: identical leading ciphertext blocks: {n} of {total}',
    'tm.region': 'Bit flipped in',
    'tm.first': 'first ciphertext byte',
    'tm.last': 'last ciphertext byte',
    'tm.cell.detected': 'detected',
    'tm.cell.accepted': 'accepted, corrupted plaintext',
    'tm.cell.padding': 'padding error',
    'tm.cell.na': 'n/a',
    'tm.cell.unchanged': 'accepted, plaintext unchanged',
    'tm.trials': 'Padding check on a garbled last block: {done} of {total} trials, {passed} passed ({rate})',
    'tm.expected': 'Expected about 1/255 = {rate}: a padding error is not integrity protection.',
  },
  sq: {
    'al.terminal': 'Rezultati në terminal (i njëjti format si CLI-ja e Python-it)',
    'al.copyOut': 'Kopjo rezultatin',
    'al.live': 'Live në shfletuesin tuaj me WebCrypto. Çelësat janë të rastësishëm, prandaj numri i pyetjeve dhe bajtët e dëmtuar ndryshojnë nga regjistri i CI-së.',
    'al.accepted': 'pranohet',
    'al.detected': 'zbulohet (InvalidTag)',
    'bf.sent': 'Çfarë dërgon dërguesi: IV ‖ C1 ‖ C2 ‖ C3',
    'bf.edit': 'Sulmuesi bën XOR {delta} (student ⊕ admin__) në bajtët 5–11 të IV-së; pa çelës',
    'bf.got': 'Çfarë dekripton AES-CBC, pa asnjë gabim',
    'bf.flip': 'Një bit i ndryshuar në bllokun 1 të tekstit të shifruar (bajti 1, maska 0x01)',
    'bf.block1': 'Blloku 1 i tekstit të hapur bëhet i rastësishëm: {n}/128 bite të ndryshuara',
    'bf.block2': 'Blloku 2 i tekstit të hapur ndryshon pikërisht në atë bit:',
    'bf.verdicts': 'I njëjti ndryshim kundër tri skemave',
    'po.speed': 'Shpejtësia',
    'po.real': 'Në kohë reale',
    'po.slow': 'Me ngadalë',
    'po.queries': 'Pyetje',
    'po.perByte': 'Për bajt',
    'po.elapsed': 'Koha (s)',
    'po.block': 'Blloku {i}',
    'po.explain': 'Blloku {b}, bajti {j}: X[{j}] = 0x{x} jep mbushje të vlefshme p = 0x{p}, prandaj I[{j}] = X[{j}] ⊕ p = 0x{i}, dhe P[{j}] = I[{j}] ⊕ C{prev}[{j}] = 0x{i} ⊕ 0x{c} = 0x{v} ({ch}).',
    'po.signal': 'Testi i sinjalit: një bajt i tekstit të shifruar merr 255 vlerat e tjera; hyrje të pranuara',
    'po.leaks': 'zbulon vlefshmërinë e mbushjes',
    'po.noSignal': 'pa sinjal: MAC-u/etiketa kontrollohet më parë',
    'po.hmac': 'I njëjti sulm kundër AES-256-CBC-HMAC-SHA256: dështoi pas {q} pyetjesh, {n} bajtë të rikuperuar.',
    'po.done': 'U rikuperuan {n} bajtë me {q} pyetje për {s} s.',
    'nr.p1': 'P1, i njohur nga sulmuesi',
    'nr.c1': 'C1 = P1 ⊕ rrjedha e çelësit',
    'nr.c2': 'C2 = P2 ⊕ e njëjta rrjedhë çelësi',
    'nr.x': 'C1 ⊕ C2 = P1 ⊕ P2 (rrjedha e çelësit anulohet): {ok}',
    'nr.p2': 'P2 = (C1 ⊕ C2) ⊕ P1, i rikuperuar pa çelës',
    'nr.cbc': 'Për krahasim: AES-CBC me IV të përsëritur (mesazhe me tri blloqe)',
    'nr.same': '{a} kundrejt {b}: blloqe fillestare identike të tekstit të shifruar: {n} nga {total}',
    'tm.region': 'Biti i ndryshuar në',
    'tm.first': 'bajti i parë i tekstit të shifruar',
    'tm.last': 'bajti i fundit i tekstit të shifruar',
    'tm.cell.detected': 'zbulohet',
    'tm.cell.accepted': 'pranohet, tekst i hapur i dëmtuar',
    'tm.cell.padding': 'gabim mbushjeje',
    'tm.cell.na': 's’ka',
    'tm.cell.unchanged': 'pranohet, tekst i hapur i pandryshuar',
    'tm.trials': 'Kontrolli i mbushjes për një bllok të fundit të dëmtuar: {done} nga {total} prova, {passed} kaluan ({rate})',
    'tm.expected': 'Pritet rreth 1/255 = {rate}: një gabim mbushjeje nuk është mbrojtje e integritetit.',
  },
});

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const pct = (x) => `${(100 * x).toFixed(2)}%`;
const chr = (b) => (b >= 0x20 && b < 0x7f ? `'${String.fromCharCode(b)}'` : `\\x${hex2(b)}`);

// demos.js keeps its blobs private; to draw the real bytes, record the AES-CBC blob produced for
// `plaintext` while a demo runs (same run, same key), then restore the original method.
async function withCapturedCbcBlob(plaintext, fn) {
  const original = AesCbc.prototype.encrypt;
  let blob = null;
  AesCbc.prototype.encrypt = async function capture(pt, aad) {
    const out = await original.call(this, pt, aad);
    if (!blob && equal(pt, plaintext)) blob = out;
    return out;
  };
  try {
    return await fn(() => blob);
  } finally {
    AesCbc.prototype.encrypt = original;
  }
}

// Shared frame for one demo: Run button, extra controls, visual area, terminal and live note.
function frame(mountPoint, { id, controls = [], onRun }) {
  const run = el('button', { type: 'button', class: 'btn btn-primary' });
  const status = el('p', { class: 'demo-status', role: 'status', 'aria-live': 'polite' });
  const viz = el('div', { class: 'demo-viz', 'aria-live': 'off' });
  const code = el('code', { id: `term-${id}` });
  const pre = el('pre', { class: 'terminal', tabindex: '0' }, code);
  const copy = el('button', { type: 'button', class: 'btn btn-small', onclick: (e) => copyText(code.textContent, e.currentTarget) }, el('span', { class: 'btn-label' }));
  const termHead = el('div', { class: 'term-head' }, el('span', {}), copy);
  const term = el('div', { class: 'term', hidden: true }, termHead, pre);
  const note = el('p', { class: 'muted small' });
  let ran = false;
  let busy = false;
  let redraw = null;
  const setRedraw = (fn) => { redraw = fn; fn(); };
  document.addEventListener('langchange', () => redraw?.());
  const label = () => {
    run.textContent = t(busy ? 'common.running' : ran ? 'common.runAgain' : 'common.run');
    run.disabled = busy;
    copy.firstChild.textContent = t('al.copyOut');
    termHead.firstChild.textContent = t('al.terminal');
    note.textContent = t('al.live');
  };
  run.addEventListener('click', async () => {
    busy = true;
    label();
    viz.setAttribute('aria-busy', 'true');
    try {
      const text = await onRun({ viz, status, setRedraw });
      if (text) {
        code.textContent = text;
        term.hidden = false;
      }
      ran = true;
    } catch (error) {
      status.textContent = error.name === 'AbortError' ? t('common.stopped') : `${error.name}: ${error.message}`;
    } finally {
      busy = false;
      viz.removeAttribute('aria-busy');
      label();
    }
  });
  mount(mountPoint, el('div', { class: 'demo-controls' }, run, controls), status, viz, term, note);
  onLang(label);
  return { setBusyLabel: label };
}

const legend = (...regions) => regionLegend(regions.map((r) => [r, t(`r.${r}`)]));
const caption = (text) => el('p', { class: 'viz-caption' }, text);
function verdicts(items) {
  return el('ul', { class: 'verdicts' }, items.map(([name, detected]) => el('li', { class: detected ? 'ok' : 'bad' }, el('span', { 'aria-hidden': 'true' }, detected ? '✓ ' : '✗ '), el('strong', {}, name), ': ', t(detected ? 'al.detected' : 'al.accepted'))));
}

// ---- Demo 1: bit flipping --------------------------------------------------------------------------------
function initBitFlipping(box) {
  frame(box, {
    id: 'bitflip',
    onRun: async ({ viz, status, setRedraw }) => {
      status.textContent = '';
      const r = await withCapturedCbcBlob(BF.MESSAGE, async (blob) => ({ result: await bitFlipping(), blob: blob() }));
      const { result, blob } = r;
      const forged = inject(blob, BF.OFFSET);
      const delta = xor(BF.ORIGINAL, BF.REPLACEMENT);
      const edited = new Set([5, 6, 7, 8, 9, 10, 11]);
      const p = result.propagation;
      const changed1 = new Set([...p.block1Before].map((b, i) => (b !== p.block1After[i] ? i : -1)).filter((i) => i >= 0));
      const changed2 = new Set([...p.block2Before].map((b, i) => (b !== p.block2After[i] ? i : -1)).filter((i) => i >= 0));
      const region = (i) => (i < IV_SIZE ? 'iv' : 'ct');
      const draw = () =>
        mount(
          viz,
          legend('iv', 'ct', 'changed'),
          caption(t('bf.sent')),
          hexGrid(blob, { label: t('bf.sent'), region }),
          caption(t('bf.edit', { delta: Array.from(delta, hex2).join(' ') })),
          hexGrid(forged, { label: t('bf.edit', { delta: '' }), region, changed: edited }),
          caption(t('bf.got')),
          hexGrid(result.cbc.forgedPlaintext, { label: t('bf.got'), text: true, changed: edited, region: () => 'pt' }),
          caption(t('bf.flip')),
          caption(t('bf.block1', { n: p.block1BitsChanged })),
          hexGrid(p.block1After, { label: t('bf.block1', { n: p.block1BitsChanged }), text: true, changed: changed1, region: () => 'pt' }),
          caption(t('bf.block2')),
          el('div', { class: 'before-after' }, hexGrid(p.block2Before, { label: 'before', text: true, region: () => 'pt' }), el('span', { class: 'arrow', 'aria-hidden': 'true' }, '→'), hexGrid(p.block2After, { label: 'after', text: true, changed: changed2, region: () => 'pt' })),
          caption(t('bf.verdicts')),
          verdicts([['AES-256-CBC', !result.cbc.accepted], ['AES-256-CBC-HMAC-SHA256', result.cbcHmac.detected], ['AES-256-GCM', result.gcm.detected]]),
        );
      setRedraw(draw);
      return formatBitFlipping(result);
    },
  });
}

// ---- Demo 2: padding oracle -------------------------------------------------------------------------------
function initPaddingOracle(box) {
  let speed = 'real';
  let controller = null;
  const stop = el('button', { type: 'button', class: 'btn', disabled: true, onclick: () => controller?.abort() });
  const speedBox = el('span', { class: 'speed' });
  onLang(() => {
    stop.textContent = t('common.stop');
    mount(speedBox, segmented(t('po.speed'), [['real', t('po.real')], ['slow', t('po.slow')]], speed, (v) => { speed = v; }));
  });
  frame(box, {
    id: 'oracle',
    controls: [stop, speedBox],
    onRun: async ({ viz, status, setRedraw }) => {
      controller = new AbortController();
      stop.disabled = false;
      const blocks = Math.ceil((PO_SECRET.length + 1) / 16);
      const plain = Array.from({ length: blocks }, () => new Array(16).fill(null));
      const counters = { queries: 0, done: 0, delay: 0, start: performance.now(), blockBase: 0 };
      const counterEls = { q: el('span', { class: 'num' }, '0'), b: el('span', { class: 'num' }, '–'), s: el('span', { class: 'num' }, '0.00') };
      const head = el('div', {});
      const strips = el('div', { class: 'strips' });
      const explain = el('p', { class: 'explain mono small' });
      const after = el('div', {});
      let lastByte = null; // the numbers behind the explain line, kept so a language switch can re-render it
      const drawHead = () =>
        mount(
          head,
          legend('recovered'),
          el('dl', { class: 'counters' }, el('div', {}, el('dt', {}, t('po.queries')), el('dd', {}, counterEls.q)), el('div', {}, el('dt', {}, t('po.perByte')), el('dd', {}, counterEls.b)), el('div', {}, el('dt', {}, t('po.elapsed')), el('dd', {}, counterEls.s))),
        );
      const drawExplain = () => {
        if (lastByte) explain.textContent = t('po.explain', lastByte);
      };
      const drawStrips = () =>
        mount(
          strips,
          plain.map((row, b) =>
            el(
              'div',
              { class: 'strip' },
              el('span', { class: 'strip-label' }, t('po.block', { i: b + 1 })),
              el('span', { class: 'strip-cells', role: 'img', 'aria-label': `${t('po.block', { i: b + 1 })}: ${row.map((v) => (v === null ? '?' : hex2(v))).join(' ')}` },
                row.map((v, j) => el('span', { class: `cell${v === null ? ' unknown' : ' r-recovered'}`, 'aria-hidden': 'true' }, v === null ? el('span', { class: 'cell-hex' }, '··') : [el('span', { class: 'cell-hex' }, hex2(v)), el('span', { class: 'cell-chr' }, v >= 0x20 && v < 0x7f ? String.fromCharCode(v) : '·')]))),
            ),
          ),
        );
      const drawCounters = () => {
        counterEls.q.textContent = counters.queries.toLocaleString('en-US');
        counterEls.b.textContent = counters.done ? (counters.queries / counters.done).toFixed(1) : '–';
        counterEls.s.textContent = ((performance.now() - counters.start - counters.delay) / 1000).toFixed(2);
      };
      mount(viz, head, strips, explain, after);
      setRedraw(() => {
        drawHead();
        drawStrips();
        drawExplain();
      });
      status.textContent = '';
      try {
        const result = await withCapturedCbcBlob(PO_SECRET, (getBlob) =>
          paddingOracle({
            signal: controller.signal,
            onByte: async ({ position: j, intermediate, queries, block }) => {
              const blob = getBlob();
              const prev = blob.subarray(block * 16, block * 16 + 16);
              for (let k = j; k < 16; k++) plain[block][k] = intermediate[k] ^ prev[k];
              counters.queries = counters.blockBase + queries;
              counters.done += 1;
              const pad = 16 - j;
              const v = plain[block][j];
              lastByte = { b: block + 1, j, x: hex2(intermediate[j] ^ pad), p: hex2(pad), i: hex2(intermediate[j]), prev: block, c: hex2(prev[j]), v: hex2(v), ch: chr(v) };
              drawExplain();
              drawStrips();
              drawCounters();
              if (speed === 'slow') {
                const before = performance.now();
                await sleep(110);
                counters.delay += performance.now() - before;
              }
            },
            onBlock: ({ queries }) => {
              counters.blockBase += queries;
            },
          }),
        );
        result.cbc.seconds = Math.max(0, result.cbc.seconds - counters.delay / 1000);
        counters.queries = result.cbc.queries;
        drawCounters();
        counterEls.s.textContent = result.cbc.seconds.toFixed(2);
        const drawAfter = () =>
          mount(
            after,
            el('p', { class: 'result-line' }, t('po.done', { n: result.cbc.recovered.length, q: result.cbc.queries.toLocaleString('en-US'), s: result.cbc.seconds.toFixed(2) }), ' ', el('code', {}, pyRepr(result.cbc.recovered))),
            caption(t('po.signal')),
            el('ul', { class: 'verdicts' }, Object.entries(result.signal).map(([name, n]) => el('li', { class: n ? 'bad' : 'ok' }, el('strong', {}, name), `: ${n} (${t(n ? 'po.leaks' : 'po.noSignal')})`))),
            el('p', { class: 'result-line' }, t('po.hmac', { q: result.cbcHmac.queries, n: result.cbcHmac.recoveredBytes })),
          );
        setRedraw(() => {
          drawHead();
          drawStrips();
          drawExplain();
          drawAfter();
        });
        return formatPaddingOracle(result);
      } finally {
        stop.disabled = true;
      }
    },
  });
}

// ---- Demo 3: nonce reuse ------------------------------------------------------------------------------------
function initNonceReuse(box) {
  frame(box, {
    id: 'nonce',
    onRun: async ({ viz, status, setRedraw }) => {
      status.textContent = '';
      const r = await nonceReuse();
      const g = r.gcm;
      const c = r.cbc;
      const sameBlocks = (a, b) => {
        const s = new Set();
        for (let i = 0; i < a.length; i += 16) {
          if (!equal(a.subarray(i, i + 16), b.subarray(i, i + 16))) break;
          for (let k = i; k < i + 16; k++) s.add(k);
        }
        return s;
      };
      const ab = sameBlocks(c.ca, c.cb);
      const draw = () =>
        mount(
          viz,
          legend('ct', 'recovered', 'same'),
          caption(t('nr.p1')),
          hexGrid(NR.KNOWN, { label: t('nr.p1'), text: true, region: () => 'pt' }),
          caption(t('nr.c1')),
          hexGrid(g.c1, { label: t('nr.c1') }),
          caption(t('nr.c2')),
          hexGrid(g.c2, { label: t('nr.c2') }),
          caption(t('nr.x', { ok: g.ciphertextXorEqualsPlaintextXor ? 'True' : 'False' })),
          hexGrid(g.xor, { label: 'C1 ⊕ C2' }),
          caption(t('nr.p2')),
          hexGrid(g.recovered, { label: t('nr.p2'), text: true, region: () => 'recovered' }),
          el('h4', { class: 'viz-subhead' }, t('nr.cbc')),
          caption(t('nr.same', { a: pyRepr(NR.CBC_A), b: pyRepr(NR.CBC_B), n: c.sameFirstBlockIdentical, total: c.blocks })),
          el('div', { class: 'pair' }, hexGrid(c.ca, { label: 'A', region: (i) => (ab.has(i) ? 'same' : 'ct') }), hexGrid(c.cb, { label: 'B', region: (i) => (ab.has(i) ? 'same' : 'ct') })),
          caption(t('nr.same', { a: pyRepr(NR.CBC_A), b: pyRepr(NR.CBC_C), n: c.differentFirstBlockIdentical, total: c.blocks })),
          el('div', { class: 'pair' }, hexGrid(c.ca, { label: 'A' }), hexGrid(c.cc, { label: 'C' })),
        );
      setRedraw(draw);
      return formatNonceReuse(r);
    },
  });
}

// ---- Demo 4: tamper matrix ---------------------------------------------------------------------------------
// The same steps as tamperMatrix() in demos.js, built from its exported helpers so that every cell can be
// shown as soon as it is known.
const CELL = { [TM.DETECTED]: ['ok', '✓', 'tm.cell.detected'], [TM.ACCEPTED]: ['bad', '✗', 'tm.cell.accepted'], [TM.PADDING_ERROR]: ['warn', '!', 'tm.cell.padding'], [TM.NOT_APPLICABLE]: ['na', '–', 'tm.cell.na'], 'accepted, plaintext unchanged': ['warn', '!', 'tm.cell.unchanged'] };

const REGION_KEY = { 'IV / nonce': 'r.iv', 'first ciphertext byte': 'tm.first', 'last ciphertext byte': 'tm.last', tag: 'r.tag' };

function initTamperMatrix(box) {
  frame(box, {
    id: 'tamper',
    onRun: async ({ viz, status, setRedraw }) => {
      status.textContent = '';
      const key = () => crypto.getRandomValues(new Uint8Array(32));
      const schemes = [await AesCbc.create(key()), await AesCbcHmac.create(key()), await AesGcm.create(key())];
      const matrix = Object.fromEntries(schemes.map((s) => [s.name, {}]));
      const table = el('div', { class: 'table-wrap' });
      const progress = el('progress', { max: String(TM.TRIALS), value: '0' });
      const trialText = el('p', { class: 'small' });
      const expected = el('p', { class: 'small muted' });
      const drawTable = () =>
        mount(
          table,
          el(
            'table',
            { class: 'matrix' },
            el('thead', {}, el('tr', {}, el('th', { scope: 'col' }, t('tm.region')), schemes.map((s) => el('th', { scope: 'col' }, s.name)))),
            el('tbody', {}, TM.REGIONS.map((region) => el('tr', {}, el('th', { scope: 'row' }, t(REGION_KEY[region])), schemes.map((s) => {
              const v = matrix[s.name][region];
              if (v === undefined) return el('td', { class: 'pending' }, '…');
              const [cls, icon, k] = CELL[v] || ['na', '?', v];
              return el('td', { class: `cell-${cls}` }, el('span', { 'aria-hidden': 'true' }, `${icon} `), t(k));
            })))),
          ),
        );
      mount(viz, table, progress, trialText, expected);
      drawTable();
      for (const scheme of schemes) {
        const blob = await scheme.encrypt(TM.MESSAGE);
        for (const [region, index] of Object.entries(layout(scheme, blob))) {
          matrix[scheme.name][region] = index === null ? TM.NOT_APPLICABLE : await classify(scheme, flipBit(blob, index), TM.MESSAGE);
          drawTable();
          await sleep(60);
        }
      }
      const cbc = schemes[0];
      let passed = 0;
      for (let i = 0; i < TM.TRIALS; i++) {
        const blob = await cbc.encrypt(TM.MESSAGE); // fresh IV every time
        if ((await classify(cbc, flipBit(blob, blob.length - 1), TM.MESSAGE)) === TM.ACCEPTED) passed++;
        if ((i + 1) % 64 === 0) {
          progress.value = i + 1;
          trialText.textContent = t('tm.trials', { done: (i + 1).toLocaleString('en-US'), total: TM.TRIALS.toLocaleString('en-US'), passed, rate: pct(passed / (i + 1)) });
        }
      }
      const result = { matrix, paddingCheck: { trials: TM.TRIALS, passed, rate: passed / TM.TRIALS, expectedRate: TM.EXPECTED_PADDING_PASS_RATE } };
      const drawStats = () => {
        drawTable();
        trialText.textContent = t('tm.trials', { done: TM.TRIALS.toLocaleString('en-US'), total: TM.TRIALS.toLocaleString('en-US'), passed, rate: pct(result.paddingCheck.rate) });
        expected.textContent = t('tm.expected', { rate: pct(TM.EXPECTED_PADDING_PASS_RATE) });
      };
      setRedraw(drawStats);
      return formatTamperMatrix(result);
    },
  });
}

export async function init(section) {
  const demos = { bitflip: initBitFlipping, oracle: initPaddingOracle, nonce: initNonceReuse, tamper: initTamperMatrix };
  for (const [id, start] of Object.entries(demos)) {
    const mountPoint = section.querySelector(`#demo-${id} [data-mount]`);
    if (mountPoint) start(mountPoint);
  }
}

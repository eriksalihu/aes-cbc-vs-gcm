// Self-test view: runs selftest.js (the same checks CI runs under Node) in the visitor's browser.
import { el, mount } from './dom.js';
import { addStrings, t } from './i18n.js';
import { runSelfTest } from './selftest.js';

addStrings({
  en: {
    'st.running': 'Running the known-answer checks in this browser…',
    'st.chipOk': '✓ {ok}/{total} known-answer checks passed in this browser',
    'st.chipFail': '✗ {ok}/{total} known-answer checks passed in this browser: see Verify',
    'st.summary': '{ok} of {total} checks passed in {ms} ms.',
    'st.error': 'The self-test could not run: {error}',
    'st.group.NIST SP 800-38A F.2': 'NIST SP 800-38A F.2 (AES-CBC)',
    'st.group.McGrew–Viega GCM': 'McGrew–Viega test cases (AES-GCM)',
    'st.group.Python interop': 'Python interop: blobs made by the aes_compare package',
    'st.group.From scratch vs WebCrypto': 'From-scratch modes vs WebCrypto on random inputs',
    'st.pass': 'passed',
    'st.failLabel': 'failed',
  },
  sq: {
    'st.running': 'Duke ekzekutuar kontrollet me përgjigje të njohur në këtë shfletues…',
    'st.chipOk': '✓ {ok}/{total} kontrolle me përgjigje të njohur kaluan në këtë shfletues',
    'st.chipFail': '✗ {ok}/{total} kontrolle me përgjigje të njohur kaluan në këtë shfletues: shihni Verifikimin',
    'st.summary': '{ok} nga {total} kontrolle kaluan për {ms} ms.',
    'st.error': 'Vetëtestimi nuk u ekzekutua dot: {error}',
    'st.group.NIST SP 800-38A F.2': 'NIST SP 800-38A F.2 (AES-CBC)',
    'st.group.McGrew–Viega GCM': 'Rastet e testimit McGrew–Viega (AES-GCM)',
    'st.group.Python interop': 'Ndërveprimi me Python: blob-e të krijuara nga paketa aes_compare',
    'st.group.From scratch vs WebCrypto': 'Mënyrat nga e para kundrejt WebCrypto me hyrje të rastësishme',
    'st.pass': 'kaloi',
    'st.failLabel': 'dështoi',
  },
});

let state = { results: null, ms: 0, error: null, running: false };

function renderChip() {
  const chip = document.getElementById('selftest-chip');
  if (!chip) return;
  chip.hidden = false;
  const { results, running, error } = state;
  chip.classList.remove('ok', 'fail');
  if (running || (!results && !error)) {
    chip.textContent = t('st.running');
    return;
  }
  if (error) {
    chip.classList.add('fail');
    chip.textContent = t('st.error', { error });
    return;
  }
  const ok = results.filter((r) => r.ok).length;
  const allOk = ok === results.length;
  chip.classList.add(allOk ? 'ok' : 'fail');
  mount(chip, el('a', { href: '#verify' }, t(allOk ? 'st.chipOk' : 'st.chipFail', { ok, total: results.length })));
}

function renderList() {
  const box = document.getElementById('selftest');
  if (!box) return;
  const { results, ms, error, running } = state;
  const again = el('button', { type: 'button', class: 'btn', onclick: () => run(), disabled: running }, t(running ? 'common.running' : 'common.runAgain'));
  if (error) {
    mount(box, el('p', { class: 'notice notice-warn' }, t('st.error', { error })), again);
    return;
  }
  if (!results) {
    mount(box, el('p', { class: 'muted', 'aria-busy': 'true' }, t('st.running')));
    return;
  }
  const groups = new Map();
  for (const r of results) {
    if (!groups.has(r.group)) groups.set(r.group, []);
    groups.get(r.group).push(r);
  }
  const ok = results.filter((r) => r.ok).length;
  mount(
    box,
    el('p', { class: 'selftest-summary', role: 'status' }, t('st.summary', { ok, total: results.length, ms: Math.round(ms) })),
    [...groups.entries()].map(([group, list]) =>
      el(
        'details',
        { class: 'selftest-group', open: list.some((r) => !r.ok) },
        el('summary', {}, `${list.every((r) => r.ok) ? '✓' : '✗'} ${t(`st.group.${group}`)} (${list.filter((r) => r.ok).length}/${list.length})`),
        el(
          'ul',
          { class: 'checks' },
          list.map((r) =>
            el(
              'li',
              { class: r.ok ? 'ok' : 'fail' },
              el('span', { class: 'check-mark', 'aria-label': t(r.ok ? 'st.pass' : 'st.failLabel') }, r.ok ? '✓' : '✗'),
              ' ',
              el('span', { class: 'mono' }, r.id),
              r.detail ? el('span', { class: 'check-detail' }, ` ${r.detail}`) : null,
            ),
          ),
        ),
      ),
    ),
    again,
  );
}

function render() {
  renderChip();
  renderList();
}

async function run(ctx = run.ctx) {
  if (state.running) return;
  state = { ...state, running: true };
  render();
  try {
    const vectors = await ctx.data.vectors();
    const start = performance.now();
    const results = await runSelfTest(vectors);
    state = { results, ms: performance.now() - start, error: null, running: false };
  } catch (error) {
    state = { results: null, ms: 0, error: `${error.name}: ${error.message}`, running: false };
  }
  render();
}

export async function init(ctx) {
  run.ctx = ctx;
  document.addEventListener('langchange', render);
  await run(ctx);
}

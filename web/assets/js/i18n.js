// Interface strings in English and Albanian, t(key, vars) and the language switch.
// Static text lives in index.html as data-l="en" / data-l="sq" pairs; this module covers the
// text that scripts write. Each section module registers its own strings with addStrings().
const STRINGS = { en: {}, sq: {} };

export function addStrings(table) {
  for (const lang of ['en', 'sq']) Object.assign(STRINGS[lang], table[lang]);
}

export const getLang = () => (document.documentElement.dataset.lang === 'sq' ? 'sq' : 'en');

// t('demo.queries', { n: 42 }) -> the string for the current language with {n} replaced.
export function t(key, vars = {}) {
  const s = STRINGS[getLang()][key] ?? STRINGS.en[key] ?? key;
  return s.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m));
}

addStrings({
  en: {
    'meta.title': 'AES-CBC vs AES-GCM: practical implementation and comparison',
    'meta.desc':
      'Interactive companion to a UBT Cryptography project: AES-CBC, AES-CBC-HMAC and AES-GCM benchmarks, live attacks and step-through modes in your browser.',
    'theme.system': 'Theme: system',
    'theme.light': 'Theme: light',
    'theme.dark': 'Theme: dark',
    'theme.next': '{current}. Switch to {next}.',
    'theme.short.system': 'Auto',
    'theme.short.light': 'Light',
    'theme.short.dark': 'Dark',
    'nav.open': 'Open the section menu',
    'nav.close': 'Close the section menu',
    'copy.copy': 'Copy',
    'copy.done': 'Copied',
    'copy.fail': 'Copy failed: select the text and copy it yourself',
    'load.fail': 'Could not load {what}.',
    'load.fallback': 'The files are also on GitHub:',
    'nocrypto':
      'This part needs WebCrypto (crypto.subtle), which your browser only offers on secure (HTTPS) pages. Open https://eriksalihu.github.io/aes-cbc-vs-gcm/ in a current browser.',
    'build.line': 'Built from commit {sha} · Pages run #{run} · {date}',
    'common.run': 'Run',
    'common.runAgain': 'Run again',
    'common.stop': 'Stop',
    'common.reset': 'Reset',
    'common.random': 'Random',
    'common.bytes': '{n} bytes',
    'common.showTable': 'Show as table',
    'common.hideTable': 'Hide table',
    'common.running': 'Running…',
    'common.stopped': 'Stopped.',
  },
  sq: {
    'meta.title': 'Implementimi dhe Krahasimi Praktik i AES-CBC dhe AES-GCM',
    'meta.desc':
      'Shoqëruesi interaktiv i një projekti të lëndës Kriptografi në UBT: matje të performancës për AES-CBC, AES-CBC-HMAC dhe AES-GCM, sulme live dhe mënyrat hap pas hapi në shfletuesin tuaj.',
    'theme.system': 'Tema: e sistemit',
    'theme.light': 'Tema: e çelët',
    'theme.dark': 'Tema: e errët',
    'theme.next': '{current}. Kalo te {next}.',
    'theme.short.system': 'Auto',
    'theme.short.light': 'E çelët',
    'theme.short.dark': 'E errët',
    'nav.open': 'Hap menynë e seksioneve',
    'nav.close': 'Mbyll menynë e seksioneve',
    'copy.copy': 'Kopjo',
    'copy.done': 'U kopjua',
    'copy.fail': 'Kopjimi dështoi: zgjidhni tekstin dhe kopjojeni vetë',
    'load.fail': 'Nuk u ngarkua dot {what}.',
    'load.fallback': 'Skedarët janë edhe në GitHub:',
    'nocrypto':
      'Kjo pjesë kërkon WebCrypto (crypto.subtle), që shfletuesi e ofron vetëm në faqe të sigurta (HTTPS). Hapeni https://eriksalihu.github.io/aes-cbc-vs-gcm/ në një shfletues të përditësuar.',
    'build.line': 'Ndërtuar nga commit-i {sha} · ekzekutimi i Pages #{run} · {date}',
    'common.run': 'Ekzekuto',
    'common.runAgain': 'Ekzekuto përsëri',
    'common.stop': 'Ndalo',
    'common.reset': 'Rivendos',
    'common.random': 'I rastësishëm',
    'common.bytes': '{n} bajtë',
    'common.showTable': 'Shfaq si tabelë',
    'common.hideTable': 'Fshih tabelën',
    'common.running': 'Duke u ekzekutuar…',
    'common.stopped': 'U ndal.',
  },
});

// Applies a language to the document: <html lang>, the title, the meta description and the URL.
export function setLang(lang, { save = true, updateUrl = true } = {}) {
  if (lang !== 'en' && lang !== 'sq') return;
  const root = document.documentElement;
  const changed = root.dataset.lang !== lang;
  root.dataset.lang = lang;
  root.lang = lang;
  document.title = t('meta.title');
  document.querySelector('meta[name="description"]')?.setAttribute('content', t('meta.desc'));
  if (save) {
    try {
      localStorage.setItem('lang', lang);
    } catch {
      // storage can be unavailable; the choice still applies to this page
    }
  }
  if (updateUrl) {
    const url = new URL(location.href);
    url.searchParams.set('lang', lang);
    history.replaceState(history.state, '', url);
  }
  if (changed) document.dispatchEvent(new CustomEvent('langchange', { detail: { lang } }));
}

// Re-renders `fn` now and after every language switch.
export function onLang(fn) {
  fn();
  document.addEventListener('langchange', fn);
}

// Classic (non-module) script in <head>: applies the saved theme and the initial language before
// the first paint, so the page never flashes the wrong theme or language.
(() => {
  const root = document.documentElement;
  let theme = 'system';
  let lang = null;
  try {
    theme = localStorage.getItem('theme') || 'system';
    lang = localStorage.getItem('lang');
  } catch {
    // storage can be unavailable (privacy modes); keep the defaults
  }
  const fromUrl = new URLSearchParams(location.search).get('lang');
  if (fromUrl === 'en' || fromUrl === 'sq') lang = fromUrl;
  if (lang !== 'en' && lang !== 'sq')
    lang = (navigator.language || '').toLowerCase().startsWith('sq') ? 'sq' : 'en';
  root.dataset.theme = theme;
  root.dataset.lang = lang;
  root.lang = lang;
})();

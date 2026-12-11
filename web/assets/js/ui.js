// Shared widgets: the hex byte grid, region legends and segmented controls.
// The hex byte grid used across the page: 16 cells per row in groups of 4, monospace, with byte
// regions shown by colour token AND outline style AND a text legend (never colour alone).
import { el } from './dom.js';
import { addStrings, t } from './i18n.js';

addStrings({
  en: {
    'grid.byte': 'byte {i}: {v}',
    'grid.changed': 'changed',
    'r.iv': 'IV / nonce',
    'r.ct': 'ciphertext',
    'r.pad': 'padding',
    'r.tag': 'tag',
    'r.changed': 'changed by the attacker',
    'r.recovered': 'recovered without the key',
    'r.same': 'identical block',
    'r.pt': 'plaintext',
    'r.flipped': 'bit flipped by you',
  },
  sq: {
    'grid.byte': 'bajti {i}: {v}',
    'grid.changed': 'i ndryshuar',
    'r.iv': 'IV / nonce',
    'r.ct': 'teksti i shifruar',
    'r.pad': 'mbushja',
    'r.tag': 'etiketa',
    'r.changed': 'i ndryshuar nga sulmuesi',
    'r.recovered': 'i rikuperuar pa çelës',
    'r.same': 'bllok identik',
    'r.pt': 'teksti i hapur',
    'r.flipped': 'bit i ndryshuar nga ju',
  },
});

export const hex2 = (b) => b.toString(16).padStart(2, '0');
const printable = (b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '·');

// opts: { label, offset = 0, region(i) -> class suffix, text: show ASCII under hex, onClick(i), changed: Set,
//         title(i) }
export function hexGrid(bytes, opts = {}) {
  const { offset = 0, region = () => 'ct', text = false, onClick, changed = new Set(), title } = opts;
  const rows = [];
  for (let start = 0; start < bytes.length; start += 16) {
    const cells = [];
    for (let i = start; i < Math.min(bytes.length, start + 16); i++) {
      const cls = `cell r-${region(i)}${changed.has(i) ? ' r-changed' : ''}`;
      const content = text
        ? [el('span', { class: 'cell-hex' }, hex2(bytes[i])), el('span', { class: 'cell-chr' }, printable(bytes[i]))]
        : hex2(bytes[i]);
      cells.push(
        onClick
          ? el('button', { type: 'button', class: cls, 'data-i': i, 'aria-label': t('grid.byte', { i, v: hex2(bytes[i]) }) + (changed.has(i) ? `, ${t('grid.changed')}` : ''), title: title?.(i), onclick: () => onClick(i) }, content)
          : el('span', { class: cls, title: title?.(i) }, content),
      );
    }
    rows.push(el('div', { class: 'hexrow' }, el('span', { class: 'hexoff', 'aria-hidden': 'true' }, String(offset + start).padStart(3, '0')), el('span', { class: 'hexcells' }, cells)));
  }
  return el(
    'div',
    onClick
      ? { class: `hexgrid${text ? ' with-text' : ''}`, role: 'group', 'aria-label': opts.label || '' }
      : { class: `hexgrid${text ? ' with-text' : ''}`, role: 'img', 'aria-label': `${opts.label || ''}: ${Array.from(bytes, hex2).join(' ')}` },
    rows,
  );
}

// Legend chips: [[region, label], ...]
export function regionLegend(items) {
  return el('div', { class: 'region-legend' }, items.map(([r, label]) => el('span', { class: `key key-${r}` }, label)));
}

// Segmented control: buttons with aria-pressed; onChange(value).
export function segmented(label, options, value, onChange) {
  const group = el('div', { class: 'segmented', role: 'group', 'aria-label': label });
  const buttons = options.map(([v, text], i) =>
    el('button', { type: 'button', 'aria-pressed': String(v === value), onclick: () => {
      buttons.forEach((b, k) => b.setAttribute('aria-pressed', String(k === i)));
      onChange(v);
    } }, text),
  );
  group.append(...buttons);
  return group;
}

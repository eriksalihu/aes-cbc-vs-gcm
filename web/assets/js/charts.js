// SVG and HTML chart components. Pure DOM (no innerHTML, no inline style attributes: the CSP blocks
// them); sizes are set through the CSSOM. Series are told apart by colour, marker, dash and label.
import { el, mount } from './dom.js';
import { onLang, t } from './i18n.js';

const MARKERS = { CBC: 'circle', 'CBC-HMAC-SHA256': 'square', GCM: 'triangle' };
export const MODE_CLASS = { CBC: 'cbc', 'CBC-HMAC-SHA256': 'hmac', GCM: 'gcm' };
export const fmtAxis = (v) => (v >= 1 ? Math.round(v).toLocaleString('en-US') : String(Number(v.toPrecision(2))));

function markerShape(kind, x, y, cls) {
  if (kind === 'square') return el('rect', { x: x - 4, y: y - 4, width: 8, height: 8, class: cls });
  if (kind === 'triangle') return el('polygon', { points: `${x},${y - 5.5} ${x + 5},${y + 3.5} ${x - 5},${y + 3.5}`, class: cls });
  return el('circle', { cx: x, cy: y, r: 4.5, class: cls });
}

// Table from { columns, rows, numeric }, optionally sortable by clicking a column header.
export function sortableTable(host, getTable, { sortable = true } = {}) {
  let sort = { col: -1, dir: 1 };
  const draw = () => {
    const { columns, rows, numeric = [] } = getTable();
    const sorted = [...rows];
    if (sortable && sort.col >= 0) {
      const num = numeric.includes(sort.col);
      const key = (r) => (num ? Number(String(r[sort.col]).replace(/[^\d.-]/g, '')) : String(r[sort.col]));
      sorted.sort((a, b) => (key(a) > key(b) ? 1 : key(a) < key(b) ? -1 : 0) * sort.dir);
    }
    const head = columns.map((c, i) =>
      el(
        'th',
        { scope: 'col', class: numeric.includes(i) ? 'num' : '', 'aria-sort': sortable && sort.col === i ? (sort.dir > 0 ? 'ascending' : 'descending') : null },
        sortable
          ? el('button', { type: 'button', class: 'th-sort', onclick: () => { sort = { col: i, dir: sort.col === i ? -sort.dir : 1 }; draw(); } }, c)
          : c,
      ),
    );
    const body = sorted.map((r) => el('tr', {}, r.map((cell, i) => el(i ? 'td' : 'th', { class: numeric.includes(i) ? 'num' : '', scope: i ? null : 'row' }, cell))));
    mount(host, el('div', { class: 'table-wrap' }, el('table', { class: 'data' }, el('thead', {}, el('tr', {}, head)), el('tbody', {}, body))));
  };
  draw();
  return { redraw: draw };
}

// A "Show as table" toggle plus the table, built from getTable() = { columns, rows, numeric }.
export function tableToggle(host, getTable, options = {}) {
  const box = el('div', { class: 'chart-table', hidden: true });
  const button = el('button', { type: 'button', class: 'btn btn-small', 'aria-expanded': 'false' });
  let open = false;
  let table = null;
  const draw = () => {
    button.textContent = t(open ? 'common.hideTable' : 'common.showTable');
    button.setAttribute('aria-expanded', String(open));
    box.hidden = !open;
    if (!open) return;
    if (table) table.redraw();
    else table = sortableTable(box, getTable, options);
  };
  button.addEventListener('click', () => {
    open = !open;
    draw();
  });
  host.append(el('div', { class: 'chart-tools' }, button), box);
  onLang(draw);
  return { redraw: draw };
}

// Line chart: categorical sizes on a log2 x axis, log10 y axis. opts:
// { label, xTitle, yTitle, xs, xLabel(x), series:[{id,name,mode,dashed,points:[{x,y,row}]}], yFormat, tooltip(series, point) }
export function lineChart(host, initial) {
  let opts = initial;
  const hidden = new Set();
  const wrap = el('div', { class: 'chart-wrap' });
  const svgHost = el('div', { class: 'chart-svg' });
  const tip = el('div', { class: 'tooltip', hidden: true, 'aria-hidden': 'true' });
  const live = el('div', { class: 'sr-only', 'aria-live': 'polite' });
  const legend = el('div', { class: 'legend', role: 'group' });
  wrap.append(svgHost, tip);
  host.append(legend, wrap, live);
  let focus = null; // { s, i }
  let geometry = null;

  const visible = () => opts.series.filter((s) => !hidden.has(s.id) && s.points.length);

  function drawLegend() {
    legend.setAttribute('aria-label', opts.legendLabel || opts.label);
    mount(
      legend,
      opts.series.map((s) =>
        el(
          'button',
          { type: 'button', class: `legend-item mode-${MODE_CLASS[s.mode]}${s.dashed ? ' dashed' : ''}${s.ghost ? ' ghost' : ''}`, 'aria-pressed': String(!hidden.has(s.id)), onclick: () => { if (hidden.has(s.id)) hidden.delete(s.id); else hidden.add(s.id); focus = null; draw(); drawLegend(); } },
          el('svg', { width: 26, height: 12, 'aria-hidden': 'true' }, el('line', { x1: 1, x2: 25, y1: 6, y2: 6, class: `line line-${MODE_CLASS[s.mode]}${s.dashed ? ' dash' : ''}` }), markerShape(MARKERS[s.mode], 13, 6, `mark mark-${MODE_CLASS[s.mode]}`)),
          s.name,
        ),
      ),
    );
  }

  function draw() {
    const W = Math.max(280, svgHost.clientWidth || 640);
    const H = Math.round(Math.min(440, Math.max(260, W * 0.56)));
    const narrow = W < 520;
    const pad = { l: narrow ? 42 : 64, r: 14, t: narrow ? 30 : 14, b: narrow ? 44 : 52 };
    // Compact y labels on phones (100k instead of 100,000), so they never run into the axis title.
    const yTick = (v) => (narrow && v >= 1000 ? `${(v / 1000).toLocaleString('en-US')}k` : fmtAxis(v));
    const xs = opts.xs;
    const lx = xs.map((v) => Math.log2(v));
    const xMin = Math.min(...lx);
    const xMax = Math.max(...lx);
    const ys = visible().flatMap((s) => s.points.map((p) => p.y)).filter((v) => v > 0);
    const yLo = 10 ** Math.floor(Math.log10(ys.length ? Math.min(...ys) : 1));
    const yHi = 10 ** Math.ceil(Math.log10(ys.length ? Math.max(...ys) : 10));
    const X = (v) => pad.l + ((Math.log2(v) - xMin) / (xMax - xMin || 1)) * (W - pad.l - pad.r);
    const Y = (v) => H - pad.b - ((Math.log10(v) - Math.log10(yLo)) / (Math.log10(yHi) - Math.log10(yLo) || 1)) * (H - pad.t - pad.b);
    const grid = [];
    for (let e = Math.log10(yLo); e <= Math.log10(yHi) + 1e-9; e++) {
      const v = 10 ** e;
      grid.push(el('line', { x1: pad.l, x2: W - pad.r, y1: Y(v), y2: Y(v), class: 'grid' }));
      grid.push(el('text', { x: pad.l - 6, y: Y(v) + 4, 'text-anchor': 'end', class: 'tick' }, yTick(v)));
    }
    const xt = xs.map((v, i) =>
      el('text', { x: X(v), y: H - pad.b + 18, 'text-anchor': 'middle', class: 'tick' }, narrow && i % 2 && xs.length > 5 ? '' : opts.xLabel(v)),
    );
    const series = visible().map((s) => {
      const cls = MODE_CLASS[s.mode];
      const pts = s.points.filter((p) => p.y > 0);
      return el(
        'g',
        { class: `series series-${cls}${s.ghost ? ' ghost' : ''}` },
        el('polyline', { points: pts.map((p) => `${X(p.x).toFixed(1)},${Y(p.y).toFixed(1)}`).join(' '), class: `line line-${cls}${s.dashed ? ' dash' : ''}`, fill: 'none' }),
        pts.map((p) => markerShape(MARKERS[s.mode], X(p.x), Y(p.y), `mark mark-${cls}`)),
      );
    });
    geometry = { X, Y };
    const svg = el(
      'svg',
      { width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': opts.label, tabindex: '0', class: 'chart' },
      el('line', { x1: pad.l, x2: pad.l, y1: pad.t, y2: H - pad.b, class: 'axis' }),
      el('line', { x1: pad.l, x2: W - pad.r, y1: H - pad.b, y2: H - pad.b, class: 'axis' }),
      grid,
      xt,
      el('text', { x: (pad.l + W - pad.r) / 2, y: H - 6, 'text-anchor': 'middle', class: 'axis-title' }, opts.xTitle),
      narrow
        ? el('text', { x: 2, y: 14, class: 'axis-title' }, opts.yTitle)
        : el('text', { x: 12, y: (pad.t + H - pad.b) / 2, 'text-anchor': 'middle', class: 'axis-title', transform: `rotate(-90 12 ${(pad.t + H - pad.b) / 2})` }, opts.yTitle),
      series,
    );
    svg.addEventListener('mousemove', (e) => {
      const r = svg.getBoundingClientRect();
      const mx = e.clientX - r.left;
      const my = e.clientY - r.top;
      if (mx < pad.l - 12 || mx > W - pad.r + 12 || my < pad.t - 12 || my > H - pad.b + 12) return hideTip();
      // Snap to the nearest measured size, then to the nearest line at that size.
      const pts = visible().flatMap((s) => s.points.map((p, i) => ({ s, i, p }))).filter((o) => o.p.y > 0);
      if (!pts.length) return hideTip();
      const nearX = Math.min(...pts.map((o) => Math.abs(X(o.p.x) - mx)));
      const column = pts.filter((o) => Math.abs(X(o.p.x) - mx) - nearX < 1);
      const best = column.reduce((a, o) => (Math.abs(Y(o.p.y) - my) < Math.abs(Y(a.p.y) - my) ? o : a));
      show(best.s, best.i, false);
    });
    svg.addEventListener('mouseleave', hideTip);
    svg.addEventListener('focus', () => {
      const v = visible();
      if (v.length && !focus) show(v[0], 0, true);
    });
    svg.addEventListener('blur', hideTip);
    svg.addEventListener('keydown', (e) => {
      const v = visible();
      if (!v.length) return;
      let { s, i } = focus || { s: v[0], i: 0 };
      let si = Math.max(0, v.indexOf(s));
      if (e.key === 'ArrowRight') i = Math.min(v[si].points.length - 1, i + 1);
      else if (e.key === 'ArrowLeft') i = Math.max(0, i - 1);
      else if (e.key === 'ArrowDown') si = (si + 1) % v.length;
      else if (e.key === 'ArrowUp') si = (si - 1 + v.length) % v.length;
      else if (e.key === 'Escape') return hideTip();
      else return;
      e.preventDefault();
      i = Math.min(i, v[si].points.length - 1);
      show(v[si], i, true);
    });
    mount(svgHost, svg);
    if (focus) show(focus.s, focus.i, false);
  }

  function show(s, i, announce) {
    const p = s.points[i];
    if (!p || !geometry) return;
    focus = { s, i };
    const svg = svgHost.querySelector('svg');
    svg.querySelector('.focus-ring')?.remove();
    svg.append(el('circle', { cx: geometry.X(p.x), cy: geometry.Y(p.y), r: 9, class: 'focus-ring' }));
    const lines = opts.tooltip(s, p);
    mount(tip, el('strong', {}, lines[0]), lines.slice(1).map((l) => el('span', {}, l)));
    tip.hidden = false;
    const x = geometry.X(p.x);
    const y = geometry.Y(p.y);
    const w = svgHost.clientWidth;
    tip.style.left = `${Math.min(Math.max(8, x - 110), w - 228)}px`;
    tip.style.top = `${Math.max(4, y - tip.offsetHeight - 14)}px`;
    if (announce) live.textContent = lines.join('. ');
  }

  function hideTip() {
    tip.hidden = true;
    focus = null;
    svgHost.querySelector('.focus-ring')?.remove();
  }

  const ro = new ResizeObserver(() => requestAnimationFrame(draw));
  ro.observe(svgHost);
  drawLegend();
  draw();
  return {
    update(next) {
      opts = next;
      focus = null;
      hidden.forEach((id) => { if (!opts.series.some((s) => s.id === id)) hidden.delete(id); });
      drawLegend();
      draw();
    },
  };
}

// Horizontal bars, HTML. rows: [{ label, value, mode, text }]; options: { label, max, log, base }
// With log: true the bars grow from `base` (e.g. 1×) left or right on a log scale.
export function bars(host, initial) {
  let opts = initial;
  const box = el('div', { class: 'hbars', role: 'img' });
  host.append(box);
  function draw() {
    box.setAttribute('aria-label', opts.label);
    const max = opts.max ?? Math.max(...opts.rows.map((r) => r.value));
    mount(
      box,
      opts.rows.map((r) => {
        const bar = el('span', { class: `hbar-fill mode-${r.mode || 'none'}${r.hatch ? ' hatch' : ''}` });
        const track = el('span', { class: `hbar-track${opts.log ? ' log' : ''}` }, bar, el('span', { class: 'hbar-value' }, r.text));
        if (opts.log) {
          const lo = Math.log10(opts.min);
          const hi = Math.log10(opts.max);
          const pos = (v) => ((Math.log10(v) - lo) / (hi - lo)) * 100;
          const b = pos(opts.base ?? 1);
          const v = pos(Math.min(Math.max(r.value, opts.min), opts.max));
          bar.style.left = `${Math.min(b, v)}%`;
          bar.style.width = `${Math.abs(v - b)}%`;
          track.classList.add(r.value >= (opts.base ?? 1) ? 'up' : 'down');
          track.style.setProperty('--base', `${b}%`);
          track.style.setProperty('--end', `${v}%`);
        } else {
          bar.style.width = `${Math.max(0.5, (r.value / max) * 100)}%`;
        }
        return el('div', { class: `hbar${r.group ? ' hbar-grouped' : ''}`, 'aria-hidden': 'true' }, el('span', { class: 'hbar-label' }, r.label), track);
      }),
    );
  }
  draw();
  return { update(next) { opts = next; draw(); } };
}

// Median with IQR whiskers, HTML rows. rows: [{ label, mode, median, q1, q3, text }]
export function whiskers(host, initial) {
  let opts = initial;
  const box = el('div', { class: 'whiskers', role: 'img' });
  host.append(box);
  function draw() {
    box.setAttribute('aria-label', opts.label);
    const max = opts.max ?? Math.max(...opts.rows.map((r) => r.q3)) * 1.08;
    const pct = (v) => `${(v / max) * 100}%`;
    mount(
      box,
      opts.rows.map((r) => {
        const range = el('span', { class: `wh-range mode-${r.mode}` });
        range.style.left = pct(r.q1);
        range.style.width = pct(Math.max(r.q3 - r.q1, max * 0.002));
        const dot = el('span', { class: `wh-dot mode-${r.mode}` });
        dot.style.left = pct(r.median);
        return el('div', { class: 'wh-row', 'aria-hidden': 'true' }, el('span', { class: 'hbar-label' }, r.label), el('span', { class: 'wh-track' }, range, dot), el('span', { class: 'wh-value mono' }, r.text));
      }),
    );
  }
  draw();
  return { update(next) { opts = next; draw(); } };
}

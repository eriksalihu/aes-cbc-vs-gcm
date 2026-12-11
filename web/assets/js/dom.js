// Safe DOM builder: creates elements and text nodes, never parses HTML (CSP + Trusted Types).
const SVG_NS = 'http://www.w3.org/2000/svg';
const SVG_TAGS = new Set([
  'svg',
  'g',
  'path',
  'line',
  'polyline',
  'polygon',
  'rect',
  'circle',
  'text',
  'tspan',
  'title',
  'defs',
  'marker',
  'use',
]);

const toNodes = (children) =>
  children
    .flat(Infinity)
    .filter((c) => c !== null && c !== undefined && c !== false)
    .map((c) => (c instanceof Node ? c : document.createTextNode(String(c))));

// el('button', { class: 'btn', type: 'button', 'aria-pressed': 'false', onclick: handler }, 'Run')
export function el(tag, attrs = {}, ...children) {
  const node = SVG_TAGS.has(tag) ? document.createElementNS(SVG_NS, tag) : document.createElement(tag);
  for (const [name, value] of Object.entries(attrs)) {
    if (value === null || value === undefined || value === false) continue;
    if (name === 'style') throw new Error('inline styles are blocked by the CSP: use a class');
    if (name.startsWith('on') && typeof value === 'function') node.addEventListener(name.slice(2), value);
    else node.setAttribute(name, value === true ? '' : String(value));
  }
  node.append(...toNodes(children));
  return node;
}

// Replace a container's content (instead of innerHTML) and return the container.
export function mount(container, ...children) {
  container.replaceChildren(...toNodes(children));
  return container;
}

// Icons come from assets/icons/sprite.svg (own drawings, 1.5 px line, currentColor).
const NS = 'http://www.w3.org/2000/svg';
export function icon(name, size = 16) {
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('class', 'icon');
  svg.setAttribute('width', size);
  svg.setAttribute('height', size);
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');
  const use = document.createElementNS(NS, 'use');
  use.setAttribute('href', `assets/icons/sprite.svg#${name}`);
  svg.append(use);
  return svg;
}

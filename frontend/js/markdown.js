// Safe DOM-based Markdown renderer (no innerHTML).
import { h } from './ui.js';

function inlineNodes(text) {
  const out = [];
  const re = /(\*\*([^*]+)\*\*|\*([^*]+)\*|`([^`]+)`|\[([^\]]+)\]\(([^)]+)\))/g;
  let last = 0;
  let m;
  while ((m = re.exec(text)) !== null) {
    if (m.index > last) out.push(document.createTextNode(text.slice(last, m.index)));
    if (m[2] !== undefined) out.push(h('strong', {}, m[2]));
    else if (m[3] !== undefined) out.push(h('em', {}, m[3]));
    else if (m[4] !== undefined) out.push(h('code', {}, m[4]));
    else if (m[5] !== undefined) {
      const href = m[6];
      const safeHref = /^https?:\/\/|^#\//.test(href) ? href : null;
      out.push(safeHref ? h('a', { href: safeHref }, m[5]) : h('span', { class: 'mono' }, m[5]));
    }
    last = re.lastIndex;
  }
  if (last < text.length) out.push(document.createTextNode(text.slice(last)));
  return out;
}

function splitTableRow(line) {
  const trimmed = line.trim().replace(/^\|/, '').replace(/\|$/, '');
  const cells = [];
  let cur = '';
  for (let i = 0; i < trimmed.length; i += 1) {
    if (trimmed[i] === '\\' && trimmed[i + 1] === '|') {
      cur += '|';
      i += 1;
    } else if (trimmed[i] === '|') {
      cells.push(cur.trim());
      cur = '';
    } else {
      cur += trimmed[i];
    }
  }
  cells.push(cur.trim());
  return cells;
}

export function renderMarkdown(md) {
  const wrap = h('div', { class: 'md-doc' });
  const lines = String(md || '').replace(/\r\n/g, '\n').split('\n');
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) { i += 1; continue; }

    // Fenced code block
    if (line.trim().startsWith('```')) {
      const codeLines = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith('```')) {
        codeLines.push(lines[i]);
        i += 1;
      }
      i += 1;
      wrap.append(h('pre', { class: 'md-code' }, codeLines.join('\n')));
      continue;
    }

    // Horizontal rule
    if (/^\s*[-*_]{3,}\s*$/.test(line)) {
      wrap.append(h('hr', {}));
      i += 1;
      continue;
    }

    // Headings
    const hm = /^(#{1,4})\s+(.+)$/.exec(line);
    if (hm) {
      const lvl = Math.min(hm[1].length, 4);
      wrap.append(h(`h${lvl}`, {}, inlineNodes(hm[2].trim())));
      i += 1;
      continue;
    }

    // Blockquote
    if (line.trim().startsWith('>')) {
      const qLines = [];
      while (i < lines.length && lines[i].trim().startsWith('>')) {
        qLines.push(lines[i].trim().replace(/^>\s?/, ''));
        i += 1;
      }
      wrap.append(h('blockquote', {}, inlineNodes(qLines.join(' '))));
      continue;
    }

    // Markdown table
    if (line.trim().startsWith('|') && i + 1 < lines.length && /^\s*\|?\s*[-:| ]+\|\s*$/.test(lines[i + 1])) {
      const headers = splitTableRow(line);
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].trim().startsWith('|')) {
        rows.push(splitTableRow(lines[i]));
        i += 1;
      }
      wrap.append(h('div', { class: 'table-wrap tall' },
        h('table', { class: 'ledger compact' },
          h('thead', {}, h('tr', {}, headers.map((c) => h('th', {}, inlineNodes(c))))),
          h('tbody', {}, rows.map((r) => h('tr', {}, headers.map((_, idx) => h('td', {}, inlineNodes(r[idx] ?? '')))))))));
      continue;
    }

    // Unordered list
    if (/^\s*[-*]\s+/.test(line)) {
      const items = [];
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
        items.push(h('li', {}, inlineNodes(lines[i].replace(/^\s*[-*]\s+/, ''))));
        i += 1;
      }
      wrap.append(h('ul', {}, items));
      continue;
    }

    // Ordered list
    if (/^\s*\d+\.\s+/.test(line)) {
      const items = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        items.push(h('li', {}, inlineNodes(lines[i].replace(/^\s*\d+\.\s+/, ''))));
        i += 1;
      }
      wrap.append(h('ol', {}, items));
      continue;
    }

    // Paragraph (collect contiguous lines)
    const pLines = [];
    while (
      i < lines.length &&
      lines[i].trim() &&
      !/^(#{1,4}\s+|```|\s*[-*]\s+|\s*\d+\.\s+|\s*>\s?|\s*[-*_]{3,}\s*$|^\s*\|)/.test(lines[i])
    ) {
      pLines.push(lines[i].trimEnd());
      i += 1;
    }
    wrap.append(h('p', {}, inlineNodes(pLines.join(' '))));
  }
  return wrap;
}

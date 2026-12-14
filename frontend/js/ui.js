// Shared DOM helpers & components matching the reference Ledger design system.
// Text always goes through textContent, never innerHTML.

import { icon } from './icons.js';
import { search } from './store.js';

export function h(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') node.className = v;
    else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2).toLowerCase(), v);
    else if (v === true) node.setAttribute(k, '');
    else node.setAttribute(k, String(v));
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  return node;
}

export const clear = (node) => { node.replaceChildren(); return node; };
export const btnIcon = (name, label, cls = 'btn quiet icon-only', onclick) =>
  h('button', { class: cls, type: 'button', 'aria-label': label, title: label, onclick }, icon(name));

const STATUS = {
  approved: ['check-circle', 'Approved'],
  accepted: ['dot-circle', 'Accepted'],
  proposed: ['circle', 'Proposed'],
  open: ['circle', 'Open'],
  resolved: ['check-circle', 'Resolved'],
  signed: ['check-circle', 'Signed'],
  rejected: ['x-circle', 'Rejected'],
  stale: ['clock', 'Stale'],
  missing: ['alert', 'Missing'],
  failed: ['x-circle', 'Failed'],
  passed: ['check-circle', 'Passed'],
  ok: ['check-circle', 'OK'],
  intact: ['check-circle', 'Intact'],
  broken: ['x-circle', 'Broken'],
  skipped: ['circle', 'Skipped'],
  not_checked: ['circle', 'Not checked'],
};

export function status(kind, label) {
  const [ic, text] = STATUS[kind] || ['circle', kind];
  const cls = kind === 'ok' || kind === 'intact' || kind === 'passed' || kind === 'resolved' || kind === 'signed'
    ? 'approved'
    : kind === 'broken' || kind === 'failed' ? 'rejected'
    : kind === 'missing' ? 'stale'
    : kind;
  return h('span', { class: `status ${cls}` }, icon(ic), label || text);
}

export function badge(tone, label, icName) {
  return h('span', { class: `badge ${tone || 'neutral'}` }, icName ? icon(icName) : null, label);
}

export function wordingBadge(source) {
  if (source === 'llm') return badge('accent', 'AI draft', 'model');
  if (source === 'human') return badge('ok', 'edited by human', 'expert');
  if (source === 'draft') return badge('neutral', 'first AI draft', 'model');
  if (source === 'failed') return badge('warn', 'needs human wording', 'edit');
  return badge('neutral', 'template', 'rule');
}

// What the final wording is compared with: the first AI draft (req-v2), or the old code template (req-v1 runs).
export function wordingCompare(r) {
  if (r.wording_source === 'llm' && r.template_text) {
    return { text: r.template_text, label: 'Code template', source: 'template' };
  }
  if (r.wording_source === 'llm' && r.draft_text && !String(r.requirement || '').startsWith(r.draft_text)) {
    return { text: r.draft_text, label: 'First AI draft (before toning down)', source: 'draft' };
  }
  return null;
}

export function kbLine(r) {
  const p = r.kb_patterns || [];
  const m = r.kb_mitigations || [];
  if (!p.length && !m.length) return '';
  return `${p.join(', ') || 'none'} · mitigations used: ${m.join(', ') || 'none'}`;
}

export function risk(level) {
  if (!level) return h('span', { class: 'faint' }, 'None');
  const k = { severe: 'high', high: 'high', major: 'high', medium: 'medium', moderate: 'medium', low: 'low', negligible: 'low' }[String(level).toLowerCase()] || '';
  return h('span', { class: `risk ${k}` }, String(level));
}

export function meter(fraction) {
  const pct = typeof fraction === 'number' ? Math.round(fraction * 100) : null;
  if (pct === null) return h('span', { class: 'faint' }, 'None');
  const bar = h('span', { class: 'meter-bar', 'aria-hidden': 'true' }, h('i'));
  bar.firstChild.style.setProperty('--w', `${pct}%`);
  return h('span', { class: 'meter' }, bar, `${pct}%`);
}

export function segbar(parts) {
  const bar = h('div', { class: 'segbar', role: 'img', 'aria-label': parts.map((p) => `${p.n} ${p.label}`).join(', ') });
  for (const p of parts) {
    if (!p.n) continue;
    const i = h('i', { class: p.kind });
    i.style.setProperty('--w', String(p.n));
    bar.append(i);
  }
  return bar;
}

export function notice(kind, ...content) {
  const ic = { draft: 'warn', error: 'alert', ok: 'check-circle', info: 'info' }[kind] || 'info';
  return h('div', { class: `notice ${kind}`, role: kind === 'error' ? 'alert' : null }, icon(ic), h('div', {}, ...content));
}

export const draftNotice = () =>
  notice('draft', "Requirements stay 'proposed', issues 'open' and the TARA report unsigned until a human decides in Review.");

export function empty(title, text, action) {
  return h('div', { class: 'empty' }, h('h3', {}, title), h('p', {}, text), action ? h('div', { class: 'row' }, action) : null);
}

export function skeletonRows(n = 5) {
  const box = h('div', { class: 'skeleton-rows', 'aria-busy': 'true', 'aria-label': 'Loading' });
  for (let i = 0; i < n; i += 1) {
    const s = h('span', { class: 'sk' });
    s.style.setProperty('width', `${55 + ((i * 17) % 35)}%`);
    box.append(h('div', {}, s));
  }
  return box;
}

export function errorBox(err, retry) {
  return h('div', { class: 'stack' },
    notice('error', h('p', {}, h('strong', {}, 'Could not load this screen.')), h('p', {}, err.message || String(err))),
    retry ? h('div', {}, h('button', { class: 'btn', type: 'button', onclick: retry }, icon('refresh'), 'Try again')) : null);
}

export function toast(text, bad = false) {
  const area = document.getElementById('toasts');
  if (!area) return;
  const t = h('div', { class: `toast${bad ? ' bad' : ''}` }, icon(bad ? 'alert' : 'check-circle'), h('span', {}, text));
  area.append(t);
  setTimeout(() => t.remove(), bad ? 9000 : 4500);
  t.addEventListener('click', () => t.remove());
}

export function when(ts) {
  if (!ts) return '';
  const d = new Date(typeof ts === 'number' ? ts * 1000 : ts);
  return Number.isNaN(d.getTime()) ? String(ts) : d.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
}

export function timeHMS(ts) {
  const d = ts ? new Date(ts) : new Date();
  return Number.isNaN(d.getTime()) ? String(ts) : d.toLocaleTimeString([], { hour12: false });
}

export const secs = (n) => `${Math.round(n)} s`;

export function download(name, text, type = 'text/plain;charset=utf-8') {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = h('a', { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function selectBox({ id, label, options, value, onChange, compact = false }) {
  const sel = h('select', { id, 'aria-label': label }, options.map((o) => h('option', { value: o.value }, o.label)));
  sel.value = value;
  sel.addEventListener('change', () => onChange(sel.value));
  return h('div', { class: `select-wrap${compact ? ' compact' : ''}` }, sel, icon('chev-down'));
}

export function field(label, control, hint, id) {
  return h('div', { class: 'field' }, h('label', { for: id }, label), control, hint ? h('span', { class: 'hint' }, hint) : null);
}

export function openModal(titleText, content, actions, { onSubmit } = {}) {
  return new Promise((resolve) => {
    const dlg = h('dialog', { 'aria-labelledby': 'dlg-title' });
    const done = (v) => { dlg.close(); dlg.remove(); resolve(v); };
    const form = h('form', {
      onsubmit: (e) => {
        e.preventDefault();
        const r = onSubmit ? onSubmit(done) : true;
        if (r !== false) done(r);
      },
    },
    h('h2', { id: 'dlg-title' }, titleText),
    ...content,
    h('div', { class: 'actions' }, h('button', { class: 'btn', type: 'button', onclick: () => done(null) }, 'Cancel'), actions));
    dlg.append(form);
    dlg.addEventListener('cancel', (e) => { e.preventDefault(); done(null); });
    document.body.append(dlg);
    dlg.showModal();
  });
}

// Word-level diff between the comparison text (a: first draft or old template) and the AI wording (b)
export function diffWords(aText, bText) {
  const a = String(aText || '').split(/(\s+)/);
  const b = String(bText || '').split(/(\s+)/);
  const n = a.length;
  const m = b.length;
  if (n * m > 80000) {
    return { left: [document.createTextNode(aText || '')], right: [document.createTextNode(bText || '')] };
  }
  const dp = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i -= 1) {
    for (let j = m - 1; j >= 0; j -= 1) {
      dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }
  const left = [];
  const right = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      left.push(document.createTextNode(a[i]));
      right.push(document.createTextNode(b[j]));
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      left.push(/^\s+$/.test(a[i]) ? document.createTextNode(a[i]) : h('span', { class: 'diff-del' }, a[i]));
      i += 1;
    } else {
      right.push(/^\s+$/.test(b[j]) ? document.createTextNode(b[j]) : h('span', { class: 'diff-add' }, b[j]));
      j += 1;
    }
  }
  while (i < n) {
    left.push(/^\s+$/.test(a[i]) ? document.createTextNode(a[i]) : h('span', { class: 'diff-del' }, a[i]));
    i += 1;
  }
  while (j < m) {
    right.push(/^\s+$/.test(b[j]) ? document.createTextNode(b[j]) : h('span', { class: 'diff-add' }, b[j]));
    j += 1;
  }
  return { left, right };
}

// Sortable, searchable ledger table with roving selection
export function table(columns, rows, o = {}) {
  const st = {
    sortKey: o.initialSort ? o.initialSort.key : null,
    dir: o.initialSort ? o.initialSort.dir : 'asc',
    selected: o.selectedKey ?? null,
    rows,
  };
  const wrap = h('div', { class: `table-wrap${o.tall ? ' tall' : ''}`, role: 'region', 'aria-label': o.caption || 'Table' });
  const keyOf = (r, idx) => (o.rowKey ? o.rowKey(r, idx) : r.key ?? r.id ?? String(idx));

  const visible = () => {
    const q = (search.q || '').trim().toLowerCase();
    let data = st.rows.filter((r) => !q || !o.searchText || o.searchText(r).toLowerCase().includes(q));
    const col = columns.find((c) => c.key === st.sortKey);
    if (col) {
      const val = col.sort || ((r) => r[col.key]);
      data = [...data].sort((a, b) => {
        const x = val(a);
        const y = val(b);
        const cmp = typeof x === 'number' && typeof y === 'number'
          ? x - y
          : String(x ?? '').localeCompare(String(y ?? ''), undefined, { numeric: true });
        return st.dir === 'asc' ? cmp : -cmp;
      });
    }
    return data;
  };

  function draw() {
    const data = visible();
    const head = h('tr', {}, columns.map((c) => {
      const th = h('th', { scope: 'col', class: `${c.r ? 'r ' : ''}${c.cls || ''}` });
      if (c.sortable === false) { th.textContent = c.label; return th; }
      const active = c.key === st.sortKey;
      th.setAttribute('aria-sort', active ? (st.dir === 'asc' ? 'ascending' : 'descending') : 'none');
      th.append(h('button', {
        type: 'button',
        onclick: () => { st.dir = active && st.dir === 'asc' ? 'desc' : 'asc'; st.sortKey = c.key; draw(); },
      }, c.label, icon(active ? (st.dir === 'asc' ? 'chev-up' : 'chev-down') : 'sort', 12)));
      return th;
    }));
    const firstKey = data.length ? keyOf(data[0], 0) : null;
    const sel = data.some((r, idx) => String(keyOf(r, idx)) === String(st.selected)) ? st.selected : null;
    const body = data.map((r, idx) => {
      const k = keyOf(r, idx);
      const rowCls = [o.onSelect ? 'clickable' : '', o.rowClass ? o.rowClass(r) : ''].filter(Boolean).join(' ');
      const tr = h('tr', {
        'data-key': k,
        class: rowCls || null,
        'aria-selected': String(k) === String(st.selected) ? 'true' : 'false',
        tabindex: (sel ? String(k) === String(sel) : k === firstKey) ? '0' : '-1',
      },
      columns.map((c) => {
        const content = c.render ? c.render(r) : r[c.key];
        return h('td', { class: `${c.r ? 'r ' : ''}${c.nowrap ? 'nowrap ' : ''}${c.cls || ''}` },
          content === undefined || content === null || content === '' ? h('span', { class: 'faint' }, '—') : content);
      }));
      if (o.onSelect) tr.addEventListener('click', () => api.select(k, { open: true }));
      return tr;
    });
    const t = h('table', { class: 'ledger' },
      o.caption ? h('caption', { class: 'sr-only' }, o.caption) : null,
      h('thead', {}, head),
      body.length ? h('tbody', {}, body) : h('tbody', {}, h('tr', {}, h('td', { colspan: String(columns.length) },
        h('span', { class: 'faint' }, o.emptyText || 'No row matches the search.')))));
    wrap.replaceChildren(t);
    if (o.onDraw) o.onDraw(data);
  }

  const api = {
    el: wrap,
    visible,
    setRows(r) { st.rows = r; draw(); },
    selected: () => st.selected,
    select(key, { open = false, focus = false } = {}) {
      st.selected = key;
      for (const tr of wrap.querySelectorAll('tbody tr[data-key]')) {
        const on = tr.dataset.key === String(key);
        tr.setAttribute('aria-selected', on ? 'true' : 'false');
        tr.tabIndex = on ? 0 : -1;
        if (on && focus) tr.focus({ preventScroll: false });
        if (on) tr.scrollIntoView({ block: 'nearest' });
      }
      if (o.onSelect) o.onSelect(st.rows.find((r, idx) => String(keyOf(r, idx)) === String(key)), { open });
    },
  };

  wrap.addEventListener('keydown', (e) => {
    const tr = e.target.closest && e.target.closest('tbody tr[data-key]');
    if (!tr || !o.onSelect) return;
    const data = visible();
    const i = data.findIndex((r, idx) => String(keyOf(r, idx)) === tr.dataset.key);
    let next = null;
    if (e.key === 'ArrowDown') next = data[Math.min(i + 1, data.length - 1)];
    else if (e.key === 'ArrowUp') next = data[Math.max(i - 1, 0)];
    else if (e.key === 'Home') next = data[0];
    else if (e.key === 'End') next = data[data.length - 1];
    else if (e.key === 'Enter') { api.select(tr.dataset.key, { open: true }); e.preventDefault(); return; }
    if (next) {
      e.preventDefault();
      const nk = keyOf(next, data.indexOf(next));
      api.select(nk, { open: Boolean(document.getElementById('drawer') && !document.getElementById('drawer').hidden), focus: true });
    }
  });

  const onSearch = () => {
    if (!wrap.isConnected) { window.removeEventListener('trc:search', onSearch); return; }
    draw();
  };
  window.addEventListener('trc:search', onSearch);
  draw();
  return api;
}

// Frame around every screen: sidebar, top bar, drawer, theme switch, and keyboard shortcuts.
import { icon } from './icons.js';
import { h, clear, btnIcon } from './ui.js';
import { prefs, search } from './store.js';

export const ROUTES = [
  { id: 'dashboard', label: 'Dashboard', icon: 'home', group: 'Workspace' },
  { id: 'usecase', label: 'Overview', icon: 'report', group: 'Agents', uc: true, tab: 'overview' },
  { id: 'usecase:requirements', label: 'Requirements', icon: 'check-circle', group: 'Agents', uc: true, routeId: 'usecase', tab: 'requirements' },
  { id: 'usecase:traceability', label: 'Trace/Audit', icon: 'trace', group: 'Agents', uc: true, routeId: 'usecase', tab: 'traceability' },
  { id: 'usecase:consistency', label: 'Consistency', icon: 'alert', group: 'Agents', uc: true, routeId: 'usecase', tab: 'consistency' },
  { id: 'review', label: 'Review & Sign-off', icon: 'compliance', group: 'Agents', uc: true },
  { id: 'usecase:report', label: 'TARA Report', icon: 'lock', group: 'Agents', uc: true, routeId: 'usecase', tab: 'report' },
  { id: 'audit', label: 'Audit', icon: 'trace', group: 'Verification', uc: true },
  { id: 'contract', label: 'Contract', icon: 'shield', group: 'Verification' },
  { id: 'tests', label: 'Tests', icon: 'list', group: 'Verification' },
  { id: 'jobs', label: 'Job console', icon: 'play', group: 'Verification' },
];

export const theme = {
  get current() { return document.documentElement.getAttribute('data-theme') || 'light'; },
  toggle() {
    const next = this.current === 'dark' ? 'light' : 'dark';
    prefs.theme = next;
    document.documentElement.setAttribute('data-theme', next);
  },
};

export function drawSidebar(active, health, meta = {}) {
  const bar = clear(document.getElementById('sidebar'));
  const groups = [...new Set(ROUTES.map((r) => r.group))];
  const rev = prefs.reviewer.trim();
  const ol = health && health.ollama;
  const dotCls = !ol ? '' : (ol.reachable && ol.installed ? 'ok' : ol.reachable ? 'warn' : 'bad');
  const olText = !ol ? 'Checking Ollama…' : (ol.reachable && ol.installed ? `${ol.model} ready` : ol.reachable ? `${ol.model} missing` : 'Ollama offline');

  const activeUc = meta.useCase || prefs.useCase || 'UC-01';
  const activeTab = meta.tab || prefs.useCaseTab || 'overview';
  const allUcs = meta.useCases || [];
  const ucObj = allUcs.find((u) => u.id === activeUc);
  const hasRun = Boolean(ucObj && ucObj.has_run);
  const anyRun = allUcs.some((u) => u.has_run);
  const testsInfo = (health && health.tests) || {};
  const testsPassed = Boolean(testsInfo.passed);
  const revCounts = (ucObj && ucObj.review && ucObj.review.counts) || {};
  const isSigned = Boolean(revCounts.signed);

  const isRouteCurrent = (r) => {
    const rId = r.routeId || r.id;
    if (rId !== active) return false;
    if (rId !== 'usecase') return true;
    if (activeTab === 'raw') return r.tab === 'overview';
    return r.tab === activeTab;
  };

  const navHref = (r) => {
    const rId = r.routeId || r.id;
    if (rId === 'usecase') {
      return `#/usecase?uc=${encodeURIComponent(activeUc)}&tab=${encodeURIComponent(r.tab || 'overview')}`;
    }
    if (r.uc) return `#/${rId}?uc=${encodeURIComponent(activeUc)}`;
    return `#/${rId}`;
  };

  const navPill = (r) => {
    if (r.id === 'tests') {
      if (testsPassed) {
        return h('span', { class: 'nav-pill ok' }, `${testsInfo.passed_count ?? 0}/${testsInfo.total ?? 0}`);
      }
      if (testsInfo.ran) {
        const failed = (testsInfo.failed_count || 0) + (testsInfo.errors_count || 0);
        return h('span', { class: `nav-pill ${failed ? 'bad' : 'warn'}` }, `${testsInfo.passed_count ?? 0}/${testsInfo.total ?? 0}`);
      }
      return h('span', { class: 'nav-pill warn' }, 'Required');
    }
    if (r.id === 'audit') {
      return h('span', { class: 'nav-pill' }, 'Live');
    }
    if (r.id === 'contract') {
      return anyRun
        ? h('span', { class: 'nav-pill ok' }, 'Ready')
        : h('span', { class: 'nav-pill locked' }, 'Locked');
    }
    if (r.id === 'usecase:requirements') {
      return hasRun
        ? h('span', { class: 'nav-pill' }, String(ucObj.requirements_count ?? ''))
        : h('span', { class: 'nav-pill locked' }, 'Locked');
    }
    if (r.id === 'usecase:traceability') {
      return hasRun
        ? h('span', { class: 'nav-pill' }, String(ucObj.orphans_count ?? 0))
        : h('span', { class: 'nav-pill locked' }, 'Locked');
    }
    if (r.id === 'usecase:consistency') {
      return hasRun
        ? h('span', { class: 'nav-pill' }, String((ucObj.issues || {}).issues ?? 0))
        : h('span', { class: 'nav-pill locked' }, 'Locked');
    }
    if (r.id === 'review') {
      if (!hasRun) return h('span', { class: 'nav-pill locked' }, 'Locked');
      const dec = (revCounts.approved || 0) + (revCounts.rejected || 0);
      const tot = ucObj.requirements_count || 0;
      return h('span', { class: `nav-pill${isSigned ? ' ok' : ''}` }, `${dec}/${tot}`);
    }
    if (r.id === 'usecase:report') {
      return isSigned
        ? h('span', { class: 'nav-pill ok' }, 'Signed')
        : h('span', { class: 'nav-pill locked' }, 'Locked');
    }
    return null;
  };

  bar.append(
    h('div', { class: 'brand' },
      h('span', { class: 'brand-mark' }, icon('shield', 32)),
      h('div', { class: 'brand-name' }, 'Team 3 TARA', h('span', {}, 'CSDL-100 Console'))),
    h('nav', { class: 'nav', 'aria-label': 'Screens' }, groups.map((g) =>
      h('div', { class: 'nav-group' },
        h('div', { class: 'nav-label' }, g === 'Agents' ? `${activeUc} · AGENTS` : g.toUpperCase()),
        ROUTES.filter((r) => r.group === g).map((r) =>
          h('a', { href: navHref(r), 'aria-current': isRouteCurrent(r) ? 'page' : null },
            icon(r.id === 'usecase:report' && isSigned ? 'check-circle' : r.icon),
            h('span', { class: 'grow' }, r.label),
            navPill(r)))))),
    h('div', { class: 'reviewer' },
      h('span', { class: 'avatar', 'aria-hidden': 'true' }, (rev || '?').slice(0, 1).toUpperCase()),
      h('div', {},
        h('div', { class: 'reviewer-name' }, rev || 'No reviewer set', rev ? h('span', { class: 'reviewer-role' }, ' / Reviewer') : null),
        h('div', { class: 'chain', id: 'ollama-status' }, h('span', { class: `dot ${dotCls}`, 'aria-hidden': 'true' }), olText))),
  );
}

export function drawTopbar({ route, useCases, useCase, onUseCase, health, onTheme }) {
  const bar = clear(document.getElementById('topbar'));
  const crumb = h('div', { class: 'crumb', 'aria-label': 'Where you are' },
    h('strong', {}, route.label),
    route.uc && useCase ? [h('span', { class: 'sep' }, '/'), h('span', {}, useCase)] : null);

  const tabs = route.uc && useCases && useCases.length
    ? h('div', { class: 'seg', role: 'tablist', 'aria-label': 'Use case' },
        useCases.map((u) => h('button', {
          type: 'button',
          role: 'tab',
          'aria-selected': u.id === useCase ? 'true' : 'false',
          title: u.title || u.id,
          onclick: () => onUseCase(u.id),
        }, u.id)))
    : null;

  const input = h('input', {
    type: 'text',
    id: 'global-search',
    placeholder: 'Search requirements, issues, orphans, tests…',
    'aria-label': 'Search',
    autocomplete: 'off',
    value: search.q,
  });
  input.addEventListener('input', () => search.set(input.value));
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { input.value = ''; search.set(''); input.blur(); }
  });

  const testsInfo = (health && health.tests) || {};
  const testsPill = testsInfo.passed
    ? h('a', {
        class: 'badge ok',
        href: '#/tests',
        title: `Automated tests passed (${testsInfo.passed_count}/${testsInfo.total}) — click to view stored test results`,
      }, icon('check-circle'), `Tests: ${testsInfo.passed_count}/${testsInfo.total}`)
    : testsInfo.ran
      ? h('a', {
          class: `badge ${(testsInfo.failed_count || testsInfo.errors_count) ? 'bad' : 'warn'}`,
          href: '#/tests',
          title: 'Click to inspect stored test results',
        }, icon('alert'), `Tests: ${testsInfo.passed_count}/${testsInfo.total}`)
      : h('a', {
          class: 'badge warn',
          href: '#/tests',
          title: 'Team 3 Automated Tests must pass before running the three agents',
        }, icon('lock'), 'Tests: Required');

  const jobPill = health && health.job
    ? h('a', { class: 'badge warn', href: `#/jobs?id=${encodeURIComponent(health.job.id)}` },
        icon('play'), `Running: ${health.job.kind}`)
    : null;

  const dark = theme.current === 'dark';
  bar.append(
    ...[crumb, tabs].filter(Boolean),
    h('div', { class: 'search' }, icon('search'), input, h('span', { class: 'kbd', 'aria-hidden': 'true' }, 'Ctrl K')),
    h('div', { class: 'tail' },
      testsPill,
      jobPill,
      btnIcon(dark ? 'sun' : 'moon', dark ? 'Switch to light theme' : 'Switch to dark theme', 'btn quiet icon-only', () => {
        theme.toggle();
        onTheme();
      })),
  );
}

let drawerState = { returnFocus: null, onClose: null };
const dEl = () => document.getElementById('drawer');
const sEl = () => document.getElementById('scrim');

export const drawer = {
  isOpen: () => !dEl().hidden,
  open({ title, sub, body, onClose, returnFocus, focus = true }) {
    const el = dEl();
    if (el.hidden) drawerState.returnFocus = returnFocus || document.activeElement;
    drawerState.onClose = onClose || null;
    clear(el).append(
      h('div', { class: 'drawer-head' }, h('h2', { id: 'drawer-title' }, title), btnIcon('x', 'Close the panel (Esc)', 'btn quiet icon-only', () => drawer.close())),
      sub ? h('p', { class: 'drawer-sub' }, sub) : null,
      h('div', { class: 'drawer-body' }, body));
    el.setAttribute('aria-labelledby', 'drawer-title');
    el.setAttribute('role', 'complementary');
    el.hidden = false;
    sEl().hidden = !window.matchMedia('(max-width: 1279px)').matches;
    if (focus) { const t = document.getElementById('drawer-title'); t.setAttribute('tabindex', '-1'); t.focus(); }
  },
  close() {
    const el = dEl();
    if (!el || el.hidden) return;
    el.hidden = true;
    sEl().hidden = true;
    clear(el);
    const cb = drawerState.onClose; drawerState.onClose = null;
    const rf = drawerState.returnFocus; drawerState.returnFocus = null;
    if (cb) cb();
    if (rf && rf.isConnected && rf.focus) rf.focus();
  },
};

let keyHandler = null;
export const keys = { set(fn) { keyHandler = fn; }, clear() { keyHandler = null; } };
const typing = (t) => t && (['INPUT', 'TEXTAREA', 'SELECT'].includes(t.tagName) || t.isContentEditable);

export function mountKeys() {
  sEl().addEventListener('click', () => drawer.close());
  document.addEventListener('keydown', (e) => {
    const openDialog = document.querySelector('dialog[open]');
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      const i = document.getElementById('global-search');
      if (i) { i.focus(); i.select(); }
      return;
    }
    if (openDialog) return;
    if (e.key === 'Escape' && drawer.isOpen()) { drawer.close(); return; }
    if (typing(e.target) || e.ctrlKey || e.metaKey || e.altKey) return;
    if (keyHandler) keyHandler(e);
  });
}

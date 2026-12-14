// SPA router and global data loader for Team 3 TARA Console.
import { ROUTES, drawSidebar, drawTopbar, mountKeys, drawer, keys } from './shell.js';
import { clear, errorBox, skeletonRows, toast } from './ui.js';
import { prefs } from './store.js';
import { get, API } from './api.js';

let token = 0;
let cachedHealth = null;
let cachedHealthAt = 0;

export function invalidateHealth() {
  cachedHealth = null;
  cachedHealthAt = 0;
}

function parseHash() {
  const raw = location.hash.replace(/^#\/?/, '') || 'dashboard';
  const [id, qs] = raw.split('?');
  const params = new URLSearchParams(qs || '');
  return { id, params };
}

export function navigate(routeId, params = {}) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') q.set(k, String(v));
  }
  const suffix = q.toString() ? `?${q.toString()}` : '';
  const target = `#/${routeId}${suffix}`;
  if (location.hash === target) render();
  else location.hash = target;
}

async function render() {
  const { id, params } = parseHash();
  const route = ROUTES.find((r) => (r.routeId || r.id) === id && !r.tab)
    || ROUTES.find((r) => (r.routeId || r.id) === id)
    || ROUTES[0];
  const mine = ++token;
  drawer.close();
  keys.clear();

  if (params.get('uc')) prefs.useCase = params.get('uc');
  if (params.get('tab')) {
    const rawTab = params.get('tab');
    prefs.useCaseTab = rawTab === 'trace' ? 'traceability' : rawTab;
  }

  const main = clear(document.getElementById('main'));
  main.append(skeletonRows(6));
  try {
    const needFreshHealth = ['dashboard', 'tests', 'contract', 'jobs'].includes(route.id)
      || !cachedHealth
      || (Date.now() - cachedHealthAt > 5000);
    const healthPromise = needFreshHealth
      ? get(`${API}/health`).then((h) => { cachedHealth = h; cachedHealthAt = Date.now(); return h; })
      : Promise.resolve(cachedHealth);
    const [health, ucData] = await Promise.all([
      needFreshHealth ? healthPromise : Promise.resolve(cachedHealth),
      get(`${API}/usecases`),
    ]);
    if (mine !== token) return;
    clear(main);
    const useCases = ucData.usecases || [];
    const useCase = useCases.some((u) => u.id === prefs.useCase)
      ? prefs.useCase
      : (useCases[0] ? useCases[0].id : 'UC-01');
    prefs.useCase = useCase;

    const ctx = {
      route,
      params,
      health,
      product: ucData.product || 'smart_door_lock',
      runManifest: ucData.run_manifest,
      useCases,
      useCase,
      rerender: () => { invalidateHealth(); return render(); },
      invalidateHealth,
      navigate,
      setUseCase: (uc) => { prefs.useCase = uc; render(); },
      refreshShell: (tabOverride) => {
        const activeTab = tabOverride || prefs.useCaseTab || 'overview';
        const activeRouteId = route.routeId || route.id;
        const pageLabel = activeRouteId === 'usecase'
          ? ({ overview: 'Overview', requirements: 'Requirements', traceability: 'Trace/Audit', consistency: 'Consistency', report: 'TARA Report', raw: 'Raw JSON' }[activeTab] || 'Use case')
          : route.label;
        document.title = `${pageLabel} · Team 3 TARA Console`;
        drawSidebar(activeRouteId, health, { useCases, useCase, tab: activeTab });
        drawTopbar({
          route: { ...route, label: pageLabel },
          useCases,
          useCase,
          onUseCase: ctx.setUseCase,
          health,
          onTheme: () => ctx.refreshShell(tabOverride),
        });
      },
    };
    ctx.refreshShell();
    const mod = await import(`./views/${route.routeId || route.id}.js`);
    if (mine !== token) return;
    await mod.default(main, ctx);
  } catch (err) {
    if (mine !== token) return;
    drawSidebar(route.routeId || route.id, null, { useCases: [], useCase: prefs.useCase });
    drawTopbar({ route, useCases: [], useCase: prefs.useCase, onUseCase: () => {}, health: null, onTheme: render });
    main.append(errorBox(err, render));
  }
}

window.addEventListener('hashchange', () => {
  window.scrollTo(0, 0);
  render();
  document.getElementById('main').focus({ preventScroll: true });
});
window.addEventListener('unhandledrejection', (e) => {
  toast(`Unexpected error: ${e.reason && e.reason.message ? e.reason.message : e.reason}`, true);
});

mountKeys();
render();
export { render };

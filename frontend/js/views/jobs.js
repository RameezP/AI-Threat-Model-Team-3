// Section 6.2 — Shared Job console view + recent job history.
import { h, clear, badge, empty, status, when } from '../ui.js';
import { icon } from '../icons.js';
import { get, API } from '../api.js';
import { prefs } from '../store.js';
import { mountJobConsole } from '../job_console.js';
import { openRunModal } from './dashboard.js';

export default async function render(root, ctx) {
  const paramId = ctx.params.get('id');
  const data = await get(`${API}/jobs`);
  const jobs = data.jobs || [];
  let activeId = paramId || (jobs[0] && jobs[0].id) || prefs.lastJobId || null;

  const consoleWrap = h('div', {});
  const historyWrap = h('section', { class: 'section' });

  const pendingUcs = (ctx.useCases || []).filter((u) => !u.has_run);
  const testsPassed = Boolean(ctx.health && ctx.health.tests && ctx.health.tests.passed);
  const canRun = testsPassed && pendingUcs.length > 0;
  root.append(
    h('div', { class: 'page-head' },
      h('div', {},
        h('h1', {}, 'Job console'),
        h('p', {}, 'Live output from run_all.py, check_inputs.py, loader, and pytest. Only one job runs at a time.')),
      h('div', { class: 'page-tools' },
        h('button', {
          class: 'btn primary',
          type: 'button',
          disabled: !canRun,
          title: !testsPassed
            ? 'Team 3 Automated Tests must pass first'
            : pendingUcs.length
              ? 'Run TARA agents on uncompleted use cases'
              : 'All use cases are completed and cannot be run again',
          onclick: () => openRunModal(ctx),
        },
        icon(!testsPassed ? 'lock' : (pendingUcs.length ? 'play' : 'check-circle')),
        !testsPassed ? 'Run agents (pass tests first)' : (pendingUcs.length ? 'Run agents' : 'All use cases completed')))),
    consoleWrap,
    historyWrap,
  );

  let stopConsole = null;
  const openJob = (id) => {
    activeId = id;
    if (stopConsole) stopConsole();
    if (!id) {
      clear(consoleWrap).append(empty('No jobs yet', 'Click Run agents above or start a check from Contract or Tests.'));
      return;
    }
    stopConsole = mountJobConsole(consoleWrap, id, {
      expectedUcs: ctx.useCases.map((u) => u.id),
      onDone: async () => {
        if (ctx.invalidateHealth) ctx.invalidateHealth();
        try {
          const latestHealth = await get(`${API}/health`);
          if (ctx.health) Object.assign(ctx.health, latestHealth);
        } catch {
          // ignore
        }
        ctx.refreshShell();
        drawHistory();
      },
      onRerun: (newJob) => {
        ctx.navigate('jobs', { id: newJob.id });
      },
    });
  };

  async function drawHistory() {
    let list = jobs;
    try {
      const latest = await get(`${API}/jobs`);
      list = latest.jobs || [];
    } catch {
      // keep initial list
    }
    clear(historyWrap).append(
      h('header', {}, h('h2', {}, 'Recent jobs')),
      list.length
        ? h('ul', { class: 'list panel' }, list.map((j) =>
            h('li', {},
              status(j.status === 'running' ? 'open' : j.status === 'succeeded' ? 'ok' : j.status === 'cancelled' ? 'stale' : 'failed', j.status),
              h('span', { class: 'mono small' }, j.kind),
              h('span', { class: 'name mono small' }, (j.args || []).join(' ')),
              badge('neutral', `${j.line_count || 0} lines`),
              h('span', { class: 'small muted' }, when(j.started_at)),
              h('button', { class: 'btn sm', type: 'button', onclick: () => openJob(j.id) }, 'View'))))
        : empty('No jobs in this server session', 'Run the agents, contract check, loader, or tests to stream logs here.'),
    );
  }

  openJob(activeId);
  await drawHistory();
}

// Section 6.7 — Offline Tests page (replaces pytest).
import { h, clear, badge, empty, notice, selectBox, status, toast, when } from '../ui.js';
import { icon } from '../icons.js';
import { get, post, API } from '../api.js';
import { search } from '../store.js';
import { mountJobConsole } from '../job_console.js';

const PROVES = {
  'tests/loader/test_loader.py': 'inputs refused when unapproved, stale, tampered, unknown ids/treatments; ids kept apart per use case; empty severity reported, never invented; real demo data loads',
  'tests/agents/test_requirement_agent.py': 'one requirement per threat; Reduce/Share/Retain/Avoid; unknown ids rejected; resistance copied exactly; AI wording refused when it invents ids or lacks "shall"; model failure keeps the requirement; AI is the default',
  'tests/agents/test_trace_audit_agent.py': 'every link asset→threat→risk→compliance→requirement; every orphan kind; stale versions; tampered audit entry caught; chains kept separate; AI summary refused when it invents numbers/ids, uses id ranges or claims sign-off',
  'tests/agents/test_consistency_agent.py': 'each of the 11 checks on real and Team 2 edge-case data; change impact; AI findings need verbatim quotes',
  'tests/test_review.py': 'every review choice, quit and resume, no sign-off while undecided, tampered decision log refused, changed outputs refused',
  'tests/test_audit.py': 'all four trails verify; BROKEN after a changed Team 1 entry, review decision or agent output; BOM-saved files; missing Team 2 state is "not checked"',
  'tests/test_run_all.py': 'full run writes every file, no stale files, clear errors (unknown use case, missing inputs, Ollama down, wrong model), relative data paths',
  'tests/test_contract_on_inputs.py': "Team 1's contract checker passes on our inputs and on the kit's samples",
  'tests/kit/test_contract.py': "Team 1's contract checker passes on the kit's samples",
  'tests/kit/test_scripted_model.py': 'scripted model replay works through BaseAgent',
  'tests/api/test_api.py': 'FastAPI backend: health, run-all job + 409 lock, review validation & 409 stale run_id, audit.collect, parsers, /files traversal rejection',
};

function provesFor(file) {
  if (PROVES[file]) return PROVES[file];
  if (file.startsWith('tests/api/')) return PROVES['tests/api/test_api.py'];
  return '';
}

export default async function render(root, ctx) {
  let pickedPath = 'tests';
  const jobWrap = h('div', {});
  const resultsWrap = h('div', { class: 'stack' });
  let lastSummary = null;
  const attachJobCallbacks = () => ({
    onDone: async (finished) => {
      runBtn.disabled = false;
      runBtn.classList.remove('loading');
      if (ctx.invalidateHealth) ctx.invalidateHealth();
      try {
        const [latestHealth, latestStored] = await Promise.all([
          get(`${API}/health`),
          get(`${API}/tests/latest`),
        ]);
        if (ctx.health) Object.assign(ctx.health, latestHealth);
        lastSummary = (latestStored && latestStored.files && latestStored.files.length)
          ? latestStored
          : finished.summary;
      } catch {
        lastSummary = finished.summary;
      }
      ctx.refreshShell();
      drawResults();
    },
    onRerun: (newJob) => {
      mountJobConsole(jobWrap, newJob.id, attachJobCallbacks());
    },
  });

  const pathSel = selectBox({
    id: 'test-path',
    label: 'Test scope',
    compact: true,
    value: 'tests',
    options: [
      { value: 'tests', label: 'All tests (tests/)' },
      { value: 'tests/api', label: 'Backend API tests (tests/api/)' },
      { value: 'tests/loader', label: 'Loader tests (tests/loader/)' },
      { value: 'tests/agents', label: 'Agent tests (tests/agents/)' },
      { value: 'tests/test_review.py', label: 'Review tests (tests/test_review.py)' },
      { value: 'tests/test_audit.py', label: 'Audit tests (tests/test_audit.py)' },
      { value: 'tests/test_run_all.py', label: 'Run-all tests (tests/test_run_all.py)' },
    ],
    onChange: (v) => { pickedPath = v; },
  });

  const runBtn = h('button', {
    class: 'btn primary',
    type: 'button',
    onclick: async () => {
      runBtn.disabled = true;
      runBtn.classList.add('loading');
      try {
        const job = await post(`${API}/jobs/tests`, { path: pickedPath });
        mountJobConsole(jobWrap, job.id, attachJobCallbacks());
      } catch (e) {
        runBtn.disabled = false;
        runBtn.classList.remove('loading');
        toast(e.message, true);
      }
    },
  }, icon('play'), 'Run tests');

  root.append(
    h('div', { class: 'page-head' },
      h('div', {},
        h('h1', {}, 'Tests'),
        h('p', {}, 'Offline pytest suite (no Ollama required; scripted replies for AI paths). Latest results are stored on disk and visible across the console.')),
      h('div', { class: 'page-tools' }, pathSel, runBtn)),
    jobWrap,
    resultsWrap,
  );

  function drawResults() {
    clear(resultsWrap);
    if (!lastSummary || (!lastSummary.ran && !(lastSummary.files || []).length)) {
      resultsWrap.append(empty('No test run stored yet', 'Click Run tests above to run pytest; results will be stored in output/jobs/latest_tests.json and shown across the console.'));
      return;
    }
    const s = lastSummary;
    const passed = s.passed_count ?? s.passed ?? 0;
    const failed = s.failed_count ?? s.failed ?? 0;
    const skipped = s.skipped_count ?? s.skipped ?? 0;
    const errors = s.errors_count ?? s.errors ?? 0;
    const total = s.total ?? 0;
    const ok = failed === 0 && errors === 0 && (typeof s.passed === 'boolean' ? (s.path === 'tests' ? s.passed : true) : true);
    const unlocked = Boolean(ctx.health && ctx.health.tests && ctx.health.tests.passed);
    const logHref = s.log_file ? `${API}/files/${s.log_file}` : null;

    resultsWrap.append(
      notice(ok ? 'ok' : 'error',
        h('div', { class: 'stack-s' },
          h('div', {},
            h('strong', {}, `${passed} passed`),
            `, ${failed} failed, ${skipped} skipped, ${errors} errors in ${s.duration} s (${total} total)`,
            s.path ? ` · scope: ${s.path}` : null,
            s.ran_at ? ` · stored ${when(s.ran_at)}` : null,
            '.'),
          h('div', { class: 'row' },
            unlocked
              ? h('a', { class: 'btn sm primary', href: '#/dashboard' }, 'Go to Dashboard & Run Agents')
              : (ok && s.path && s.path !== 'tests' ? h('span', { class: 'small muted' }, 'Run "All tests (tests/)" to unlock the three Team 3 agents.') : null),
            logHref
              ? h('a', { class: 'btn sm', href: logHref, download: `${s.job_id || 'tests'}.log` }, icon('download'), 'Download log')
              : null))),
    );

    const q = (search.q || '').trim().toLowerCase();
    for (const fg of s.files || []) {
      const shownTests = fg.tests.filter((t) => !q || `${fg.file} ${t.name} ${t.message}`.toLowerCase().includes(q));
      if (q && !shownTests.length) continue;
      const proves = provesFor(fg.file);
      resultsWrap.append(
        h('div', { class: 'test-file-card' },
          h('div', { class: 'row' },
            h('span', { class: 'cell-id' }, fg.file),
            badge(fg.failed || fg.errors ? 'bad' : 'ok', `${fg.passed}/${fg.total} passed`),
            fg.skipped ? badge('neutral', `${fg.skipped} skipped`) : null),
          proves ? h('p', { class: 'small muted mt-1' }, proves) : null,
          h('ul', { class: 'test-list' }, shownTests.map((t) =>
            h('li', {},
              status(t.status === 'passed' ? 'passed' : t.status === 'skipped' ? 'skipped' : 'failed', t.status),
              h('div', { class: 'grow' },
                h('div', { class: 'mono small' }, t.name),
                t.message ? h('div', { class: 'small muted' }, t.message) : null,
                t.detail ? h('pre', { class: 'test-fail-pre' }, t.detail) : null),
              h('span', { class: 'mono small faint' }, `${t.time} s`))))));
    }
  }

  // Load persisted test report first (survives page reloads & server restarts), fallback to active session job
  try {
    const stored = await get(`${API}/tests/latest`);
    if (stored && (stored.ran || (stored.files || []).length)) {
      lastSummary = stored;
    } else {
      const jobsResp = await get(`${API}/jobs`);
      const latestTest = (jobsResp.jobs || []).find((j) => j.kind === 'tests' && j.status !== 'running');
      if (latestTest) {
        const fullJob = await get(`${API}/jobs/${encodeURIComponent(latestTest.id)}`);
        lastSummary = fullJob.summary;
      }
    }
  } catch {
    // ignore
  }

  const onSearch = () => {
    if (!resultsWrap.isConnected) { window.removeEventListener('trc:search', onSearch); return; }
    drawResults();
  };
  window.addEventListener('trc:search', onSearch);
  drawResults();
}

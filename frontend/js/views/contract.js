// Section 6.6 — Contract page (replaces check_inputs.py).
import { h, clear, badge, empty, notice, status, toast } from '../ui.js';
import { icon } from '../icons.js';
import { get, post, API } from '../api.js';
import { mountJobConsole } from '../job_console.js';

export default async function render(root, ctx) {
  const anyRun = (ctx.useCases || []).some((u) => u.has_run);
  const aiCb = h('input', { type: 'checkbox', id: 'c-ai', checked: true, disabled: !anyRun });
  const aiHint = h('span', { class: 'small muted' }, 'AI mode (~4 min); uncheck for code only (~5 s)');
  aiCb.addEventListener('change', () => {
    aiHint.textContent = aiCb.checked ? 'AI mode (~4 min)' : 'code only (~5 s)';
  });

  const jobWrap = h('div', {});
  const resultsWrap = h('div', { class: 'stack' });

  const runBtn = h('button', {
    class: 'btn primary',
    type: 'button',
    disabled: !anyRun,
    title: anyRun ? 'Run Team 1 contract check on generated outputs' : 'Run the three Team 3 agents first to generate outputs',
    onclick: async () => {
      runBtn.disabled = true;
      runBtn.classList.add('loading');
      try {
        const job = await post(`${API}/jobs/contract`, { usecases: [], ai: aiCb.checked });
        mountJobConsole(jobWrap, job.id, {
          onDone: async () => {
            runBtn.disabled = false;
            runBtn.classList.remove('loading');
            await loadLatest();
          },
        });
      } catch (e) {
        runBtn.disabled = false;
        runBtn.classList.remove('loading');
        toast(e.message, true);
      }
    },
  }, icon(anyRun ? 'play' : 'lock'), anyRun ? 'Run contract check' : 'Contract check locked');

  root.append(
    ...[
      h('div', { class: 'page-head' },
        h('div', {},
          h('h1', {}, 'Team 1 contract check'),
          h('p', {}, "Team 1's orchestrator will call our agents. Team 1's own checker verifies each agent is pure, has the right names, takes exactly the orchestrator's arguments, returns a record with needs_review = true and confidence between 0 and 0.95, and fills Team 1's table columns (total_requirements; orphan_count, is_tara_report; issues_found, issues_resolved).")),
        h('div', { class: 'page-tools' }, runBtn)),
      !anyRun
        ? notice('draft',
            h('strong', {}, 'Contract Checker is locked until the three Team 3 agents generate outputs. '),
            'Dependency: Team 3 Automated Tests (Pass) → Three Team 3 Agents (Outputs Generated) → Contract Checker. ',
            h('a', { class: 'btn sm', href: '#/tests' }, 'Tests'),
            ' ',
            h('a', { class: 'btn sm primary', href: '#/dashboard' }, 'Dashboard'))
        : null,
      h('div', { class: 'filter-bar' },
        h('label', { class: 'check-item' }, aiCb, h('strong', {}, 'Use AI (llama3.1:8b)')),
        aiHint),
      jobWrap,
      resultsWrap,
    ].filter(Boolean),
  );

  async function loadLatest() {
    clear(resultsWrap);
    let data;
    try {
      data = await get(`${API}/contract/latest`);
    } catch (e) {
      resultsWrap.append(notice('error', e.message));
      return;
    }
    const ucs = data.usecases || {};
    if (!Object.keys(ucs).length) {
      resultsWrap.append(empty('No contract report saved yet', 'Click Run contract check above to run check_inputs.py and generate output/contract_check/UC-0x.txt.'));
      return;
    }

    resultsWrap.append(
      notice(data.all_passed ? 'ok' : 'error',
        h('strong', {}, 'SUMMARY: '),
        data.summary || ''));

    for (const [uc, rep] of Object.entries(ucs)) {
      const sec = h('section', { class: 'section stack' },
        h('div', { class: 'row' },
          h('h2', {}, uc),
          badge(rep.passed ? 'ok' : 'bad', rep.passed ? 'PASSED' : 'FAILED', rep.passed ? 'check-circle' : 'x-circle')),
        h('div', { class: 'agent-grid' }, (rep.agents || []).map((ag) =>
          h('div', { class: 'agent-card' },
            h('div', { class: 'row' },
              h('h3', {}, ag.step),
              badge(ag.checks.every((c) => c.status === 'PASS') ? 'ok' : 'bad',
                ag.checks.every((c) => c.status === 'PASS') ? 'PASS' : 'FAIL')),
            h('div', { class: 'mono small muted' }, ag.class_path),
            h('ul', { class: 'checklist' }, ag.checks.map((c) =>
              h('li', { class: c.status === 'PASS' ? 'ok' : 'bad' },
                icon(c.status === 'PASS' ? 'check-circle' : 'x-circle'),
                h('div', {},
                  h('span', {}, c.label),
                  c.detail ? h('div', { class: 'small muted' }, c.detail) : null)))),
            h('div', { class: 'small mono muted mt-2' },
              `confidence ${ag.confidence ?? '—'} · extra columns ${JSON.stringify(ag.extra_columns || {})} · model calls ${ag.model_calls ?? 0}`)))));
      resultsWrap.append(sec);
    }
  }

  await loadLatest();
}

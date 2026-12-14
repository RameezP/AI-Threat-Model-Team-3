// Section 6.1 — Dashboard: status strip, use case cards, Run agents modal, secondary actions.
import { h, badge, notice, draftNotice, empty, meter, openModal, toast, when, status } from '../ui.js';
import { icon } from '../icons.js';
import { post, API } from '../api.js';
import { prefs } from '../store.js';

function pctText(v) {
  return typeof v === 'number' ? `${Math.round(v * 100)}%` : '—';
}

function chainBadge(team, state) {
  if (!state) return badge('neutral', `${team}: —`);
  if (state === 'intact') return badge('ok', `${team}: intact`, 'check-circle');
  if (state === 'broken') return badge('bad', `${team}: broken`, 'x-circle');
  return badge('warn', `${team}: ${state}`, 'warn');
}

export default async function render(root, ctx) {
  const { health, useCases, product, runManifest } = ctx;
  const ol = health.ollama || {};
  const olReady = Boolean(ol.reachable && ol.installed);
  const testsInfo = health.tests || {};
  const testsPassed = Boolean(testsInfo.passed);
  const pendingUcs = useCases.filter((u) => !u.has_run);
  const canRunAgents = testsPassed && pendingUcs.length > 0;

  const runBtn = h('button', {
    class: 'btn primary',
    type: 'button',
    disabled: !canRunAgents,
    title: !testsPassed
      ? 'Team 3 Automated Tests must pass before running the three agents'
      : pendingUcs.length
        ? 'Run TARA agents on uncompleted use cases'
        : 'All use cases are completed and cannot be run again',
    onclick: () => openRunModal(ctx),
  },
  icon(!testsPassed ? 'lock' : (pendingUcs.length ? 'play' : 'check-circle')),
  !testsPassed ? 'Run agents (pass tests first)' : (pendingUcs.length ? 'Run agents' : 'All use cases completed'));
  const contractBtn = h('button', { class: 'btn', type: 'button', onclick: () => ctx.navigate('contract') },
    icon('shield'), 'Contract check');
  const testsBtn = h('button', { class: 'btn', type: 'button', onclick: () => ctx.navigate('tests') },
    icon('list'), 'Run tests');
  const auditBtn = h('button', { class: 'btn', type: 'button', onclick: () => ctx.navigate('audit') },
    icon('trace'), 'Verify audit');

  root.append(
    h('div', { class: 'page-head' },
      h('div', {},
        h('h1', {}, `CSDL-100 · ${product.replace(/_/g, ' ')}`),
        h('p', {}, 'Code computes the facts (links, ids, orphans, versions, audit chains, checks, confidence). Llama drafts the text. Code checks every draft against the inputs. A human approves.')),
      h('div', { class: 'page-tools' }, runBtn, contractBtn, testsBtn, auditBtn)),
  );

  // Status strip
  const lastRunText = runManifest
    ? `${when(runManifest.run_at)} · ${runManifest.mode === 'llm' ? `AI (${runManifest.model || 'llama3.1:8b'})` : 'code only'}`
    : 'Not run yet';

  const loadNowBtn = !health.inputs_loaded
    ? h('button', {
        class: 'btn sm',
        type: 'button',
        onclick: async () => {
          try {
            const job = await post(`${API}/jobs/load`, {});
            ctx.navigate('jobs', { id: job.id });
          } catch (e) {
            toast(e.message, true);
          }
        },
      }, 'Load inputs')
    : null;

  root.append(
    h('div', { class: 'status-strip status-strip-4', 'aria-label': 'System status' },
      h('div', { class: 'status-cell' },
        h('span', { class: `dot ${olReady ? 'ok' : 'bad'}`, 'aria-hidden': 'true' }),
        h('div', {},
          h('div', { class: 'status-k' }, 'Ollama'),
          h('div', { class: 'status-v' }, olReady ? `${ol.model} ready` : (ol.reachable ? `${ol.model} missing` : 'Not reachable')),
          !olReady ? h('div', { class: 'status-sub' }, ol.message || '') : null)),
      h('div', { class: 'status-cell' },
        h('span', { class: `dot ${health.inputs_loaded ? 'ok' : 'warn'}`, 'aria-hidden': 'true' }),
        h('div', {},
          h('div', { class: 'status-k' }, 'Approved inputs'),
          h('div', { class: 'status-v' }, health.inputs_loaded ? 'Loaded from data/' : 'Not loaded yet'),
          loadNowBtn ? h('div', { class: 'status-sub' }, loadNowBtn) : null)),
      h('div', { class: 'status-cell' },
        h('span', { class: `dot ${testsPassed ? 'ok' : (testsInfo.ran && (testsInfo.failed_count || testsInfo.errors_count) ? 'bad' : 'warn')}`, 'aria-hidden': 'true' }),
        h('div', {},
          h('div', { class: 'status-k' }, 'Automated tests'),
          h('div', { class: 'status-v' }, testsPassed
            ? `Pass (${testsInfo.passed_count}/${testsInfo.total})`
            : (testsInfo.ran ? `${testsInfo.passed_count}/${testsInfo.total} (${testsInfo.failed_count || 0} failed)` : 'Not run yet')),
          testsInfo.ran
            ? h('div', { class: 'status-sub' }, `${when(testsInfo.ran_at)} · ${testsInfo.duration} s · `, h('a', { href: '#/tests' }, 'View results'))
            : h('div', { class: 'status-sub' }, h('a', { href: '#/tests' }, 'Run tests to unlock agents')))),
      h('div', { class: 'status-cell' },
        h('span', { class: `dot ${runManifest ? 'ok' : ''}`, 'aria-hidden': 'true' }),
        h('div', {},
          h('div', { class: 'status-k' }, 'Last agent run'),
          h('div', { class: 'status-v' }, lastRunText)))),
  );

  root.append(
    h('div', { class: 'workflow-strip', 'aria-label': 'Team 3 dependency workflow' },
      [
        ['Audit (Independent)', 'Team 1 & Team 2 verification runs throughout'],
        ['1. Automated tests', testsPassed ? `Pass (${testsInfo.passed_count}/${testsInfo.total}) · Agents unlocked` : 'Tests Pass? → Required before agents'],
        ['2. Three Team 3 agents', 'Requirements → Trace/Audit → Consistency'],
        ['3a. Contract checker', 'Independent validation after outputs generated'],
        ['3b. Human review', 'Manual decisions & TARA sign-off after outputs'],
      ].map(([title, sub]) =>
        h('div', { class: 'workflow-step' },
          h('strong', {}, title),
          h('span', {}, sub)))),
    !testsPassed
      ? h('div', { class: 'section' },
          notice('draft',
            h('strong', {}, 'Dependency gate — Automated Tests required: '),
            'Team 3 Automated Tests must pass before running the three Team 3 agents. Team 1 and Team 2 Audit verification remains available independently. ',
            h('a', { class: 'btn sm primary', href: '#/tests' }, icon('list'), 'Run tests now')))
      : h('div', { class: 'section' }, draftNotice()),
  );

  // Use case cards
  const grid = h('div', { class: 'uc-grid' });
  if (!useCases.length) {
    root.append(h('section', { class: 'section' }, empty('No use cases configured', 'Check team3/sources.json.')));
    return;
  }

  for (const uc of useCases) {
    if (!uc.has_run) {
      grid.append(h('div', {
        class: 'uc-card',
        tabindex: '0',
        role: 'button',
        onclick: () => (testsPassed ? openRunModal(ctx, uc.id) : ctx.navigate('tests')),
        onkeydown: (e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            if (testsPassed) openRunModal(ctx, uc.id);
            else ctx.navigate('tests');
          }
        },
      },
      h('div', { class: 'uc-card-head' },
        h('span', { class: 'uc-card-id' }, uc.id),
        testsPassed ? badge('neutral', 'Ready to run') : badge('warn', 'Tests required', 'lock')),
      h('div', { class: 'uc-card-title' }, uc.title || uc.id),
      h('p', { class: 'small muted' }, testsPassed
        ? 'Automated tests passed. Click to run the three Team 3 agents.'
        : 'Pass Team 3 Automated Tests first to unlock the three Team 3 agents.'),
      h('div', { class: 'uc-card-foot' },
        h('span', { class: 'small muted' }, testsPassed ? 'Ready to run' : 'Click to run Tests'))));
      continue;
    }

    const iss = uc.issues || {};
    const conf = uc.confidence || {};
    const rev = uc.review;
    const revCounts = (rev && rev.counts) || {};
    const decided = (revCounts.approved || 0) + (revCounts.rejected || 0);
    const totalReq = uc.requirements_count || 0;

    const revText = rev && rev.error
      ? badge('bad', 'Review log broken', 'alert')
      : [
          h('span', { class: 'small mono' }, `${decided}/${totalReq} decided · ${revCounts.issues_resolved || 0}/${revCounts.issues_found ?? iss.issues ?? 0} issues`),
          revCounts.signed ? badge('ok', 'Signed', 'check-circle') : badge('neutral', 'Unsigned'),
        ];

    const card = h('div', {
      class: 'uc-card',
      tabindex: '0',
      role: 'link',
      onclick: (e) => {
        if (e.target.closest('a, button')) return;
        prefs.useCase = uc.id;
        ctx.navigate('usecase', { uc: uc.id });
      },
      onkeydown: (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          prefs.useCase = uc.id;
          ctx.navigate('usecase', { uc: uc.id });
        }
      },
    },
    h('div', { class: 'uc-card-head' },
      h('span', { class: 'uc-card-id' }, uc.id),
      h('div', { class: 'row' }, chainBadge('T1', (uc.chains || {}).team1), chainBadge('T2', (uc.chains || {}).team2))),
    h('div', { class: 'uc-card-title' }, uc.title || uc.id),
    h('div', { class: 'uc-metrics' },
      h('div', {}, h('div', { class: 'uc-metric-n' }, String(totalReq)), h('div', { class: 'uc-metric-l' }, 'Requirements')),
      h('div', {}, h('div', { class: 'uc-metric-n' }, String(uc.orphans_count ?? 0)), h('div', { class: 'uc-metric-l' }, 'Orphans')),
      h('div', {}, h('div', { class: 'uc-metric-n' }, String(iss.issues ?? 0)), h('div', { class: 'uc-metric-l' }, 'Issues'))),
    h('div', { class: 'row' },
      badge(iss.high ? 'bad' : 'neutral', `${iss.high ?? 0} high`),
      badge(iss.medium ? 'warn' : 'neutral', `${iss.medium ?? 0} medium`),
      badge('neutral', `${iss.low ?? 0} low`)),
    h('div', { class: 'uc-conf' },
      h('div', { class: 'uc-conf-row' }, h('span', {}, 'Requirements confidence'), h('span', { class: 'mono' }, pctText(conf.requirements))),
      h('div', { class: 'uc-conf-row' }, h('span', {}, 'Trace/Audit confidence'), h('span', { class: 'mono' }, pctText(conf.trace_audit))),
      h('div', { class: 'uc-conf-row' }, h('span', {}, 'Consistency confidence'), h('span', { class: 'mono' }, pctText(conf.consistency)))),
    h('div', { class: 'uc-card-foot' },
      revText,
      h('div', { class: 'row' },
        h('a', { class: 'btn sm', href: `#/review?uc=${encodeURIComponent(uc.id)}` }, 'Review'),
        h('a', { class: 'btn sm quiet', href: `#/audit?uc=${encodeURIComponent(uc.id)}` }, 'Audit'))));
    grid.append(card);
  }

  root.append(
    h('section', { class: 'section' },
      h('header', {}, h('h2', {}, 'Use cases'), h('p', {}, 'Click a card to inspect Requirements, Traceability, Consistency, and the TARA report.')),
      grid),
  );
}

export async function openRunModal(ctx, onlyUc = null) {
  const { useCases, health } = ctx;
  const pendingUcs = useCases.filter((u) => !u.has_run);
  const initial = onlyUc
    ? (pendingUcs.some((u) => u.id === onlyUc) ? [onlyUc] : [])
    : pendingUcs.map((u) => u.id);
  const selected = new Set(initial);
  const aiCb = h('input', { type: 'checkbox', id: 'm-ai', checked: true });
  const reloadCb = h('input', { type: 'checkbox', id: 'm-reload', checked: true });
  const aiHint = h('span', { class: 'hint' }, '~4 min (llama3.1:8b drafts; code checks every draft)');
  aiCb.addEventListener('change', () => {
    aiHint.textContent = aiCb.checked
      ? '~4 min (llama3.1:8b drafts; code checks every draft)'
      : 'code only, ~5 s (deterministic templates without AI)';
  });

  const ucCheckboxes = useCases.map((u) => {
    const completed = Boolean(u.has_run);
    const cb = h('input', { type: 'checkbox', checked: !completed && selected.has(u.id), disabled: completed });
    cb.addEventListener('change', () => {
      if (cb.checked) selected.add(u.id);
      else selected.delete(u.id);
    });
    return h('label', { class: `check-item${completed ? ' muted' : ''}` },
      cb,
      h('span', { class: 'mono' }, u.id),
      completed ? badge('ok', 'Completed · locked', 'lock') : null);
  });

  const ol = health.ollama || {};
  const errSlot = h('div', {});
  const body = h('div', { class: 'modal-body' },
    !pendingUcs.length
      ? notice('ok', 'All use cases are already completed. Completed use cases cannot be run again.')
      : notice('info', 'Completed use cases are locked and cannot be re-run. Only uncompleted use cases can be selected.'),
    !ol.reachable || !ol.installed
      ? notice('draft', `Ollama note: ${ol.message || 'model not ready'}. Uncheck "Use AI" to run code-only (~5 s).`)
      : null,
    h('div', { class: 'field' },
      h('span', { class: 'label' }, 'Use cases'),
      h('div', { class: 'check-list' }, ucCheckboxes)),
    h('div', { class: 'field' },
      h('label', { class: 'check-item', for: 'm-ai' }, aiCb, h('strong', {}, 'Use AI (llama3.1:8b)')),
      aiHint),
    h('div', { class: 'field' },
      h('label', { class: 'check-item', for: 'm-reload' }, reloadCb, 'Reload inputs from data/'),
      h('span', { class: 'hint' }, 'Re-verifies Team 1 and Team 2 audit chains from data/.')),
    errSlot);

  const submitBtn = h('button', { class: 'btn primary', type: 'submit', disabled: !pendingUcs.length }, icon('play'), 'Start run');

  await openModal('Run TARA agents', [body], submitBtn, {
    onSubmit: async (done) => {
      const list = [...selected];
      if (!list.length) {
        errSlot.replaceChildren(notice('error', pendingUcs.length ? 'Select at least one uncompleted use case.' : 'All use cases are already completed.'));
        return false;
      }
      submitBtn.classList.add('loading');
      submitBtn.disabled = true;
      try {
        const job = await post(`${API}/jobs/run-all`, {
          usecases: list,
          ai: aiCb.checked,
          reload_inputs: reloadCb.checked,
        });
        done(job);
        ctx.navigate('jobs', { id: job.id });
        return true;
      } catch (e) {
        submitBtn.classList.remove('loading');
        submitBtn.disabled = false;
        errSlot.replaceChildren(notice('error', e.message || String(e)));
        return false;
      }
    },
  });
}

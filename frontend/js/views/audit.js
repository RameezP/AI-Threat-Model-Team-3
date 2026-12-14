// Section 6.5 — Unified Audit page (replaces audit.py).
// Single combined timeline across Team 1, Team 2, Team 3 Agents, and Team 3 Review with Team & Time filter/sort.
import { h, clear, badge, empty, notice, selectBox, skeletonRows, status, table, timeHMS, when } from '../ui.js';
import { icon } from '../icons.js';
import { get, API } from '../api.js';

function verdictBadge(ok) {
  if (ok === true) return badge('ok', 'OK', 'check-circle');
  if (ok === false) return badge('bad', 'BROKEN', 'x-circle');
  return badge('neutral', 'not checked', 'circle');
}

function teamBadge(teamKey, teamLabel) {
  const tone = teamKey === 'team1' ? 'neutral' : teamKey === 'team2' ? 'warn' : teamKey === 'team3_agents' ? 'accent' : 'ok';
  return badge(tone, teamLabel);
}

function toTimestampMs(at) {
  const ms = Date.parse(at || '');
  return Number.isNaN(ms) ? 0 : ms;
}

export default async function render(root, ctx) {
  const uc = ctx.useCase;
  let full = true;
  let verbose = false;
  let teamFilter = 'all';
  let timeDir = 'desc';
  let lastData = null;

  const verifiedEl = h('span', { class: 'small mono muted' }, '');
  const content = h('div', { class: 'stack' }, skeletonRows(5));

  const fullCb = h('input', { type: 'checkbox', checked: full });
  const verboseCb = h('input', { type: 'checkbox', checked: verbose });

  const verifyBtn = h('button', {
    class: 'btn primary',
    type: 'button',
    onclick: () => loadAudit(),
  }, icon('refresh'), 'Verify now');

  const teamSel = selectBox({
    id: 'audit-team-filter',
    label: 'Team',
    compact: true,
    value: teamFilter,
    options: [
      { value: 'all', label: 'All teams' },
      { value: 'team1', label: 'Team 1' },
      { value: 'team2', label: 'Team 2' },
      { value: 'team3', label: 'Team 3 (Agents + Review)' },
      { value: 'team3_agents', label: 'Team 3 · Agents' },
      { value: 'team3_review', label: 'Team 3 · Review' },
    ],
    onChange: (v) => { teamFilter = v; if (lastData) drawTrails(lastData); },
  });

  const timeSel = selectBox({
    id: 'audit-time-sort',
    label: 'Time order',
    compact: true,
    value: timeDir,
    options: [
      { value: 'desc', label: 'Newest first' },
      { value: 'asc', label: 'Oldest first (chronological)' },
    ],
    onChange: (v) => { timeDir = v; if (lastData) drawTrails(lastData); },
  });

  root.append(
    h('div', { class: 'page-head' },
      h('div', {},
        h('h1', {}, `Audit · ${uc}`),
        h('p', {}, 'Unified hash-verified timeline across Team 1, Team 2, Team 3 Agents, and Team 3 Human Review. Filter by team or sort by time.')),
      h('div', { class: 'page-tools' }, verifiedEl, verifyBtn)),
    h('div', { class: 'filter-bar' },
      teamSel,
      timeSel,
      h('label', { class: 'check-item small' }, fullCb, 'Show all events'),
      h('label', { class: 'check-item small' }, verboseCb, 'Include clarifications (Team 1)')),
    content,
  );

  fullCb.addEventListener('change', () => { full = fullCb.checked; loadAudit(); });
  verboseCb.addEventListener('change', () => { verbose = verboseCb.checked; loadAudit(); });

  async function loadAudit() {
    verifyBtn.classList.add('loading');
    verifyBtn.disabled = true;
    try {
      const data = await get(`${API}/usecases/${encodeURIComponent(uc)}/audit`, {
        query: { full: full ? 'true' : 'false', verbose: verbose ? 'true' : 'false' },
      });
      lastData = data;
      verifiedEl.textContent = `verified at ${timeHMS(data.verified_at)}`;
      drawTrails(data);
    } catch (e) {
      clear(content).append(empty('Could not verify audit', `${e.message}. Load inputs or run the agents first.`));
    } finally {
      verifyBtn.classList.remove('loading');
      verifyBtn.disabled = false;
    }
  }

  function buildUnifiedEvents(data) {
    const tr = data.trails || {};
    const events = [];

    const t1 = tr.team1 || {};
    for (const e of t1.entries || []) {
      events.push({
        key: `t1-${e.seq}-${e.event}`,
        teamKey: 'team1',
        teamOrder: 1,
        teamLabel: 'Team 1',
        seq: e.seq ?? 0,
        seqLabel: `#${e.seq}`,
        at: e.at || '',
        ts: toTimestampMs(e.at),
        event: e.event || '',
        actor: e.actor || '',
        artefact: e.artefact || '',
        detail: e.detail || '',
      });
    }

    const t2 = tr.team2 || {};
    for (const e of t2.entries || []) {
      events.push({
        key: `t2-${e.seq}-${e.event}`,
        teamKey: 'team2',
        teamOrder: 2,
        teamLabel: 'Team 2',
        seq: e.seq ?? 0,
        seqLabel: `#${e.seq}`,
        at: e.at || '',
        ts: toTimestampMs(e.at),
        event: e.event || '',
        actor: e.actor || '',
        artefact: e.artefact || '',
        detail: e.detail || '',
      });
    }

    const ag = tr.agents || {};
    if (ag.has_run) {
      (ag.steps || []).forEach((s, idx) => {
        const agentDisplay = s.agent === 'requirements'
          ? 'Requirements'
          : s.agent === 'trace_audit'
            ? 'Trace/Audit'
            : s.agent === 'consistency'
              ? 'Consistency'
              : s.agent;
        events.push({
          key: `t3a-${idx}-${s.agent}`,
          teamKey: 'team3_agents',
          teamOrder: 3,
          teamLabel: 'Team 3 · Agents',
          seq: idx + 1,
          seqLabel: `step ${idx + 1}`,
          at: ag.run_at || '',
          ts: toTimestampMs(ag.run_at),
          event: `agent_run (${ag.mode || 'llm'})`,
          actor: ag.model || 'code',
          artefact: agentDisplay,
          detail: `prompt ${s.prompt_version} · calls ${s.llm_calls} (${s.llm_seconds}s) · confidence ${s.confidence} · ${JSON.stringify(s.extra_columns || {})}`,
        });
      });
    }

    const rv = tr.review || {};
    for (const r of rv.runs || []) {
      for (const e of r.entries || []) {
        events.push({
          key: `t3r-${r.run_id}-${e.seq}`,
          teamKey: 'team3_review',
          teamOrder: 4,
          teamLabel: 'Team 3 · Review',
          seq: e.seq ?? 0,
          seqLabel: `#${e.seq} (${r.run_id.slice(0, 8)})`,
          at: e.at || '',
          ts: toTimestampMs(e.at),
          event: `${e.kind} ${e.decision}`,
          actor: e.reviewer || '',
          artefact: e.item || '',
          detail: e.detail || (r.current ? 'current run' : 'earlier run'),
        });
      }
    }

    events.sort((a, b) => {
      if (a.ts !== b.ts) return timeDir === 'asc' ? a.ts - b.ts : b.ts - a.ts;
      if (a.teamOrder !== b.teamOrder) return timeDir === 'asc' ? a.teamOrder - b.teamOrder : b.teamOrder - a.teamOrder;
      return timeDir === 'asc' ? a.seq - b.seq : b.seq - a.seq;
    });
    return events;
  }

  function matchesTeam(ev) {
    if (teamFilter === 'all') return true;
    if (teamFilter === 'team3') return ev.teamKey === 'team3_agents' || ev.teamKey === 'team3_review';
    return ev.teamKey === teamFilter;
  }

  function setTeamFilter(next) {
    teamFilter = teamFilter === next ? 'all' : next;
    const sel = document.getElementById('audit-team-filter');
    if (sel) sel.value = teamFilter;
    if (lastData) drawTrails(lastData);
  }

  function drawTrails(data) {
    const tr = data.trails || {};
    const t1 = tr.team1 || {};
    const t2 = tr.team2 || {};
    const ag = tr.agents || {};
    const rv = tr.review || {};

    clear(content);

    // Compact 4-trail verification status strip (click any card to filter team-wise)
    const stripCards = [
      { key: 'team1', title: 'Team 1', info: t1, sub: `${t1.mine_count ?? 0} ${uc} events` },
      { key: 'team2', title: 'Team 2', info: t2, sub: t2.membership || '' },
      { key: 'team3_agents', title: 'Team 3 · Agents', info: ag, sub: ag.has_run ? `${ag.mode}${ag.model ? ` · ${ag.model}` : ''}` : 'no run yet' },
      { key: 'team3_review', title: 'Team 3 · Review', info: rv, sub: `${(rv.runs || []).length} run(s)` },
    ];

    content.append(
      h('div', { class: 'audit-summary-strip', 'aria-label': 'Verification status per team' },
        stripCards.map((c) => {
          const active = teamFilter === c.key;
          return h('button', {
            type: 'button',
            class: `audit-summary-card${active ? ' active' : ''}`,
            'aria-pressed': active ? 'true' : 'false',
            onclick: () => setTeamFilter(c.key),
          },
          h('div', { class: 'row' },
            h('strong', {}, c.title),
            h('span', { class: 'grow' }),
            verdictBadge(c.info.ok)),
          h('div', { class: 'small muted' }, c.info.summary || ''),
          c.sub ? h('div', { class: 'small faint mono' }, c.sub) : null);
        })),
    );

    // Surface any integrity problems prominently
    const problems = [];
    if (t1.problems && t1.problems.length) problems.push(`Team 1: ${t1.problems.slice(0, 5).join('; ')}`);
    if (t2.problems && t2.problems.length) problems.push(`Team 2: ${t2.problems.slice(0, 5).join('; ')}`);
    if (ag.ok === false && ag.summary) problems.push(`Team 3 Agents: ${ag.summary}`);
    for (const r of rv.runs || []) {
      if (r.ok === false) problems.push(`Team 3 Review (${r.run_id}): ${r.summary}`);
    }
    if (problems.length) {
      content.append(h('div', { class: 'trail-problems' }, problems.join('\n')));
    }
    if (ag.has_run && Object.keys(ag.model_failures || {}).length) {
      content.append(notice('draft', `Model failures: ${JSON.stringify(ag.model_failures)}`));
    }

    const allEvents = buildUnifiedEvents(data);
    const filteredEvents = allEvents.filter(matchesTeam);

    const tbl = table([
      {
        key: 'at',
        label: 'Time (UTC)',
        nowrap: true,
        sort: (e) => e.ts,
        render: (e) => h('span', { title: e.at || '' }, when(e.at)),
      },
      {
        key: 'teamLabel',
        label: 'Team',
        nowrap: true,
        render: (e) => teamBadge(e.teamKey, e.teamLabel),
      },
      {
        key: 'seq',
        label: 'Seq / Ref',
        nowrap: true,
        sort: (e) => e.seq,
        render: (e) => h('span', { class: 'mono small' }, e.seqLabel),
      },
      { key: 'event', label: 'Event / Decision', nowrap: true },
      { key: 'actor', label: 'Actor / Reviewer', nowrap: true },
      { key: 'artefact', label: 'Artefact / Item', nowrap: true },
      { key: 'detail', label: 'Detail', render: (e) => h('span', { class: 'cell-main' }, e.detail) },
    ], filteredEvents, {
      caption: 'Unified audit log',
      rowKey: (e) => e.key,
      initialSort: { key: 'at', dir: timeDir },
      searchText: (e) => `${e.teamLabel} ${e.seqLabel} ${e.event} ${e.actor} ${e.artefact} ${e.detail}`,
      emptyText: 'No audit events match the selected team filter or search.',
    });

    const teamLabelMap = {
      all: 'All teams',
      team1: 'Team 1',
      team2: 'Team 2',
      team3: 'Team 3 (Agents + Review)',
      team3_agents: 'Team 3 · Agents',
      team3_review: 'Team 3 · Review',
    };

    content.append(
      h('section', { class: 'trail-card stack' },
        h('div', { class: 'trail-head' },
          h('h2', {}, 'Unified audit log'),
          badge('neutral', teamLabelMap[teamFilter] || teamFilter),
          badge('neutral', timeDir === 'desc' ? 'Newest first' : 'Oldest first'),
          h('span', { class: 'small muted' }, `Showing ${filteredEvents.length} of ${allEvents.length} event(s)`)),
        tbl.el),
    );

    const promptsList = (ag.steps || []).flatMap((s) => (s.prompts || []).map((p) => ({ agent: s.agent, ...p })));
    if (promptsList.length && (teamFilter === 'all' || teamFilter === 'team3' || teamFilter === 'team3_agents')) {
      content.append(
        h('details', { class: 'panel pad' },
          h('summary', {}, `Team 3 Prompt SHA-256 hashes (${promptsList.length})`),
          table([
            { key: 'agent', label: 'Agent', nowrap: true },
            { key: 'purpose', label: 'Purpose' },
            { key: 'sha256', label: 'SHA-256', render: (p) => h('span', { class: 'cell-id' }, p.sha256) },
            { key: 'prompt_chars', label: 'In / Out chars', render: (p) => `${p.prompt_chars} / ${p.response_chars}`, r: true, nowrap: true },
          ], promptsList, { caption: 'Prompt hashes', tall: true }).el),
      );
    }
  }

  await loadAudit();
}

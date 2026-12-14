// Section 6.3 — Use case detail page with 6 tabs:
// Overview, Requirements, Traceability, Consistency, TARA report, Raw.
import {
  h, clear, badge, wordingBadge, draftNotice, empty, errorBox,
  meter, notice, risk, status, table, download, selectBox, kbLine,
} from '../ui.js';
import { icon } from '../icons.js';
import { get, API } from '../api.js';
import { prefs } from '../store.js';
import { renderMarkdown } from '../markdown.js';

const TABS = [
  ['overview', 'Overview'],
  ['requirements', 'Requirements'],
  ['traceability', 'Trace/Audit'],
  ['consistency', 'Consistency'],
  ['report', 'TARA Report'],
  ['raw', 'Raw'],
];

export default async function render(root, ctx) {
  const uc = ctx.useCase;
  const rawParamTab = ctx.params.get('tab');
  const mappedTab = rawParamTab === 'trace' ? 'traceability' : rawParamTab;
  let activeTab = TABS.some(([k]) => k === (mappedTab || prefs.useCaseTab))
    ? (mappedTab || prefs.useCaseTab)
    : 'overview';
  prefs.useCaseTab = activeTab;
  ctx.refreshShell(activeTab);

  const ucInfo = ctx.useCases.find((u) => u.id === uc);
  root.append(
    h('div', { class: 'page-head' },
      h('div', {},
        h('h1', {}, `${uc}${ucInfo && ucInfo.title ? ` · ${ucInfo.title}` : ''}`),
        h('p', {}, 'Agent drafts and deterministic checks for this use case. Open Review to approve or reject.')),
      h('div', { class: 'page-tools' },
        h('a', { class: 'btn primary', href: `#/review?uc=${encodeURIComponent(uc)}` }, icon('compliance'), 'Review & sign off'),
        h('a', { class: 'btn', href: `#/audit?uc=${encodeURIComponent(uc)}` }, icon('trace'), 'Audit'))),
    draftNotice(),
  );

  const tabBar = h('div', { class: 'tabs', role: 'tablist', 'aria-label': 'Use case sections' });
  const panel = h('div', { class: 'stack' });
  root.append(tabBar, panel);

  if (ucInfo && !ucInfo.has_run) {
    panel.append(empty('No agent outputs yet', 'Run the agents from the Dashboard first to generate Requirements, Trace/Audit, Consistency, and the TARA report.',
      h('a', { class: 'btn primary', href: '#/dashboard' }, 'Go to Dashboard')));
    return;
  }

  let reqDoc; let traceDoc; let consDoc; let reportDoc; let summaryDoc;
  try {
    [reqDoc, traceDoc, consDoc, reportDoc, summaryDoc] = await Promise.all([
      get(`${API}/usecases/${encodeURIComponent(uc)}/requirements`),
      get(`${API}/usecases/${encodeURIComponent(uc)}/trace`),
      get(`${API}/usecases/${encodeURIComponent(uc)}/consistency`),
      get(`${API}/usecases/${encodeURIComponent(uc)}/report`),
      get(`${API}/usecases/${encodeURIComponent(uc)}/summary`),
    ]);
  } catch (e) {
    panel.append(empty('No agent outputs yet', `${e.message}. Run the agents from the Dashboard first.`,
      h('a', { class: 'btn primary', href: '#/dashboard' }, 'Go to Dashboard')));
    return;
  }

  let signedDoc = null;
  if (ucInfo && ucInfo.review && ucInfo.review.counts && ucInfo.review.counts.signed) {
    try {
      signedDoc = await get(`${API}/usecases/${encodeURIComponent(uc)}/review/signed-report`);
    } catch {
      signedDoc = null;
    }
  }

  const drawTabs = () => {
    clear(tabBar).append(...TABS.map(([id, label]) =>
      h('button', {
        type: 'button',
        role: 'tab',
        'aria-selected': id === activeTab ? 'true' : 'false',
        onclick: () => {
          activeTab = id;
          prefs.useCaseTab = id;
          history.replaceState(null, '', `#/usecase?uc=${encodeURIComponent(uc)}&tab=${encodeURIComponent(id)}`);
          ctx.refreshShell(id);
          drawTabs();
          drawPanel();
        },
      }, label)));
  };

  const drawPanel = () => {
    clear(panel);
    if (activeTab === 'overview') drawOverview(panel, uc, ucInfo, reqDoc, traceDoc, consDoc, summaryDoc);
    else if (activeTab === 'requirements') drawRequirements(panel, reqDoc);
    else if (activeTab === 'traceability') drawTraceability(panel, traceDoc);
    else if (activeTab === 'consistency') drawConsistency(panel, consDoc);
    else if (activeTab === 'report') drawReport(panel, uc, ucInfo, signedDoc, ctx);
    else drawRaw(panel, ctx.product, uc, reqDoc, traceDoc, consDoc);
  };

  drawTabs();
  drawPanel();
}

function drawOverview(box, uc, ucInfo, reqDoc, traceDoc, consDoc, summaryDoc) {
  const tc = traceDoc.content || {};
  const srcLabel = tc.summary_source === 'llm' ? 'AI draft, checked by code' : 'written by code';
  box.append(
    h('div', { class: 'panel pad stack' },
      h('div', { class: 'row' },
        h('h2', {}, 'Executive summary'),
        badge(tc.summary_source === 'llm' ? 'accent' : 'neutral', srcLabel)),
      h('p', {}, tc.summary || 'No summary generated.'),
      tc.summary_note ? h('p', { class: 'small muted' }, `Note: ${tc.summary_note}`) : null),
    h('div', { class: 'cols' },
      h('div', { class: 'panel pad' },
        h('h3', {}, 'Team 1 database columns'),
        h('dl', { class: 'kv mt-3' },
          ...[reqDoc, traceDoc, consDoc].flatMap((doc) =>
            Object.entries(doc.extra_columns || {}).map(([k, v]) => [
              h('dt', { class: 'mono' }, k),
              h('dd', { class: 'mono' }, String(v)),
            ])).flat(),
          h('dt', {}, 'Requirements confidence'), h('dd', {}, meter(reqDoc.confidence)),
          h('dt', {}, 'Trace/Audit confidence'), h('dd', {}, meter(traceDoc.confidence)),
          h('dt', {}, 'Consistency confidence'), h('dd', {}, meter(consDoc.confidence)))),
      h('div', { class: 'panel pad' },
        h('h3', {}, 'Inputs & audit chains'),
        h('dl', { class: 'kv mt-3' },
          ...(tc.chains || []).flatMap((c) => [
            h('dt', {}, `${c.team} chain`),
            h('dd', {}, status(c.status === 'intact' ? 'intact' : c.status === 'broken' ? 'broken' : 'stale', `${c.status}: ${c.summary}`)),
          ]),
          ...Object.entries((ucInfo && ucInfo.versions) || {}).sort(([a], [b]) => a.localeCompare(b)).flatMap(([k, v]) => [
            h('dt', {}, k), h('dd', { class: 'mono' }, `v${v}`),
          ])))),
    h('section', { class: 'section' },
      h('header', {}, h('h2', {}, `${uc} summary.md`)),
      renderMarkdown(summaryDoc.markdown)),
  );
}

function drawRequirements(box, reqDoc) {
  const rc = reqDoc.content || {};
  const reqs = rc.requirements || [];
  const detailSlot = h('div', {});

  const showDetail = (r) => {
    clear(detailSlot);
    if (!r) return;
    const comp = Object.entries(r.completeness || {});
    detailSlot.append(
      h('div', { class: 'detail-panel stack' },
        h('div', { class: 'row' },
          h('h3', {}, `${r.id} · ${r.qid || ''}`),
          wordingBadge(r.wording_source),
          risk(r.risk_level),
          badge('neutral', r.treatment),
          badge('neutral', r.status),
          h('span', { class: 'grow' }),
          h('a', { class: 'btn', href: `#/sr?uc=${encodeURIComponent(r.usecase_id || "")}&sr=${encodeURIComponent(r.id)}` }, icon("search"), "Open in SR Explorer")),
        h('div', { class: 'diff-pane' },
              h('div', { class: 'diff-pane-head' }, 'Wording', wordingBadge(r.wording_source)),
              h('div', { class: 'diff-text' }, r.wording_source === 'failed'
                ? 'No wording: the AI could not write one that passes the checks.' : r.requirement)),
        r.wording_note ? notice('info', `Wording note: ${r.wording_note}`) : null,
        h('dl', { class: 'kv' },
          h('dt', {}, 'Verification'), h('dd', {}, r.verification),
          h('dt', {}, 'Rationale'), h('dd', {}, r.rationale),
          h('dt', {}, 'KB citation'), h('dd', { class: 'mono small' },
            r.kb_citation ? `${r.kb_citation.source || ''} ${r.kb_citation.reference_id || ''} — ${r.kb_citation.description || ''}` : '—'),
          h('dt', {}, 'Knowledge base'), h('dd', { class: 'mono small' }, kbLine(r) || '—'),
          h('dt', {}, 'Confidence'), h('dd', {}, `${Math.round((r.confidence || 0) * 100)}%`
            + ((r.confidence_reasons || []).length ? ` — ${r.confidence_reasons.join('; ')}` : '')),
          h('dt', {}, 'Evidence'), h('dd', {}, (r.evidence || []).length ? (r.evidence || []).join('; ') : '—')),
        comp.length ? h('div', {},
          h('h4', {}, 'Completeness checklist'),
          h('ul', { class: 'checklist mt-2' },
            comp.map(([k, ok]) => h('li', { class: ok ? 'ok' : 'bad' }, icon(ok ? 'check-circle' : 'x-circle'), k)))) : null));
  };

  const cols = [
    { key: 'id', label: 'Id', nowrap: true, render: (r) => h('span', { class: 'cell-id' }, r.id) },
    { key: 'source_threats', label: 'Threat', render: (r) => h('span', { class: 'cell-id' }, (r.source_threats || []).join(', ')), nowrap: true },
    { key: 'assets', label: 'Assets', render: (r) => (r.assets || []).join(', '), nowrap: true },
    { key: 'risk_level', label: 'Risk', render: (r) => risk(r.risk_level), nowrap: true },
    { key: 'treatment', label: 'Treatment', nowrap: true },
    {
      key: 'required_resistance',
      label: 'Resistance',
      render: (r) => r.required_resistance
        ? h('div', {}, r.required_resistance, h('div', { class: 'cell-sub' }, `${r.sesip_level || ''} · ${r.cc_eal || ''}`))
        : '—',
    },
    { key: 'wording_source', label: 'Wording', render: (r) => wordingBadge(r.wording_source), nowrap: true },
    { key: 'confidence', label: 'Confidence', render: (r) => meter(r.confidence), nowrap: true },
    { key: 'status', label: 'Status', render: (r) => status(r.status), nowrap: true },
  ];

  const tbl = table(cols, reqs, {
    caption: 'Requirements',
    rowKey: (r) => r.id,
    initialSort: { key: 'id', dir: 'asc' },
    searchText: (r) => `${r.id} ${(r.source_threats || []).join(' ')} ${(r.assets || []).join(' ')} ${r.requirement} ${r.treatment}`,
    onSelect: (row) => showDetail(row),
  });

  box.append(
    ...[
      notice('info', 'Wording written by code from fixed patterns and the facts, without AI. Always complete, reads mechanically. The AI rewrites it; both are shown so you can choose.'),
      tbl.el,
      detailSlot,
      (rc.rejected || []).length
        ? h('div', { class: 'panel pad' },
            h('h3', {}, `Rejected by code checks (${rc.rejected.length})`),
            h('ul', { class: 'list' }, rc.rejected.map((x) => h('li', {}, h('span', { class: 'mono' }, x.threat_id), h('span', {}, x.reason)))))
        : null,
    ].filter(Boolean),
  );
  if (reqs.length) tbl.select(reqs[0].id, { open: false });
}

function orphanAssetName(reason) {
  const m = /\(([^()]+)\)\.\s*$/.exec(String(reason || ''));
  return m ? m[1] : '';
}

function orphanToMatrixRow(o, idx) {
  const kind = o.kind || 'orphan';
  const id = o.id || o.qid || `orphan-${idx}`;
  return {
    _rowKey: `orphan-${kind}-${id}-${idx}`,
    isOrphan: true,
    orphanKind: kind,
    orphanReason: o.reason || 'Unlinked orphan item',
    asset_id: kind === 'asset' ? id : '—',
    asset_name: kind === 'asset' ? (orphanAssetName(o.reason) || 'Untargeted asset') : '',
    threat_id: (kind === 'threat' || kind === 'risk' || kind === 'compliance') ? id : '—',
    threat_scenario: kind === 'asset' ? 'No threat linked' : (o.reason || ''),
    risk_level: '',
    risk_id: kind === 'risk' ? o.qid : '',
    treatment: '',
    residual_risk: '',
    compliance_rule_id: '',
    required_resistance: '',
    sesip_level: '',
    cc_eal: '',
    requirement_ids: kind === 'requirement' ? [id] : [],
    complete: false,
  };
}

function drawTraceability(box, traceDoc) {
  const tc = traceDoc.content || {};
  const counts = tc.counts || {};
  const orphans = tc.orphans || [];
  const tracedRows = (tc.rows || []).map((r, idx) => ({
    ...r,
    _rowKey: `row-${r.asset_id}-${r.threat_id}-${idx}`,
    isOrphan: false,
  }));
  const orphanRows = orphans.map((o, idx) => orphanToMatrixRow(o, idx));
  const combinedRows = [...tracedRows, ...orphanRows];

  const orphansByKind = {};
  for (const o of orphans) {
    (orphansByKind[o.kind] ||= []).push(o);
  }

  let viewMode = 'all';
  const tblHolder = h('div', {});

  const matrixCols = [
    {
      key: 'asset_id',
      label: 'Asset',
      render: (r) => h('div', {},
        h('div', { class: 'cell-id' }, r.asset_id || '—'),
        r.asset_name ? h('div', { class: 'cell-sub' }, r.asset_name) : null),
    },
    {
      key: 'threat_id',
      label: 'Threat',
      render: (r) => h('div', {},
        h('div', { class: 'cell-id' }, r.threat_id || '—'),
        r.threat_scenario ? h('div', { class: 'cell-sub' }, r.threat_scenario) : null),
    },
    {
      key: 'risk_level',
      label: 'Risk',
      render: (r) => r.isOrphan && !r.risk_level
        ? h('span', { class: 'faint' }, '—')
        : h('div', {}, risk(r.risk_level), h('div', { class: 'cell-sub mono' }, r.risk_id || '')),
    },
    {
      key: 'treatment',
      label: 'Treatment',
      render: (r) => r.treatment
        ? h('div', {}, r.treatment, r.residual_risk ? h('div', { class: 'cell-sub' }, `residual ${r.residual_risk}`) : null)
        : h('span', { class: 'faint' }, '—'),
    },
    {
      key: 'required_resistance',
      label: 'Resistance',
      render: (r) => r.required_resistance
        ? h('div', {}, r.required_resistance, h('div', { class: 'cell-sub' }, `${r.sesip_level || ''} · ${r.cc_eal || ''}`))
        : h('span', { class: 'faint' }, '—'),
    },
    {
      key: 'requirement_ids',
      label: 'Requirements',
      render: (r) => (r.requirement_ids || []).length
        ? h('span', { class: 'cell-id' }, r.requirement_ids.join(', '))
        : h('span', { class: 'faint' }, '—'),
      nowrap: true,
    },
    {
      key: 'complete',
      label: 'Status / Orphan',
      sort: (r) => (r.isOrphan ? `1-${r.orphanKind}` : (r.complete ? '0-ok' : '0-incomplete')),
      render: (r) => r.isOrphan
        ? h('div', {},
            badge('warn', `Orphan · ${r.orphanKind}`, 'warn'),
            h('div', { class: 'cell-sub' }, r.orphanReason))
        : status(r.complete ? 'ok' : 'stale', r.complete ? 'Complete' : 'Incomplete'),
    },
  ];

  const drawMatrix = () => {
    const shown = viewMode === 'traced'
      ? tracedRows
      : viewMode === 'orphan'
        ? orphanRows
        : combinedRows;
    const tbl = table(matrixCols, shown, {
      caption: 'Traceability matrix (including orphans)',
      tall: true,
      rowKey: (r) => r._rowKey,
      rowClass: (r) => ((r.isOrphan || !r.complete) ? 'row-warn' : ''),
      searchText: (r) => `${r.asset_id} ${r.asset_name} ${r.threat_id} ${r.threat_scenario} ${(r.requirement_ids || []).join(' ')} ${r.orphanKind || ''} ${r.orphanReason || ''}`,
      emptyText: 'No traceability rows or orphans match this filter.',
    });
    clear(tblHolder).append(tbl.el);
  };

  box.append(
    h('div', { class: 'row' },
      badge(tc.trace_complete ? 'ok' : 'warn', tc.trace_complete ? 'Traceability complete' : 'Traceability incomplete'),
      h('span', { class: 'small mono muted' }, `Traced rows: ${counts.complete_rows ?? 0}/${counts.rows ?? 0} complete · Orphans: ${orphans.length} · Total shown: ${combinedRows.length} · Version problems: ${counts.version_problems ?? 0}`)),
    h('div', { class: 'filter-bar' },
      h('h2', {}, 'Traceability matrix'),
      h('span', { class: 'grow' }),
      selectBox({
        id: 'trace-matrix-filter',
        label: 'Show',
        compact: true,
        value: 'all',
        options: [
          { value: 'all', label: `All (${combinedRows.length}: ${tracedRows.length} traced + ${orphanRows.length} orphans)` },
          { value: 'traced', label: `Traced rows (${tracedRows.length})` },
          { value: 'orphan', label: `Orphans only (${orphanRows.length})` },
        ],
        onChange: (v) => { viewMode = v; drawMatrix(); },
      })),
    tblHolder,
    h('h2', {}, `Orphans by kind (${orphans.length})`),
    Object.keys(orphansByKind).length
      ? Object.entries(orphansByKind).map(([kind, list]) =>
          h('div', { class: 'panel pad orphan-group' },
            h('h3', {}, `${kind} (${list.length})`),
            h('ul', { class: 'list' }, list.map((o) =>
              h('li', {}, h('span', { class: 'cell-id' }, o.qid || o.id), h('span', { class: 'name' }, o.reason))))))
      : notice('ok', 'No orphans found.'),
    h('h2', {}, 'Version checks'),
    table([
      { key: 'artefact', label: 'Artefact', nowrap: true },
      { key: 'field', label: 'Field', nowrap: true },
      { key: 'built_against', label: 'Built against', nowrap: true },
      { key: 'current', label: 'Current', nowrap: true },
      { key: 'status', label: 'Status', render: (v) => status(v.status === 'ok' ? 'ok' : v.status, v.status), nowrap: true },
    ], tc.version_checks || [], { caption: 'Version checks', tall: true }).el,
  );
  drawMatrix();
}

function drawConsistency(box, consDoc) {
  const cc = consDoc.content || {};
  const allIssues = cc.issues || [];
  let sev = 'all';
  let check = 'all';
  let kind = 'all';
  let aiOnly = false;

  const sevs = ['all', 'high', 'medium', 'low'];
  const checks = ['all', ...new Set(allIssues.map((i) => i.check))];
  const kinds = ['all', ...new Set(allIssues.map((i) => i.kind))];
  const detailSlot = h('div', {});
  const tblHolder = h('div', {});

  const showIssue = (i) => {
    clear(detailSlot);
    if (!i) return;
    detailSlot.append(
      h('div', { class: 'detail-panel stack' },
        h('div', { class: 'row' },
          h('h3', {}, `${i.id} · ${i.check} ${i.kind}`),
          risk(i.severity),
          i.source === 'model' ? badge('accent', 'AI-found', 'model') : badge('neutral', 'Rule check', 'rule'),
          status(i.status)),
        h('p', {}, i.description),
        h('dl', { class: 'kv' },
          h('dt', {}, 'Why this severity'), h('dd', {}, i.severity_reason || '—'),
          h('dt', {}, 'Confidence'), h('dd', {}, i.confidence != null ? `${Math.round(i.confidence * 100)}%` : '—'),
          h('dt', {}, 'Evidence'), h('dd', {}, h('blockquote', { class: 'quote' }, i.evidence)),
          h('dt', {}, 'Affected ids'), h('dd', { class: 'mono small' }, (i.affected_ids || []).join(', ') || '—'),
          h('dt', {}, 'Diagram elements'), h('dd', { class: 'mono small' }, (i.elements || []).join(', ') || '—'),
          h('dt', {}, 'Proposed fix'), h('dd', {}, i.proposed_fix))));
  };

  let tbl = null;
  const applyFilter = () => {
    const filtered = allIssues.filter((i) =>
      (sev === 'all' || i.severity === sev)
      && (check === 'all' || i.check === check)
      && (kind === 'all' || i.kind === kind)
      && (!aiOnly || i.source === 'model'));
    tbl = table([
      { key: 'id', label: 'Id', nowrap: true, render: (r) => h('span', { class: 'cell-id' }, r.id) },
      { key: 'severity', label: 'Severity', render: (r) => risk(r.severity), nowrap: true },
      { key: 'check', label: 'Check', nowrap: true },
      { key: 'kind', label: 'Kind', nowrap: true },
      { key: 'source', label: 'Source', render: (r) => r.source === 'model' ? badge('accent', 'AI') : badge('neutral', 'Rule'), nowrap: true },
      { key: 'description', label: 'Description', cls: 'col-threat', render: (r) => h('div', { class: 'cell-main' }, r.description) },
      { key: 'status', label: 'Status', render: (r) => status(r.status), nowrap: true },
    ], filtered, {
      caption: 'Consistency issues',
      rowKey: (r) => r.id,
      searchText: (r) => `${r.id} ${r.check} ${r.kind} ${r.description} ${(r.affected_ids || []).join(' ')}`,
      onSelect: (row) => showIssue(row),
    });
    clear(tblHolder).append(tbl.el);
    if (filtered.length) tbl.select(filtered[0].id, { open: false });
    else clear(detailSlot);
  };

  const aiCb = h('input', { type: 'checkbox' });
  aiCb.addEventListener('change', () => { aiOnly = aiCb.checked; applyFilter(); });

  box.append(
    h('div', { class: 'filter-bar' },
      selectBox({ id: 'f-sev', label: 'Severity', compact: true, value: 'all', options: sevs.map((s) => ({ value: s, label: s === 'all' ? 'All severities' : s })), onChange: (v) => { sev = v; applyFilter(); } }),
      selectBox({ id: 'f-chk', label: 'Check', compact: true, value: 'all', options: checks.map((c) => ({ value: c, label: c === 'all' ? 'All checks' : c })), onChange: (v) => { check = v; applyFilter(); } }),
      selectBox({ id: 'f-knd', label: 'Kind', compact: true, value: 'all', options: kinds.map((k) => ({ value: k, label: k === 'all' ? 'All kinds' : k })), onChange: (v) => { kind = v; applyFilter(); } }),
      h('label', { class: 'check-item small' }, aiCb, 'AI-found only (M1)')),
    tblHolder,
    detailSlot,
    (cc.confidence_reasons || []).length
      ? h('p', { class: 'small muted mt-2' }, h('strong', {}, `Report confidence ${Math.round((consDoc.confidence || 0) * 100)}%: `),
          cc.confidence_reasons.join('; '))
      : null,
    h('h2', {}, 'Consistency checks (C1–C13 + M1)'),
    table([
      { key: 'id', label: 'Check', nowrap: true, render: (c) => h('span', { class: 'cell-id' }, c.id) },
      { key: 'name', label: 'Name' },
      { key: 'ran', label: 'Ran', render: (c) => status(c.ran ? 'ok' : 'skipped', c.ran ? 'Ran' : 'Skipped'), nowrap: true },
      { key: 'issues', label: 'Issues', r: true, nowrap: true },
      { key: 'skipped_reason', label: 'Note / skip reason' },
    ], cc.checks || [], { caption: 'Checks list', tall: true }).el,
  );
  applyFilter();
}

function drawReport(box, uc, ucInfo, signedDoc, ctx) {
  if (!signedDoc) {
    const rev = (ucInfo && ucInfo.review) || {};
    const counts = rev.counts || {};
    const decided = (counts.approved || 0) + (counts.rejected || 0);
    const total = ucInfo ? (ucInfo.requirements_count || 0) : 0;
    box.append(
      notice('draft',
        h('strong', {}, 'TARA Report is locked until this use case is signed off. '),
        'Approve or reject all requirements and sign off in Review to generate the final signed TARA report.'),
      h('div', { class: 'panel pad stack' },
        h('div', { class: 'row' },
          h('h2', {}, `TARA Report · ${uc}`),
          badge('warn', 'Waiting for human sign-off', 'lock')),
        h('p', { class: 'muted' },
          'Per Team 3 workflow, the three agents (Requirements, Trace/Audit, Consistency) produce drafts and checks first. Only after the reviewer decides every requirement and signs off the use case is the TARA Report generated and available for download.'),
        h('dl', { class: 'kv' },
          h('dt', {}, 'Requirements decided'), h('dd', { class: 'mono' }, `${decided} / ${total}`),
          h('dt', {}, 'Issues resolved'), h('dd', { class: 'mono' }, `${counts.issues_resolved || 0} / ${counts.issues_found ?? ((ucInfo && ucInfo.issues && ucInfo.issues.issues) || 0)}`),
          h('dt', {}, 'Sign-off status'), h('dd', {}, status('proposed', 'Not signed yet'))),
        h('div', { class: 'row' },
          h('a', { class: 'btn primary', href: `#/review?uc=${encodeURIComponent(uc)}` }, icon('compliance'), 'Go to Review & Sign-off'))),
    );
    return;
  }

  const fname = `tara_report_signed_${uc}.md`;
  const runId = (ucInfo && ucInfo.review && ucInfo.review.run_id) || '';
  const fileHref = runId
    ? `${API}/files/reviews/${encodeURIComponent(ctx.product)}/${encodeURIComponent(uc)}/${encodeURIComponent(runId)}/tara_report_signed.md`
    : null;

  box.append(
    notice('ok',
      h('strong', {}, `Signed TARA Report generated for ${uc}. `),
      'All human review decisions and sign-off are locked in the hash-chained audit log.'),
    h('div', { class: 'row' },
      badge('ok', 'Signed TARA Report', 'check-circle'),
      h('span', { class: 'grow' }),
      h('button', {
        class: 'btn primary',
        type: 'button',
        onclick: () => download(fname, signedDoc.markdown, 'text/markdown;charset=utf-8'),
      }, icon('download'), `Download ${fname}`),
      fileHref
        ? h('a', { class: 'btn', href: fileHref, download: fname }, icon('download'), 'Download from server')
        : null),
    renderMarkdown(signedDoc.markdown),
  );
}

function drawRaw(box, product, uc, reqDoc, traceDoc, consDoc) {
  const items = [
    ['requirements.json', reqDoc],
    ['trace_audit.json', traceDoc],
    ['consistency.json', consDoc],
  ];
  for (const [name, data] of items) {
    box.append(
      h('details', { class: 'panel pad' },
        h('summary', {}, `${name} `),
        h('div', { class: 'row mb-2' },
          h('a', { class: 'btn sm', href: `${API}/files/output/${encodeURIComponent(product)}/${encodeURIComponent(uc)}/${name}`, download: name },
            icon('download'), `Download ${name}`)),
        h('pre', { class: 'raw-pre' }, JSON.stringify(data, null, 2))));
  }
}

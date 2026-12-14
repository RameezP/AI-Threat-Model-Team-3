// SR Explorer — pick one security requirement and see everything it is connected to:
// asset, threat, risk, compliance, knowledge base, diagram, trace, approvals, issues, other use cases.
// The backend joins it in code (GET /api/usecases/{uc}/sr/{id}); this view only draws it.
import { h, clear, badge, empty, errorBox, meter, notice, risk, selectBox, skeletonRows, status, when, wordingBadge } from '../ui.js';
import { icon } from '../icons.js';
import { get, API } from '../api.js';
import { keys } from '../shell.js';

const NS = 'http://www.w3.org/2000/svg';
const TEAM = { team1: 'Team 1', team2: 'Team 2', team3: 'Team 3' };

function s(tag, attrs = {}, ...children) {
  const node = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2).toLowerCase(), v);
    else node.setAttribute(k, String(v));
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  return node;
}

function wrap(text, max, lines) {
  const words = String(text || '').split(/\s+/).filter(Boolean);
  const out = [];
  let cur = '';
  for (const w of words) {
    if ((cur + ' ' + w).trim().length > max && cur) { out.push(cur); cur = w; } else cur = (cur + ' ' + w).trim();
    if (out.length === lines) break;
  }
  if (out.length < lines && cur) out.push(cur);
  if (out.length === lines && words.join(' ').length > out.join(' ').length) out[lines - 1] = out[lines - 1].replace(/.{0,1}$/, '…');
  return out;
}

const riskTone = (lvl) => ({ 'very high': 'high', high: 'high', medium: 'medium', low: 'low', 'very low': 'low' }[String(lvl || '').toLowerCase()] || '');

// ── Visual 1: trace chain ────────────────────────────────────────────

function chainSvg(d, onPick) {
  const req = d.requirement;
  const issuesOn = (id) => d.issues.filter((i) => (i.affected_ids || []).includes(`${d.usecase_id}/${id}`));
  const cols = [
    { key: 'asset', title: 'Asset', team: 'team1', items: d.assets.map((a) => ({ id: a.id, title: a.name, sub: (a.attributes || []).join(' · '), issues: issuesOn(a.id) })) },
    { key: 'threat', title: 'Threat', team: 'team2', items: d.threats.map((t) => ({ id: t.id, title: t.scenario, sub: `STRIDE ${(t.stride || []).join('/')} · via ${t.attack_vector || '?'}`, issues: issuesOn(t.id) })) },
    { key: 'risk', title: 'Risk', team: 'team2', items: d.risks.map((r) => ({ id: r.threat_id, title: `${r.risk_level} risk`, sub: `${r.treatment} → residual ${r.residual_risk}`, tone: riskTone(r.risk_level) })) },
    { key: 'compliance', title: 'Compliance', team: 'team2', items: d.compliance.map((c) => ({ id: c.rule_id || c.threat_id, title: c.required_resistance, sub: [c.sesip_level, c.cc_eal, c.assurance_component].filter(Boolean).join(' · ') })) },
    { key: 'sr', title: 'Requirement', team: 'team3', items: [{ id: req.id, title: req.wording_source === 'failed' ? 'needs human wording' : req.requirement.split('. The protection')[0], sub: `confidence ${Math.round((req.confidence || 0) * 100)}% · ${(d.review && d.review.status) || req.status}`, issues: issuesOn(req.id), focus: true }] },
    { key: 'verification', title: 'Verification', team: 'team3', items: [{ id: 'Test', title: String(req.verification || '').split('Vulnerability analysis')[0], sub: req.assurance_component ? `+ ${req.assurance_component} analysis` : '' }] },
  ];
  for (const c of cols) if (!c.items.length) c.items = [{ id: '—', title: 'missing', sub: 'not in the inputs', missing: true }];
  const kb = (d.knowledge_base.patterns || []).filter((p) => !p.missing);

  const W = 186; const H = 96; const GAP = 46; const TOP = 34; const VG = 18;
  const rows = Math.max(...cols.map((c) => c.items.length));
  const kbTop = TOP + rows * (H + VG) + 18;
  const height = kbTop + (kb.length ? 70 : 0) + 6;
  const width = cols.length * W + (cols.length - 1) * GAP;
  const svg = s('svg', { viewBox: `0 0 ${width} ${height}`, class: 'sr-chain', role: 'img', 'aria-label': `Trace chain of ${req.id}` });
  svg.append(s('defs', {}, s('marker', { id: 'sr-arrow', viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse' },
    s('path', { d: 'M0,0 L10,5 L0,10 z', class: 'sr-arrowhead' }))));

  const pos = [];
  cols.forEach((c, ci) => {
    const x = ci * (W + GAP);
    svg.append(s('text', { x: x + 2, y: 14, class: 'sr-col-title' }, c.title));
    svg.append(s('text', { x: x + W - 2, y: 14, class: `sr-team-tag ${c.team}`, 'text-anchor': 'end' }, TEAM[c.team]));
    pos[ci] = c.items.map((it, ri) => {
      const y = TOP + ri * (H + VG) + ((rows - c.items.length) * (H + VG)) / 2;
      const g = s('g', { class: `sr-node ${c.team}${it.focus ? ' focus' : ''}${it.missing ? ' missing' : ''}${it.tone ? ` tone-${it.tone}` : ''}`, tabindex: 0, role: 'button', 'aria-label': `${c.title} ${it.id}: ${it.title}`,
        onclick: () => onPick(c.key), onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onPick(c.key); } } });
      g.append(s('rect', { x, y, width: W, height: H, rx: 8 }));
      g.append(s('text', { x: x + 10, y: y + 19, class: 'sr-node-id' }, it.id));
      wrap(it.title, 27, 3).forEach((line, li) => g.append(s('text', { x: x + 10, y: y + 38 + li * 15, class: 'sr-node-title' }, line)));
      if (it.sub) g.append(s('text', { x: x + 10, y: y + H - 8, class: 'sr-node-sub' }, wrap(it.sub, 31, 1)[0]));
      if (it.issues && it.issues.length) {
        const worst = it.issues.some((i) => i.severity === 'high') ? 'high' : it.issues.some((i) => i.severity === 'medium') ? 'medium' : 'low';
        const b = s('g', { class: `sr-issue-dot ${worst}` }, s('title', {}, it.issues.map((i) => `${i.id} ${i.severity}: ${i.description}`).join('\n')));
        b.append(s('circle', { cx: x + W - 12, cy: y + 13, r: 10 }), s('text', { x: x + W - 12, y: y + 17, 'text-anchor': 'middle' }, String(it.issues.length)));
        g.append(b);
      }
      svg.append(g);
      return { x, y };
    });
  });
  for (let ci = 0; ci < cols.length - 1; ci += 1) {
    for (const a of pos[ci]) {
      for (const b of pos[ci + 1]) {
        const x1 = a.x + W; const y1 = a.y + H / 2; const x2 = b.x - 2; const y2 = b.y + H / 2;
        svg.prepend(s('path', { d: `M${x1},${y1} C${x1 + GAP / 2},${y1} ${x2 - GAP / 2},${y2} ${x2},${y2}`, class: 'sr-link', 'marker-end': 'url(#sr-arrow)' }));
      }
    }
  }
  svg.querySelector('defs') && svg.prepend(svg.querySelector('defs'));
  if (kb.length) {
    const tx = W + GAP; const ty = pos[1][pos[1].length - 1].y + H;
    svg.append(s('text', { x: 2, y: kbTop + 4, class: 'sr-col-title' }, 'Knowledge base'));
    kb.slice(0, 4).forEach((p, i) => {
      const x = tx + i * (W + 10); const y = kbTop + 12;
      svg.append(s('path', { d: `M${tx + W / 2},${ty} L${x + W / 2},${y}`, class: 'sr-link kb' }));
      const g = s('g', { class: 'sr-node kb', tabindex: 0, role: 'button', onclick: () => onPick('kb'), onkeydown: (e) => { if (e.key === 'Enter') onPick('kb'); } });
      g.append(s('rect', { x, y, width: W, height: 48, rx: 8 }),
        s('text', { x: x + 10, y: y + 18, class: 'sr-node-id' }, `${p.id} · ${p.family || ''}`),
        s('text', { x: x + 10, y: y + 36, class: 'sr-node-title' }, wrap(p.name, 28, 1)[0]));
      svg.append(g);
    });
  }
  return svg;
}

// ── Visual 2: where it sits in the product ──────────────────────────

function productSvg(d, attackVector) {
  const dg = d.diagram;
  const hotE = new Set(dg.highlight.entities); const hotF = new Set(dg.highlight.flows);
  const zones = [...dg.boundaries];
  zones.sort((a, b) => (a.id === 'External' ? -1 : b.id === 'External' ? 1 : 0));
  const byId = Object.fromEntries(dg.entities.map((e) => [e.id, e]));
  const placed = new Set();
  for (const z of zones) z.ents = (z.members || []).filter((m) => byId[m] && !placed.has(m) && placed.add(m));
  const loose = dg.entities.filter((e) => !placed.has(e.id)).map((e) => e.id);
  if (loose.length) zones.push({ id: '?', name: 'no zone', ents: loose });

  const ZW = 196; const ZG = 84; const EW = 160; const EH = 40; const EG = 26; const TOP = 52;
  const maxN = Math.max(...zones.map((z) => z.ents.length), 1);
  const height = TOP + maxN * (EH + EG) + 40;
  const width = zones.length * ZW + (zones.length - 1) * ZG;
  const svg = s('svg', { viewBox: `0 0 ${width} ${height}`, class: 'sr-map', role: 'img', 'aria-label': 'Data-flow map with the requirement\'s asset highlighted' });
  svg.append(s('defs', {}, s('marker', { id: 'sr-arrow2', viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 6, markerHeight: 6, orient: 'auto-start-reverse' },
    s('path', { d: 'M0,0 L10,5 L0,10 z', class: 'sr-arrowhead' }))));
  const at = {};
  const zoneLayer = s('g', {}); const entLayer = s('g', {});
  zones.forEach((z, zi) => {
    const x = zi * (ZW + ZG);
    const hot = z.ents.some((e) => hotE.has(e));
    zoneLayer.append(s('rect', { x, y: 0, width: ZW, height: height - 2, rx: 10, class: `sr-zone${hot ? ' hot' : ''}${z.id === 'External' ? ' external' : ''}` }),
      s('text', { x: x + 12, y: 22, class: 'sr-zone-title' }, z.name || z.id),
      s('text', { x: x + 12, y: 38, class: 'sr-zone-id' }, z.id));
    z.ents.forEach((id, i) => {
      const e = byId[id]; const ex = x + (ZW - EW) / 2; const ey = TOP + i * (EH + EG);
      at[id] = { x: ex, y: ey };
      const g = s('g', { class: `sr-ent ${e.entity_type || ''}${hotE.has(id) ? ' hot' : ''}` }, s('title', {}, `${id} ${e.name} (${e.entity_type})${e.description ? `: ${e.description}` : ''}`));
      g.append(s('rect', { x: ex, y: ey, width: EW, height: EH, rx: e.entity_type === 'data_store' ? 2 : e.entity_type === 'external_entity' ? 0 : 18 }),
        s('text', { x: ex + EW / 2, y: ey + 17, 'text-anchor': 'middle', class: 'sr-ent-name' }, wrap(e.name, 22, 1)[0]),
        s('text', { x: ex + EW / 2, y: ey + 32, 'text-anchor': 'middle', class: 'sr-ent-id' }, id));
      entLayer.append(g);
    });
  });
  const flowLayer = s('g', {}); const hotLayer = s('g', {});
  const sameColCount = {}; const pairSide = {}; const labels = [];
  for (const f of dg.flows) {
    const a = at[f.source]; const b = at[f.destination];
    if (!a || !b) continue;
    const hot = hotF.has(f.id);
    let path; let lx; let ly;
    if (Math.abs(a.x - b.x) < 1) {
      const k = (sameColCount[a.x] = (sameColCount[a.x] || 0) + 1);
      // flows inside one zone: alternate right / left arcs so two of them never share a label spot
      const pair = [f.source, f.destination].sort().join('|');
      const right = pair in pairSide ? !pairSide[pair] : k % 2 === 1; pairSide[pair] = right;
      const dir = right ? 1 : -1;
      const off = 26 + (Math.floor((k - 1) / 2) % 3) * 10;
      const sx = right ? a.x + EW : a.x; const sy = a.y + EH / 2; const ty = b.y + EH / 2;
      path = `M${sx},${sy} C${sx + dir * off},${sy} ${sx + dir * off},${ty} ${sx},${ty}`;
      lx = sx + dir * (off * 0.75); ly = (sy + ty) / 2;
    } else {
      const fwd = b.x > a.x; const sx = fwd ? a.x + EW : a.x; const tx = fwd ? b.x : b.x + EW;
      const sy = a.y + EH / 2; const ty = b.y + EH / 2; const m = (sx + tx) / 2;
      path = `M${sx},${sy} C${m},${sy} ${m},${ty} ${tx},${ty}`; lx = m; ly = (sy + ty) / 2;
    }
    const p = s('path', { d: path, class: `sr-flow${hot ? ' hot' : ''}${f.crosses_trust_boundary ? ' crossing' : ''}`, 'marker-end': 'url(#sr-arrow2)' },
      s('title', {}, `${f.id} ${f.name} (${f.protocol || 'no protocol'}) ${f.source}→${f.destination}; carries ${(f.payload_fields || []).join(', ') || 'nothing listed'}`));
    (hot ? hotLayer : flowLayer).append(p);
    if (hot) {
      const label = `${f.id} · ${f.protocol || f.name}`;
      const w = Math.min(150, 12 + label.length * 6.2);
      while (labels.some((o) => Math.abs(o.x - lx) < (o.w + w) / 2 && Math.abs(o.y - ly) < 22)) ly += 24;
      labels.push({ x: lx, y: ly, w });
      hotLayer.append(s('rect', { x: lx - w / 2, y: ly - 10, width: w, height: 20, rx: 10, class: 'sr-flow-label-bg' }),
        s('text', { x: lx, y: ly + 4, 'text-anchor': 'middle', class: 'sr-flow-label' }, label));
    }
  }
  svg.append(zoneLayer, flowLayer, entLayer, hotLayer);
  return h('figure', { class: 'sr-figure' }, svg,
    h('figcaption', { class: 'sr-legend small' },
      h('span', { class: 'lg hot' }, 'asset and its flows'),
      h('span', { class: 'lg crossing' }, 'crosses a trust boundary'),
      h('span', { class: 'lg faint' }, 'rest of the product'),
      attackVector ? h('span', {}, h('strong', {}, 'Attack vector: '), attackVector) : null,
      h('span', { class: 'muted' }, 'Hover a box or line for details.')));
}

// ── detail sections ─────────────────────────────────────────────────

const kv = (pairs) => h('dl', { class: 'kv' }, pairs.filter(([, v]) => v !== undefined && v !== null && v !== '').flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));
const src = (text) => h('p', { class: 'sr-src small faint mono' }, icon('trace', 12), ' ', text);
const list = (xs) => (xs && xs.length ? xs.join(', ') : '—');

function sections(d) {
  const req = d.requirement;
  const out = {};
  out.sr = [`Requirement ${req.id}`, h('div', {},
    kv([['Wording', req.wording_source === 'failed' ? 'No wording yet: a reviewer must write it.' : req.requirement],
      ['Verification', req.verification], ['Rationale', req.rationale], ['Type', req.requirement_type],
      ['Review', d.review.status ? `${d.review.status}${d.review.approved_by ? ` by ${d.review.approved_by}` : ''}${d.review.rejection_reason ? ` — ${d.review.rejection_reason}` : ''}` : d.review.note],
      ['Confidence', h('span', {}, meter(req.confidence), (req.confidence_reasons || []).length ? h('div', { class: 'small muted' }, req.confidence_reasons.join('; ')) : null)],
      ['Wording note', req.wording_note], ['Evidence', h('span', { class: 'mono small' }, list(req.evidence))]]),
    src(d.sources.requirement))];
  out.asset = ['Asset', h('div', {}, d.assets.map((a) => h('div', { class: 'sr-block' }, h('h4', {}, `${a.id} · ${a.name}`),
    kv([['Security attributes', list(a.attributes)], ['Location', a.location], ['Description', a.description],
      ['Diagram elements', h('span', { class: 'mono small' }, list(a.elements))],
      ['Damage scenarios', a.damage_scenarios.length ? h('ul', {}, a.damage_scenarios.map((x) => h('li', {}, x.scenario, ' ', x.severity ? risk(x.severity) : h('span', { class: 'faint' }, '(no severity)')))) : '—']]))),
    src(d.sources.assets))];
  out.threat = ['Threat', h('div', {}, d.threats.map((t) => h('div', { class: 'sr-block' }, h('h4', {}, `${t.id} · ${t.scenario}`),
    kv([['STRIDE', list(t.stride)], ['Attack vector', t.attack_vector], ['Why it applies', t.applicability_reason],
      ['Catalogue', t.citation || list((t.references || []).map((r) => `${r.source} ${r.reference_id}`))],
      ['Team 2 id', h('span', { class: 'mono small' }, t.team2_tid)], ['Validation', t.validation_status],
      ['Approved', t.approved_by ? `${t.approved_by} · ${when(t.approved_at)}` : '—']]))),
    src(d.sources.threats))];
  out.risk = ['Risk', h('div', {}, d.risks.map((r) => h('div', { class: 'sr-block' }, h('h4', {}, `${r.threat_id} · ${r.risk_id || ''}`),
    kv([['Risk level', risk(r.risk_level)], ['Impact', Object.entries(r.impact || {}).filter(([, v]) => v).map(([k, v]) => `${k} ${v}`).join(' · ') || '—'],
      ['Overall impact', r.overall_impact], ['Attack feasibility', r.attack_feasibility],
      ['Treatment', `${r.treatment}${r.treatment_source ? ` — ${r.treatment_source}` : ''}`], ['Residual risk', risk(r.residual_risk)],
      ['Adjusted', r.adjusted ? `yes — ${r.adjustment_reason || 'no reason recorded'}` : 'no (computed level kept)'],
      ['Justification', h('span', { class: 'small' }, r.justification)]]))),
    src(d.sources.risks))];
  out.compliance = ['Compliance', h('div', {}, d.compliance.length ? d.compliance.map((c) => h('div', { class: 'sr-block' }, h('h4', {}, `${c.threat_id} · rule ${c.rule_id}`),
    kv([['Required resistance', c.required_resistance], ['Attacker class', c.attacker_class], ['JIL attack potential', c.jil_attack_potential],
      ['Assurance', [c.sesip_level, c.cc_eal, c.assurance_component].filter(Boolean).join(' · ')], ['Asset criticality', c.asset_criticality],
      ['Overridden', c.overridden ? `yes — ${c.override_reason}` : 'no'], ['Justification', h('span', { class: 'small' }, c.justification)],
      ['Citations', (c.citations || []).length ? h('ul', { class: 'small' }, c.citations.map((x) => h('li', {}, `${x.standard} ${x.doc} ${x.locator || ''} — ${x.supports || ''}`))) : '—']]))) : h('p', { class: 'muted' }, 'No compliance record (the treatment is not Reduce, or Team 2 did not map it).'),
    src(d.sources.compliance))];
  const kbd = d.knowledge_base;
  out.kb = ['Knowledge base', h('div', {},
    (kbd.patterns || []).map((p) => h('div', { class: 'sr-block' }, h('h4', {}, `${p.id}${p.name ? ` · ${p.name}` : ''}`),
      p.missing ? h('p', { class: 'muted' }, 'Not in the knowledge-base snapshot.') : kv([['Description', h('span', { class: 'small' }, p.description)],
        ['Related ATT&CK', h('span', { class: 'mono small' }, list(p.related_attack))], ['Related CWE', h('span', { class: 'mono small' }, list(p.related_cwe))],
        ['Mitigations offered', h('span', { class: 'mono small' }, list(p.mitigations_offered))],
        ['Link', p.url ? h('a', { href: p.url, target: '_blank', rel: 'noopener noreferrer' }, p.url) : null]]))),
    (kbd.mitigations_used || []).length ? h('div', { class: 'sr-block' }, h('h4', {}, 'Mitigations the wording used'),
      h('ul', {}, kbd.mitigations_used.map((m) => h('li', {}, h('strong', {}, `${m.id} ${m.name || ''}`), m.description ? h('div', { class: 'small muted' }, m.description) : null)))) : null,
    src(d.sources.knowledge_base))];
  out.trace = ['Trace & approvals', h('div', {},
    d.trace.rows.map((r) => h('div', { class: 'sr-block' }, h('h4', {}, `${r.asset_id} → ${r.threat_id} → ${(r.requirement_ids || []).join(', ')}`),
      kv([['Row complete', r.complete ? status('ok', 'complete') : status('bad', 'incomplete')], ['Risk id', h('span', { class: 'mono small' }, r.risk_id)],
        ['Compliance rule', r.compliance_rule_id]]))),
    h('h4', { class: 'mt-3' }, 'Human approvals behind this SR'),
    h('ol', { class: 'sr-approvals' }, d.trace.approvals.map((e) => h('li', {}, badge(e.team === 'team1' ? 'neutral' : 'warn', TEAM[e.team] || e.team),
      ` ${e.event} · ${e.artefact_type}${e.subject ? ` ${e.subject}` : ''} v${e.version} · ${e.actor} · ${when(e.at)} `, h('span', { class: 'faint mono small' }, `#${e.seq}`))),
    d.review.status ? h('li', {}, badge('ok', 'Team 3'), ` review · ${d.review.status}${d.review.approved_by ? ` by ${d.review.approved_by}` : ' (not decided yet)'}`) : null),
    src(d.sources.trace))];
  out.issues = [`Consistency issues (${d.issues.length})`, h('div', {},
    d.issues.length ? d.issues.map((i) => h('div', { class: 'sr-block' }, h('div', { class: 'row' }, h('strong', {}, i.id), risk(i.severity), badge('neutral', `${i.check} · ${i.kind}`), status(i.status)),
      h('p', { class: 'mt-1' }, i.description),
      i.severity_reason ? h('p', { class: 'small muted' }, h('strong', {}, `Why ${i.severity}: `), i.severity_reason) : null,
      h('p', { class: 'small muted' }, h('strong', {}, 'Proposed fix: '), i.proposed_fix))) : h('p', { class: 'muted' }, 'No consistency issue names this SR, its threat or its asset.'),
    src(d.sources.issues))];
  out.others = [`Same asset in other use cases (${d.other_usecases.length})`, h('div', {},
    d.other_usecases.length ? d.other_usecases.map((o) => h('div', { class: 'sr-block' }, h('h4', {}, `${o.usecase_id} · ${o.asset_id} ${o.name}`, o.attributes_differ ? badge('warn', 'attributes differ') : null),
      kv([['Attributes', list(o.attributes)],
        ['Threats there', o.threats.length ? h('ul', {}, o.threats.map((t) => h('li', {}, `${t.id} (${(t.stride || []).join('/')}) ${t.scenario} `, risk(t.risk_level), ` ${t.treatment || ''}`))) : 'none'],
        ['Requirements there', o.has_run ? (o.requirements.length ? h('ul', {}, o.requirements.map((r) => h('li', {}, h('a', { href: `#/sr?uc=${encodeURIComponent(o.usecase_id)}&sr=${encodeURIComponent(r.id)}` }, r.id), ` ${r.text}`))) : 'none') : h('span', { class: 'faint' }, 'not run yet')]]))) : h('p', { class: 'muted' }, 'This asset does not appear in the other use cases.'))];
  return out;
}

// ── page ────────────────────────────────────────────────────────────

export default async function render(root, ctx) {
  const uc = ctx.useCase;
  const head = h('div', { class: 'page-head' },
    h('div', {}, h('h1', {}, `SR Explorer · ${uc}`),
      h('p', {}, 'Pick a security requirement to see everything it is connected to: asset, threat, risk, compliance, knowledge base, diagram, approvals and open issues.')));
  const pickerSlot = h('div', { class: 'filter-bar' });
  const body = h('div', { class: 'stack' }, skeletonRows(6));
  root.append(head, pickerSlot, body);

  let list;
  try {
    list = (await get(`${API}/usecases/${encodeURIComponent(uc)}/sr`)).requirements || [];
  } catch (err) {
    clear(body).append(String(err.message || err).includes('run the agents')
      ? empty(`${uc} has not been run yet`, 'Run the agents from the Dashboard, then come back.', h('a', { class: 'btn primary', href: '#/dashboard' }, 'Go to Dashboard'))
      : errorBox(err, ctx.rerender));
    return;
  }
  if (!list.length) { clear(body).append(empty('No requirements', `${uc} produced no requirements.`)); return; }

  let current = list.some((r) => r.id === ctx.params.get('sr')) ? ctx.params.get('sr') : list[0].id;
  const go = (id) => { current = id; history.replaceState(null, '', `#/sr?uc=${encodeURIComponent(uc)}&sr=${encodeURIComponent(id)}`); load(); };
  const step = (n) => { const i = list.findIndex((r) => r.id === current); go(list[(i + n + list.length) % list.length].id); };

  const drawPicker = () => {
    clear(pickerSlot).append(
      selectBox({ id: 'sr-pick', label: 'Requirement', value: current,
        options: list.map((r) => ({ value: r.id, label: `${r.id} · ${(r.asset_names || []).join(', ') || '?'} · ${r.risk_level || 'no risk'} · ${r.status || ''}${r.wording_source === 'failed' ? ' · needs wording' : ''}` })),
        onChange: go }),
      h('button', { class: 'btn', type: 'button', onclick: () => step(-1), title: 'Previous (←)' }, icon('chev-left'), 'Previous'),
      h('button', { class: 'btn', type: 'button', onclick: () => step(1), title: 'Next (→)' }, 'Next', icon('chev-right')),
      h('span', { class: 'small muted' }, `${list.length} requirements · ← → to step`));
  };
  keys.set((e) => { if (e.key === 'ArrowLeft') step(-1); else if (e.key === 'ArrowRight') step(1); });

  let ticket = 0;
  async function load() {
    drawPicker();
    const mine = ++ticket;
    clear(body).append(skeletonRows(6));
    let d;
    try {
      d = await get(`${API}/usecases/${encodeURIComponent(uc)}/sr/${encodeURIComponent(current)}`);
    } catch (err) {
      if (mine === ticket) clear(body).append(errorBox(err, load));
      return;
    }
    if (mine !== ticket) return;
    const req = d.requirement;
    const secs = sections(d);
    const det = {};
    const open = (key) => {
      const map = { asset: 'asset', threat: 'threat', risk: 'risk', compliance: 'compliance', sr: 'sr', verification: 'sr', kb: 'kb' };
      const el = det[map[key] || key];
      if (el) { el.open = true; el.scrollIntoView({ behavior: 'smooth', block: 'start' }); }
    };
    clear(body).append(
      h('section', { class: 'sr-hero panel pad' },
        h('div', { class: 'row' }, h('h2', {}, req.id), wordingBadge(req.wording_source), risk(req.risk_level), badge('neutral', req.treatment || '—'),
          status(d.review.status || req.status), h('span', { class: 'grow' }), h('span', { class: 'small muted' }, 'confidence '), meter(req.confidence)),
        h('div', { class: 'diff-pane mt-2' }, h('div', { class: 'diff-pane-head' }, 'Wording'),
          h('div', { class: 'diff-text' }, req.wording_source === 'failed' ? 'No wording: the AI could not write one that passes the checks.' : req.requirement)),
        h('p', { class: 'small mt-2' }, h('strong', {}, 'Verification: '), req.verification),
        d.gaps.length ? notice('draft', `Missing links: ${d.gaps.join('; ')}`) : null),
      h('section', { class: 'panel pad' }, h('h3', {}, 'Trace chain'),
        h('p', { class: 'small muted' }, 'How this requirement follows from the approved inputs. Click a box for its details; a red/amber dot counts the open consistency issues on it.'),
        h('div', { class: 'sr-scroll' }, chainSvg(d, open))),
      h('section', { class: 'panel pad' }, h('h3', {}, 'Where it sits in the product'),
        d.diagram.available
          ? [h('p', { class: 'small muted' }, `The approved data-flow diagram, by trust zone. Highlighted: where ${d.assets.map((a) => a.name).join(', ') || 'the asset'} is stored and carried.`),
            h('div', { class: 'sr-scroll' }, productSvg(d, d.threats.map((t) => t.attack_vector).filter(Boolean).join('; ')))]
          : h('p', { class: 'muted' }, 'No approved diagram for this use case.')),
      h('div', { class: 'sr-sections' }, Object.entries(secs).map(([key, [title, content]]) => {
        const el = h('details', { class: 'sr-section panel pad' }, h('summary', {}, h('h3', {}, title)), content);
        det[key] = el;
        return el;
      })),
    );
  }
  load();
}

// Section 6.4 — Human-in-the-loop Review page (replaces review.py).
import {
  h, clear, badge, wordingBadge, notice, empty, meter, risk, status, segbar,
  table, toast, when, download, diffWords, wordingCompare, kbLine,
} from '../ui.js';
import { icon } from '../icons.js';
import { get, post, API, ApiError } from '../api.js';
import { prefs, search } from '../store.js';

function countWords(s) {
  return String(s || '').trim().split(/\s+/).filter(Boolean).length;
}

function validEditText(s) {
  const clean = String(s || '').trim().replace(/\s+/g, ' ');
  if (!` ${clean.toLowerCase()} `.includes(' shall ')) return "Must contain the word 'shall'.";
  if (clean.length < 30) return `Must be at least 30 characters (${clean.length}/30).`;
  return null;
}

export default async function render(root, ctx) {
  const uc = ctx.useCase;
  const headerSlot = h('div', {});
  const staleBanner = h('div', {});
  const reviewerBar = h('div', { class: 'review-bar' });
  const bodySlot = h('div', { class: 'stack' });

  root.append(headerSlot, staleBanner, reviewerBar, bodySlot);

  let state = null;
  let editingReq = null; // { id, mode: 'edit'|'reject' }
  let resolvingIssue = null;
  let bulkBusy = false;

  const showStale = (msg) => {
    clear(staleBanner).append(
      notice('error',
        h('p', {}, h('strong', {}, msg || 'The outputs changed since you opened this review — reload.')),
        h('div', { class: 'row mt-2' },
          h('button', { class: 'btn sm primary', type: 'button', onclick: () => loadState() }, icon('refresh'), 'Reload review'))));
  };

  async function loadState() {
    clear(staleBanner);
    const ucInfo = (ctx.useCases || []).find((u) => u.id === uc);
    if (ucInfo && !ucInfo.has_run) {
      const testsPassed = Boolean(ctx.health && ctx.health.tests && ctx.health.tests.passed);
      clear(bodySlot).append(
        empty(
          'Human review locked',
          testsPassed
            ? 'Run the three Team 3 agents from the Dashboard first to generate outputs for human review.'
            : 'Pass Team 3 Automated Tests first, then run the three Team 3 agents to generate outputs for human review.',
          h('div', { class: 'row' },
            !testsPassed ? h('a', { class: 'btn primary', href: '#/tests' }, 'Go to Tests') : null,
            h('a', { class: testsPassed ? 'btn primary' : 'btn', href: '#/dashboard' }, 'Go to Dashboard'))));
      return;
    }
    try {
      state = await get(`${API}/usecases/${encodeURIComponent(uc)}/review`, { query: { reviewer: prefs.reviewer } });
      drawAll();
    } catch (e) {
      clear(bodySlot).append(
        empty('No review available', `${e.message}. Run the agents from Dashboard first.`,
          h('a', { class: 'btn primary', href: '#/dashboard' }, 'Go to Dashboard')));
    }
  }

  function currentReviewer() {
    return prefs.reviewer.trim().replace(/\s+/g, ' ');
  }

  function requireReviewer() {
    const r = currentReviewer();
    if (r.length < 2) {
      toast('Enter your reviewer name (at least 2 characters) at the top first.', true);
      document.getElementById('rev-name')?.focus();
      return null;
    }
    return r;
  }

  function drawHeaderAndBar() {
    const c = state ? state.counts : {};
    const totalReq = state ? state.requirements.length : 0;
    const decidedReq = (c.approved || 0) + (c.rejected || 0);
    const totalIss = c.issues_found || 0;
    const decidedIss = c.issues_decided || 0;
    const signLabel = c.signed ? 'TARA SIGNED' : (state && state.can_sign ? 'Sign-off ready' : 'Sign-off locked');

    clear(headerSlot).append(
      h('div', { class: 'page-head' },
        h('div', {},
          h('h1', {}, `Review · ${uc}`),
          h('p', {}, state ? `Run ${state.run_id} (${when(state.run_at)}, ${state.mode}${state.model ? `, ${state.model}` : ''}). Every click saves immediately to the hash-chained decision log.` : '')),
        h('div', { class: 'page-tools' },
          h('a', { class: 'btn', href: `#/usecase?uc=${encodeURIComponent(uc)}` }, 'View artefacts'),
          h('a', { class: 'btn', href: `#/audit?uc=${encodeURIComponent(uc)}` }, icon('trace'), 'Audit'))));

    const nameInput = h('input', {
      type: 'text',
      id: 'rev-name',
      placeholder: 'Your full name',
      value: prefs.reviewer,
      autocomplete: 'name',
    });
    const nameHint = h('span', { class: `hint${currentReviewer().length >= 2 ? '' : ' error-text'}` },
      'Recorded with every decision. This is not a login.');
    nameInput.addEventListener('input', () => {
      prefs.reviewer = nameInput.value;
      ctx.refreshShell();
      nameHint.className = `hint${currentReviewer().length >= 2 ? '' : ' error-text'}`;
    });

    clear(reviewerBar).append(
      h('div', { class: 'panel pad field' },
        h('label', { for: 'rev-name' }, 'Reviewer name (required, ≥ 2 chars)'),
        nameInput,
        nameHint),
      h('div', { class: 'panel pad stack' },
        h('div', { class: 'row' },
          h('span', { class: 'summary-text' },
            h('b', {}, `${decidedReq}/${totalReq}`), ' requirements',
            h('i', {}, '·'),
            h('b', {}, `${decidedIss}/${totalIss}`), ' issues decided (', h('b', {}, String(c.issues_resolved || 0)), ' resolved)',
            h('i', {}, '·'),
            badge(c.signed ? 'ok' : (state && state.can_sign ? 'accent' : 'neutral'), signLabel)),
          state && !state.chain_ok ? badge('bad', 'Decision log broken', 'alert') : null),
        segbar([
          { n: c.approved || 0, kind: 'approved', label: 'approved' },
          { n: c.rejected || 0, kind: 'rejected', label: 'rejected' },
          { n: c.undecided || 0, kind: 'open', label: 'undecided' },
        ])));
  }

  async function submitReq(reqId, payload) {
    const rev = requireReviewer();
    if (!rev) return;
    try {
      const res = await post(`${API}/usecases/${encodeURIComponent(uc)}/review/requirements/${encodeURIComponent(reqId)}`, {
        run_id: state.run_id,
        reviewer: rev,
        ...payload,
      });
      state = res.state;
      editingReq = null;
      const ucObj = (ctx.useCases || []).find((u) => u.id === uc);
      if (ucObj && ucObj.review) ucObj.review.counts = res.state.counts;
      toast(`${reqId} ${res.decision.decision} by ${rev} (locked in hash chain #${res.decision.seq}).`);
      drawAll();
      ctx.refreshShell();
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) showStale(e.message);
      else toast(e.message || String(e), true);
    }
  }

  async function submitIssue(issueId, payload, { quiet = false } = {}) {
    const rev = requireReviewer();
    if (!rev) return false;
    try {
      const res = await post(`${API}/usecases/${encodeURIComponent(uc)}/review/issues/${encodeURIComponent(issueId)}`, {
        run_id: state.run_id,
        reviewer: rev,
        ...payload,
      });
      state = res.state;
      resolvingIssue = null;
      const ucObj = (ctx.useCases || []).find((u) => u.id === uc);
      if (ucObj && ucObj.review) ucObj.review.counts = res.state.counts;
      if (!quiet) {
        toast(`${issueId} marked ${res.decision.decision}.`);
        drawAll();
        ctx.refreshShell();
      }
      return true;
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) showStale(e.message);
      else toast(e.message || String(e), true);
      return false;
    }
  }

  function drawAll() {
    drawHeaderAndBar();
    clear(bodySlot);
    if (!state) return;
    const q = (search.q || '').trim().toLowerCase();

    // ── Step 1: Requirements ──
    const reqSection = h('section', { class: 'section' },
      h('header', {},
        h('h2', {}, `Step 1 · Requirements (${state.counts.approved + state.counts.rejected}/${state.requirements.length})`),
        h('p', {}, 'The AI wrote each requirement from the threat and the knowledge base, then toned it down. Compare it with its first draft. Every requirement must be approved or rejected before sign-off.')),
      notice('info',
        h('strong', {}, 'Immutable hash-chain log: '),
        'Once you approve, edit, or reject an item, that decision is SHA-256 hashed into the audit chain (decisions.json) and cannot be changed.'));

    const reqs = state.requirements.filter((r) =>
      !q || `${r.id} ${(r.source_threats || []).join(' ')} ${(r.assets || []).join(' ')} ${r.requirement}`.toLowerCase().includes(q));

    for (const r of reqs) {
      const dec = r.decision;
      const isDecided = Boolean(dec);
      const showControls = !isDecided;
      const hasTemplate = r.wording_source === 'llm' && Boolean(r.template_text);
      const failed = r.wording_source === 'failed';
      const cmp = wordingCompare(r);
      const diff = cmp ? diffWords(cmp.text, r.requirement) : null;

      const cardCls = ['review-card'];
      if (dec) cardCls.push(dec.decision === 'rejected' ? 'rejected-card' : 'decided');

      const card = h('div', { class: cardCls.join(' '), id: `req-${r.id}` });
      card.append(
        h('div', { class: 'review-card-head' },
          h('div', {},
            h('div', { class: 'row' },
              h('span', { class: 'cell-id' }, r.id),
              h('span', { class: 'small muted' }, `threat ${(r.source_threats || []).join(', ')} on ${(r.assets || []).map((a, idx) => `${a} ${(r.asset_names || [])[idx] || ''}`).join(', ')}`),
              wordingBadge(dec && dec.wording_source ? dec.wording_source : r.wording_source)),
            h('div', { class: 'review-card-meta' },
              risk(r.risk_level),
              h('span', {}, `treatment ${r.treatment}`),
              h('span', {}, `residual ${r.residual_risk || '—'}`),
              r.required_resistance ? h('span', {}, `${r.required_resistance} (${r.sesip_level}, ${r.cc_eal})`) : null,
              h('span', {}, 'confidence ', meter(r.confidence)))),
          dec
            ? status(dec.decision, `${dec.decision} by ${dec.reviewer}`)
            : status('proposed', 'Undecided')),
      );

      // Wording display (diff if AI + template, else single)
      if (diff) {
        card.append(
          h('div', { class: 'diff-cols mt-3' },
            h('div', { class: 'diff-pane' },
              h('div', { class: 'diff-pane-head' }, 'AI wording', wordingBadge('llm')),
              h('div', { class: 'diff-text' }, diff.right)),
            h('div', { class: 'diff-pane' },
              h('div', { class: 'diff-pane-head' }, cmp.label, wordingBadge(cmp.source)),
              h('div', { class: 'diff-text' }, diff.left))));
      } else {
        card.append(
          h('div', { class: 'diff-pane mt-3' },
            h('div', { class: 'diff-pane-head' }, 'Wording', wordingBadge(r.wording_source)),
            h('div', { class: 'diff-text' }, failed
              ? 'No wording: the AI could not write one that passes the checks. Write it with Edit, or reject it.'
              : r.requirement)));
      }

      card.append(
        ...[
          failed ? null : h('p', { class: 'small muted mt-2' }, h('strong', {}, 'Verification: '), r.verification),
          kbLine(r) ? h('p', { class: 'small muted mt-1' }, h('strong', {}, 'Knowledge base: '), kbLine(r)) : null,
          r.wording_note ? h('p', { class: 'small faint mt-1' }, `Note: ${r.wording_note}`) : null,
        ].filter(Boolean),
      );

      if (dec) {
        const decSummary = dec.decision === 'approved'
          ? `Approved (${dec.wording_source}) by ${dec.reviewer} at ${when(dec.at)}${dec.wording_source === 'human' ? `: "${dec.text}"` : ''}`
          : `Rejected by ${dec.reviewer} at ${when(dec.at)} — ${dec.reason}`;
        const hashShort = dec.entry_hash ? String(dec.entry_hash).slice(0, 12) : '';
        card.append(
          h('div', { class: 'row mt-3' },
            h('span', { class: 'small muted' }, decSummary),
            h('span', { class: 'grow' }),
            badge('neutral', `Locked in audit chain #${dec.seq}${hashShort ? ` · ${hashShort}…` : ''}`, 'lock')));
      }

      if (showControls) {
        const approveLbl = r.wording_source === 'llm' ? 'Approve AI wording' : 'Approve';
        const actions = h('div', { class: 'review-actions' },
          failed ? null : h('button', { class: 'btn primary sm', type: 'button', onclick: () => submitReq(r.id, { action: 'approve' }) },
            icon('check'), approveLbl),
          hasTemplate
            ? h('button', { class: 'btn sm', type: 'button', onclick: () => submitReq(r.id, { action: 'template' }) },
                icon('rule'), 'Use template')
            : null,
          h('button', {
            class: 'btn sm',
            type: 'button',
            onclick: () => { editingReq = { id: r.id, mode: 'edit' }; drawAll(); },
          }, icon('edit'), 'Edit'),
          h('button', {
            class: 'btn destructive sm',
            type: 'button',
            onclick: () => { editingReq = { id: r.id, mode: 'reject' }; drawAll(); },
          }, icon('x'), 'Reject'));
        card.append(actions);

        if (editingReq && editingReq.id === r.id && editingReq.mode === 'edit') {
          const ta = h('textarea', { rows: '3' }, r.requirement);
          const hint = h('div', { class: 'rule-hint' }, '');
          const saveBtn = h('button', {
            class: 'btn primary sm',
            type: 'button',
            onclick: () => submitReq(r.id, { action: 'edit', text: ta.value }),
          }, 'Save edited wording');
          const syncEdit = () => {
            const err = validEditText(ta.value);
            saveBtn.disabled = Boolean(err);
            hint.textContent = err || "Valid: contains 'shall' and ≥ 30 characters.";
            hint.className = `rule-hint ${err ? 'bad' : 'ok'}`;
          };
          ta.addEventListener('input', syncEdit);
          syncEdit();
          card.append(
            h('div', { class: 'inline-editor stack-s' },
              h('label', { class: 'small' }, h('strong', {}, 'Edit requirement wording')),
              ta,
              hint,
              h('div', { class: 'row' },
                saveBtn,
                h('button', { class: 'btn sm quiet', type: 'button', onclick: () => { editingReq = null; drawAll(); } }, 'Cancel'))));
        }

        if (editingReq && editingReq.id === r.id && editingReq.mode === 'reject') {
          const inp = h('input', { type: 'text', placeholder: 'Reason for rejecting (at least 3 words)' });
          const hint = h('div', { class: 'rule-hint' }, '');
          const rejBtn = h('button', {
            class: 'btn destructive sm',
            type: 'button',
            onclick: () => submitReq(r.id, { action: 'reject', reason: inp.value }),
          }, 'Confirm rejection');
          const syncRej = () => {
            const wc = countWords(inp.value);
            rejBtn.disabled = wc < 3;
            hint.textContent = wc >= 3 ? `Valid (${wc} words).` : `Reason must be at least 3 words (${wc}/3).`;
            hint.className = `rule-hint ${wc >= 3 ? 'ok' : 'bad'}`;
          };
          inp.addEventListener('input', syncRej);
          syncRej();
          card.append(
            h('div', { class: 'inline-editor stack-s' },
              h('label', { class: 'small' }, h('strong', {}, 'Reason for rejection')),
              inp,
              hint,
              h('div', { class: 'row' },
                rejBtn,
                h('button', { class: 'btn sm quiet', type: 'button', onclick: () => { editingReq = null; drawAll(); } }, 'Cancel'))));
        }
      }
      reqSection.append(card);
    }

    // ── Step 2: Consistency issues ──
    const undecidedIssues = state.issues.filter((i) => !i.decision);
    const keepAllBtn = h('button', {
      class: 'btn sm',
      type: 'button',
      disabled: !undecidedIssues.length || bulkBusy,
      onclick: async () => {
        const rev = requireReviewer();
        if (!rev) return;
        bulkBusy = true;
        keepAllBtn.classList.add('loading');
        for (const iss of undecidedIssues) {
          const ok = await submitIssue(iss.id, { action: 'open' }, { quiet: true });
          if (!ok) break;
        }
        bulkBusy = false;
        toast(`Kept ${undecidedIssues.length} remaining issue(s) open.`);
        drawAll();
      },
    }, `Keep all remaining open (${undecidedIssues.length})`);

    const issSection = h('section', { class: 'section' },
      h('header', {},
        h('div', { class: 'row' },
          h('div', {},
            h('h2', {}, `Step 2 · Consistency issues (${state.counts.issues_decided}/${state.issues.length} decided, ${state.counts.issues_resolved} resolved)`),
            h('p', {}, 'Sorted high to low. Keep an issue open or mark it resolved with a note (≥ 3 words).')),
          h('span', { class: 'grow' }),
          keepAllBtn)));

    const filteredIssues = state.issues.filter((i) =>
      !q || `${i.id} ${i.severity} ${i.check} ${i.kind} ${i.description}`.toLowerCase().includes(q));

    for (const iss of filteredIssues) {
      const dec = iss.decision;
      const hashShort = dec && dec.entry_hash ? String(dec.entry_hash).slice(0, 12) : '';
      const card = h('div', { class: `review-card${dec ? (dec.decision === 'resolved' ? ' decided' : '') : ''}` });
      card.append(
        ...[
          h('div', { class: 'review-card-head' },
            h('div', { class: 'row' },
              h('span', { class: 'cell-id' }, iss.id),
              risk(iss.severity),
              badge('neutral', `${iss.check} · ${iss.kind}`),
              iss.source === 'model' ? badge('accent', 'Found by AI', 'model') : null),
            dec ? status(dec.decision, `${dec.decision} by ${dec.reviewer}`) : status('open', 'Not decided')),
          h('p', { class: 'mt-2' }, iss.description),
          h('p', { class: 'small muted mt-2' }, h('strong', {}, 'Evidence: '), iss.evidence),
          h('p', { class: 'small muted mt-1' }, h('strong', {}, 'Proposed fix: '), iss.proposed_fix),
          dec && dec.reason ? h('p', { class: 'small mt-2' }, h('strong', {}, 'Resolution note: '), dec.reason) : null,
          dec
            ? h('div', { class: 'row mt-3' },
                h('span', { class: 'small muted' }, `Recorded by ${dec.reviewer} at ${when(dec.at)}`),
                h('span', { class: 'grow' }),
                badge('neutral', `Locked in audit chain #${dec.seq}${hashShort ? ` · ${hashShort}…` : ''}`, 'lock'))
            : h('div', { class: 'review-actions' },
                h('button', {
                  class: 'btn sm',
                  type: 'button',
                  onclick: () => submitIssue(iss.id, { action: 'open' }),
                }, 'Keep open'),
                h('button', {
                  class: 'btn primary sm',
                  type: 'button',
                  onclick: () => { resolvingIssue = iss.id; drawAll(); },
                }, icon('check'), 'Mark resolved')),
        ].filter(Boolean),
      );

      if (resolvingIssue === iss.id) {
        const noteInp = h('input', { type: 'text', placeholder: 'How was it resolved? (at least 3 words)' });
        const hint = h('div', { class: 'rule-hint' }, '');
        const resBtn = h('button', {
          class: 'btn primary sm',
          type: 'button',
          onclick: () => submitIssue(iss.id, { action: 'resolve', note: noteInp.value }),
        }, 'Save resolution');
        const syncRes = () => {
          const wc = countWords(noteInp.value);
          resBtn.disabled = wc < 3;
          hint.textContent = wc >= 3 ? `Valid (${wc} words).` : `Note must be at least 3 words (${wc}/3).`;
          hint.className = `rule-hint ${wc >= 3 ? 'ok' : 'bad'}`;
        };
        noteInp.addEventListener('input', syncRes);
        syncRes();
        card.append(
          h('div', { class: 'inline-editor stack-s' },
            h('label', { class: 'small' }, h('strong', {}, 'Resolution note')),
            noteInp,
            hint,
            h('div', { class: 'row' },
              resBtn,
              h('button', { class: 'btn sm quiet', type: 'button', onclick: () => { resolvingIssue = null; drawAll(); } }, 'Cancel'))));
      }
      issSection.append(card);
    }

    // ── Step 3: Sign-off ──
    const so = state.signoff_summary || {};
    const openHigh = so.open_high_issues || [];
    const signSection = h('section', { class: 'section' },
      h('header', {}, h('h2', {}, 'Step 3 · TARA report sign-off')));

    const signCard = h('div', { class: 'panel pad stack' });
    signCard.append(
      h('dl', { class: 'kv' },
        h('dt', {}, 'Orphans'), h('dd', { class: 'mono' }, String(so.orphans ?? 0)),
        h('dt', {}, 'Traceability complete'), h('dd', {}, so.trace_complete ? status('ok', 'Yes') : status('stale', 'No')),
        h('dt', {}, 'Open high issues'), h('dd', { class: 'mono' }, openHigh.length ? `${openHigh.length} (${openHigh.join(', ')})` : '0'),
        h('dt', {}, 'Audit chains'), h('dd', {}, (so.chains || []).map((ch) => `${ch.team}: ${ch.status}`).join(' · '))));

    if (state.signed) {
      const s = state.signed;
      signCard.append(
        notice('ok',
          h('p', {}, h('strong', {}, `Signed by ${s.reviewer}`), ` at ${when(s.at)} (decision log entry #${s.seq}).`),
          s.reason ? h('p', {}, `Comment: ${s.reason}`) : null),
        h('div', { class: 'row' },
          h('a', { class: 'btn primary', href: `#/usecase?uc=${encodeURIComponent(uc)}&tab=report` }, icon('report'), 'Open signed TARA report'),
          h('a', { class: 'btn', href: `${API}/files/reviews/${encodeURIComponent(ctx.product)}/${encodeURIComponent(uc)}/${encodeURIComponent(state.run_id)}/tara_report_signed.md`, download: `tara_report_signed_${uc}.md` },
            icon('download'), 'Download tara_report_signed.md')));
    } else if (!state.can_sign) {
      signCard.append(notice('draft', `Sign-off disabled: ${state.why_not}`));
    } else {
      if ((so.orphans || 0) > 0 || openHigh.length > 0) {
        signCard.append(notice('draft', 'Signing records that you accept the report with these findings open.'));
      }
      const typedInp = h('input', { type: 'text', id: 'sign-typed', placeholder: 'Type your reviewer name to confirm' });
      const commentInp = h('input', { type: 'text', id: 'sign-comment', placeholder: 'Comment for the record (optional)' });
      const signBtn = h('button', {
        class: 'btn primary',
        type: 'button',
        onclick: async () => {
          const rev = requireReviewer();
          if (!rev) return;
          try {
            const res = await post(`${API}/usecases/${encodeURIComponent(uc)}/review/signoff`, {
              run_id: state.run_id,
              reviewer: rev,
              typed_name: typedInp.value,
              comment: commentInp.value,
            });
            state = res.state;
            toast(`TARA report generated and signed by ${rev}.`);
            await ctx.rerender();
          } catch (e) {
            if (e instanceof ApiError && e.status === 409) showStale(e.message);
            else toast(e.message || String(e), true);
          }
        },
      }, icon('lock'), 'Sign TARA report');
      const syncSign = () => {
        const rev = currentReviewer();
        signBtn.disabled = !rev || typedInp.value.trim() !== rev;
      };
      typedInp.addEventListener('input', syncSign);
      syncSign();
      signCard.append(
        h('div', { class: 'cols' },
          h('div', { class: 'field' }, h('label', { for: 'sign-typed' }, 'Type your name to sign'), typedInp),
          h('div', { class: 'field' }, h('label', { for: 'sign-comment' }, 'Comment (optional)'), commentInp)),
        h('div', { class: 'row' }, signBtn));
    }
    signSection.append(signCard);
    bodySlot.append(reqSection, issSection, signSection);
  }

  const onSearch = () => {
    if (!bodySlot.isConnected) { window.removeEventListener('trc:search', onSearch); return; }
    if (state) drawAll();
  };
  window.addEventListener('trc:search', onSearch);

  await loadState();
}

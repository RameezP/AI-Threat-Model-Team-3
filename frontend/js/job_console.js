// Shared SSE live job console (Section 6.2).
import { h, clear, badge, notice, status, toast, secs } from './ui.js';
import { icon } from './icons.js';
import { get, post, API } from './api.js';
import { invalidateHealth } from './app.js';
import { prefs } from './store.js';

const UC_LINE_RE = /^(UC-\d+):\s*(\{.*\})\s*\|\s*chains\s*(\{.*\})\s*\|\s*model calls\s*(\d+)\s*$/;
const FAIL_LINE_RE = /^MODEL FAILURES\b.*?:\s*(.+)$/;
const ERR_LINE_RE = /^RUN ERROR:\s*(.+)$/;

export function mountJobConsole(container, jobId, { expectedUcs = ['UC-01', 'UC-02', 'UC-03'], onDone, onRerun } = {}) {
  clear(container);
  if (!jobId) {
    container.append(notice('info', 'No job selected. Start one from Dashboard, Contract, or Tests.'));
    return () => {};
  }
  prefs.lastJobId = jobId;

  const box = h('div', { class: 'job-console stack' });
  const head = h('div', { class: 'job-head' });
  const statusEl = h('span', {}, status('open', 'Connecting…'));
  const elapsedEl = h('span', { class: 'mono small muted' }, '0 s');
  const rerunBtn = h('button', { class: 'btn primary sm', type: 'button', hidden: true }, icon('play'), 'Run again');
  const cancelBtn = h('button', { class: 'btn destructive sm', type: 'button', disabled: true }, icon('x'), 'Cancel');
  const copyBtn = h('button', { class: 'btn sm', type: 'button' }, icon('copy'), 'Copy log');
  const autoScrollCb = h('input', { type: 'checkbox', checked: true });
  const autoScrollLbl = h('label', { class: 'check-item small muted' }, autoScrollCb, 'Auto-scroll');

  head.append(statusEl, elapsedEl, h('span', { class: 'grow' }), autoScrollLbl, copyBtn, rerunBtn, cancelBtn);
  const bannerBox = h('div', {});
  const ucList = h('ul', { class: 'uc-progress-list', hidden: true });
  const pre = h('pre', { class: 'job-log', tabindex: '0', 'aria-label': 'Live job output' }, '');
  box.append(head, bannerBox, ucList, pre);
  container.append(box);

  const lines = [];
  const ucProgress = new Map();
  let modelFailuresText = '';
  let runErrorText = '';
  let jobMeta = null;
  let timer = null;
  let es = null;
  let closed = false;

  const updateElapsed = () => {
    if (!jobMeta || !jobMeta.started_at) return;
    const startMs = Date.parse(jobMeta.started_at);
    const endMs = jobMeta.ended_at ? Date.parse(jobMeta.ended_at) : Date.now();
    if (!Number.isNaN(startMs)) {
      elapsedEl.textContent = secs(Math.max(0, (endMs - startMs) / 1000));
    }
  };

  const renderUcProgress = () => {
    if (!jobMeta || jobMeta.kind !== 'run_all') {
      ucList.hidden = true;
      return;
    }
    ucList.hidden = false;
    const ucs = jobMeta.args && jobMeta.args.some((a) => /^UC-\d+$/.test(a))
      ? jobMeta.args.filter((a) => /^UC-\d+$/.test(a))
      : expectedUcs;
    clear(ucList).append(...ucs.map((uc) => {
      const done = ucProgress.get(uc);
      return h('li', { class: done ? 'done' : '' },
        icon(done ? 'check-circle' : 'circle'),
        h('span', { class: 'mono' }, uc),
        done
          ? [
              h('span', { class: 'small muted' }, done.columns),
              badge('ok', `chains ${done.chains}`),
              badge('accent', `model calls ${done.calls}`),
            ]
          : h('span', { class: 'small faint' }, jobMeta.status === 'running' ? 'Waiting…' : 'Not completed'));
    }));
  };

  const triggerRerun = async () => {
    if (!jobMeta) return;
    rerunBtn.disabled = true;
    rerunBtn.classList.add('loading');
    try {
      const p = jobMeta.request_payload || {};
      const args = jobMeta.args || [];
      let endpoint = null;
      let body = {};
      if (jobMeta.kind === 'run_all') {
        endpoint = `${API}/jobs/run-all`;
        body = Object.keys(p).length
          ? p
          : {
              usecases: args.filter((a) => /^UC-\d+$/.test(a)),
              ai: !args.includes('--no-llm'),
              reload_inputs: !args.includes('--no-load'),
            };
      } else if (jobMeta.kind === 'contract') {
        endpoint = `${API}/jobs/contract`;
        body = Object.keys(p).length
          ? p
          : { usecases: args.filter((a) => /^UC-\d+$/.test(a)), ai: true };
      } else if (jobMeta.kind === 'tests') {
        endpoint = `${API}/jobs/tests`;
        body = Object.keys(p).length ? p : { path: args[1] || 'tests' };
      } else if (jobMeta.kind === 'load') {
        endpoint = `${API}/jobs/load`;
      }
      if (!endpoint) return;
      const newJob = await post(endpoint, body);
      toast(`Started ${jobMeta.kind} again.`);
      if (onRerun) onRerun(newJob);
      else mountJobConsole(container, newJob.id, { expectedUcs, onDone, onRerun });
    } catch (e) {
      toast(e.message || String(e), true);
      rerunBtn.disabled = false;
      rerunBtn.classList.remove('loading');
    }
  };
  rerunBtn.addEventListener('click', triggerRerun);

  const renderFinal = () => {
    if (!jobMeta) return;
    updateElapsed();
    const st = jobMeta.status;
    const isCompletedRunAll = jobMeta.kind === 'run_all' && st === 'succeeded';
    cancelBtn.disabled = st !== 'running';
    cancelBtn.hidden = st !== 'running';
    rerunBtn.hidden = st === 'running' || isCompletedRunAll;
    rerunBtn.disabled = false;
    rerunBtn.classList.remove('loading');
    clear(statusEl).append(
      st === 'running' ? status('open', `Running ${jobMeta.kind}`)
        : st === 'succeeded' ? status('ok', `${jobMeta.kind} succeeded`)
        : st === 'cancelled' ? status('stale', `${jobMeta.kind} cancelled`)
        : status('failed', `${jobMeta.kind} failed (exit ${jobMeta.exit_code})`),
      h('span', { class: 'mono small muted' }, ` ${jobMeta.id}`),
    );
    renderUcProgress();
    clear(bannerBox);
    if (modelFailuresText) {
      bannerBox.append(notice('draft', h('strong', {}, 'Model draft fallback: '), modelFailuresText));
    }
    if (st === 'cancelled') {
      bannerBox.append(
        notice('draft',
          h('div', { class: 'row' },
            h('span', {}, 'Job was cancelled. Click Run again to restart with the same options.'),
            h('button', { class: 'btn primary sm', type: 'button', onclick: triggerRerun }, icon('play'), 'Run again'))));
    } else if (st === 'failed') {
      if (jobMeta.kind === 'run_all' && jobMeta.exit_code === 3) {
        bannerBox.append(notice('error', 'AI mode, but no model call succeeded — start Ollama or run code-only.'));
      } else if (jobMeta.exit_code === 2 && runErrorText) {
        bannerBox.append(notice('error', runErrorText));
      } else if (jobMeta.summary && jobMeta.summary.error_hint) {
        bannerBox.append(notice('error', jobMeta.summary.error_hint));
      } else {
        bannerBox.append(notice('error', `Job exited with code ${jobMeta.exit_code}.`));
      }
    } else if (st === 'succeeded') {
      bannerBox.append(notice('ok', `Completed cleanly (${(jobMeta.args || []).join(' ')}).${isCompletedRunAll ? ' Completed use cases are now locked.' : ''}`));
    }
  };

  const ingestLine = (line) => {
    lines.push(line);
    const um = UC_LINE_RE.exec(line.trim());
    if (um) {
      ucProgress.set(um[1], { columns: um[2], chains: um[3], calls: um[4] });
      renderUcProgress();
    }
    const fm = FAIL_LINE_RE.exec(line.trim());
    if (fm) modelFailuresText = fm[1];
    const em = ERR_LINE_RE.exec(line.trim());
    if (em) runErrorText = em[1];
  };

  copyBtn.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(lines.join('\n'));
      toast('Log copied to clipboard.');
    } catch {
      toast('Could not access clipboard.', true);
    }
  });

  cancelBtn.addEventListener('click', async () => {
    cancelBtn.disabled = true;
    try {
      await post(`${API}/jobs/${encodeURIComponent(jobId)}/cancel`, {});
      toast('Cancellation requested.');
    } catch (e) {
      toast(e.message, true);
    }
  });

  (async () => {
    try {
      jobMeta = await get(`${API}/jobs/${encodeURIComponent(jobId)}`);
      if (closed) return;
      renderFinal();
      if (jobMeta.status !== 'running') {
        for (const ln of jobMeta.lines || []) ingestLine(ln);
        pre.textContent = lines.join('\n');
        renderFinal();
        invalidateHealth();
        if (onDone) onDone(jobMeta);
        return;
      }
      timer = setInterval(updateElapsed, 1000);
      es = new EventSource(`${API}/jobs/${encodeURIComponent(jobId)}/stream`);
      es.onmessage = (ev) => {
        if (closed) return;
        try {
          const msg = JSON.parse(ev.data);
          ingestLine(msg.line ?? '');
          pre.textContent = lines.join('\n');
          if (autoScrollCb.checked) pre.scrollTop = pre.scrollHeight;
        } catch {
          // ignore malformed event
        }
      };
      es.addEventListener('end', (ev) => {
        if (closed) return;
        if (timer) clearInterval(timer);
        if (es) es.close();
        try {
          jobMeta = JSON.parse(ev.data);
        } catch {
          // keep previous
        }
        renderFinal();
        invalidateHealth();
        if (onDone) onDone(jobMeta);
      });
      es.onerror = () => {
        if (closed) return;
        if (es && es.readyState === EventSource.CLOSED && timer) clearInterval(timer);
      };
    } catch (e) {
      clear(bannerBox).append(notice('error', e.message || String(e)));
    }
  })();

  return () => {
    closed = true;
    if (timer) clearInterval(timer);
    if (es) es.close();
  };
}

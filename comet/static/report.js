'use strict';

const R = {
  id: null,
  data: null,
  findings: null,
  query: '',
  severities: new Set(),
  sort: 'report',
  expanded: false,
  activeTab: 'findings',
};

const $ = (id) => document.getElementById(id);
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4, unknown: 5 };

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[ch]));
}
function fmtInt(v) {
  if (v == null || !Number.isFinite(Number(v))) return '—';
  return new Intl.NumberFormat('en-US').format(Number(v));
}
function fmtDur(sec) {
  if (sec == null || !Number.isFinite(Number(sec))) return '—';
  const total = Math.max(0, Math.round(Number(sec)));
  const h = Math.floor(total / 3600), m = Math.floor((total % 3600) / 60), s = total % 60;
  if (h) return `${h}h ${String(m).padStart(2, '0')}m`;
  if (m) return `${m}m ${String(s).padStart(2, '0')}s`;
  return `${s}s`;
}
function fmtDate(iso) {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return String(iso);
  return date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}
function severity(value) {
  const key = String(value || 'unknown').toLowerCase();
  return SEV_RANK[key] != null ? key : 'unknown';
}
function severityClass(value) { return `sev-${severity(value)}`; }
function severityLabel(value) { return String(value || 'unknown').toUpperCase(); }

function toast(message, isError = false) {
  const el = $('toast');
  el.textContent = message;
  el.className = `toast ${isError ? 'error' : ''}`;
  setTimeout(() => { el.className = 'toast hidden'; }, 3500);
}

/* ── boot ─────────────────────────────────────────────────────────────── */
document.addEventListener('DOMContentLoaded', init);

async function init() {
  const params = new URLSearchParams(location.search);
  const hashMatch = location.hash.match(/session=([A-Za-z0-9_-]+)/);
  R.id = params.get('session') || (hashMatch ? hashMatch[1] : null);
  R.expanded = params.get('expand') === '1';
  const requestedTab = params.get('tab');
  if (['findings', 'chains', 'dropped', 'report', 'sarif'].includes(requestedTab)) {
    R.activeTab = requestedTab;
  }
  if (!R.id) return fail('No session id. Open a report from a saved audit.');
  $('backLink').href = `/#session=${encodeURIComponent(R.id)}`;
  try {
    const response = await fetch(`/api/sessions/${encodeURIComponent(R.id)}/report`);
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
    R.data = data;
    R.findings = data.findings;
    render();
  } catch (error) {
    fail(error.message);
  }
}

function fail(message) {
  $('loading').classList.add('hidden');
  $('error').classList.remove('hidden');
  $('error').textContent = message;
}

/* ── page ─────────────────────────────────────────────────────────────── */
function render() {
  const session = R.data.session || {};
  const findings = R.findings || {};
  $('loading').classList.add('hidden');
  $('reportView').classList.remove('hidden');
  document.title = `${session.repo_name || 'Audit'} — Report`;

  const counts = normalizeCounts(findings.severity || {});
  const total = findings.count || 0;
  const metrics = findings.metrics || {};

  $('repoTitle').textContent = session.repo_name || basename(session.repo) || 'Repository audit';
  $('repoPath').textContent = session.repo || findings.repo_root || '';
  $('profileLine').textContent =
    `${session.profile_label || session.profile || '—'} · ${session.mode_label || session.mode || ''}`;
  $('dateLine').textContent = fmtDate(metrics.start_ts || session.started_at || session.created_at);
  $('statusChip').dataset.status = session.status || '—';
  $('statusChip').textContent = statusText(session.status);
  $('durationChip').textContent = `elapsed ${fmtDur(metrics.duration_sec ?? session.duration_sec)}`;
  if (findings.git_sha || session.git_sha) {
    const sha = findings.git_sha || session.git_sha;
    $('shaChip').textContent = `HEAD ${String(sha).slice(0, 10)}`;
    $('shaChip').classList.remove('hidden');
  }
  $('degradedChip').classList.toggle('hidden', !(findings.degraded || session.stats?.degraded));
  $('summaryText').textContent = findings.summary || 'No summary was written for this report.';

  renderDownloads(session, R.data.artifacts || []);
  renderSeverity(counts, total);
  renderStats(session, findings, metrics);
  renderBanner(findings);
  renderTabs();
  renderFindings();
  renderChains();
  renderDropped();
  renderMarkdown();
  renderSarif();
  $('expandAll').textContent = R.expanded ? 'Collapse all' : 'Expand all';
  $('versionLabel').textContent = session.profile ? '' : '';
}

function basename(path) {
  return String(path || '').split('/').filter(Boolean).pop() || '';
}

function statusText(status) {
  return ({
    completed: 'clean', completed_with_warnings: 'warnings', failed: 'failed',
    cancelled: 'cancelled', interrupted: 'interrupted', running: 'running',
    queued: 'queued',
  })[status] || status || '—';
}

function normalizeCounts(raw) {
  const out = {};
  for (const [key, value] of Object.entries(raw)) {
    out[String(key).toLowerCase()] = Number(value) || 0;
  }
  return out;
}

function renderDownloads(session, available) {
  const holder = $('downloads');
  const roles = [
    ['report', 'Markdown', 'M12 3v12m0 0l4-4m-4 4l-4-4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2'],
    ['sarif', 'SARIF', 'M12 3v12m0 0l4-4m-4 4l-4-4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2'],
    ['findings', 'JSON', 'M12 3v12m0 0l4-4m-4 4l-4-4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2'],
  ].filter(([role]) => available.includes(role));
  holder.innerHTML = roles.map(([role, label, path]) => `
    <a class="artifact-btn" target="_blank" rel="noopener"
       href="/api/sessions/${encodeURIComponent(session.id)}/artifact?role=${role}">
      <svg class="w-3 h-3" fill="none" stroke="currentColor" viewBox="0 0 24 24">
        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.7" d="${path}" />
      </svg>${esc(label)}
    </a>`).join('');
}

function renderSeverity(counts, total) {
  const known = [];
  for (const key of SEVERITIES) known.push([key, counts[key] || 0]);
  const other = Object.entries(counts).filter(([k]) => !SEVERITIES.includes(k));
  if (other.length) known.push(['unknown', other.reduce((n, [, v]) => n + v, 0)]);
  $('severityCards').innerHTML = known.map(([key, value]) => `
    <div class="sev-card ${key}">
      <div class="n">${fmtInt(value)}</div>
      <div class="k">${key}</div>
    </div>`).join('');
  const sum = Math.max(1, known.reduce((n, [, v]) => n + v, 0));
  $('severityBar').innerHTML = known.map(([key, value]) => `
    <div class="seg ${key}" style="width:${(value / sum) * 100}%"></div>`).join('');
}

function renderStats(session, findings, metrics) {
  const stats = session.stats || {};
  const coverage = findings.coverage || {};
  const mapping = coverage.mapping || {};
  const review = coverage.review || {};
  const usage = coverage.usage || stats.usage || {};
  const tokens = usage.input_tokens == null || usage.output_tokens == null ? null : usage.input_tokens + usage.output_tokens;
  const cards = [
    ['Candidates shown', fmtInt(findings.count)],
    ['Verified in scope', fmtInt(review.verified)],
    ['Verified high or critical, realistic likelihood', fmtInt(review.priority)],
    ['Unfinished tasks', fmtInt(Object.values(coverage.unfinished_by_stage || {}).reduce((a,b) => a+b, 0))],
    ['Indexed files', fmtInt(coverage.inventory)],
    ['Files in mapping scope', fmtInt(mapping.files)],
    ['Files read in full', fmtInt(mapping.read_depth ? mapping.read_depth.full || 0 : null)],
    ['Files missing verdicts', fmtInt(mapping.verdicts ? mapping.verdicts.missing || 0 : null)],
    ['Reported tokens (may be partial)', tokens == null ? '—' : fmtInt(tokens)],
    ['Model runs', fmtInt(usage.calls)],
    ['Local batch replays', fmtInt(usage.local_replays)],
    [usage.cost_complete ? 'List price' : 'Known list price (partial)', usage.cost_usd == null ? '—' : '$' + usage.cost_usd.toFixed(6)],
  ];
  if (session.arithmetic_review) {
    const counts = session.arithmetic_review.counts;
    cards.push(['Arithmetic mismatches', fmtInt(counts.mismatch ?? 0)], ['Arithmetic rules researched', fmtInt((counts.unknown ?? 0) + (counts.research ?? 0))]);
  }
  $('statGrid').innerHTML = cards.map(([label, value]) => `
    <div class="stat-tile"><div class="v">${esc(value)}</div><div class="k">${esc(label)}</div></div>`)
    .join('');
}

function renderBanner(findings) {
  const existing = document.getElementById('reportBanner');
  if (existing) existing.remove();
  if (!findings.degraded) return;
  const banner = document.createElement('div');
  banner.id = 'reportBanner';
  banner.className = 'banner-warn';
  banner.textContent = `Degraded result: ${findings.degraded_reason || 'a stage did not complete cleanly.'}`;
  $('severityCards').before(banner);
}

/* ── tabs ─────────────────────────────────────────────────────────────── */
function renderTabs() {
  const findings = R.findings || {};
  const tabs = [
    ['findings', 'Findings', findings.count],
    ['chains', 'Chains', findings.chains],
    ['dropped', 'Dropped', findings.dropped],
    ['report', 'Report', null],
    ['sarif', 'SARIF', null],
  ].filter(([key, , count]) => {
    if (key === 'report') return Boolean(R.data.markdown);
    if (key === 'sarif') return Boolean(R.data.sarif || R.data.sarif_raw);
    return !count || count > 0;
  });
  if (!tabs.some(([key]) => key === R.activeTab)) R.activeTab = tabs[0]?.[0] || 'findings';
  $('tabs').innerHTML = tabs.map(([key, label, count]) => `
    <button type="button" class="tab-btn ${key === R.activeTab ? 'active' : ''}" data-tab="${key}">
      ${esc(label)}${count != null ? `<span class="c">${fmtInt(count)}</span>` : ''}
    </button>`).join('');
  $('tabs').querySelectorAll('[data-tab]').forEach((button) => {
    button.addEventListener('click', () => showTab(button.dataset.tab));
  });
  showTab(R.activeTab, false);
}

function showTab(tab, syncTabs = true) {
  R.activeTab = tab;
  for (const key of ['findings', 'chains', 'dropped', 'report', 'sarif']) {
    $(`tab-${key}`).classList.toggle('hidden', key !== tab);
  }
  if (syncTabs) {
    $('tabs').querySelectorAll('[data-tab]').forEach((button) => {
      button.classList.toggle('active', button.dataset.tab === tab);
    });
  }
  const hints = {
    findings: 'click a card to expand',
    chains: 'how individual findings combine',
    dropped: 'audit trail of removed findings',
    report: 'human-readable report',
    sarif: 'machine-readable results',
  };
  $('tabHint').textContent = hints[tab] || '';
}

/* ── findings ─────────────────────────────────────────────────────────── */
function renderFindings() {
  const findings = R.findings || {};
  const all = findings.findings || [];
  const counts = normalizeCounts(findings.severity || {});
  const filterHolder = $('severityFilter');
  filterHolder.innerHTML = `
    <button type="button" class="filter-chip ${R.severities.size === 0 ? 'on' : ''}" data-sev="all">all</button>
    ${SEVERITIES.filter((key) => counts[key]).map((key) => `
      <button type="button" class="filter-chip ${R.severities.has(key) ? 'on' : ''}" data-sev="${key}">
        ${key} ${counts[key]}
      </button>`).join('')}`;
  filterHolder.querySelectorAll('[data-sev]').forEach((button) => {
    button.addEventListener('click', () => {
      const key = button.dataset.sev;
      if (key === 'all') R.severities.clear();
      else if (R.severities.has(key)) R.severities.delete(key);
      else R.severities.add(key);
      renderFindings();
    });
  });

  const query = R.query.trim().toLowerCase();
  const rows = all.filter((finding) => {
    if (R.severities.size && !R.severities.has(severity(finding.severity))) return false;
    if (!query) return true;
    return [finding.title, finding.file, finding.cwe, finding.vuln_class,
      finding.description, finding.impact, finding.recommendation,
      finding.exploit_scenario].join(' ').toLowerCase().includes(query);
  }).sort((a, b) => {
    if (R.sort === 'report') return 0;
    if (R.sort === 'file') return `${a.file}:${a.line}`.localeCompare(`${b.file}:${b.line}`);
    if (R.sort === 'title') return String(a.title).localeCompare(String(b.title));
    return (SEV_RANK[severity(a.severity)] - SEV_RANK[severity(b.severity)])
      || `${a.file}:${a.line}`.localeCompare(`${b.file}:${b.line}`);
  });

  $('findingCount').textContent = `${rows.length} of ${all.length} shown`;
  $('findingsList').innerHTML = rows.length ? rows.map(findingCard).join('') :
    '<div class="empty-large">No findings match this filter.</div>';
}

function findingCard(f) {
  const location = `${f.file || '—'}${f.line ? `:${f.line}` : ''}`;
  const body = [
    section('Description', f.description),
    section('Impact', f.impact),
    section('Exploit scenario', f.exploit_scenario),
    section('Recommendation', f.recommendation, 'recommendation'),
    preconditions(f.preconditions),
    manualVerification(f),
    evidence(f.code_snippet, f.line),
    refs(f),
    duplicates(f.duplicates),
    section('Analyst notes', f.exploitability_notes, 'notes'),
  ].filter(Boolean).join('');
  const chips = [
    `<span class="meta-pill">${esc(f.status || 'candidate')}</span>`,
    `<span class="meta-pill">${esc(f.likelihood || 'likelihood unknown')}</span>`,
    f.vuln_class ? `<span class="meta-pill">${esc(f.vuln_class)}</span>` : '',
    f.cwe ? `<span class="meta-pill">${esc(f.cwe)}</span>` : '',
    f.origin ? `<span class="meta-pill">origin ${esc(f.origin)}</span>` : '',
    f.channel && f.channel !== 'main' ? `<span class="meta-pill">${esc(f.channel)}</span>` : '',
    f.case_id ? `<span class="meta-pill">case ${esc(f.case_id)}</span>` : '',
    f.duplicates?.length ? `<span class="meta-pill">+${f.duplicates.length} site(s)</span>` : '',
  ].filter(Boolean).join('');
  return `<details class="finding-card group" data-finding="${f.index}" ${R.expanded ? 'open' : ''}>
    <summary class="px-4 py-3.5 flex items-start gap-3">
      <span class="sev-chip ${severityClass(f.severity)}">${severityLabel(f.severity)}</span>
      <div class="min-w-0 flex-1">
        <div class="text-[13.5px] text-white font-medium leading-snug">${esc(f.title)}</div>
        <div class="font-mono text-[10.5px] text-white/40 mt-1 break-all">${esc(location)}</div>
        <div class="flex items-center gap-1.5 flex-wrap mt-2">${chips}</div>
      </div>
      <span class="font-mono text-[10px] text-white/20 mt-0.5">#${f.index}</span>
      <svg class="w-3.5 h-3.5 text-white/30 mt-1 shrink-0 group-open:rotate-180 transition-transform" fill="none" stroke="currentColor" viewBox="0 0 24 24">
        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" d="M19 9l-7 7-7-7" />
      </svg>
    </summary>
    <div class="px-4 pb-4 pt-1 border-t border-white/[0.06]">
      <div class="finding-body">${body || '<p class="text-white/35 text-[12px]">No further detail in findings.json.</p>'}</div>
    </div>
  </details>`;
}

function section(label, text, kind = '') {
  if (!text) return '';
  return `<div class="finding-section ${kind}"><h4>${esc(label)}</h4><p>${esc(text)}</p></div>`;
}
// Raw call and steps for verifying by hand; shown only when the research supplied them (derived from source, not executed).
function manualVerification(f) {
  const steps = (f.manual_steps || []).filter((s) => typeof s === 'string' && s.trim());
  if (!f.manual_request && !steps.length) return '';
  return `<div class="finding-section"><h4>Manual verification</h4>
    <p class="text-white/45 text-[11px]">Derived from source, not executed by Comet. Replace the &lt;placeholders&gt;; run only against a system you are authorized to test.</p>
    ${f.manual_request ? `<pre class="mt-2 p-3 rounded-lg bg-black/50 border border-white/[0.07] font-mono text-[10.5px] text-white/75 overflow-x-auto leading-relaxed whitespace-pre-wrap">${esc(f.manual_request)}</pre>` : ''}
    ${steps.length ? `<ol class="mt-2 list-decimal pl-5">${steps.map((s) => `<li>${esc(s)}</li>`).join('')}</ol>` : ''}</div>`;
}
function preconditions(items) {
  if (!items?.length) return '';
  return `<div class="finding-section"><h4>Preconditions</h4>
    <ul>${items.map((item) => `<li>${esc(item)}</li>`).join('')}</ul></div>`;
}
function refs(f) {
  if (!f.source_ref && !f.sink_ref) return '';
  return `<div class="finding-section"><h4>Evidence references</h4>
    <div class="flex flex-wrap gap-2 font-mono text-[10.5px] text-white/55">
      ${f.source_ref ? `<span class="meta-pill">source ${esc(f.source_ref)}</span>` : ''}
      ${f.sink_ref ? `<span class="meta-pill">sink ${esc(f.sink_ref)}</span>` : ''}
    </div></div>`;
}
function duplicates(items) {
  if (!items?.length) return '';
  return `<div class="finding-section"><h4>Collapsed duplicate sites</h4>
    <div class="space-y-1">${items.map((dup) => `
      <div class="font-mono text-[10.5px] text-white/50">${esc(dup.file)}:${dup.line}
        ${dup.title ? `<span class="text-white/30"> · ${esc(dup.title)}</span>` : ''}
        ${dup.reason ? `<div class="text-white/30 whitespace-normal">${esc(dup.reason)}</div>` : ''}
      </div>`).join('')}</div></div>`;
}
function evidence(code, startLine) {
  if (!code) return '';
  const lines = String(code).replace(/\s+$/, '').split('\n');
  const numbered = lines.map((line, index) => {
    const n = startLine ? startLine + index : '';
    return `<span class="ln">${n ? String(n).padStart(4, ' ') : '    '}</span>${esc(line)}`;
  }).join('\n');
  return `<div class="finding-section"><h4>Evidence</h4><pre class="code-view">${numbered}</pre></div>`;
}

/* ── chains ───────────────────────────────────────────────────────────── */
function renderChains() {
  const chains = R.findings?.chains_detail || [];
  $('chainsList').innerHTML = chains.length ? chains.map((chain) => `
    <details class="finding-card group" ${chains.length === 1 ? 'open' : ''}>
      <summary class="px-4 py-3.5 flex items-start gap-3">
        <span class="sev-chip ${severityClass(chain.severity)}">${severityLabel(chain.severity)}</span>
        <div class="min-w-0 flex-1">
          <div class="text-[13.5px] text-white font-medium">${esc(chain.title)}</div>
          <div class="text-[10.5px] font-mono text-white/35 mt-1">
            ${chain.steps.length} step(s)${chain.link_coverage ? ` · link coverage ${esc(chain.link_coverage)}` : ''}
          </div>
        </div>
        <svg class="w-3.5 h-3.5 text-white/30 mt-1 group-open:rotate-180 transition-transform" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" d="M19 9l-7 7-7-7" />
        </svg>
      </summary>
      <div class="px-4 pb-4 pt-1 border-t border-white/[0.06] space-y-3">
        ${chain.narrative ? `<p class="text-[12.5px] text-white/70 leading-relaxed">${esc(chain.narrative)}</p>` : ''}
        ${chain.entry_reachability ? section('Entry reachability', chain.entry_reachability) : ''}
        <div class="timeline">${chain.steps.map((step) => `
          <div class="timeline-step">
            <button type="button" class="text-left" data-goto-finding="${step.index}">
              <div class="text-[12px] text-white/85">${esc(step.title)}</div>
              <div class="font-mono text-[10px] text-white/35">${esc(step.file)}${step.line ? `:${step.line}` : ''}</div>
            </button>
          </div>`).join('')}</div>
        ${chain.preconditions?.length ? preconditions(chain.preconditions) : ''}
        ${chain.blocked_by_controls?.length ? `<div class="finding-section"><h4>Blocked by controls</h4><ul>${chain.blocked_by_controls.map((x) => `<li>${esc(x)}</li>`).join('')}</ul></div>` : ''}
        ${chain.disclosures?.length ? `<div class="finding-section"><h4>Disclosures</h4><ul>${chain.disclosures.map((x) => `<li>${esc(x)}</li>`).join('')}</ul></div>` : ''}
      </div>
    </details>`).join('') : '<div class="empty-large">No exploit chains were proposed for this run.</div>';
  $('chainsList').querySelectorAll('[data-goto-finding]').forEach((button) => {
    button.addEventListener('click', () => {
      showTab('findings');
      const card = document.querySelector(`[data-finding="${button.dataset.gotoFinding}"]`);
      if (card) {
        card.open = true;
        card.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }
    });
  });
}

/* ── dropped ──────────────────────────────────────────────────────────── */
function renderDropped() {
  const dropped = R.findings?.dropped_detail || [];
  const counts = {};
  for (const row of dropped) counts[row.reason] = (counts[row.reason] || 0) + 1;
  $('droppedList').innerHTML = dropped.length
    ? `<div class="flex flex-wrap gap-2 mb-4">${Object.entries(counts).map(([reason, n]) =>
      `<span class="reason-chip ${esc(reason)}">${esc(reason)} ${n}</span>`).join('')}</div>`
      + dropped.map((row) => `
        <div class="finding-card p-3.5">
          <div class="flex items-start gap-2.5">
            <span class="reason-chip ${esc(row.reason)}">${esc(row.reason)}</span>
            <div class="min-w-0 flex-1">
              <div class="text-[12.5px] text-white/85">${esc(row.title)}</div>
              <div class="font-mono text-[10px] text-white/35 mt-0.5 break-all">${esc(row.file)}${row.line ? `:${row.line}` : ''}</div>
              ${row.detail ? `<p class="text-[11.5px] text-white/50 mt-1.5 leading-relaxed">${esc(row.detail)}</p>` : ''}
            </div>
          </div>
        </div>`).join('')
    : '<div class="empty-large">No dropped findings were recorded.</div>';
}

/* ── markdown + reviewer triage ───────────────────────────────────────── */
const TRIAGE = [['triage', 'Triage'], ['valid', 'Valid'], ['invalid', 'Invalid'], ['low_severity', 'Low severity']];
const TRIAGE_LABEL = Object.fromEntries(TRIAGE);
const TRIAGE_RANK = { valid: 0, triage: 1, low_severity: 2, invalid: 3 };
const LIKELY_RANK = { realistic: 0, conditional: 1, unlikely: 2 };
const STATUS_RANK = { reproduced: 0, source_proven: 1, candidate: 2, path_traced: 3, unresolved: 4, refuted: 5 };
const SORT_LABEL = {
  report: 'report order', severity: 'severity', exploit: 'exploitability', realistic: 'realistic (likelihood)',
  status: 'evidence status', triage: 'my triage', comment: 'commented first', file: 'file', title: 'title',
};

function renderMarkdown() {
  const markdown = R.data.markdown;
  if (!markdown) {
    $('markdown').innerHTML = '<div class="empty-large">No Markdown report was saved for this session.</div>';
    return;
  }
  $('reportLines').textContent = `${markdown.split('\n').length} lines`;
  $('wrapReport').addEventListener('change', (event) => {
    const pre = $('markdown').querySelectorAll('pre.md-code');
    pre.forEach((node) => { node.style.whiteSpace = event.target.checked ? 'pre-wrap' : 'pre'; });
  });
  R.triage = normalizeTriage(R.data.triage);
  R.saveQueue = Promise.resolve();
  R.commentTimers = {};
  const byId = new Map(((R.findings || {}).findings || []).map((f) => [f.id, f]));
  const order = R.data.report_order || [];
  const parts = splitReport(markdown);
  const matched = order.length > 0 && parts.sections.length === order.length
    && parts.sections.every((sec, i) => byId.has(order[i]) && String(byId.get(order[i]).title || 'Untitled') === sec.title);
  if (!matched) {
    // Unexpected report layout: show it as plain Markdown (no per-finding triage) rather than mis-attach marks.
    $('markdown').innerHTML = renderMarkdownText(markdown);
    document.querySelectorAll('.md-toolbar, #reviewerPanel').forEach((el) => el.classList.add('hidden'));
    return;
  }
  R.mdItems = parts.sections.map((sec, i) => ({ index: i, finding: byId.get(order[i]), section: sec }));
  $('markdown').innerHTML = `${renderMarkdownText(parts.pre)}<div id="mdFindings">${
    R.mdItems.map(findingSection).join('')}</div>${renderMarkdownText(parts.post)}`;
  R.mdItems.forEach((item) => {
    item.el = $('markdown').querySelector(`.md-finding[data-index="${item.index}"]`);
    refreshFinding(item);
  });
  bindTriage();
  applyMdView();
}

function normalizeTriage(raw) {
  const t = raw && typeof raw === 'object' ? raw : {};
  return { reviewer: t.reviewer || {}, findings: t.findings || {}, updated_at: t.updated_at || null };
}

function splitReport(markdown) {
  const lines = String(markdown).replace(/\r\n?/g, '\n').split('\n');
  const heads = [];
  let fence = null;
  lines.forEach((line, i) => {
    const f = line.match(/^(`{3,})/);
    if (f) { if (!fence) fence = f[1]; else if (line.startsWith(fence)) fence = null; return; }
    if (!fence && /^## /.test(line)) heads.push(i);
  });
  let end = heads.findIndex((i) => lines[i].trim() === '## Workflow coverage');
  if (end < 0) end = heads.length;
  const findingHeads = heads.slice(0, end);
  const postStart = end < heads.length ? heads[end] : lines.length;
  const pre = lines.slice(0, findingHeads.length ? findingHeads[0] : postStart).join('\n');
  const sections = findingHeads.map((start, k) => ({
    title: lines[start].replace(/^## /, ''),
    body: lines.slice(start + 1, k + 1 < findingHeads.length ? findingHeads[k + 1] : postStart).join('\n'),
  }));
  return { pre, sections, post: lines.slice(postStart).join('\n') };
}

function findingSection(item) {
  const f = item.finding;
  const chips = [
    `<span class="meta-pill">${esc(severityLabel(f.severity))}</span>`,
    `<span class="meta-pill">exploit score ${esc(f.exploit_score ?? '—')}</span>`,
    `<span class="meta-pill">${esc(f.likelihood || 'likelihood unknown')}</span>`,
    `<span class="meta-pill">${esc(f.status || 'candidate')}</span>`,
    f.cwe ? `<span class="meta-pill">${esc(f.cwe)}</span>` : '',
  ].join('');
  const buttons = TRIAGE.map(([key, label]) =>
    `<button type="button" class="triage-btn t-${key}" data-status="${key}">${esc(label)}</button>`).join('');
  return `<section class="md-finding" data-index="${item.index}" data-id="${esc(f.id)}">
    <div class="md-finding-head">
      <div style="flex:1 1 320px;min-width:0"><h2>${inlineMd(item.section.title)}</h2><div class="md-finding-meta">${chips}</div></div>
      <div class="triage-bar">${buttons}${reasonSelect()}</div>
    </div>
    <div class="md-finding-body">${renderMarkdownText(item.section.body)}</div>
    <div class="triage-comment">
      <textarea rows="1" placeholder="Comment (saved automatically)" maxlength="8000"></textarea>
      <div class="comment-print"></div>
      <div class="triage-when"></div>
    </div>
  </section>`;
}

function reasonSelect() {
  const opts = Object.entries(R.data.triage_reasons || {}).map(([k, label]) => `<option value="${esc(k)}">${esc(label)}</option>`).join('');
  return opts ? `<select class="triage-reason hidden" title="Why? Repeated reasons tune the threat policy for future scans of this product type"><option value="">Reason…</option>${opts}</select>` : '';
}

function reasonLabel(entry) { return (entry.reason && (R.data.triage_reasons || {})[entry.reason]) || ''; }

function entryOf(item) { return R.triage.findings[item.finding.id] || {}; }

function refreshFinding(item, keepComment = false) {
  const entry = entryOf(item);
  item.el.dataset.triage = entry.status || '';
  item.el.querySelectorAll('.triage-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.status === entry.status);
  });
  const sel = item.el.querySelector('.triage-reason');
  if (sel) {
    sel.classList.toggle('hidden', !['invalid', 'low_severity'].includes(entry.status));
    sel.value = entry.reason || '';
  }
  const box = item.el.querySelector('textarea');
  if (!keepComment) box.value = entry.comment || '';
  item.el.querySelector('.comment-print').textContent = [reasonLabel(entry) && `Reason: ${reasonLabel(entry)}`,
    entry.comment && `Reviewer comment: ${entry.comment}`].filter(Boolean).join(' — ');
  item.el.querySelector('.triage-when').textContent = entry.updated_at ? `updated ${fmtDate(entry.updated_at)}` : '';
}

function bindTriage() {
  const holder = $('markdown');
  const itemOf = (node) => R.mdItems[Number(node.closest('.md-finding').dataset.index)];
  holder.addEventListener('click', (event) => {
    const btn = event.target.closest('.triage-btn');
    if (!btn) return;
    const item = itemOf(btn);
    const status = entryOf(item).status === btn.dataset.status ? null : btn.dataset.status;
    saveTriage({ finding_id: item.finding.id, status }, item);
  });
  holder.addEventListener('change', (event) => {
    if (!event.target.classList.contains('triage-reason')) return;
    const item = itemOf(event.target);
    saveTriage({ finding_id: item.finding.id, reason: event.target.value || null }, item);
  });
  holder.addEventListener('input', (event) => {
    if (event.target.tagName !== 'TEXTAREA') return;
    const item = itemOf(event.target);
    autoGrow(event.target);
    setSaveState('saving', 'Unsaved…');
    clearTimeout(R.commentTimers[item.index]);
    R.commentTimers[item.index] = setTimeout(() => saveComment(item), 700);
  });
  holder.addEventListener('focusout', (event) => {
    if (event.target.tagName !== 'TEXTAREA') return;
    const item = itemOf(event.target);
    if (R.commentTimers[item.index]) { clearTimeout(R.commentTimers[item.index]); saveComment(item); }
  });
  $('markdown').querySelectorAll('.md-finding textarea').forEach(autoGrow);
  $('mdSort').addEventListener('change', applyMdView);
  $('mdFilter').addEventListener('change', applyMdView);
  $('reviewerBtn').addEventListener('click', () => $('reviewerPanel').classList.toggle('hidden'));
  const fields = { name: 'reviewerName', email: 'reviewerEmail', team: 'reviewerTeam' };
  Object.entries(fields).forEach(([key, id]) => {
    $(id).value = R.triage.reviewer[key] || '';
    $(id).addEventListener('input', () => {
      setSaveState('saving', 'Unsaved…');
      clearTimeout(R.reviewerTimer);
      R.reviewerTimer = setTimeout(() => {
        R.reviewerTimer = null;
        saveTriage({ reviewer: Object.fromEntries(Object.entries(fields).map(([k, i]) => [k, $(i).value])) });
      }, 700);
    });
  });
  $('exportCsv').addEventListener('click', exportCsv);
  $('exportPdf').addEventListener('click', exportPdf);
  window.addEventListener('beforeunload', (event) => {
    if (Object.values(R.commentTimers).some(Boolean) || R.reviewerTimer || R.saving) {
      event.preventDefault(); event.returnValue = '';
    }
  });
}

function autoGrow(box) { box.style.height = 'auto'; box.style.height = `${Math.min(box.scrollHeight + 2, 320)}px`; }

function saveComment(item) {
  R.commentTimers[item.index] = null;
  saveTriage({ finding_id: item.finding.id, comment: item.el.querySelector('textarea').value }, item);
}

function setSaveState(kind, text) {
  const el = $('saveState');
  el.className = `save-state ${kind}`;
  el.textContent = text;
}

function saveTriage(patch, item = null) {
  // Saves run one at a time, in order, so a slower earlier save never overwrites a later one.
  R.saving = (R.saving || 0) + 1;
  setSaveState('saving', 'Saving…');
  R.saveQueue = R.saveQueue.then(async () => {
    try {
      const response = await fetch(`/api/sessions/${encodeURIComponent(R.id)}/triage`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(patch),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
      R.triage = normalizeTriage(data);
      // The comment box is only filled from the server on load, so a save never overwrites text being typed.
      if (item) refreshFinding(item, true);
      setSaveState('saved', `Saved ${new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`);
      if (patch.status !== undefined && (['triage', 'comment'].includes($('mdSort').value) || $('mdFilter').value !== 'all')) applyMdView();
      else updateTriageSummary();
    } catch (error) {
      setSaveState('error', 'Not saved');
      toast(`Could not save: ${error.message}`, true);
    } finally {
      R.saving -= 1;
    }
  });
  return R.saveQueue;
}

function sortKey(mode) {
  const score = (f) => (f.exploit_score !== null && f.exploit_score !== undefined && Number.isFinite(Number(f.exploit_score))
    ? Number(f.exploit_score) : -1);
  const sev = (f) => SEV_RANK[severity(f.severity)];
  const keys = {
    report: () => [],
    severity: (it) => [sev(it.finding), -score(it.finding)],
    exploit: (it) => [-score(it.finding), sev(it.finding)],
    realistic: (it) => [LIKELY_RANK[it.finding.likelihood] ?? 9, -score(it.finding)],
    status: (it) => [STATUS_RANK[it.finding.status] ?? 9, sev(it.finding)],
    triage: (it) => [TRIAGE_RANK[entryOf(it).status] ?? 9, sev(it.finding)],
    comment: (it) => [entryOf(it).comment ? 0 : 1, sev(it.finding)],
    file: (it) => [String(it.finding.file || ''), Number(it.finding.line_start || 0)],
    title: (it) => [String(it.finding.title || '').toLowerCase()],
  };
  return keys[mode] || keys.report;
}

function visibleItems() {
  const filter = $('mdFilter').value;
  const key = sortKey($('mdSort').value);
  const keep = (it) => {
    const e = entryOf(it);
    if (filter === 'all') return true;
    if (filter === 'untriaged') return !e.status;
    if (filter === 'commented') return Boolean(e.comment);
    return e.status === filter;
  };
  const cmp = (a, b) => {
    const ka = key(a), kb = key(b);
    for (let i = 0; i < ka.length; i += 1) {
      if (ka[i] < kb[i]) return -1;
      if (ka[i] > kb[i]) return 1;
    }
    return a.index - b.index;
  };
  return { shown: R.mdItems.filter(keep).sort(cmp) };
}

function applyMdView() {
  const holder = $('mdFindings');
  if (!holder) return;
  const { shown } = visibleItems();
  const visible = new Set(shown);
  shown.forEach((it) => holder.appendChild(it.el));
  R.mdItems.forEach((it) => {
    it.el.hidden = !visible.has(it);
    if (!visible.has(it)) holder.appendChild(it.el);
  });
  updateTriageSummary();
}

function triageCounts() {
  const counts = { triage: 0, valid: 0, invalid: 0, low_severity: 0, comments: 0 };
  R.mdItems.forEach((it) => {
    const e = entryOf(it);
    if (e.status) counts[e.status] += 1;
    if (e.comment) counts.comments += 1;
  });
  return counts;
}

function updateTriageSummary() {
  if (!R.mdItems) return;
  const c = triageCounts();
  const shown = R.mdItems.filter((it) => !it.el.hidden).length;
  $('triageSummary').textContent = `${shown}/${R.mdItems.length} shown · ${c.valid} valid · ${c.invalid} invalid · `
    + `${c.triage} triage · ${c.low_severity} low sev · ${c.comments} comments`;
}

function reviewerLine() {
  const r = R.triage.reviewer || {};
  return [r.name, r.email, r.team].filter(Boolean).join(' · ');
}

function exportBaseName() {
  const session = R.data.session || {};
  const repo = String(session.repo_name || 'report').replace(/[^A-Za-z0-9._-]+/g, '-');
  return `comet-${repo}-${R.id}-${new Date().toISOString().slice(0, 10)}`;
}

function csvCell(value) {
  let text = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;  // keep spreadsheet apps from treating text as a formula
  return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

function exportCsv() {
  const session = R.data.session || {};
  const r = R.triage.reviewer || {};
  const exported = new Date().toISOString();
  const header = ['#', 'Title', 'Severity', 'Exploit score', 'Likelihood', 'Evidence status', 'CWE', 'File', 'Line',
    'My triage', 'Reason', 'My comment', 'Triage updated', 'Reviewer name', 'Reviewer email', 'Reviewer team',
    'Repository', 'Session', 'Exported at', 'Finding id'];
  const rows = visibleItems().shown.map((it, n) => {
    const f = it.finding, e = entryOf(it);
    return [n + 1, f.title, f.severity, f.exploit_score ?? '', f.likelihood || '', f.status || '', f.cwe || '', f.file || '',
      f.line_start ?? '', TRIAGE_LABEL[e.status] || '', reasonLabel(e), e.comment || '', e.updated_at || '', r.name || '', r.email || '',
      r.team || '', session.repo || '', R.id, exported, f.id];
  });
  const csv = `﻿${[header, ...rows].map((row) => row.map(csvCell).join(',')).join('\r\n')}\r\n`;
  const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
  const link = document.createElement('a');
  link.href = url; link.download = `${exportBaseName()}.csv`;
  document.body.appendChild(link); link.click(); link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  toast(`CSV exported: ${rows.length} findings (current sort and filter)`);
}

function exportPdf() {
  const session = R.data.session || {};
  const { shown } = visibleItems();
  const c = triageCounts();
  const sev = {};
  shown.forEach((it) => { const k = severity(it.finding.severity); sev[k] = (sev[k] || 0) + 1; });
  const tile = (k, v) => `<div class="stat-tile"><div class="v">${esc(v)}</div><div class="k">${esc(k)}</div></div>`;
  $('printHeader').innerHTML = `
    <h1>${esc(session.repo_name || 'Repository')} — Comet security research</h1>
    <div class="ph-meta">
      Repository: ${esc(session.repo || '—')}<br>
      Session: ${esc(R.id)} · Scan status: ${esc(statusText(session.status))}<br>
      Exported: ${esc(new Date().toLocaleString())} · Sorted by ${esc(SORT_LABEL[$('mdSort').value] || 'report order')}
        · ${esc($('mdFilter').selectedOptions[0].textContent)}<br>
      Reviewer: ${esc(reviewerLine() || 'not set')}
    </div>
    <div class="ph-grid">
      ${tile('findings in export', shown.length)}
      ${tile('critical / high', `${sev.critical || 0} / ${sev.high || 0}`)}
      ${tile('medium / low', `${sev.medium || 0} / ${sev.low || 0}`)}
      ${tile('valid / invalid', `${c.valid} / ${c.invalid}`)}
      ${tile('triage', c.triage)}
      ${tile('low severity (marked)', c.low_severity)}
      ${tile('comments', c.comments)}
      ${tile('not marked', R.mdItems.length - c.valid - c.invalid - c.triage - c.low_severity)}
    </div>
    <table><thead><tr><th>#</th><th>Finding</th><th>Severity</th><th>Score</th><th>Likelihood</th><th>Status</th><th>My triage</th><th>My comment</th></tr></thead>
    <tbody>${shown.map((it, n) => {
      const f = it.finding, e = entryOf(it);
      const comment = e.comment ? (e.comment.length > 160 ? `${e.comment.slice(0, 160)}…` : e.comment) : '';
      return `<tr><td>${n + 1}</td><td>${esc(f.title)}<br><span style="color:rgba(255,255,255,0.4)">${esc(f.file || '')}:${esc(f.line_start ?? '')}</span></td>
        <td>${esc(severityLabel(f.severity))}</td><td>${esc(f.exploit_score ?? '—')}</td><td>${esc(f.likelihood || '—')}</td>
        <td>${esc(f.status || '')}</td><td>${esc(TRIAGE_LABEL[e.status] || '—')}${reasonLabel(e) ? `<br><span style="color:rgba(255,255,255,0.5)">${esc(reasonLabel(e))}</span>` : ''}</td><td>${esc(comment)}</td></tr>`;
    }).join('')}</tbody></table>`;
  const title = document.title;
  document.title = exportBaseName();
  window.addEventListener('afterprint', () => { document.title = title; }, { once: true });
  toast('Choose "Save as PDF" as the printer to save the PDF');
  setTimeout(() => window.print(), 150);
}

function renderMarkdownText(source) {
  const blocks = [];
  let text = String(source).replace(/\r\n?/g, '\n');
  text = text.replace(/```([\w+-]*)\n([\s\S]*?)```/g, (_, lang, code) => {
    const index = blocks.length;
    const label = lang ? `<div class="md-note mb-1">${esc(lang)}</div>` : '';
    blocks.push(`<pre class="md-code">${label}<code>${esc(code.replace(/\n$/, ''))}</code></pre>`);
    return `\u0000CODE${index}\u0000`;
  });
  const lines = text.split('\n');
  const out = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (/^\u0000CODE\d+\u0000$/.test(line.trim())) { out.push(line.trim()); i += 1; continue; }
    if (!line.trim()) { i += 1; continue; }
    const heading = line.match(/^(#{1,6})\s+(.*)$/);
    if (heading) {
      const level = heading[1].length;
      out.push(`<h${level}>${inlineMd(heading[2])}</h${level}>`);
      i += 1;
      continue;
    }
    if (/^\s*---+\s*$/.test(line)) { out.push('<hr>'); i += 1; continue; }
    if (/^>\s?/.test(line)) {
      const quote = [];
      while (i < lines.length && /^>\s?/.test(lines[i])) {
        quote.push(lines[i].replace(/^>\s?/, ''));
        i += 1;
      }
      out.push(`<blockquote>${quote.map(inlineMd).join('<br>')}</blockquote>`);
      continue;
    }
    if (line.includes('|') && i + 1 < lines.length
        && /^\s*\|?[\s:|-]+\|[\s:|-]*$/.test(lines[i + 1])) {
      const headers = splitRow(line);
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].includes('|') && lines[i].trim()) {
        rows.push(splitRow(lines[i]));
        i += 1;
      }
      out.push(`<table><thead><tr>${headers.map((h) => `<th>${inlineMd(h)}</th>`).join('')}</tr></thead><tbody>${
        rows.map((row) => `<tr>${headers.map((_, k) => `<td>${inlineMd(row[k] || '')}</td>`).join('')}</tr>`).join('')
      }</tbody></table>`);
      continue;
    }
    if (/^\s*([-*+]|\d+\.)\s+/.test(line)) {
      const ordered = /^\s*\d+\./.test(line);
      const items = [];
      while (i < lines.length && /^\s*([-*+]|\d+\.)\s+/.test(lines[i])) {
        const match = lines[i].match(/^\s*([-*+]|\d+\.)\s+(.*)$/);
        items.push(inlineMd(match[2]));
        i += 1;
        while (i < lines.length && /^\s{2,}\S/.test(lines[i])
               && !/^\s*([-*+]|\d+\.)\s+/.test(lines[i])) {
          items[items.length - 1] += ` ${inlineMd(lines[i].trim())}`;
          i += 1;
        }
      }
      const tag = ordered ? 'ol' : 'ul';
      out.push(`<${tag}>${items.map((item) => `<li>${item}</li>`).join('')}</${tag}>`);
      continue;
    }
    const paragraph = [line];
    i += 1;
    while (i < lines.length && lines[i].trim()
           && !/^(#{1,6})\s|^\s*---+\s*$|^>\s?|^\s*([-*+]|\d+\.)\s+|^\u0000CODE/.test(lines[i])
           && !(lines[i].includes('|') && i + 1 < lines.length
                && /^\s*\|?[\s:|-]+\|[\s:|-]*$/.test(lines[i + 1]))) {
      paragraph.push(lines[i]);
      i += 1;
    }
    out.push(`<p>${paragraph.map(inlineMd).join('<br>')}</p>`);
  }
  return out.join('\n').replace(/\u0000CODE(\d+)\u0000/g, (_, index) => blocks[Number(index)]);
}

function splitRow(line) {
  return line.replace(/^\s*\|/, '').replace(/\|\s*$/, '').split('|').map((cell) => cell.trim());
}

function inlineMd(source) {
  const codes = [];
  let text = esc(source);
  text = text.replace(/`([^`]+)`/g, (_, code) => {
    const index = codes.length;
    codes.push(`<code>${code}</code>`);
    return `\u0001${index}\u0001`;
  });
  text = text.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (whole, label, href) => {
    if (!/^(https?:\/\/|mailto:|#|\/)/i.test(href)) return whole;
    return `<a href="${href}" target="_blank" rel="noopener noreferrer">${label}</a>`;
  });
  text = text.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  text = text.replace(/(^|[\s(])\*([^*\n]+)\*/g, '$1<em>$2</em>');
  text = text.replace(/\u0001(\d+)\u0001/g, (_, index) => codes[Number(index)]);
  return text;
}

/* ── sarif ────────────────────────────────────────────────────────────── */
let sarifResults = [];

function renderSarif() {
  const sarif = R.data.sarif;
  if (!sarif) {
    if (R.data.sarif_raw) {
      $('sarifMeta').textContent = 'unparsed SARIF';
      $('sarifList').innerHTML = `<pre class="code-view">${esc(R.data.sarif_raw.slice(0, 200000))}</pre>`;
    } else {
      $('sarifList').innerHTML = '<div class="empty-large">No SARIF report was saved for this session.</div>';
    }
    return;
  }
  const runs = sarif.runs || [];
  const driver = runs[0]?.tool?.driver || {};
  sarifResults = [];
  const rules = {};
  for (const run of runs) {
    for (const rule of run.tool?.driver?.rules || []) {
      if (rule.id) rules[rule.id] = rule;
    }
    for (const result of run.results || []) sarifResults.push({ result, rules });
  }
  $('sarifMeta').textContent =
    `${esc(driver.name || 'SARIF')}${driver.version ? ` ${driver.version}` : ''} · ${sarifResults.length} result(s)`;
  renderSarifRows();
}

function renderSarifRows() {
  const query = ($('sarifSearch')?.value || '').toLowerCase();
  const rows = sarifResults.filter(({ result }) => {
    if (!query) return true;
    const location = result.locations?.[0]?.physicalLocation?.artifactLocation?.uri || '';
    return `${result.ruleId || ''} ${result.message?.text || ''} ${location}`.toLowerCase().includes(query);
  });
  $('sarifList').innerHTML = rows.length ? rows.slice(0, 500).map(({ result, rules }) => {
    const location = result.locations?.[0]?.physicalLocation;
    const uri = location?.artifactLocation?.uri || '';
    const line = location?.region?.startLine || 0;
    const level = result.level || 'warning';
    const levelClass = level === 'error' ? 'critical' : level === 'warning' ? 'medium' : 'low';
    const rule = rules[result.ruleId];
    return `<div class="finding-card p-3.5">
      <div class="flex items-start gap-2.5">
        <span class="sev-chip sev-${levelClass}">${esc(level)}</span>
        <div class="min-w-0 flex-1">
          <div class="font-mono text-[10.5px] text-white/40">${esc(result.ruleId || rule?.id || '')}</div>
          <div class="text-[12.5px] text-white/85 mt-0.5">${esc(result.message?.text || rule?.shortDescription?.text || '')}</div>
          <div class="font-mono text-[10px] text-white/35 mt-1 break-all">${esc(uri)}${line ? `:${line}` : ''}</div>
          ${rule?.fullDescription?.text ? `<p class="text-[11.5px] text-white/50 mt-1.5 leading-relaxed">${esc(rule.fullDescription.text)}</p>` : ''}
        </div>
      </div>
    </div>`;
  }).join('') + (rows.length > 500 ? '<div class="empty-large">Showing the first 500 results.</div>' : '')
    : '<div class="empty-large">No SARIF results match this filter.</div>';
}

/* ── events ───────────────────────────────────────────────────────────── */
document.addEventListener('DOMContentLoaded', () => {
  $('findingSearch')?.addEventListener('input', (event) => {
    R.query = event.target.value;
    renderFindings();
  });
  $('findingSort')?.addEventListener('change', (event) => {
    R.sort = event.target.value;
    renderFindings();
  });
  $('expandAll')?.addEventListener('click', () => {
    R.expanded = !R.expanded;
    $('expandAll').textContent = R.expanded ? 'Collapse all' : 'Expand all';
    document.querySelectorAll('#findingsList details').forEach((node) => {
      node.open = R.expanded;
    });
  });
  $('sarifSearch')?.addEventListener('input', renderSarifRows);
});

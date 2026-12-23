'use strict';

// Only replace a changing region. In particular, snapshots must leave selection,
// focus, expanded stage groups and the scroll position of the inspector alone.
const previousMarkup = new WeakMap();
function setMarkup(el, html) {
  if (previousMarkup.get(el) === html) return;
  previousMarkup.set(el, html);
  const focus = el.contains(document.activeElement) && document.activeElement.dataset.key;
  el.innerHTML = html;
  if (focus) Array.from(el.querySelectorAll('[data-key]')).find(b => b.dataset.key === focus)?.focus({preventScroll:true});
}

function setText(el, text) {
  if (el.textContent !== text) el.textContent = text;
}

const stageGroups = [
  ['Discovery', ['inventory', 'survey', 'outline']],
  ['Mapping', ['trace', 'sweep', 'coverage']],
  ['Research', ['screen', 'cluster', 'investigate', 'deep', 'tryharder', 'escalate']],
  ['Validation', ['reproduce', 'observer', 'validate', 'chain']],
  ['Report', ['closure', 'report']],
];
const stageStates = {
  done:'Complete', cached:'Cached', active:'Running', pending:'Queued', skipped:'Skipped',
  warning:'Unresolved', error:'Failed', stopped:'Stopped', idle:'Inactive',
};

function groupStages(session) {
  const stages = new Map(Object.entries(session.stages || {}));
  const groups = stageGroups.map(([label, ids]) => {
    const rows = [];
    for (const id of ids) {
      if (stages.has(id)) rows.push([id, stages.get(id)]);
      stages.delete(id);
    }
    return [label, rows];
  }).filter(([, rows]) => rows.length);
  if (stages.size) groups.push(['Other', [...stages]]);
  return groups.map(([label, rows]) => {
    const items = rows.map(([id, stage]) => {
      let state = Object.hasOwn(stageStates, stage.state) ? stage.state : 'pending';
      const running = session.execution?.by_stage?.[id] || 0;
      if (LIVE.has(session.status)) {
        if (running || (state === 'pending' && session.status === 'running' && id === session.phase)) state = 'active';
      } else if (state === 'active') state = 'stopped';
      else if (state === 'pending') state = 'idle';
      return {id, stage, state, running:state === 'active' ? running : 0};
    });
    return {label, items};
  });
}

// The same arc as the landing screen, flattened to leave room for stage labels.
// Distribute stages within each group's button. Points sit directly on the
// quadratic curve, including when several groups are running at once.
function stageOrbit(groups, expanded) {
  const heightAt = x => (2 * x - 1) ** 2;
  const tails = [];
  const buttons = groups.map(({label, items}, groupIndex) => {
    const running = items.some(s => s.state === 'active');
    const summary = items.map(s => `${s.stage.label || s.id} · ${stageStates[s.state]}`).join('\n');
    const markers = items.map(({state, stage}, i) => {
      const local = .5 + (i - (items.length - 1) / 2) * Math.min(.13, .8 / items.length);
      const x = (groupIndex + local) / groups.length;
      if (state === 'active') tails.push(x);
      return `<i data-state="${state}" title="${esc(stage.label)} · ${stageStates[state]}"
        style="left:${local * 100}%;top:${heightAt(x) * 100}%"></i>`;
    }).join('');
    const middle = (groupIndex + .5) / groups.length;
    return `<button type="button" data-key="${label}" aria-expanded="${label === expanded}" aria-controls="phaseDetail"
      title="${esc(summary)}" ${running ? 'aria-current="step"' : ''}>
      <span class="segments">${markers}</span>
      <span class="group-label" style="top:${heightAt(middle) * 100}%">${label}</span></button>`;
  });
  const trail = tails.map((x,i) => `<linearGradient id="tail${i}" x1="${x - .17}" x2="${x}">
      <stop stop-color="#a4cfff" stop-opacity="0"/><stop offset="1" stop-color="#dcecff"/>
    </linearGradient>
    <path d="M0 40 Q500 -40 1000 40" stroke="url(#tail${i})" stroke-width="1.5" pathLength="1"
      stroke-dasharray="${x} 1"/>`).join('');
  return `<svg viewBox="0 0 1000 40" preserveAspectRatio="none" aria-hidden="true" fill="none">
    <linearGradient id="scanOrbit"><stop stop-color="white" stop-opacity="0"/>
      <stop offset=".15" stop-color="white" stop-opacity=".26"/><stop offset=".85" stop-color="white" stop-opacity=".26"/>
      <stop offset="1" stop-color="white" stop-opacity="0"/></linearGradient>
    <path d="M0 40 Q500 -40 1000 40" stroke="url(#scanOrbit)"/>${trail}
  </svg>${buttons.join('')}`;
}

const stageTitles = {
  inventory: 'Indexing files', survey: 'Reviewing the architecture', outline: 'Organizing the review',
  trace: 'Tracing entry points', sweep: 'Checking destinations', coverage: 'Checking coverage',
  screen: 'Reviewing leads', cluster: 'Investigating related leads', investigate: 'Investigating leads',
  deep: 'Taking a closer look', tryharder: 'Reviewing edge cases', escalate: 'Running additional checks',
  reproduce: 'Checking reproducibility', observer: 'Reviewing the evidence', validate: 'Validating findings',
  chain: 'Checking connections', closure: 'Reviewing open questions', report: 'Preparing the report',
};

function paintStages(session, waitingCalls, expanded) {
  const groups = groupStages(session);
  const stages = groups.flatMap(group => group.items);
  const active = stages.filter(item => item.state === 'active');
  const current = active.find(item => item.id === session.phase) || active[0];
  const status = session.status;
  const completed = stages.filter(s => ['done', 'cached'].includes(s.state)).length;
  const issues = stages.filter(s => ['error','warning'].includes(s.state)).length;
  const applicable = stages.filter(s => !['skipped','idle'].includes(s.state)).length;
  const activity = [applicable ? `${completed} of ${applicable} stages complete` : 'No stages completed'];
  const details = [];
  if (current) details.push(stageTitles[current.id] || current.stage.label || current.id);
  if (issues) activity.push(`${issues} ${issues === 1 ? 'needs' : 'need'} review`);
  if (active.length > 1) details.push(`${active.length} stages running in parallel`);
  if (LIVE.has(status)) {
    const run = session.execution;
    if (run?.active_tasks != null) activity.push(`${run.active_tasks} active task${run.active_tasks === 1 ? '' : 's'}`);
    if (run?.parallel_limit) details.push(`Up to ${run.parallel_limit} concurrent tasks`);
    if (current?.stage.total) details.push(`${current.stage.completed || 0} of ${current.stage.total} tasks completed in this stage`);
    const longest = waitingCalls.reduce((n,c) => Math.max(n, c.elapsed_seconds || 0), 0);
    if (longest >= 60) activity.push(`Longest request ${fmtDur(longest)}`);
  }
  setText($('tActivity'), activity.join('  ·  '));
  setText($('taskActivity'), details.join('  ·  '));
  setMarkup($('tPhases'), stageOrbit(groups, expanded));
  const group = groups.find(group => group.label === expanded);
  $('phaseDetail').hidden = !group;
  if (group) setMarkup($('phaseDetail'), group.items.map(({state, stage, id, running}) => {
    const facts = [stage.detail, running ? `${running} active` : '', stage.duration_sec != null ? fmtDur(stage.duration_sec) : ''];
    return `<div data-state="${state}"><span>${esc(stage.label || id)}</span>
      <small>${esc(facts.filter(Boolean).join(' · '))}</small><strong>${stageStates[state]}</strong></div>`;
  }).join(''));
}

const findingSeverity = f => severityClass(f.severity).slice(4);
const findingState = f => f.review_stale ? 'review pending' : String(f.status || f.verdict || 'candidate').replaceAll('_',' ');
const verified = f => !f.review_stale && ['source proven', 'reproduced'].includes(findingState(f));
const findingName = f => f.title || f.coupling || 'Untitled finding';
const locationLabel = f => [f.file, f.line_start || f.line].filter(Boolean).join(':');

function sourceLocation(ref) {
  if (typeof ref === 'string') {
    const match = ref.match(/^(.+?):(\d+)(?:[–-](\d+))?$/);
    return match ? sourceLocation({file:match[1], start:match[2], end:match[3]}) : null;
  }
  const start = Number(ref?.start || ref?.line_start || ref?.line);
  const end = Number(ref?.end || ref?.line_end || start);
  return ref?.file && Number.isSafeInteger(start) && start > 0 && Number.isSafeInteger(end) && end >= start
    ? {file:ref.file, start, end} : null;
}

function sourceAnnotations(f, file) {
  const notes = [];
  const add = (ref, label, fact = '') => {
    const loc = sourceLocation(ref);
    if (loc?.file === file) notes.push({...loc, label, fact});
  };
  add(f.exploit_entrypoint || f.exploit?.entrypoint || f.source_ref, 'Entry point');
  const steps = Array.isArray(f.exploit?.steps) ? f.exploit.steps : [];
  const refs = steps.length ? steps : Array.isArray(f.trace) ? f.trace : [];
  refs.forEach(ref => add(ref, steps.length ? 'Reported step' : 'Citation', ref.fact));
  add(f, 'Reported finding', f.description || f.impact);
  add(f.sink_ref, 'Destination');
  return notes;
}

// Tokenize the original text before escaping it. Source and comments are always
// text, including HTML and template code. No external scripts or model calls.
function highlightSource(lines, file) {
  const ext = file.split('.').pop().toLowerCase();
  const hashComments = ['py','rb','sh','bash','yaml','yml','toml','ps1','r','pl'].includes(ext);
  const sql = ext === 'sql';
  const pattern = new RegExp(
    String.raw`(/\*[\s\S]*?(?:\*/|$)|<!--[\s\S]*?(?:-->|$)|//[^\n]*` +
    (hashComments ? String.raw`|\#[^\n]*` : '') + (sql ? String.raw`|--[^\n]*` : '') +
    String.raw`)|("""[\s\S]*?(?:"""|$)|'''[\s\S]*?(?:'''|$)|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|\x60(?:\\.|[^\x60\\])*\x60)|(\b\d+(?:\.\d+)?\b)|(\b(?:async|await|break|case|catch|class|const|continue|def|delete|elif|else|except|export|extends|false|finally|fn|for|from|func|function|if|import|in|interface|let|new|None|null|package|private|public|raise|return|static|struct|super|this|throw|true|try|type|typeof|var|void|while|with|yield|True|False)\b)|([A-Za-z_$][\w$]*)(?=\s*\()`, 'g');
  const text = lines.join('\n');
  let html = '', offset = 0;
  for (const token of text.matchAll(pattern)) {
    html += esc(text.slice(offset, token.index));
    const kind = token[1] != null ? 'comment' : token[2] != null ? 'string' : token[3] != null ? 'number' : token[4] != null ? 'keyword' : 'function';
    // Close spans at each newline so every code row remains independent.
    html += token[0].split('\n').map(part => `<span class="syntax-${kind}">${esc(part)}</span>`).join('\n');
    offset = token.index + token[0].length;
  }
  return (html + esc(text.slice(offset))).split('\n');
}

function sourceMarkup(data, f) {
  const notes = sourceAnnotations(f, data.file);
  const syntax = highlightSource(data.lines, data.file);
  const rows = syntax.map((html, i) => {
    const line = data.start + i;
    const focused = line >= data.focus_start && line <= data.focus_end;
    const finding = data.file === f.file && line >= Number(f.line_start || f.line) && line <= Number(f.line_end || f.line_start || f.line);
    const annotations = notes.filter(note => note.start === line).map(note =>
      `<div class="source-annotation ${note.label === 'Reported finding' ? 'is-finding' : ''}"><span>${esc(note.label)}</span>${note.fact ? ` ${esc(note.fact)}` : ''}</div>`).join('');
    return `<div class="source-line ${focused ? 'is-focused' : ''} ${finding ? 'is-finding' : ''}" data-line="${line}">
      <span class="source-gutter" aria-hidden="true">${line}</span><code>${html || ' '}</code>${annotations}</div>`;
  }).join('');
  return `<div class="source-context"><span>Saved scan source · ${esc(data.file.split('.').pop().toUpperCase())}</span>
    <span>Lines ${data.start}–${data.end} of ${data.total_lines}</span></div>
    <div class="source-legend"><span>● Selected location</span><span>● Reported finding</span><span>Comments from finding evidence</span></div>
    <div class="source-editor" tabindex="0" role="region" aria-label="Source code with line numbers">${rows}</div>
    ${data.truncated ? '<p class="source-message">Long lines are shortened in this preview.</p>' : ''}`;
}

function evidenceMap(f, activeSource) {
  // Raw citations are in saved order. Only explicit steps carry an assertion
  // about how the flow proceeds between locations.
  const nodes = [];
  const add = (label, text, fact = '', type = '', ref = null) => {
    if (!text && !fact) return;
    const loc = sourceLocation(ref || text);
    const active = loc && activeSource?.file === loc.file && activeSource?.start === loc.start;
    const location = loc ? `<button type="button" class="source-link" data-source-file="${esc(loc.file)}"
      data-source-start="${loc.start}" data-source-end="${loc.end}" aria-controls="sourcePane" aria-expanded="${!!active}"
      aria-label="Show code at ${esc(text)}">${esc(text)}<span aria-hidden="true"> ↗</span></button>` : esc(text);
    nodes.push(`<li class="${type}"><span class="waypoint" aria-hidden="true"></span>
      <div><small>${esc(label)}</small>${text ? `<p>${location}</p>` : ''}
      ${fact ? `<div>${esc(fact)}</div>` : ''}</div></li>`);
  };
  const steps = Array.isArray(f.exploit?.steps) ? f.exploit.steps.filter(s => s?.file) : [];
  const refs = Array.isArray(f.trace) ? f.trace.filter(s => s?.file) : [];
  const entry = f.exploit_entrypoint || f.exploit?.entrypoint || f.source_ref;
  if (entry) add('Entry point', entry);
  else if (f.attacker_control || f.actor) add(f.attacker_control ? 'Controlled input' : 'Actor', f.attacker_control || f.actor);
  const line = f.line_start || f.line;
  let located = false;
  for (const ref of steps.length ? steps : refs) {
    const start = ref.start || ref.line_start || ref.line;
    const end = ref.end || ref.line_end || start;
    const site = f.file === ref.file && line >= start && line <= end;
    const range = start ? `:${start}${end !== start ? '–' + end : ''}` : '';
    const label = site ? `Finding · line ${line}` : steps.length ? 'Step' : 'Citation';
    add(label, ref.file + range, ref.fact, site ? 'site' : '', ref);
    located ||= site;
  }
  if (!located) add('Reported location', locationLabel(f), '', 'site');
  if (f.sink_ref && f.sink_ref !== locationLabel(f)) add('Destination', f.sink_ref);
  add('Reported impact', '', f.impact || f.exploit?.effect || f.incremental_impact, 'impact');
  if (!nodes.length) return '<p class="map-note">No path evidence recorded for this finding.</p>';
  const caption = steps.length ? 'Reported steps' : 'Evidence in citation order';
  return `<div class="map-note">${caption}${!entry ? ' · Entry point unspecified' : ''}</div>
    <ol class="evidence-map ${steps.length ? 'has-steps' : ''}">${nodes.join('')}</ol>`;
}

function findingDetails(f) {
  const fields = [
    ['Description', f.description], ['Impact', f.impact], ['Boundary', f.boundary],
    ['Exploit scenario', f.exploit_scenario], ['Review', f.review_reason], ['Recommendation', f.recommendation],
    ['Evidence', f.code_snippet], ['Manual verification · derived from source, not executed',
      [f.manual_request, ...(Array.isArray(f.manual_steps) ? f.manual_steps : [])].filter(Boolean).join('\n')],
  ];
  return `<dl class="finding-copy">${fields.filter(([,value]) => value).map(([label, value]) =>
    `<dt>${label}</dt><dd>${esc(value)}</dd>`).join('') || 'No additional details recorded.'}</dl>`;
}

function mountScan(initial) {
  const narrow = window.matchMedia('(max-width: 700px)');
  const batchSize = 5;
  let loaded = batchSize, listFrame = null, disposed = false;
  const list = $('findingRows');
  const rowNodes = new Map();
  let rows = initial, session, waitingCalls, expanded = null, follow = true;
  let selected, severity = '', view = 'path', query = '', filtered = [];
  let sourceFocus = null, sourceFinding = null, sourceRequest = null;
  const pane = $('sourcePane');
  function closeSource() {
    sourceRequest?.abort();
    sourceRequest = sourceFocus = sourceFinding = null;
    pane.hidden = true;
    pane.setAttribute('aria-busy', 'false');
  }
  async function openSource(loc) {
    const f = rows.find(item => item.id === selected);
    if (!loc || !f || !session) return;
    sourceRequest?.abort();
    const request = new AbortController();
    sourceRequest = request;
    sourceFocus = loc;
    sourceFinding = f.id;
    pane.hidden = false;
    pane.setAttribute('aria-busy', 'true');
    setText($('sourceTitle'), `${loc.file}:${loc.start}${loc.end !== loc.start ? '–' + loc.end : ''}`);
    setMarkup($('sourceContent'), '<p class="source-message" role="status">Loading saved source…</p>');
    showFinding(f);
    pane.scrollIntoView({block:'nearest', behavior:'auto'});
    try {
      const params = new URLSearchParams({file:loc.file, start:loc.start, end:loc.end});
      const data = await api(`/api/sessions/${encodeURIComponent(session.id)}/source?${params}`, {signal:request.signal});
      if (disposed || sourceRequest !== request) return;
      setMarkup($('sourceContent'), sourceMarkup(data, rows.find(item => item.id === selected) || f));
      const editor = pane.querySelector('.source-editor');
      const focus = editor.querySelector('.is-focused');
      if (focus) editor.scrollTop = Math.max(0, focus.offsetTop - editor.offsetTop - 70);
      editor.focus({preventScroll:true});
      pane.scrollIntoView({block:'start', behavior:'auto'});
    } catch (error) {
      if (disposed || sourceRequest !== request) return;
      if (error.message === 'Unknown session endpoint') {
        setMarkup($('sourceContent'), '<p class="source-message" role="status">The running Comet server needs an update. Restart Comet, then reopen this code preview.</p>');
      } else {
        setMarkup($('sourceContent'), `<p class="source-message" role="status">${esc(error.message)}. <button type="button" data-source-retry>Try again</button></p>`);
      }
    } finally {
      if (!disposed && sourceRequest === request) pane.setAttribute('aria-busy', 'false');
    }
  }
  // Opening a saved scan establishes a baseline, including when resuming.
  const seen = new Set(initial.map(f => f.id));
  const confirmed = new Set(initial.filter(verified).map(f => f.id));
  const notice = $('findingNotice');
  let timer, target;
  const search = $('findingSearch');
  const motion = window.matchMedia('(prefers-reduced-motion: reduce)');
  let headlineIndex = 0, headlineStatus;
  function paintHeadline(animate = false) {
    if (!session) return;
    const status = session.status;
    if (headlineStatus !== status) {
      headlineIndex = 0;
      headlineStatus = status;
    }
    const complete = ['completed', 'completed_with_warnings'].includes(status);
    const cycling = status === 'running' || complete;
    const label = complete ? 'Completed' : {
      running: 'Scanning', queued: 'Queued', paused: 'Paused', pausing: 'Pausing',
      cancelling: 'Cancelling', cancelled: 'Cancelled', interrupted: 'Interrupted', failed: 'Scan failed',
    }[status] || STATUS_TEXT[status] || status;
    const frame = cycling && !motion.matches ? headlineIndex % 3 : 0;
    const el = $('tSummary');
    const html = [
      esc(label), 'COMET',
      '<span class="comet-expansion"><span><b>C</b>ode</span> <span><b>O</b>riented</span> <span><b>M</b>ulti-Layer</span> <span><b>E</b>xploitation</span> <span><b>T</b>oolkit</span></span>',
    ][frame];
    const changed = el.dataset.frame !== html;
    el.dataset.frame = html;
    setMarkup(el, html);
    el.setAttribute('aria-label', label);
    if (changed && animate && !motion.matches) {
      el.getAnimations().forEach(animation => animation.cancel());
      el.animate([{opacity:0, transform:'translateY(5px)'}, {opacity:1, transform:'translateY(0)'}],
        {duration:300, easing:'ease-out'});
    }
  }
  const headlineTimer = setInterval(() => {
    if (document.hidden || motion.matches) return;
    headlineIndex++;
    paintHeadline(true);
  }, 3800);
  motion.addEventListener('change', paintHeadline);

  function dismiss() {
    clearTimeout(timer);
    notice.hidden = true;
    target = null;
  }

  function expire() {
    clearTimeout(timer);
    if (!notice.hidden && !notice.matches(':hover, :focus-within')) timer = setTimeout(dismiss, 8000);
  }

  function notify() {
    let latest, count = 0;
    for (const f of rows) {
      const promoted = verified(f) && !confirmed.has(f.id);
      if (promoted || (!seen.has(f.id) && findingState(f) !== 'refuted')) {
        if (!latest || promoted || !verified(latest)) latest = f;
        count++;
      }
      seen.add(f.id);
      if (promoted) confirmed.add(f.id);
    }
    if (latest) target = latest.id;
    if (!target) return;
    const item = latest || rows.find(f => f.id === target);
    if (!item || findingState(item) === 'refuted') return dismiss();
    if (!latest) {
      if (confirmed.has(item.id) && !verified(item)) dismiss();
      return;
    }
    const label = verified(item) ? 'Vulnerability verified' : 'New candidate · unverified';
    setMarkup($('noticeText'), `<span>${label}${count > 1 ? ` · +${count - 1} more` : ''}</span>
      <strong>${esc(findingName(item))}</strong>
      <small>${esc(findingSeverity(item))} · ${esc(locationLabel(item) || findingState(item))}</small>`);
    notice.hidden = false;
    expire();
  }

  function showFinding(f) {
    if (sourceFinding && sourceFinding !== f.id) closeSource();
    const level = findingSeverity(f);
    setMarkup($('findingMeta'), `<span class="level-${level}">${level} severity</span>
      <span>${esc(findingState(f))}</span>${f.cwe ? `<span>${esc(f.cwe)}</span>` : ''}
      ${f.vuln_class ? `<span>${esc(f.vuln_class)}</span>` : ''}`);
    setText($('findingTitle'), findingName(f));
    for (const btn of document.querySelectorAll('[data-view]')) {
      const pressed = String(view === btn.dataset.view);
      if (btn.getAttribute('aria-pressed') !== pressed) btn.setAttribute('aria-pressed', pressed);
    }
    const body = $('findingBody');
    const key = view + ':' + f.id;
    setMarkup(body, view === 'path' ? evidenceMap(f, sourceFocus) : findingDetails(f));
    $('showFindingCode').disabled = !sourceLocation(f);
    $('showFindingCode').setAttribute('aria-expanded', String(!!sourceFocus));
    if (body.dataset.key !== key) {
      body.dataset.key = key;
      body.scrollTop = 0;
    }
  }

  function browse() {
    const counts = new Map();
    filtered = [];
    let index = -1;
    for (const f of rows) {
      const level = findingSeverity(f);
      counts.set(level, (counts.get(level) || 0) + 1);
      if (severity && severity !== level) continue;
      if (query && ![findingName(f), locationLabel(f), f.cwe, f.vuln_class].join(' ').toLowerCase().includes(query)) continue;
      if (selected === f.id) index = filtered.length;
      filtered.push(f);
    }
    setText($('findingCount'), fmtInt(rows.length));
    const levels = ['critical','high','medium','low','info','unknown'].filter(k => counts.has(k) || k === severity);
    setMarkup($('severityFilters'), levels.map(level =>
      `<button type="button" data-key="${level}" aria-pressed="${severity === level}">
      <i class="level-${level}"></i>${level} <span>${counts.get(level) || 0}</span></button>`).join(''));
    search.disabled = !rows.length && !query;
    $('findingEmpty').hidden = !!filtered.length;
    $('findingWorkspace').hidden = !filtered.length;
    if (!filtered.length) {
      closeSource();
      const empty = query || severity ? 'No matching findings. <button type="button">Clear filters</button>'
        : LIVE.has(session.status) ? 'No findings yet. New candidates will appear here.' : 'No findings recorded.';
      setMarkup($('findingEmpty'), empty);
      return;
    }
    index = Math.max(index, 0);
    selected = filtered[index].id;
    loaded = Math.max(loaded, index + 1);
    const visible = filtered.slice(0, loaded);
    const keep = new Set();
    let previous = null;
    for (const f of visible) {
      keep.add(f.id);
      let button = rowNodes.get(f.id);
      if (!button) {
        button = document.createElement('button');
        button.type = 'button';
        button.dataset.key = f.id;
        rowNodes.set(f.id, button);
      }
      button.setAttribute('aria-pressed', String(selected === f.id));
      setMarkup(button, `
        <i class="level-${findingSeverity(f)}" aria-label="${findingSeverity(f)}"></i>
        <span>${esc(findingName(f))}</span>
        <small>${esc(locationLabel(f) || findingState(f))}</small>`);
      const next = previous ? previous.nextSibling : list.firstChild;
      if (next !== button) list.insertBefore(button, next);
      previous = button;
    }
    for (const [id, button] of rowNodes) {
      if (!keep.has(id)) {
        button.remove();
        rowNodes.delete(id);
      }
    }
    setText($('findingRange'), `${fmtInt(filtered.length)} finding${filtered.length === 1 ? '' : 's'}`);
    showFinding(filtered[index]);
  }

  function loadOnScroll() {
    if (listFrame != null || loaded >= filtered.length) return;
    listFrame = requestAnimationFrame(() => {
      listFrame = null;
      if (disposed || list.scrollTop + list.clientHeight < list.scrollHeight - 120) return;
      loaded += batchSize;
      browse();
    });
  }
  list.addEventListener('scroll', loadOnScroll, {passive:true});
  list.onfocusin = event => {
    if (event.target === list.lastElementChild && loaded < filtered.length) {
      loaded += batchSize;
      browse();
    }
  };

  function choose(id, jump = false) {
    selected = id;
    view = 'path';
    browse();
    if (jump && selected) {
      $('findingFocus').focus({preventScroll:true});
      $('findingFocus').scrollIntoView({block:'nearest'});
    }
  }

  function clearFilters(id) {
    search.value = query = severity = '';
    loaded = batchSize;
    list.scrollTop = 0;
    choose(id, !!id);
    rowNodes.get(id)?.scrollIntoView({block:'nearest'});
  }

  $('findingEmpty').onclick = event => {
    if (event.target.closest('button')) clearFilters();
  };
  $('showFindingCode').onclick = () => openSource(sourceLocation(rows.find(f => f.id === selected)));
  $('findingBody').onclick = event => {
    const btn = event.target.closest('[data-source-file]');
    if (btn) openSource(sourceLocation({file:btn.dataset.sourceFile, start:btn.dataset.sourceStart, end:btn.dataset.sourceEnd}));
  };
  $('closeSource').onclick = () => {
    closeSource();
    const f = rows.find(item => item.id === selected);
    if (f) showFinding(f);
    $('showFindingCode').focus({preventScroll:true});
  };
  pane.onclick = event => {
    if (event.target.closest('[data-source-retry]')) openSource(sourceFocus);
  };
  pane.onkeydown = event => {
    if (event.key === 'Escape') { event.preventDefault(); $('closeSource').click(); }
  };
  $('findingRows').onclick = event => {
    const btn = event.target.closest('button');
    if (btn) choose(btn.dataset.key, narrow.matches);
  };
  $('severityFilters').onclick = event => {
    const btn = event.target.closest('button');
    if (!btn) return;
    severity = btn.dataset.key === severity ? '' : btn.dataset.key;
    loaded = batchSize;
    list.scrollTop = 0;
    choose(null);
  };
  search.oninput = () => {
    query = search.value.toLowerCase().trim();
    loaded = batchSize;
    list.scrollTop = 0;
    choose(null);
  };
  for (const btn of document.querySelectorAll('[data-view]')) {
    btn.onclick = () => {
      view = btn.dataset.view;
      showFinding(filtered.find(f => f.id === selected));
    };
  }
  $('tPhases').onclick = event => {
    const btn = event.target.closest('button');
    if (!btn) return;
    follow = false;
    expanded = expanded === btn.dataset.key ? null : btn.dataset.key;
    paintStages(session, waitingCalls, expanded);
  };
  $('openNotice').onclick = () => {
    clearFilters(target);
    dismiss();
  };
  $('closeNotice').onclick = dismiss;
  notice.onmouseenter = notice.onfocusin = () => clearTimeout(timer);
  notice.onmouseleave = expire;
  notice.onfocusout = () => queueMicrotask(expire);

  function tick(current) {
    setText($('tElapsed'), fmtDur(elapsedOf(current)));
    const stage = current.stages?.[current.phase];
    const duration = stage?.state === 'active' && LIVE.has(current.status) ? activeStageElapsed(current, stage) : null;
    setText($('stageElapsed'), duration == null ? '' : ' · ' + fmtDur(duration) + ' in this stage');
  }
  return {
    dismiss, tick,
    dispose() {
      dismiss();
      clearInterval(headlineTimer);
      motion.removeEventListener('change', paintHeadline);
      disposed = true;
      closeSource();
      if (listFrame != null) cancelAnimationFrame(listFrame);
      list.removeEventListener('scroll', loadOnScroll);
      list.onfocusin = null;
      $('openNotice').onclick = $('closeNotice').onclick = null;
      notice.onmouseenter = notice.onmouseleave = notice.onfocusin = notice.onfocusout = null;
    },
    paint(current, findings, waiting) {
      session = current;
      paintHeadline();
      waitingCalls = waiting;
      rows = findings;
      tick(current);
      // Before the first finding, use the free space to follow the running group.
      if (follow) {
        expanded = !rows.length && session.status === 'running'
          ? stageGroups.find(([, ids]) => ids.includes(session.phase))?.[0] : null;
      }
      paintStages(session, waiting, expanded);
      notify();
      browse();
    },
  };
}

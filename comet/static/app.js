'use strict';

const S = {
  config: null,
  profiles: [],
  modes: [],
  models: [],
  modelsLoaded: false,
  modelsLoading: false,
  modelsError: '',
  modelTarget: 'cursor_model',
  deepdiveDefaultsSet: false,
  sessions: [],
  activeId: null,
  active: null,
  findings: null,
  logs: [],
  es: null,
  mountedId: null,
  scan: null,
  revision: 0,
  artifactsSig: '',
  selection: { profile: 'cursor', mode: 'detect', resume: false, cursor_model: null, cursor_model_params: [],
    deepdive_initial_model: null, deepdive_initial_params: [], deepdive_escalation_model: null, deepdive_escalation_params: [] },
  browsePath: null,
  submitting: false,
  resuming: false,
  paintQueued: false,
};

const $ = (id) => document.getElementById(id);
const POPOVERS = ['repoPopover', 'profilePopover', 'modelPopover', 'modePopover', 'runPopover', 'adjustmentsPopover'];
const LIVE = new Set(['queued', 'running', 'cancelling', 'pausing']);
const TERMINAL = new Set(['completed', 'completed_with_warnings', 'failed',
  'cancelled', 'interrupted', 'paused', 'budget_paused', 'quota_paused', 'reconciliation_required', 'contract_error']);
const STATUS_TEXT = {
  queued: 'queued', running: 'researching', cancelling: 'cancelling', pausing: 'pausing', paused: 'paused', budget_paused: 'paused (legacy session)', quota_paused: 'usage limit', reconciliation_required: 'needs reconciliation',
  completed: 'completed', completed_with_warnings: 'warnings', failed: 'failed', contract_error: 'contract error — scan stopped',
  cancelled: 'cancelled', interrupted: 'interrupted',
};

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[ch]));
}

function fmtDur(sec) {
  if (sec == null || !Number.isFinite(sec)) return '—';
  const total = Math.max(0, Math.round(sec));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  if (h) return `${h}h ${String(m).padStart(2, '0')}m`;
  if (m) return `${m}m ${String(s).padStart(2, '0')}s`;
  return `${s}s`;
}

const numberFormat = new Intl.NumberFormat('en-US');
function fmtInt(value) {
  if (value == null || !Number.isFinite(Number(value))) return '—';
  return numberFormat.format(Number(value));
}

function isoMs(value) {
  const ms = Date.parse(value || '');
  return Number.isFinite(ms) ? ms : null;
}

function elapsedOf(session) {
  if (!session) return null;
  if (TERMINAL.has(session.status) && session.duration_sec != null) {
    return Number(session.duration_sec);
  }
  const start = isoMs(session.started_at);
  if (start == null) return null;
  return Math.max(0, (Date.now() - start) / 1000);
}

function activeStageElapsed(session, stage) {
  const start = isoMs(stage?.started_at);
  if (start == null) return null;
  const end = TERMINAL.has(session?.status) ? isoMs(session.finished_at) : null;
  return Math.max(0, ((end ?? Date.now()) - start) / 1000);
}

async function api(path, options = {}) {
  const opts = { headers: { 'Content-Type': 'application/json' }, ...options };
  const response = await fetch(path, opts);
  let data = null;
  try { data = await response.json(); } catch { /* empty body */ }
  if (!response.ok) {
    throw new Error((data && data.error) || `HTTP ${response.status}`);
  }
  return data;
}

let toastTimer = null;
function toast(message, isError = false) {
  const el = $('toast');
  el.textContent = message;
  el.className = `toast ${isError ? 'error' : ''}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.className = 'toast hidden'; }, 4200);
}

function closePopovers() {
  $('adjustmentsBtn')?.setAttribute('aria-expanded', 'false');
  POPOVERS.forEach((id) => $(id)?.classList.add('hidden'));
  $('modelBtn')?.setAttribute('aria-expanded', 'false');
  $('initialModelBtn')?.setAttribute('aria-expanded', 'false');
  $('escalationModelBtn')?.setAttribute('aria-expanded', 'false');
}

const MODEL_TARGETS = {
  cursor_model: { button: 'modelBtn', params: 'cursor_model_params', title: 'Default research model', empty: 'Use profile defaults', hint: 'Fallback for the primary researcher. Adjustment selects the research roles.' },
  deepdive_initial_model: { button: 'initialModelBtn', params: 'deepdive_initial_params', title: 'Primary researcher', empty: 'Use profile model', hint: 'Used for mapping, investigation and independent impact review.' },
  deepdive_escalation_model: { button: 'escalationModelBtn', params: 'deepdive_escalation_params', title: 'ZeroDayEater researcher', empty: 'Use primary model', hint: 'Runs the full 100-check descent after TryHarder.' },
};

function openModelPicker(target, event) {
  event.stopPropagation();
  const menu = $('modelPopover');
  const wasOpen = !menu.classList.contains('hidden') && S.modelTarget === target;
  closePopovers();
  S.modelTarget = target;
  const anchor = target === 'cursor_model' ? $('modelPicker') : $('adjustmentsPicker');
  anchor.append(menu);
  $('modelMenuTitle').textContent = MODEL_TARGETS[target].title;
  $('modelMenuHint').textContent = MODEL_TARGETS[target].hint;
  S.modelQuery = '';
  $('modelSearch').value = '';
  renderModelMenu();
  if (!wasOpen) {
    menu.classList.remove('hidden');
    fitPopover(menu);
    $(MODEL_TARGETS[target].button).setAttribute('aria-expanded', 'true');
  }
  if (!S.modelsLoaded) loadModels();
}

// Menus open upward from the prompt bar.  A fixed vh cap still runs off the
// top when the bar sits low or the browser is zoomed, so cap each open menu
// to the real space above its button and let it scroll inside.
function fitPopover(el) {
  if (!el || el.classList.contains('hidden')) return;
  const anchor = el.parentElement?.getBoundingClientRect();
  if (!anchor) return;
  const room = el.classList.contains('bottom-full') ? anchor.top - 12 : window.innerHeight - anchor.bottom - 12;
  // Short enough to stay just above the prompt bar instead of climbing the page.
  const cap = el.classList.contains('model-popover') ? 300 : 320;
  el.style.maxHeight = `${Math.max(160, Math.floor(Math.min(room, cap)))}px`;
  if (!el.classList.contains('model-popover')) el.style.overflowY = 'auto';
}

function fitOpenPopovers() {
  POPOVERS.forEach((id) => fitPopover($(id)));
}

function togglePopover(id, event) {
  event?.stopPropagation();
  const el = $(id);
  const wasHidden = el.classList.contains('hidden');
  closePopovers();
  if (wasHidden) { el.classList.remove('hidden'); fitPopover(el); }
  if (id === 'adjustmentsPopover') $('adjustmentsBtn').setAttribute('aria-expanded', String(wasHidden));
  if (id === 'modelPopover') $('modelBtn').setAttribute('aria-expanded', String(wasHidden));
}

function showStream(on) {
  document.body.classList.toggle('scan-open', on);
  S.updateMotion?.();
  $('heroSection').classList.toggle('hidden', on);
  $('suggestionRow').classList.toggle('hidden', on);
  $('executionStream').classList.toggle('hidden', !on);
  $('newSessionBtn').classList.toggle('hidden', !on);
}

function autoResize(el) {
  el.style.height = 'auto';
  el.style.height = `${Math.min(el.scrollHeight, 176)}px`;
}

/* ── boot ─────────────────────────────────────────────────────────────── */
document.addEventListener('DOMContentLoaded', init);

async function init() {
  $('submitBtn').addEventListener('click', () => submitAudit());
  $('newSessionBtn').addEventListener('click', resetToLanding);
  $('sessionsBtn').addEventListener('click', openDrawer);
  $('closeDrawerBtn').addEventListener('click', closeDrawer);
  $('drawerBackdrop').addEventListener('click', closeDrawer);
  $('browseBtn').addEventListener('click', (event) => {
    event.stopPropagation();
    if (S.config?.recent_repos?.length) {
      togglePopover('repoPopover', event);
    } else {
      openBrowse();
    }
  });
  $('profileBtn').addEventListener('click', (e) => togglePopover('profilePopover', e));
  Object.entries(MODEL_TARGETS).forEach(([target, info]) => $(info.button).addEventListener('click', (e) => openModelPicker(target, e)));
  $('adjustmentsBtn').addEventListener('click', (e) => togglePopover('adjustmentsPopover', e));
  $('adjustmentsPopover').addEventListener('click', (e) => e.stopPropagation());
  $('clearRules').addEventListener('click', () => { $('rulesInput').value = ''; });
  $('modelPopover').addEventListener('click', (e) => e.stopPropagation());
  $('modelSearch').addEventListener('input', (e) => { S.modelQuery = e.target.value; renderModelMenu(); });
  $('modelSearch').addEventListener('keydown', (e) => { if (e.key === 'Escape') closePopovers(); });
  $('refreshModelsBtn').addEventListener('click', () => loadModels(true));
  $('modeBtn').addEventListener('click', (e) => togglePopover('modePopover', e));
  $('runBtn').addEventListener('click', (e) => togglePopover('runPopover', e));
  document.addEventListener('click', closePopovers);
  window.addEventListener('resize', fitOpenPopovers);
  document.addEventListener('keydown', onKey);
  document.querySelectorAll('[data-close-browse]').forEach((el) => {
    el.addEventListener('click', closeBrowse);
  });
  $('browseHomeBtn').addEventListener('click', () => loadDir('~'));
  $('browseUseBtn').addEventListener('click', () => {
    if (!S.browsePath) return;
    $('folderPathInput').value = S.browsePath;
    closeBrowse();
  });
  $('browsePathInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); loadDir($('browsePathInput').value); }
  });
  $('promptInput').addEventListener('input', (e) => autoResize(e.target));
  $('promptInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); submitAudit(); }
  });
  document.querySelectorAll('[data-run]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const resume = btn.dataset.run === 'resume';
      if (resume && Object.keys(MODEL_TARGETS).some((key) => S.selection[key])) {
        toast('Choose Fresh run when selecting a model', true);
        return;
      }
      if (resume && S.selection.mode === 'rescan') {
        toast('Re-Scan mode is always a fresh run', true);
        closePopovers();
        return;
      }
      S.selection.resume = resume;
      $('runValue').textContent = S.selection.resume ? 'Resume checkpoints' : 'Fresh run';
      closePopovers();
    });
  });
  document.querySelectorAll('[data-suggest]').forEach((btn) => {
    btn.addEventListener('click', () => onSuggestion(btn.dataset.suggest));
  });
  window.addEventListener('hashchange', onHash);

  try {
    S.config = await api('/api/config');
  } catch (error) {
    toast(`Console API unavailable: ${error.message}`, true);
    return;
  }
  // Every provider is listed; one without a key in credentials.env is shown disabled with what to add.
  S.allProfiles = (S.config.profiles || []).filter((p) => !p.sandbox);
  S.profiles = S.allProfiles.filter((p) => p.available);
  S.modes = S.config.modes || [];
  S.selection.profile = S.config.default_profile || 'cursor';
  if (!S.profiles.some((p) => p.name === S.selection.profile)) {
    S.selection.profile = S.profiles[0]?.name || 'default';
  }
  $('versionLabel').textContent = S.config.version ? `v${S.config.version} · ${S.config.skill_version || 'unknown contract'}` : '';
  buildCometOrbit();
  buildProfileMenu();
  buildModeMenu();
  applySelection();
  if (S.profiles.length) loadModels();
  renderRecent();
  await refreshSessions();
  onHash();
  setInterval(tick, 1000);
  setInterval(refreshSessions, 3000);
  // SSE paints immediately.  This small local fallback makes the stage rail
  // self-healing if a browser briefly loses its event-stream connection.
  setInterval(refreshActiveSession, 2000);
}

function buildCometOrbit() {
  const svg = $('cometOrbit');
  const host = $('orbitPhases');
  if (!svg || !host) return;
  const phases = S.config.phases || [];
  // One word per stage keeps the labels on the arc from running into each
  // other; the stage rail below keeps the full names.
  const orbitLabels = {
    inventory: 'Inventory', survey: 'Survey', outline: 'Outline', trace: 'Trace',
    sweep: 'Sweep', coverage: 'Coverage', screen: 'Screen', cluster: 'Cluster',
    investigate: 'Investigate', deep: 'Deepen', tryharder: 'TryHarder', escalate: 'Escalate',
    reproduce: 'Exploit', observer: 'Observe', validate: 'Classify', chain: 'Chain',
    closure: 'Closure', report: 'Report',
  };
  const ns = 'http://www.w3.org/2000/svg';
  host.replaceChildren();
  phases.forEach((phase, index) => {
    const node = document.createElementNS(ns, 'g');
    node.setAttribute('class', 'orbit-phase');
    const dot = document.createElementNS(ns, 'circle');
    dot.setAttribute('r', '2');
    const text = document.createElementNS(ns, 'text');
    text.setAttribute('text-anchor', 'middle');
    text.setAttribute('y', '-14');
    const label = document.createElementNS(ns, 'tspan');
    label.textContent = orbitLabels[phase.id] || String(phase.short || phase.id).split(/[\s:]/)[0];
    text.append(label);
    const motion = document.createElementNS(ns, 'animateMotion');
    motion.setAttribute('dur', '120s');
    motion.setAttribute('begin', `${-120 * index / phases.length}s`);
    motion.setAttribute('repeatCount', 'indefinite');
    const path = document.createElementNS(ns, 'mpath');
    path.setAttribute('href', '#cometPath');
    motion.append(path);
    const fade = document.createElementNS(ns, 'animate');
    Object.entries({ attributeName: 'opacity', values: '0;.8;.8;0', keyTimes: '0;.08;.92;1', dur: '120s', begin: `${-120 * index / phases.length}s`, repeatCount: 'indefinite' }).forEach(([key, value]) => fade.setAttribute(key, value));
    node.append(dot, text, motion, fade);
    host.append(node);
  });
  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)');
  const updateMotion = () => {
    if (reduced.matches || document.hidden || S.activeId) svg.pauseAnimations();
    else svg.unpauseAnimations();
  };
  S.updateMotion = updateMotion;
  reduced.addEventListener('change', updateMotion);
  document.addEventListener('visibilitychange', updateMotion);
  updateMotion();
}

function onKey(event) {
  if (event.key !== 'Escape') return;
  S.scan?.dismiss();
  closePopovers();
  closeDrawer();
  closeBrowse();
}

function onHash() {
  const match = location.hash.match(/session=([A-Za-z0-9_-]+)/);
  if (!match) {
    if (S.activeId) resetToLanding();
    return;
  }
  if (match[1] !== S.activeId) openSession(match[1]);
}

/* ── selections ───────────────────────────────────────────────────────── */
function applySelection() {
  if (S.selection.mode === 'rescan') S.selection.resume = false;
  const profile = S.profiles.find((p) => p.name === S.selection.profile);
  $('profileValue').textContent = profile?.label || S.selection.profile;
  $('modelPicker').classList.toggle('hidden', !S.profiles.length);
  $('adjustmentsPicker').classList.toggle('hidden', !S.profiles.length);
  $('modelValue').textContent = S.selection.cursor_model
    ? `Default: ${S.selection.cursor_model}${modelVariantLabel(S.selection.cursor_model_params)}` : 'Default researcher';
  $('initialModelValue').textContent = S.selection.deepdive_initial_model
    ? S.selection.deepdive_initial_model + modelVariantLabel(S.selection.deepdive_initial_params) : 'Profile model';
  $('escalationModelValue').textContent = S.selection.deepdive_escalation_model
    ? S.selection.deepdive_escalation_model + modelVariantLabel(S.selection.deepdive_escalation_params) : 'No escalation';
  const mode = S.modes.find((m) => m.name === S.selection.mode);
  $('modeValue').textContent = mode?.label || 'Detection only';
  $('runValue').textContent = S.selection.resume ? 'Resume checkpoints' : 'Fresh run';
  document.querySelectorAll('[data-profile]').forEach((el) => {
    el.classList.toggle('selected', el.dataset.profile === S.selection.profile);
  });
  document.querySelectorAll('[data-mode]').forEach((el) => {
    el.classList.toggle('selected', el.dataset.mode === S.selection.mode);
  });
  const warn = S.config?.credentials;
  const cursorBlocked = S.selection.profile === 'cursor'
    && !(warn?.cursor_key && warn?.cursor_sdk);
  $('profileValue').style.opacity = cursorBlocked ? '0.55' : '1';
}

function profileAccount() {
  const profile = S.allProfiles?.find((p) => p.name === S.selection.profile);
  return profile?.account || profile?.label || 'the provider';
}

async function loadModels(refresh = false) {
  if (S.modelsLoading) return;
  const provider = S.selection.profile;
  S.modelsLoading = true;
  S.modelsError = '';
  renderModelMenu();
  try {
    const result = provider === 'cursor'
      ? await api(`/api/cursor/models${refresh ? '?refresh=1' : ''}`)
      : await api(`/api/models?provider=${encodeURIComponent(provider)}`);
    if (provider !== S.selection.profile) return;
    S.models = result.models || [];
    S.modelsLoaded = true;
    for (const [key, info] of Object.entries(MODEL_TARGETS)) {
      if (S.selection[key] && !S.models.some((m) => m.id === S.selection[key]
          && (!m.variants?.length || m.variants.some((v) => JSON.stringify(v.params) === JSON.stringify(S.selection[info.params]))))) {
        S.selection[key] = null;
        S.selection[info.params] = [];
        toast('A selected model variant is no longer available; choose another model', true);
      }
    }
    if (!S.deepdiveDefaultsSet) {
      for (const [key, model, effort] of [['deepdive_initial_model', 'composer-2.5', null], ['deepdive_escalation_model', 'composer-2.5', null]]) {
        const row = S.models.find((m) => m.id === model);
        const variant = row?.variants?.find((v) => v.params.some((p) => p.id === 'fast' && String(p.value) === 'false')
          && (!effort || v.params.some((p) => ['effort', 'reasoning_effort'].includes(p.id) && p.value === effort)));
        if (variant) { S.selection[key] = model; S.selection[MODEL_TARGETS[key].params] = variant.params; }
      }
      S.deepdiveDefaultsSet = true;
    }
  } catch (error) {
    S.modelsError = error.message;
    S.modelsLoaded = false;
  } finally {
    S.modelsLoading = false;
    renderModelMenu();
    applySelection();
    // The provider changed while this list loaded: load the new provider's list.
    if (provider !== S.selection.profile && !S.modelsLoaded) loadModels();
  }
}

function modelVariantLabel(params = []) {
  const labels = params.map((p) => {
    if (['reasoning_effort', 'reasoning', 'effort'].includes(p.id)) return `${p.value} effort`;
    if (p.id === 'context') return `${p.value.toUpperCase()} context`;
    if (p.id === 'thinking') return p.value === 'true' ? 'thinking' : 'no thinking';
    if (p.id === 'fast') return String(p.value) === 'true' ? 'fast' : 'standard';
    return p.value;
  }).filter(Boolean);
  return labels.length ? ` · ${labels.join(' · ')}` : '';
}

function deepdiveSessionLabel(session) {
  if (!session.deepdive_initial_model && !session.deepdive_escalation_model) return '';
  return ` · Research: ${session.deepdive_initial_model || 'profile model'}${modelVariantLabel(session.deepdive_initial_params || [])}`
    + ` → ${session.deepdive_escalation_model || 'no escalation'}${modelVariantLabel(session.deepdive_escalation_params || [])}`;
}

// Short chip text: "high" instead of "high effort"; the title keeps the full label.
function variantText(params = []) {
  return params.map((p) => {
    if (['reasoning_effort', 'reasoning', 'effort'].includes(p.id)) return p.value;
    if (p.id === 'context') return String(p.value).toUpperCase();
    if (p.id === 'thinking') return p.value === 'true' ? 'thinking' : 'no thinking';
    if (p.id === 'fast') return String(p.value) === 'true' ? 'fast' : 'standard';
    return p.value;
  }).filter(Boolean).join(' · ') || 'standard';
}

function renderModelMenu() {
  const target = S.modelTarget;
  const info = MODEL_TARGETS[target];
  const list = $('modelList');
  const search = $('modelSearch');
  $('refreshModelsBtn').disabled = S.modelsLoading;
  search.classList.toggle('hidden', S.modelsLoading || !!S.modelsError || S.models.length <= 8);
  if (S.modelsLoading) {
    list.innerHTML = `<p class="px-2 py-3 text-[12px] text-white/60">Loading models from ${esc(profileAccount())}…</p>`;
    return;
  }
  if (S.modelsError) {
    list.innerHTML = `<p class="px-2 py-3 text-[12px] text-amber-300" role="alert">${esc(S.modelsError)} Use Refresh to retry.</p>`;
    return;
  }
  const chosenId = S.selection[target] || '';
  const chosenParams = JSON.stringify(S.selection[info.params] || []);
  const query = (S.modelQuery || '').trim().toLowerCase();
  // One row per model; its variants (effort, fast, context…) are small chips
  // on that row instead of one full row each, which kept the list short.
  const models = S.models.filter((m) => !query
    || `${m.display_name || ''} ${m.id}`.toLowerCase().includes(query));
  const choices = [];
  const pick = (id, params) => choices.push({ id, params }) - 1;
  const rows = models.map((m) => {
    const variants = m.variants?.length ? m.variants : [{ params: [] }];
    const preferred = variants.find((v) => v.is_default) || variants[0];
    const mine = m.id === chosenId;
    const chips = variants.length > 1 ? `<span class="model-variants">${variants.map((v) => {
      const on = mine && JSON.stringify(v.params || []) === chosenParams;
      return `<button type="button" data-model="${pick(m.id, v.params || [])}" class="model-chip${on ? ' selected' : ''}${v.is_default ? ' default' : ''}" title="${esc(modelVariantLabel(v.params || []).replace(/^ · /, '') || 'standard')}${v.is_default ? ' (default)' : ''}">${esc(variantText(v.params))}</button>`;
    }).join('')}</span>` : '';
    return `<div class="model-row${mine ? ' selected' : ''}">
      <button type="button" data-model="${pick(m.id, preferred.params || [])}" class="model-name" title="${esc(m.id)}">${esc(m.display_name || m.id)}</button>${chips}
    </div>`;
  });
  const fallback = `<div class="model-row${chosenId ? '' : ' selected'}"><button type="button" data-model="${pick('', [])}" class="model-name">${esc(info.empty)}</button></div>`;
  list.innerHTML = fallback + rows.join('')
    + (!S.models.length ? '<p class="px-2 py-2 text-[11px] text-white/50">No models returned for this account.</p>'
      : !models.length ? '<p class="px-2 py-2 text-[11px] text-white/50">No models match.</p>' : '');
  list.querySelectorAll('[data-model]').forEach((button) => {
    button.addEventListener('click', () => {
      const choice = choices[Number(button.dataset.model)];
      S.selection[target] = choice.id || null;
      S.selection[info.params] = choice.params;
      S.selection.resume = false;
      renderModelMenu();
      applySelection();
      closePopovers();
    });
  });
}

function buildProfileMenu() {
  $('profilePopover').innerHTML = (S.allProfiles || S.profiles).map((p) => {
    const needs = p.hint || '';
    const recommended = p.name === S.config.default_profile
      ? ' <span class="text-[9px] text-emerald-300/80 font-mono">RECOMMENDED</span>' : '';
    return `<button type="button" data-profile="${esc(p.name)}" class="menu-row" ${p.available ? '' : 'disabled aria-disabled="true" style="opacity:.5;cursor:not-allowed"'}>
      <div class="text-[12px] font-medium text-white flex items-center gap-1.5">${esc(p.label)}${recommended}</div>
      <div class="text-[11px] text-white/40">${esc(p.detail)}</div>
      ${needs ? `<div class="text-[10px] mt-0.5 ${p.available ? 'text-emerald-300/70' : 'text-amber-300/70'}">${esc(needs)}</div>` : ''}
    </button>`;
  }).join('')
    + `<p class="px-2 pt-2 pb-1 text-[10px] text-white/35">Keys are read from ${esc(S.config.credentials_file || 'credentials.env')}; restart is not needed after editing it. Reopen this menu to refresh.</p>`;
  $('profilePopover').querySelectorAll('[data-profile]').forEach((el) => {
    el.addEventListener('click', () => {
      const profile = S.allProfiles.find((p) => p.name === el.dataset.profile);
      if (!profile?.available) return;
      if (S.selection.profile !== profile.name) {
        // Models belong to one provider: clear choices made for the previous one.
        S.selection.profile = profile.name;
        S.models = [];
        S.modelsLoaded = false;
        S.deepdiveDefaultsSet = false;
        for (const [key, info] of Object.entries(MODEL_TARGETS)) { S.selection[key] = null; S.selection[info.params] = []; }
        S.selection.resume = false;
        $('runValue').textContent = 'Fresh run';
      }
      if (!S.modelsLoaded) loadModels();
      applySelection();
      closePopovers();
    });
  });
}

function buildModeMenu() {
  $('modePopover').innerHTML = S.modes.map((m) => `
    <button type="button" data-mode="${esc(m.name)}" class="menu-row">
      <div class="text-[12px] font-medium text-white">${esc(m.label)}</div>
      <div class="text-[11px] text-white/40">${esc(m.detail)}</div>
    </button>`).join('');
  $('modePopover').querySelectorAll('[data-mode]').forEach((el) => {
    el.addEventListener('click', () => {
      S.selection.mode = el.dataset.mode;
      applySelection();
      closePopovers();
    });
  });
}

function renderRecent() {
  const repos = [...new Set([
    ...(S.config?.recent_repos || []),
    ...S.sessions.map((s) => s.repo),
  ])].slice(0, 10);
  S.config.recent_repos = repos;
  const holder = $('recentRepoList');
  if (!repos.length) {
    holder.innerHTML = '<div class="empty-state">No repositories yet</div>';
    return;
  }
  holder.innerHTML = repos.map((repo) => `
    <button type="button" data-repo="${esc(repo)}" class="menu-row">
      <span class="font-mono text-[11.5px] text-white/85 truncate block">${esc(repo)}</span>
      <span class="text-[10.5px] text-white/35">${esc(repo.split('/').filter(Boolean).pop() || repo)}</span>
    </button>`).join('');
  holder.querySelectorAll('[data-repo]').forEach((el) => {
    el.addEventListener('click', () => {
      $('folderPathInput').value = el.dataset.repo;
      closePopovers();
    });
  });
}

/* ── start / open sessions ────────────────────────────────────────────── */
function needsWrite(mode) {
  return mode === 'remediate' || mode === 'remediate_validate';
}

async function submitAudit(modeOverride = null) {
  if (S.submitting) return;
  if (S.selection.resume) { openDrawer(); toast('Choose a saved session to resume'); return; }
  const repo = $('folderPathInput').value.trim();
  if (!repo) {
    toast('Choose a repository folder first', true);
    openBrowse();
    return;
  }
  const mode = modeOverride || S.selection.mode;
  if (needsWrite(mode)) {
    const ok = window.confirm(
      'This mode can edit files in the target repository. Continue?');
    if (!ok) return;
  }
  S.submitting = true;
  $('submitBtn').disabled = true;
  try {
    if (!S.modelsLoaded) {
      await loadModels();
      if (!S.modelsLoaded) throw new Error('Load the account model catalog before launching');
    }
    const limit = $('maxCallsInput');
    if (!limit.reportValidity()) return;
    const file = $('rulesInput').files[0];
    let rules;
    if (file) {
      if (file.size > 131072) throw new Error('Rules file exceeds 128 KiB');
      try { rules = JSON.parse(await file.text()); }
      catch { throw new Error('Choose a valid JSON rules file'); }
      if (!Array.isArray(rules)) throw new Error('Expected a list of arithmetic rules');
    }
    const payload = {
      repo,
      rules,
      max_calls: limit.value === '' ? null : limit.valueAsNumber,
      test_image: $('testImageInput').value.trim() || null,
      blind_benchmark: $('blindBenchmarkInput').checked,
      exhaustive_depth: $('exhaustiveDepthInput').checked,
      map_frontend: $('mapFrontendInput').checked,
      threat_includes: [...document.querySelectorAll('[data-threat-include]:checked')].map((x) => x.dataset.threatInclude),
      profile: S.selection.profile,
      mode,
      note: $('promptInput').value.trim(),
      resume: S.selection.resume,
      cursor_model: S.selection.cursor_model,
      cursor_model_params: S.selection.cursor_model_params,
      ...Object.fromEntries(['deepdive_initial_model', 'deepdive_initial_params', 'deepdive_escalation_model', 'deepdive_escalation_params']
        .map((key) => [key, S.selection[key]])),
    };
    const result = await api('/api/sessions', {
      method: 'POST', body: JSON.stringify(payload),
    });
    $('rulesInput').value = '';
    $('promptInput').value = '';
    autoResize($('promptInput'));
    await refreshSessions();
    renderRecent();
    await openSession(result.session.id);
  } catch (error) {
    toast(error.message, true);
  } finally {
    S.submitting = false;
    $('submitBtn').disabled = false;
  }
}

function clearScan() {
  closeES();
  S.scan?.dispose();
  S.scan = null;
  S.active = null;
  S.mountedId = null;
  S.findings = null;
  S.logs = [];
  S.artifactsSig = '';
  S.revision++;
  $('threadMessages').replaceChildren();
}

async function openSession(id) {
  clearScan();
  const revision = S.revision;
  S.activeId = id;
  history.replaceState(null, '', `#session=${id}`);
  showStream(true);
  $('threadMessages').innerHTML = '<div class="empty-state">Loading session…</div>';
  try {
    const detail = await api(`/api/sessions/${encodeURIComponent(id)}`);
    if (revision !== S.revision) return;
    mountThread(detail);
    receiveSnapshot(detail);
    if (LIVE.has(S.active.status)) connect(id);
    refreshSessions();
  } catch (error) {
    if (revision !== S.revision) return;
    $('threadMessages').textContent = 'Unable to open this session.';
    toast(error.message, true);
  }
}

function resetToLanding() {
  clearScan();
  S.activeId = null;
  history.replaceState(null, '', location.pathname);
  showStream(false);
  refreshSessions();
}

function receiveSnapshot(detail) {
  S.revision++;
  S.active = detail.session;
  S.findings = detail.findings;
  S.logs = (detail.log || []).slice(-1200);
  S.waitingCalls = detail.waiting_calls || [];
  schedulePaint();
}

function mountThread(detail) {
  const session = detail.session;
  const repo = session.repo || '';
  $('threadMessages').replaceChildren($('scanTemplate').content.cloneNode(true));
  S.mountedId = session.id;
  S.scan = mountScan(detail.findings?.findings || []);
  $('scanNote').textContent = session.note || '';
  $('scanFiles').textContent = session.artifacts_dir ? 'Scan files · ' + session.artifacts_dir : '';
  $('tTrace').addEventListener('toggle', paintLogs);
  $('tPauseBtn')?.addEventListener('click', async () => { try { await api('/api/sessions/' + session.id + '/pause', {method:'POST', body:'{}'}); await refreshActiveSession(); } catch(e) { toast(e.message,true); } });
  $('tCancelBtn')?.addEventListener('click', async () => { try { await api('/api/sessions/' + session.id + '/cancel', {method:'POST', body:'{}'}); await refreshActiveSession(); } catch(e) { toast(e.message,true); } });
  $('tResumeBtn').addEventListener('click', () => resumeSession(session.id));
  $('activePathLabel').textContent = session.repo_name || repo.split(/[\\/]/).filter(Boolean).pop()?.trim() || repo;
  $('activePathLabel').title = repo;
}

/* ── painting ─────────────────────────────────────────────────────────── */
function schedulePaint() {
  if (S.paintQueued) return;
  S.paintQueued = true;
  requestAnimationFrame(() => { S.paintQueued = false; paint(); });
}

function paint() {
  const session = S.active;
  if (!session || S.mountedId !== session.id) return;

  const status = session.status || 'queued';
  $('tPauseBtn').hidden = !['running', 'queued'].includes(status);
  $('tCancelBtn').hidden = status !== 'pausing';
  $('tResumePanel').hidden = !canResume(session);
  const chip = $('sessionStatus');
  if (chip.dataset.status !== status) chip.dataset.status = status;
  setText(chip, STATUS_TEXT[status] || status);

  S.scan.paint(session, S.findings?.findings || [], S.waitingCalls);
  paintStats(session);
  paintBanner(session);
  paintLogs();
  const artifactsSig = JSON.stringify(session.artifacts || {});
  if (artifactsSig !== S.artifactsSig) {
    S.artifactsSig = artifactsSig;
    paintArtifacts(session);
  }
  const models = [...new Set([session.cursor_model, session.deepdive_initial_model, session.deepdive_escalation_model].filter(Boolean))];
  const config = [session.profile_label || session.profile, models.join(' → '), session.mode_label || session.mode].filter(Boolean);
  setText($('activeConfigLabel'), config.join(' · '));
}

function paintStats(session) {
  const stats = session.stats || {};

  const usage = stats.usage || {};
  const tokens = usage.input_tokens == null || usage.output_tokens == null ? null : usage.input_tokens + usage.output_tokens;
  setText($('runUsage'), usage.calls == null ? '' : fmtInt(usage.calls) + ' model runs');
  const cards = [
    ['Model runs', usage.calls == null ? '—' : fmtInt(usage.calls) + (session.options?.max_calls == null ? '' : ' / ' + fmtInt(session.options.max_calls))],
    ['Local batch replays', fmtInt(usage.local_replays ?? 0)],
    [usage.cost_complete ? 'List price' : 'Known list price (partial)', usage.cost_usd == null ? '—' : '$' + usage.cost_usd.toFixed(4)],
    ['Reported tokens (partial if usage missing)', tokens == null ? '—' : fmtInt(tokens)],
    ['Calls awaiting results', usage.in_flight_calls == null ? '—' : String(usage.in_flight_calls)],
    ['Completed calls missing usage', usage.missing_usage_calls == null ? '—' : String(usage.missing_usage_calls)],
    ['Prior calls with unresolved usage', usage.unresolved_prior_calls == null ? '—' : String(usage.unresolved_prior_calls)],
    ['Last checkpoint', session.last_checkpoint ? new Date(session.last_checkpoint).toLocaleTimeString() : 'pending'],
  ];
  if (session.arithmetic_review) {
    const counts = session.arithmetic_review.counts;
    cards.push(['Arithmetic mismatches', fmtInt(counts.mismatch ?? 0)], ['Arithmetic rules researched', fmtInt((counts.unknown ?? 0) + (counts.research ?? 0))]);
  }
  setMarkup($('tStats'), cards.map(([label, value]) => `
    <div class="stat-card">
      <div class="stat-label">${esc(label)}</div>
      <div class="stat-value">${esc(value)}</div>
    </div>`).join(''));
  $('tStats').title = 'Token counters reflect available provider usage only.';
}

function paintBanner(session) {
  const holder = $('tBanner');
  const stats = session.stats || {};
  const messages = [];
  if (session.error) {
    messages.push(['banner-error', session.error]);
  }
  if (stats.degraded || S.findings?.degraded) {
    const reason = stats.degraded_reason || S.findings?.degraded_reason || '';
    messages.push(['banner-warn', `Degraded result: ${reason || 'a stage did not complete cleanly'}`]);
  }
  holder.hidden = !messages.length;
  setMarkup(holder, messages.map(([cls, text]) =>
    `<div class="${cls}">${esc(text)}</div>`).join(''));
}

function severityClass(severity) {
  const value = String(severity || 'UNKNOWN').toLowerCase();
  return ['critical', 'high', 'medium', 'low', 'info'].includes(value)
    ? `sev-${value}` : 'sev-unknown';
}

function paintArtifacts(session) {
  const holder = $('tArtifacts');
  const artifacts = session.artifacts || {};
  const available = [];
  if (artifacts.report) available.push(['report', 'Markdown report']);
  if (artifacts.sarif) available.push(['sarif', 'SARIF 2.1.0']);
  if (artifacts.findings) available.push(['findings', 'findings.json']);
  if (artifacts.triage) available.push(['triage', 'Threat triage decisions']);
  if (artifacts.coverage) available.push(['coverage', 'Deep-dive coverage']);
  if (artifacts.workflow) available.push(['workflow', 'Skill evidence ledger']);
  if (artifacts.tests) available.push(['tests', 'Host test records']);
  if (artifacts.efficiency) available.push(['efficiency', 'Token and call efficiency']);

  $('reportReader').href = '/report?session=' + encodeURIComponent(session.id);
  $('exports').hidden = !available.length;
  holder.innerHTML = available.map(([role, label]) => `
    <a class="artifact-btn" target="_blank" rel="noopener"
       href="/api/sessions/${encodeURIComponent(session.id)}/artifact?role=${role}">
      <svg class="w-3 h-3" fill="none" stroke="currentColor" viewBox="0 0 24 24">
        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.7" d="M12 3v12m0 0l4-4m-4 4l-4-4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2" />
      </svg>
      ${esc(label)}
    </a>`).join('');
}

/* ── live tick ────────────────────────────────────────────────────────── */
function tick() {
  const session = S.active;
  if (!session || S.mountedId !== session.id) return;
  if (!LIVE.has(session.status)) return;
  if (!document.hidden) S.scan.tick(session);
}

/* ── SSE ──────────────────────────────────────────────────────────────── */
function connect(id) {
  closeES();
  const es = new EventSource(`/api/sessions/${encodeURIComponent(id)}/events`);
  S.es = es;
  es.addEventListener('snapshot', (event) => {
    if (S.es !== es || S.activeId !== id) return;
    receiveSnapshot(JSON.parse(event.data));
  });
  es.addEventListener('session', (event) => {
    if (S.es !== es || S.activeId !== id) return;
    S.revision++;
    S.active = JSON.parse(event.data);
    schedulePaint();
  });
  es.addEventListener('log', (event) => {
    if (S.es !== es || S.activeId !== id) return;
    const data = JSON.parse(event.data);
    appendLog(data.line || '');
  });
  es.addEventListener('done', () => {
    if (S.es !== es) return;
    schedulePaint();
    closeES();
    refreshSessions();
    renderRecent();
  });
  es.onerror = () => {
    if (S.es !== es) return;
    if (!S.active || TERMINAL.has(S.active.status)) closeES();
  };
}

function closeES() {
  if (S.es) { S.es.close(); S.es = null; }
}

function canResume(session) {
  return ['interrupted', 'cancelled', 'failed', 'paused', 'budget_paused', 'quota_paused', 'reconciliation_required', 'contract_error', 'completed_with_warnings'].includes(session.status)
    && !session.options?.rescan;
}

async function resumeSession(id) {
  if (S.resuming) return;
  S.resuming = true;
  const saved = S.sessions.find(s => s.id === id) || S.active;
  try {
    let max_calls;
    if (saved?.id === id && saved.options?.max_calls != null) {
      const total = window.prompt('Total model runs allowed across all resumes, including runs already used', saved.options.max_calls);
      if (total === null) return;
      if (!/^\d+$/.test(total.trim()) || !Number.isSafeInteger(Number(total))) throw new Error('Enter a nonnegative whole number');
      max_calls = Number(total);
    }
    const result = await api(`/api/sessions/${encodeURIComponent(id)}/resume`,
      { method: 'POST', body: JSON.stringify({max_calls, retry_incomplete: saved?.status === 'reconciliation_required' && window.confirm('Cancel and retry all incomplete requests? This may consume tokens again. Completed actions and evidence stay saved.'), retry_contract: saved?.status === 'contract_error' && window.confirm('Retry blocked work using the updated contract? This will make new model calls. Saved candidates and completed actions stay preserved.')}) });
    closeDrawer();
    await openSession(result.session.id);
    toast('Resuming saved checkpoints');
  } catch (error) {
    toast(error.message, true);
  } finally {
    S.resuming = false;
  }
}

async function refreshActiveSession() {
  const id = S.activeId;
  if (!id || !S.active || !LIVE.has(S.active.status)) return;
  // Fallback only: while the event stream is open it already delivers every change.
  if (S.es?.readyState === EventSource.OPEN || S.refreshing === id) return;
  const revision = S.revision;
  S.refreshing = id;
  try {
    const detail = await api(`/api/sessions/${encodeURIComponent(id)}`);
    if (revision !== S.revision || !detail.session) return;
    receiveSnapshot(detail);
    if (TERMINAL.has(S.active.status)) {
      closeES();
      refreshSessions();
    }
  } catch {
    // The SSE connection remains the primary path and will retry itself.
  } finally {
    if (S.refreshing === id) S.refreshing = null;
  }
}

function appendLog(line) {
  S.logs.push(line);
  if (S.logs.length > 1200) S.logs = S.logs.slice(-1000);
  schedulePaint();
}

function paintLogs() {
  if (!$('tTrace')) return;
  setText($('tLogCount'), `${S.logs.length} line${S.logs.length === 1 ? '' : 's'}`);
  if (!$('tTrace').open) return;
  const pre = $('tLog');
  const content = S.logs.join('\n');
  if (pre.textContent === content) return;
  const follow = !pre.textContent || pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 60;
  pre.textContent = content;
  if (follow) pre.scrollTop = pre.scrollHeight;
}

/* ── session drawer ───────────────────────────────────────────────────── */
function openDrawer() {
  $('sessionsDrawer').classList.add('open');
  $('drawerBackdrop').classList.remove('hidden');
  refreshSessions();
}

function closeDrawer() {
  $('sessionsDrawer').classList.remove('open');
  $('drawerBackdrop').classList.add('hidden');
}

async function refreshSessions() {
  try {
    const data = await api('/api/sessions');
    S.sessions = data.sessions || [];
  } catch {
    return;
  }
  if ($('sessionsDrawer').classList.contains('open')) renderSessions();
  renderBadge();
  if (!S.activeId) renderRecent();
}

function renderBadge() {
  const running = S.sessions.filter((s) => LIVE.has(s.status)).length;
  const badge = $('runningBadge');
  badge.textContent = String(running);
  badge.classList.toggle('hidden', running === 0);
  badge.classList.toggle('flex', running > 0);
}

function renderSessions() {
  const running = S.sessions.filter((s) => LIVE.has(s.status));
  const saved = S.sessions.filter((s) => !LIVE.has(s.status));
  $('drawerSubtitle').textContent =
    `${running.length} running · ${S.sessions.length} saved locally`;
  const holder = $('sessionsList');
  if (!S.sessions.length) {
    holder.innerHTML = '<div class="empty-state">No audits yet. Start one from the prompt bar.</div>';
    return;
  }
  const card = (session) => {
    const findings = session.stats?.findings;
    const live = LIVE.has(session.status);
    const duration = fmtDur(elapsedOf(session));
    return `<div class="session-card ${session.id === S.activeId ? 'active' : ''}" data-session="${esc(session.id)}">
      <div class="flex items-center gap-2">
        <span class="session-dot ${esc(session.status)}"></span>
        <span class="text-[12px] font-medium text-white truncate">${esc(session.repo_name || session.repo)}</span>
        <span class="ml-auto font-mono text-[10px] text-white/35 shrink-0">${esc(duration)}${findings != null ? ` · ${findings}f` : ''}</span>
      </div>
      <div class="mt-1 font-mono text-[10px] text-white/30 truncate">${esc(session.repo)}</div>
      <div class="mt-2 flex items-center gap-1.5 flex-wrap">
        <span class="text-[9.5px] font-mono uppercase tracking-wide text-white/45 border border-white/10 rounded px-1.5 py-0.5">${esc(STATUS_TEXT[session.status] || session.status)}</span>
        <span class="text-[9.5px] text-white/35">${esc(session.profile_label || session.profile)}${session.cursor_model ? ` · ${esc(session.cursor_model + modelVariantLabel(session.cursor_model_params))}` : ''}${esc(deepdiveSessionLabel(session))}</span>
        <span class="text-white/15">·</span>
        <span class="text-[9.5px] text-white/35">${esc(session.mode_label || session.mode)}</span>
        ${live ? `<button type="button" data-cancel="${esc(session.id)}" class="ml-auto text-[10px] text-rose-300/80 hover:text-rose-200 px-1.5 py-0.5 rounded hover:bg-rose-400/10">pause</button>` : ''}
        ${canResume(session) ? `<button type="button" data-resume="${esc(session.id)}" class="ml-auto text-[11px] text-emerald-300 px-1.5 py-0.5 rounded hover:bg-emerald-400/10">Resume</button>` : ''}
      </div>
    </div>`;
  };
  holder.innerHTML = [
    running.length ? '<div class="px-2 pt-1 pb-1 text-[10px] uppercase tracking-wide text-white/30">Running now</div>' : '',
    ...running.map(card),
    saved.length ? '<div class="px-2 pt-3 pb-1 text-[10px] uppercase tracking-wide text-white/30">Saved audits</div>' : '',
    ...saved.map(card),
  ].join('');
  holder.querySelectorAll('[data-session]').forEach((el) => {
    el.addEventListener('click', (event) => {
      if (event.target.closest('[data-cancel], [data-resume]')) return;
      closeDrawer();
      openSession(el.dataset.session);
    });
  });
  holder.querySelectorAll('[data-cancel]').forEach((el) => {
    el.addEventListener('click', async (event) => {
      event.stopPropagation();
      try {
        await api(`/api/sessions/${encodeURIComponent(el.dataset.cancel)}/pause`,
          { method: 'POST', body: '{}' });
        toast('Cancellation requested');
      } catch (error) {
        toast(error.message, true);
      }
      refreshSessions();
    });
  });
  holder.querySelectorAll('[data-resume]').forEach((el) => {
    el.addEventListener('click', (event) => {
      event.stopPropagation();
      resumeSession(el.dataset.resume);
    });
  });
}

/* ── suggestions ──────────────────────────────────────────────────────── */
function onSuggestion(kind) {
  if (kind === 'open-last') {
    if (!S.sessions.length) { toast('No saved audits yet', true); return; }
    openSession(S.sessions[0].id);
    return;
  }
  S.selection.mode = kind;
  applySelection();
  submitAudit(kind);
}

/* ── directory browser ────────────────────────────────────────────────── */
async function openBrowse(path = null) {
  $('browseModal').classList.remove('hidden');
  const start = path || $('folderPathInput').value.trim() || S.config?.recent_repos?.[0] || '~';
  await loadDir(start);
}

function closeBrowse() {
  $('browseModal').classList.add('hidden');
}

async function loadDir(path) {
  try {
    const data = await api(`/api/fs?path=${encodeURIComponent(path)}`);
    S.browsePath = data.path;
    $('browsePathInput').value = data.path;
    renderBreadcrumb(data.path);
    const rows = (data.entries || []).map((entry) => `
      <button type="button" data-path="${esc(entry.path)}" class="fs-row">
        <svg class="w-3.5 h-3.5 text-white/35 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.6" d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z" />
        </svg>
        <span class="truncate">${esc(entry.name)}</span>
        ${entry.is_repo ? '<span class="repo-tag">REPO</span>' : ''}
      </button>`).join('');
    $('browseList').innerHTML = rows || '<div class="empty-state">No subfolders</div>';
    $('browseList').querySelectorAll('[data-path]').forEach((el) => {
      el.addEventListener('click', () => loadDir(el.dataset.path));
    });
  } catch (error) {
    toast(error.message, true);
  }
}

function renderBreadcrumb(path) {
  const parts = path.split('/').filter(Boolean);
  const crumbs = [`<button type="button" class="crumb" data-crumb="/">/</button>`];
  let built = '';
  parts.forEach((part, index) => {
    built += `/${part}`;
    crumbs.push(`<button type="button" class="crumb" data-crumb="${esc(built)}">${esc(part)}</button>`);
    if (index < parts.length - 1) crumbs.push('<span class="text-white/20">/</span>');
  });
  const holder = $('browseBreadcrumb');
  holder.innerHTML = crumbs.join(' ');
  holder.querySelectorAll('[data-crumb]').forEach((el) => {
    el.addEventListener('click', () => loadDir(el.dataset.crumb));
  });
}

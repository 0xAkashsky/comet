'use strict';
(() => {
  const D = window.ATLAS;
  const $ = (s, r = document) => r.querySelector(s);
  const el = (tag, attrs = {}, ...kids) => {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === 'class') e.className = v; else if (k === 'text') e.textContent = v;
      else if (k.startsWith('on')) e.addEventListener(k.slice(2), v); else e.setAttribute(k, v);
    }
    for (const kid of kids.flat()) if (kid != null) e.append(kid.nodeType ? kid : document.createTextNode(kid));
    return e;
  };
  const NS = 'http://www.w3.org/2000/svg';
  const svgEl = (tag, attrs = {}) => { const e = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v); return e; };

  const NW = 208, NH = 78, GX = 268, GY = 138, PAD = 40, HEAD = 34;
  const TAGS = { host: 'Host', both: 'Model + host', model: 'Model', store: 'Storage' };

  const state = { tab: 'architecture', selected: null, zoom: 1, panX: 0, panY: 0, query: '', tags: new Set(Object.keys(TAGS)) };

  /* ---------- tabs ---------- */
  const TABS = [['architecture', 'Architecture'], ['workflow', 'Workflow'], ['data', 'Data model'], ['limits', 'Limits']];
  const tabsEl = $('#tabs');
  TABS.forEach(([id, label]) => tabsEl.append(el('button', { class: 'tab', role: 'tab', 'data-tab': id, onclick: () => go(id) }, label)));

  function go(id) {
    state.tab = id; state.selected = null; location.hash = id;
    document.querySelectorAll('.tab').forEach(t => t.setAttribute('aria-selected', t.dataset.tab === id));
    const isMap = id === 'architecture' || id === 'workflow';
    $('#canvasWrap').hidden = !isMap; $('#listView').hidden = isMap; $('#legend').hidden = !isMap; $('#tools').hidden = !isMap;
    $('#inspector').classList.toggle('empty', true);
    if (isMap) { drawMap(); fit(); showInspector(null); } else drawList(id);
  }

  /* ---------- map ---------- */
  const view = $('#view'), stage = $('#stage');
  let layout = {};

  function drawMap() {
    const g = D[state.tab];
    stage.innerHTML = '';
    layout = {};
    const cols = Math.max(...g.nodes.map(n => n.col)) + 1, rows = Math.max(...g.nodes.map(n => n.row)) + 1;
    const W = PAD * 2 + (cols - 1) * GX + NW, H = PAD * 2 + HEAD + (rows - 1) * GY + NH;
    state.W = W; state.H = H;
    stage.setAttribute('viewBox', `0 0 ${W} ${H}`); stage.setAttribute('width', W); stage.setAttribute('height', H);

    const defs = svgEl('defs');
    for (const [id, color] of [['a', 'var(--edge)'], ['ah', 'var(--accent)']]) {
      const m = svgEl('marker', { id: 'arr-' + id, viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse' });
      m.append(svgEl('path', { d: 'M0 0 L10 5 L0 10 z', fill: color }));
      defs.append(m);
    }
    stage.append(defs);

    if (state.tab === 'architecture') {
      g.columns.forEach((c, i) => {
        const x = PAD + i * GX;
        stage.append(svgEl('rect', { x: x - 14, y: 8, width: NW + 28, height: H - 16, rx: 14, class: 'lane' }));
        const t = svgEl('text', { x: x + NW / 2, y: 30, class: 'lane-title', 'text-anchor': 'middle' }); t.textContent = c.toUpperCase(); stage.append(t);
      });
    }
    g.nodes.forEach(n => { layout[n.id] = { x: PAD + n.col * GX, y: PAD + HEAD + n.row * GY, n }; });

    const edgeLayer = svgEl('g'); stage.append(edgeLayer);
    const has = (a, b) => g.edges.some(e => e[0] === b && e[1] === a);
    g.edges.forEach((e, i) => {
      const A = layout[e[0]], B = layout[e[1]];
      const ax = A.x + NW / 2, ay = A.y + NH / 2, bx = B.x + NW / 2, by = B.y + NH / 2;
      const dx = bx - ax, dy = by - ay, off = has(e[0], e[1]) ? 14 : 0;
      let p1, p2, c1, c2;
      if (Math.abs(dx) > Math.abs(dy) * 0.9 && Math.abs(dx) > 40) {
        const s = Math.sign(dx);
        p1 = [ax + s * NW / 2, ay + off]; p2 = [bx - s * NW / 2, by + off];
        const k = Math.max(40, Math.abs(p2[0] - p1[0]) / 2);
        c1 = [p1[0] + s * k, p1[1]]; c2 = [p2[0] - s * k, p2[1]];
      } else {
        const s = Math.sign(dy) || 1;
        p1 = [ax + off, ay + s * NH / 2]; p2 = [bx + off, by - s * NH / 2];
        const k = Math.max(30, Math.abs(p2[1] - p1[1]) / 2);
        c1 = [p1[0], p1[1] + s * k]; c2 = [p2[0], p2[1] - s * k];
      }
      const d = `M${p1} C${c1} ${c2} ${p2}`;
      const path = svgEl('path', { d, class: 'edge' + (e[3] ? ' dashed' : ''), 'marker-end': 'url(#arr-a)', 'data-from': e[0], 'data-to': e[1] });
      edgeLayer.append(path);
      if (e[2]) {
        const mx = (p1[0] + 3 * c1[0] + 3 * c2[0] + p2[0]) / 8, my = (p1[1] + 3 * c1[1] + 3 * c2[1] + p2[1]) / 8;
        const t = svgEl('text', { x: mx, y: my - 5, class: 'edge-label', 'text-anchor': 'middle', 'data-from': e[0], 'data-to': e[1] }); t.textContent = e[2]; edgeLayer.append(t);
      }
    });

    g.nodes.forEach(n => {
      const { x, y } = layout[n.id];
      const grp = svgEl('g', { class: `node tag-${n.tag}`, transform: `translate(${x},${y})`, tabindex: 0, role: 'button', 'aria-label': n.title, 'data-id': n.id });
      grp.append(svgEl('rect', { width: NW, height: NH, rx: 12, class: 'card' }));
      grp.append(svgEl('rect', { width: 5, height: NH - 20, x: 0, y: 10, rx: 2.5, class: 'bar' }));
      const t = svgEl('text', { x: 18, y: 30, class: 'title' }); t.textContent = n.title; grp.append(t);
      const f = svgEl('text', { x: 18, y: 50, class: 'file' }); f.textContent = n.file.length > 30 ? n.file.slice(0, 29) + '…' : n.file; grp.append(f);
      const tg = svgEl('text', { x: 18, y: 67, class: 'tagtxt' }); tg.textContent = TAGS[n.tag] || n.tag; grp.append(tg);
      grp.addEventListener('click', ev => { ev.stopPropagation(); select(n.id); });
      grp.addEventListener('keydown', ev => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); select(n.id); } });
      grp.addEventListener('mouseenter', () => hover(n.id, true));
      grp.addEventListener('mouseleave', () => hover(n.id, false));
      stage.append(grp);
    });
    applyFilters();
  }

  function hover(id, on) {
    if (state.selected) return;
    markEdges(on ? id : null);
  }
  function markEdges(id) {
    const linked = new Set(id ? [id] : []);
    stage.querySelectorAll('[data-from]').forEach(p => {
      const hit = id && (p.dataset.from === id || p.dataset.to === id);
      p.classList.toggle('hot', !!hit);
      if (hit) { linked.add(p.dataset.from); linked.add(p.dataset.to); }
      if (p.tagName === 'path') p.setAttribute('marker-end', hit ? 'url(#arr-ah)' : 'url(#arr-a)');
    });
    stage.classList.toggle('has-focus', !!id);
    stage.querySelectorAll('.node').forEach(n => n.classList.toggle('linked', linked.has(n.dataset.id)));
  }

  function select(id) {
    state.selected = id;
    stage.querySelectorAll('.node').forEach(n => n.classList.toggle('selected', n.dataset.id === id));
    markEdges(id);
    showInspector(D[state.tab].nodes.find(n => n.id === id));
  }

  function applyFilters() {
    const q = state.query.trim().toLowerCase();
    stage.querySelectorAll('.node').forEach(g => {
      const n = D[state.tab].nodes.find(x => x.id === g.dataset.id);
      const text = [n.title, n.file, n.sum, ...n.inputs, ...n.outputs, ...n.gates, ...n.limits].join(' ').toLowerCase();
      g.classList.toggle('dim', !state.tags.has(n.tag) || (q && !text.includes(q)));
      g.classList.toggle('match', !!q && text.includes(q));
    });
  }

  /* ---------- inspector ---------- */
  function showInspector(n) {
    const box = $('#inspector'); box.innerHTML = '';
    box.classList.toggle('empty', !n);
    if (!n) {
      box.append(el('h2', { text: state.tab === 'workflow' ? 'The research workflow' : 'The system map' }),
        el('p', { class: 'muted', text: state.tab === 'workflow'
          ? 'Sixteen stages from inventory to report. Select a stage to see what the model is asked, what the host checks, and the limits that bound it.'
          : 'Select a component to see its inputs, outputs, host gates and limits. Hover a node to trace its connections.' }),
        el('p', { class: 'muted small', text: 'Solid arrows are the main hand-off. Dashed arrows are conditions or feedback loops.' }),
        el('p', { class: 'muted small', text: D.revision }));
      return;
    }
    const sec = (label, items, cls) => items && items.length ? el('section', {}, el('h3', { text: label }), el('ul', { class: cls || '' }, items.map(i => el('li', { text: i })))) : null;
    box.append(
      el('div', { class: 'pill tag-' + n.tag, text: TAGS[n.tag] }),
      el('h2', { text: n.title }),
      el('p', { text: n.sum }),
      sec('Inputs', n.inputs), sec('Outputs', n.outputs), sec('Host gates', n.gates, 'gates'), sec('Limits', n.limits),
      el('div', { class: 'src' }, el('span', { text: 'Source' }), el('code', { text: n.file }),
        el('button', { class: 'ghost', onclick: e => { navigator.clipboard && navigator.clipboard.writeText(n.file); e.target.textContent = 'Copied'; setTimeout(() => e.target.textContent = 'Copy', 1200); }, text: 'Copy' })));
    box.scrollTop = 0;
  }

  /* ---------- list views ---------- */
  function drawList(id) {
    const v = $('#listView'); v.innerHTML = '';
    if (id === 'data') {
      v.append(el('h2', { text: 'One database per assessment' }),
        el('p', { class: 'muted', text: 'Each assessment keeps its own state.sqlite3 under <repo>/.comet/scans/<id>/. Payloads never leave it; the app database only stores where to find each assessment.' }),
        el('div', { class: 'tablewrap' }, el('table', {},
          el('thead', {}, el('tr', {}, ['Table', 'Columns', 'Purpose'].map(h => el('th', { text: h })))),
          el('tbody', {}, D.tables.map(r => el('tr', {}, el('td', {}, el('code', { text: r[0] })), el('td', {}, el('code', { class: 'cols', text: r[1] })), el('td', { text: r[2] })))))),
        el('h3', { text: 'Action states (the journal)' }),
        el('div', { class: 'chips' }, D.actionStates.map((s, i) => [el('span', { class: 'chip', text: s }), i < D.actionStates.length - 1 ? el('span', { class: 'arrow', text: '→' }) : null])),
        el('h3', { text: 'Artifacts written per assessment' }),
        el('div', { class: 'tablewrap' }, el('table', {}, el('tbody', {}, D.artifacts.map(r => el('tr', {}, el('td', {}, el('code', { text: r[0] })), el('td', { text: r[1] })))))));
    } else {
      const groups = {};
      D.limits.forEach(r => (groups[r[0]] = groups[r[0]] || []).push(r));
      v.append(el('h2', { text: 'Every bound that matters' }),
        el('p', { class: 'muted', text: 'Values are read from the constants in comet/skills.py, comet/engine.py, comet/mapping.py and comet/batch.py.' }),
        Object.entries(groups).map(([g, rows]) => el('section', { class: 'lim' }, el('h3', { text: g }),
          el('div', { class: 'tablewrap' }, el('table', {}, el('tbody', {}, rows.map(r => el('tr', {}, el('td', { text: r[1] }), el('td', {}, el('code', { text: r[2] }))))))))));
    }
  }

  /* ---------- pan / zoom ---------- */
  function apply() { stage.style.transform = `translate(${state.panX}px,${state.panY}px) scale(${state.zoom})`; $('#zoomLabel').textContent = Math.round(state.zoom * 100) + '%'; }
  function fit() {
    const r = view.getBoundingClientRect();
    state.zoom = Math.max(0.55, Math.min(1.1, Math.min((r.width - 20) / state.W, (r.height - 20) / state.H)));
    state.panX = Math.max(10, (r.width - state.W * state.zoom) / 2); state.panY = Math.max(8, (r.height - state.H * state.zoom) / 2);
    apply();
  }
  function zoomAt(f, cx, cy) {
    const z = Math.max(0.25, Math.min(2.5, state.zoom * f)), k = z / state.zoom;
    state.panX = cx - (cx - state.panX) * k; state.panY = cy - (cy - state.panY) * k; state.zoom = z; apply();
  }
  view.addEventListener('wheel', e => {
    e.preventDefault();
    const r = view.getBoundingClientRect();
    if (e.ctrlKey || e.metaKey) zoomAt(e.deltaY < 0 ? 1.1 : 0.9, e.clientX - r.left, e.clientY - r.top);
    else { state.panX -= e.deltaX; state.panY -= e.deltaY; apply(); }
  }, { passive: false });
  let drag = null;
  view.addEventListener('pointerdown', e => { if (e.target.closest('.node')) return; drag = { x: e.clientX, y: e.clientY, px: state.panX, py: state.panY }; view.setPointerCapture(e.pointerId); view.classList.add('grabbing'); });
  view.addEventListener('pointermove', e => { if (!drag) return; state.panX = drag.px + e.clientX - drag.x; state.panY = drag.py + e.clientY - drag.y; apply(); });
  view.addEventListener('pointerup', e => { if (drag && Math.hypot(e.clientX - drag.x, e.clientY - drag.y) < 4) { state.selected = null; markEdges(null); stage.querySelectorAll('.node').forEach(n => n.classList.remove('selected')); showInspector(null); } drag = null; view.classList.remove('grabbing'); });
  $('#zin').onclick = () => { const r = view.getBoundingClientRect(); zoomAt(1.2, r.width / 2, r.height / 2); };
  $('#zout').onclick = () => { const r = view.getBoundingClientRect(); zoomAt(1 / 1.2, r.width / 2, r.height / 2); };
  $('#zfit').onclick = fit;
  window.addEventListener('resize', () => { if (!$('#canvasWrap').hidden) fit(); });
  document.addEventListener('keydown', e => {
    if (e.target.tagName === 'INPUT') { if (e.key === 'Escape') e.target.blur(); return; }
    if (e.key === '/') { e.preventDefault(); $('#search').focus(); }
    else if (e.key === 'Escape') { state.selected = null; markEdges(null); stage.querySelectorAll('.node').forEach(n => n.classList.remove('selected')); showInspector(null); }
    else if (e.key === '0') fit();
    else if (e.key === '+' || e.key === '=') $('#zin').click();
    else if (e.key === '-') $('#zout').click();
    else if (e.key.startsWith('Arrow')) { const s = 60; if (e.key === 'ArrowLeft') state.panX += s; if (e.key === 'ArrowRight') state.panX -= s; if (e.key === 'ArrowUp') state.panY += s; if (e.key === 'ArrowDown') state.panY -= s; apply(); }
  });

  /* ---------- legend + search + export ---------- */
  const legend = $('#legend');
  Object.entries(TAGS).forEach(([k, label]) => {
    const b = el('button', { class: 'legend-item tag-' + k, 'aria-pressed': 'true', onclick: () => {
      state.tags.has(k) ? state.tags.delete(k) : state.tags.add(k);
      b.setAttribute('aria-pressed', state.tags.has(k)); applyFilters();
    } }, el('i'), label);
    legend.append(b);
  });
  $('#search').addEventListener('input', e => { state.query = e.target.value; applyFilters(); });
  $('#export').onclick = () => {
    const clone = stage.cloneNode(true); clone.style.transform = ''; clone.setAttribute('xmlns', NS);
    const css = [...document.styleSheets[0].cssRules].filter(r => /\.(node|edge|lane|card|bar|title|file|tagtxt|tag-|lane-title|edge-label)/.test(r.cssText)).map(r => r.cssText).join('\n');
    const vars = getComputedStyle(document.documentElement);
    const rootVars = ['--bg', '--panel', '--edge', '--accent', '--text', '--muted', '--host', '--both', '--model', '--store', '--line'].map(v => `${v}:${vars.getPropertyValue(v)}`).join(';');
    const style = svgEl('style'); style.textContent = `svg{${rootVars}}\n` + css; clone.prepend(style);
    const blob = new Blob(['<?xml version="1.0"?>\n' + new XMLSerializer().serializeToString(clone)], { type: 'image/svg+xml' });
    const a = el('a', { href: URL.createObjectURL(blob), download: `comet-${state.tab}.svg` }); a.click(); URL.revokeObjectURL(a.href);
  };

  $('#rev').textContent = D.revision;
  const start = (location.hash || '#architecture').slice(1);
  go(TABS.some(t => t[0] === start) ? start : 'architecture');
})();

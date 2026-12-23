'use strict';
(() => {
  const $ = (s, r = document) => r.querySelector(s);
  const GROUPS = ['Overview', 'Engineering', 'Pipeline', 'State and graphs', 'Cost engineering', 'Reference'];
  const pages = window.WP_PAGES;
  const byId = Object.fromEntries(pages.map(p => [p.id, p]));
  const order = GROUPS.flatMap(g => pages.filter(p => p.group === g));

  /* ---- sidebar ---- */
  const nav = $('#nav');
  GROUPS.forEach(g => {
    const items = pages.filter(p => p.group === g);
    if (!items.length) return;
    const sec = document.createElement('div'); sec.className = 'nav-group';
    sec.innerHTML = `<h4>${g}</h4>` + items.map(p => `<a href="#/${p.id}" data-id="${p.id}">${p.title}</a>`).join('');
    nav.append(sec);
  });

  /* ---- search index ---- */
  const plain = h => { const d = document.createElement('div'); d.innerHTML = h; return d.textContent.replace(/\s+/g, ' ').trim(); };
  pages.forEach(p => { p.text = plain(p.html); p.hay = (p.title + ' ' + p.lede + ' ' + p.text).toLowerCase(); });

  /* ---- render ---- */
  const main = $('#content'), tocBox = $('#toc');
  let spy = null;
  function render() {
    const id = (location.hash.match(/^#\/([\w-]+)/) || [])[1] || order[0].id;
    const p = byId[id] || order[0];
    const i = order.indexOf(p), prev = order[i - 1], next = order[i + 1];
    document.title = p.title + ' · How Comet works';
    main.innerHTML = `<div class="crumb">${p.group}</div><h1>${p.title}</h1><p class="lede">${p.lede}</p>${p.html}` +
      `<nav class="pager">${prev ? `<a href="#/${prev.id}" class="prev"><small>Previous</small>${prev.title}</a>` : '<span></span>'}${next ? `<a href="#/${next.id}" class="next"><small>Next</small>${next.title}</a>` : ''}</nav>`;
    document.querySelectorAll('#nav a').forEach(a => a.classList.toggle('on', a.dataset.id === p.id));
    // anchors + toc
    const heads = [...main.querySelectorAll('h2, h3')];
    heads.forEach((h, n) => { h.id = h.id || 's-' + n + '-' + h.textContent.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 40); h.insertAdjacentHTML('beforeend', `<a class="anchor" href="#/${p.id}" data-h="${h.id}" aria-label="Link to section">#</a>`); });
    tocBox.innerHTML = heads.length > 1 ? '<h4>On this page</h4>' + heads.map(h => `<a href="#" data-h="${h.id}" class="${h.tagName === 'H3' ? 'sub' : ''}">${h.firstChild.textContent}</a>`).join('') : '';
    window.scrollTo(0, 0);
    main.querySelectorAll('pre').forEach(pre => { const b = document.createElement('button'); b.className = 'copy'; b.textContent = 'Copy'; b.onclick = () => { navigator.clipboard && navigator.clipboard.writeText(pre.innerText.replace(/Copy$/, '')); b.textContent = 'Copied'; setTimeout(() => b.textContent = 'Copy', 1200); }; pre.append(b); });
    if (spy) spy.disconnect();
    spy = new IntersectionObserver(es => { es.forEach(e => { if (e.isIntersecting) { tocBox.querySelectorAll('a').forEach(a => a.classList.toggle('on', a.dataset.h === e.target.id)); } }); }, { rootMargin: '-72px 0px -75% 0px' });
    heads.forEach(h => spy.observe(h));
    $('#sidebar').classList.remove('open');
    const cur = $('#nav a.on'); if (cur) cur.scrollIntoView({ block: 'nearest' });
  }
  document.addEventListener('click', e => {
    const a = e.target.closest('[data-h]'); if (!a) return;
    e.preventDefault(); const t = document.getElementById(a.dataset.h); if (t) { t.scrollIntoView({ behavior: 'smooth', block: 'start' }); }
  });
  window.addEventListener('hashchange', render);

  /* ---- search palette ---- */
  const dlg = $('#search'), q = $('#q'), res = $('#results');
  let sel = 0, list = [];
  function openSearch() { dlg.hidden = false; q.value = ''; run(); q.focus(); }
  function closeSearch() { dlg.hidden = true; }
  function run() {
    const terms = q.value.toLowerCase().split(/\s+/).filter(Boolean);
    list = pages.map(p => {
      if (!terms.every(t => p.hay.includes(t))) return null;
      let score = 0; terms.forEach(t => { if (p.title.toLowerCase().includes(t)) score += 10; if (p.lede.toLowerCase().includes(t)) score += 3; score += Math.min(5, (p.hay.split(t).length - 1) / 3); });
      const t0 = terms[0]; let snip = p.lede;
      if (t0) { const ix = p.text.toLowerCase().indexOf(t0); if (ix > -1) snip = (ix > 40 ? '…' : '') + p.text.slice(Math.max(0, ix - 40), ix + 110) + '…'; }
      return { p, score, snip };
    }).filter(Boolean).sort((a, b) => b.score - a.score).slice(0, terms.length ? 12 : pages.length);
    sel = 0; paint();
  }
  function paint() {
    res.innerHTML = list.length ? list.map((r, i) => `<a href="#/${r.p.id}" class="${i === sel ? 'sel' : ''}" data-i="${i}"><b>${r.p.title}</b><small>${r.p.group}</small><span>${r.snip.replace(/</g, '&lt;')}</span></a>`).join('') : '<p class="none">No matches.</p>';
  }
  q.addEventListener('input', run);
  q.addEventListener('keydown', e => {
    if (e.key === 'ArrowDown') { sel = Math.min(list.length - 1, sel + 1); paint(); e.preventDefault(); }
    else if (e.key === 'ArrowUp') { sel = Math.max(0, sel - 1); paint(); e.preventDefault(); }
    else if (e.key === 'Enter' && list[sel]) { location.hash = '#/' + list[sel].p.id; closeSearch(); }
  });
  res.addEventListener('click', closeSearch);
  dlg.addEventListener('click', e => { if (e.target === dlg) closeSearch(); });
  $('#openSearch').onclick = openSearch;
  document.addEventListener('keydown', e => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); dlg.hidden ? openSearch() : closeSearch(); }
    else if (e.key === '/' && !/INPUT|TEXTAREA/.test(document.activeElement.tagName)) { e.preventDefault(); openSearch(); }
    else if (e.key === 'Escape') closeSearch();
  });

  /* ---- chrome ---- */
  $('#menu').onclick = () => $('#sidebar').classList.toggle('open');
  render();
})();

'use strict';
/* Small HTML builders so pages stay readable. Every function returns a string. */
window.WP_PAGES = [];
window.WP = (() => {
  const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const page = (id, group, title, lede, html) => window.WP_PAGES.push({ id, group, title, lede, html });

  /* flow(['Title|sub|kind', ...]) -> horizontal boxes joined by arrows. kind: host | model | both | store */
  const flow = (items, cls = '') => `<div class="flow ${cls}">` + items.map((it, i) => {
    const [t, s, k] = it.split('|');
    return (i ? '<span class="fa" aria-hidden="true">→</span>' : '') +
      `<div class="fs ${k || ''}"><b>${t}</b>${s ? `<small>${s}</small>` : ''}</div>`;
  }).join('') + '</div>';

  /* stack(['Title|sub|kind']) -> vertical layers */
  const stack = (items, cls = '') => `<div class="stack ${cls}">` + items.map((it, i) => {
    const [t, s, k] = it.split('|');
    return (i ? '<span class="sa" aria-hidden="true">↓</span>' : '') + `<div class="ss ${k || ''}"><b>${t}</b>${s ? `<span>${s}</span>` : ''}</div>`;
  }).join('') + '</div>';

  /* bars([[label, value, note?]], {unit, max}) -> horizontal bar chart */
  const bars = (rows, o = {}) => {
    const max = o.max || Math.max(...rows.map(r => r[1]));
    return `<div class="bars">` + rows.map(r => {
      const w = Math.max(2, (r[1] / max) * 100);
      return `<div class="bar ${r[3] || ''}"><span class="bl">${r[0]}</span><span class="bt"><i style="width:${w}%"></i></span><span class="bv">${r[2] != null ? r[2] : r[1] + (o.unit || '')}</span></div>`;
    }).join('') + `</div>`;
  };

  const stats = rows => `<div class="stats">` + rows.map(r => `<div class="stat"><b>${r[0]}</b><span>${r[1]}</span></div>`).join('') + `</div>`;

  const note = (kind, title, body) => `<div class="callout ${kind}"><b>${title}</b><div>${body}</div></div>`;

  const tbl = (head, rows, cls = '') => `<div class="tw"><table class="${cls}"><thead><tr>${head.map(h => `<th>${h}</th>`).join('')}</tr></thead><tbody>` +
    rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join('')}</tr>`).join('') + `</tbody></table></div>`;

  const cards = rows => `<div class="cards">` + rows.map(r => `<${r[2] ? 'a href="#/' + r[2] + '"' : 'div'} class="card"><b>${r[0]}</b><span>${r[1]}</span></${r[2] ? 'a' : 'div'}>`).join('') + `</div>`;

  /* tradeoff(benefit, cost, mitigation) -> three-column box */
  const tradeoff = (benefit, cost, mitigation) =>
    `<div class="tradeoff"><div class="to-b"><h5>Benefit</h5>${benefit}</div><div class="to-c"><h5>Cost</h5>${cost}</div><div class="to-m"><h5>How Comet limits the cost</h5>${mitigation}</div></div>`;

  /* io(inputs[], outputs[], gates[]) -> in / out / gate grid */
  const io = (ins, outs, gates) => `<div class="io"><div><h5>Takes in</h5><ul>${ins.map(x => `<li>${x}</li>`).join('')}</ul></div><div><h5>Produces</h5><ul>${outs.map(x => `<li>${x}</li>`).join('')}</ul></div>` +
    (gates ? `<div><h5>Host enforces</h5><ul>${gates.map(x => `<li>${x}</li>`).join('')}</ul></div>` : '') + `</div>`;

  const code = (txt, lang = '') => `<pre data-lang="${lang}"><code>${esc(txt)}</code></pre>`;
  const k = s => `<code>${s}</code>`;
  const steps = list => `<ol class="steps">` + list.map(s => `<li>${s}</li>`).join('') + `</ol>`;
  const fig = (inner, cap) => `<figure>${inner}<figcaption>${cap}</figcaption></figure>`;

  return { page, flow, stack, bars, stats, note, tbl, cards, tradeoff, io, code, k, steps, fig, esc };
})();

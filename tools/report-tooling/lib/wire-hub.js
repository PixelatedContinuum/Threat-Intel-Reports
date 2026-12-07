'use strict';

/* The hub's verdicts and the Priority strips' verdicts for check-browser-wire.js (T-1160), held apart so `npm test` can prove them
   without a browser, the way lib/wire-live.js holds the LIVE verdict and lib/gate-ledger.js the ledger.

   Each verdict is a pure function of a PROBE of the hub (what the browser rendered, or staticProbe() of the static markup in LIVE
   mode) and the FACTS read from the static pages (lib/wire-harness.js readPages), so a control can damage the probe and require the
   verdict to fail: a verdict that cannot fail reads nothing. Every one returns { ok, n, unit, detail }. */

var HARNESS = require('./wire-harness.js');

/* ---- the hub's verdicts (T-1160 D2 to D8, C1, C2) ----
   Each is a pure function of a probe of the hub as the browser rendered it (`p`) and the facts read from
   the static pages (`F`), so a control can damage the live DOM, probe again and require the verdict to
   fail: a verdict that cannot fail reads nothing. Every one returns { ok, n, unit, detail }. */

/* D8: the hub's concise explainer. Pinned by its stable parts, not its every word, because Joseph edits the
   wording before go-live (T-1160 D4): it must name the three pages, say each page explains its own picking
   and scoring, and stay concise (D4: the detail lives on the pages). */
var EXPLAINER_END = 'Each page explains how its items are picked and scored.';
var HUB_MAX_HEADLINES = 10, HUB_MAX_BYTES = 150 * 1024, HUB_MAX_ELEMENTS = 2000, EXPLAINER_MAX = 900;

var LABELS = { headlines: 'Headlines', vulns: 'nKEVs', cves: 'CVEs' };
var HUB_PROBE = '(function(){function shown(e){if(!e)return false;var r=e.getBoundingClientRect();return getComputedStyle(e).display!=="none"&&r.width>0&&r.height>0}' +
  'function path(a){var u=new URL(a.getAttribute("href"),location.href);return u.pathname+u.hash}' +
  'var o={elements:document.getElementsByTagName("*").length,cards:[],more:[],rows:[],nkev:[],cve:[]};' +
  '[].forEach.call(document.querySelectorAll(".hl-d-kpis a.hl-d-kpi"),function(a){var n=a.querySelector(".hl-d-kpi__n");o.cards.push({to:path(a),n:n?Number(n.textContent.replace(/\\D/g,"")):null,shown:shown(a)})});' +
  'var c=document.querySelector(".hl-wire__callout");o.callout={text:c?c.textContent.replace(/\\s+/g," ").trim():"",shown:shown(c)};' +
  '[].forEach.call(document.querySelectorAll(".hl-wire .hl-wire__row"),function(r){var a=r.querySelector("a.hl-wire__item");o.rows.push({kind:r.getAttribute("data-kind")||"",href:a?a.getAttribute("href"):"",shown:shown(r)})});' +
  '[].forEach.call(document.querySelectorAll("a.hl-wire__more"),function(a){var m=a.textContent.match(/See all\\s+(\\d+)/);o.more.push({to:path(a),n:m?Number(m[1]):null,shown:shown(a)})});' +
  'function strip(id,into){var s=document.getElementById(id);if(!s)return;var n=s.querySelector(".hl-pstrip__n");into.n=n?Number(n.textContent.replace(/\\D/g,"")):null;into.shown=shown(s);into.links=[].map.call(s.querySelectorAll(".hl-pstrip__list a"),function(a){return path(a)});into.btn=!!s.querySelector(".hl-pstrip__all")}' +
  'o.nkevS={};o.cveS={};strip("hub-nkev-priority",o.nkevS);strip("hub-cve-picks",o.cveS);return o})()';

function hubVerdicts(p, F) {
  var H = F.sections.headlines.rows, V = F.sections.vulns.rows, C = F.sections.cves.rows;
  var headlineCount = H.filter(function (r) { return r.kind.indexOf('vuln') < 0; }).length;
  var want = { headlines: headlineCount, vulns: V.length, cves: C.length };
  var cardKeys = ['headlines', 'vulns', 'cves'];
  var cardBad = [];
  cardKeys.forEach(function (k, i) {
    var c = p.cards[i];
    if (!c || c.to !== HARNESS.PAGE_PATHS[k] || !c.shown || c.n !== want[k]) {
      cardBad.push(k + ': ' + (c ? 'links ' + c.to + ', shows ' + c.n + ', visible ' + c.shown : 'absent') + ' (want ' + HARNESS.PAGE_PATHS[k] + ' and ' + want[k] + ')');
    }
  });
  var cardsV = { ok: p.cards.length === 3 && cardBad.length === 0, n: 3, unit: 'count cards',
    detail: cardBad.length ? cardBad.join('; ') : p.cards.map(function (c) { return c.to + ' ' + c.n; }).join(', ') };

  var t = p.callout.text;
  var named = ['Headlines', 'nKEVs', 'CVEs'].filter(function (w) { return t.indexOf(w) < 0; });
  var expV = { ok: p.callout.shown && named.length === 0 && t.slice(-EXPLAINER_END.length) === EXPLAINER_END && t.length <= EXPLAINER_MAX, n: 1, unit: 'explainers',
    detail: p.callout.shown ? t.length + ' characters' + (named.length ? '; does not name ' + named.join(', ') : '') + (t.slice(-EXPLAINER_END.length) === EXPLAINER_END ? '' : '; does not end with the D8 sentence "' + EXPLAINER_END + '"') : 'the explainer is absent or not painted' };

  // D3/D6: at most ten headlines, no vuln digest row, research (when there is any) above news.
  var kinds = p.rows.map(function (r) { return r.kind; });
  var firstNews = kinds.indexOf('news'), lastResearch = kinds.lastIndexOf('research');
  var orderOk = !(firstNews > -1 && lastResearch > firstNews);
  var inPage = {};
  H.forEach(function (r) { inPage[r.id] = 1; });
  var hrefs = {};
  F.headlineHrefs.forEach(function (h) { hrefs[h] = 1; });
  var missing = p.rows.filter(function (r) { return !hrefs[r.href]; }).length;
  var rowsV = { ok: p.rows.length > 0 && p.rows.length <= HUB_MAX_HEADLINES && p.rows.every(function (r) { return r.shown && (r.kind === 'news' || r.kind === 'research'); }) && missing === 0 &&
      p.rows.length === F.hub.rows.length, n: p.rows.length, unit: 'hub headlines',
    detail: p.rows.length + ' rows (cap ' + HUB_MAX_HEADLINES + '; the static page sent ' + F.hub.rows.length + '), ' + kinds.filter(function (k) { return k === 'research'; }).length + ' research; ' + missing + ' not found on /wire/headlines/' };
  var ordV = { ok: orderOk, n: p.rows.length, unit: 'hub headlines',
    detail: orderOk ? (lastResearch < 0 ? 'no research item in the window (D6: no fallback), news only' : 'every research row sits above the first news row') : 'a news row sits above a research row' };

  function stripV(s, total, key, nameLabel) {
    var pagePath = HARNESS.PAGE_PATHS[key];
    var rowIds = {};
    (key === 'vulns' ? V : C).forEach(function (r) { rowIds[r.id] = 1; });
    var bad = (s.links || []).filter(function (l) { return l.indexOf(pagePath + '#') !== 0 || !rowIds[l.slice(pagePath.length + 1)]; });
    return { ok: !!s.shown && s.links.length === total && total > 0 && s.n === total && !s.btn && bad.length === 0, n: s.links ? s.links.length : 0, unit: nameLabel,
      detail: (s.links ? s.links.length : 0) + ' links, label says ' + s.n + ', the ' + LABELS[key] + ' page holds ' + total + (s.btn ? '; carries an "All N" button, so it is collapsed' : '') +
        (bad.length ? '; ' + bad.length + ' link(s) name no row on ' + pagePath + ': ' + bad.slice(0, 2).join(' ') : '') };
  }
  var nkevV = stripV(p.nkevS, F.strips.vulns ? F.strips.vulns.n : 0, 'vulns', 'nKEV priority links');
  var cveV = stripV(p.cveS, F.strips.cves ? F.strips.cves.all : 0, 'cves', 'CVE pick links');

  var moreBad = [];
  cardKeys.forEach(function (k, i) {
    var m = p.more[i];
    if (!m || m.to !== HARNESS.PAGE_PATHS[k] || !m.shown || m.n !== want[k]) moreBad.push(k + ': ' + (m ? m.to + ' says ' + m.n : 'absent') + ' (want ' + HARNESS.PAGE_PATHS[k] + ' and ' + want[k] + ')');
  });
  var moreV = { ok: p.more.length === 3 && moreBad.length === 0, n: 3, unit: 'See all buttons', detail: moreBad.length ? moreBad.join('; ') : p.more.map(function (m) { return m.n + ' -> ' + m.to; }).join(', ') };

  var lightV = { ok: F.hub.bytes <= HUB_MAX_BYTES && p.elements <= HUB_MAX_ELEMENTS, n: p.elements, unit: 'elements',
    detail: F.hub.bytes + ' bytes sent (limit ' + HUB_MAX_BYTES + '), ' + p.elements + ' elements in the browser (limit ' + HUB_MAX_ELEMENTS + ')' };
  return { cards: cardsV, explainer: expV, rows: rowsV, order: ordV, nkev: nkevV, cve: cveV, more: moreV, light: lightV };
}

/* The Priority strip's collapse (T-1160 D7), CVE picks and nKEV priority alike: collapsed it lists fewer links
   than the page's total and offers "All N <word>"; pressing that button turns on the strip's chip, which
   leaves exactly the rows the strip counts. `pr` is a probe of the strip, `visible` the rows painted. */
function stripProbe(navId, sec) {
  return '(function(){function shown(e){if(!e)return false;var r=e.getBoundingClientRect();return getComputedStyle(e).display!=="none"&&r.width>0&&r.height>0}' +
    'var s=document.getElementById(' + JSON.stringify(navId) + ');if(!s)return {present:false};var n=s.querySelector(".hl-pstrip__n"),b=s.querySelector(".hl-pstrip__all");' +
    'var c=document.querySelector("#' + sec + ' [data-filter-count]");' +
    'return {present:true,links:s.querySelectorAll(".hl-pstrip__list a").length,label:n?Number(n.textContent.replace(/\\D/g,"")):null,' +
    'btn:!!b,btnShown:shown(b),btnText:b?b.textContent.trim():"",line:c?c.textContent:""}})()';
}
function collapsedVerdict(pr, total, word, labelIsTotal) {
  var want = 'All ' + total + ' ' + word;
  var linksOk = pr.present && pr.links > 0 && pr.links < total && (labelIsTotal ? pr.label === total : pr.label === pr.links);
  return { ok: !!(linksOk && pr.btn && pr.btnShown && pr.btnText === want), n: pr.present ? pr.links : 0, unit: 'strip links',
    detail: !pr.present ? 'the strip is absent' : pr.links + ' links of ' + total + ' (label ' + pr.label + '); button ' + (pr.btn ? '"' + pr.btnText + '"' + (pr.btnShown ? '' : ' hidden') : 'absent') + ', want "' + want + '"' };
}
function revealedVerdict(pr, visible, expected, total, M) {
  return { ok: visible === expected && expected === total && visible < M && pr.line === 'Showing ' + expected + ' of ' + M, n: M, unit: 'rows',
    detail: 'visible ' + visible + ', the markup marks ' + expected + ' as the strip\'s rows, the strip counts ' + total + ', of ' + M + '; count line "' + pr.line + '"' };
}


/* LIVE mode has no browser on the hub: the probe is read from the static markup (readHub), with every element taken as painted. */
function staticProbe(h) {
      var pth = function (href) { return String(href || '').replace(/^https?:\/\/[^/]+/, ''); };
      var strip = function (st) { return st ? { n: st.n, shown: true, links: st.links.map(pth), btn: st.all !== null } : { n: null, shown: false, links: [], btn: false }; };
      return { elements: h.elements, callout: { text: h.callout, shown: !!h.callout },
        cards: h.cards.map(function (c) { return { to: pth(c.href), n: c.n, shown: true }; }),
        rows: h.rows.map(function (r) { return { kind: r.kind, href: r.href, shown: true }; }),
        more: h.more.map(function (m) { return { to: pth(m.href), n: m.n, shown: true }; }),
        nkevS: strip(h.nkev), cveS: strip(h.cve) };
    }

module.exports = {
  LABELS: LABELS, EXPLAINER_END: EXPLAINER_END, HUB_MAX_HEADLINES: HUB_MAX_HEADLINES, HUB_MAX_BYTES: HUB_MAX_BYTES, HUB_MAX_ELEMENTS: HUB_MAX_ELEMENTS,
  EXPLAINER_MAX: EXPLAINER_MAX, HUB_PROBE: HUB_PROBE, hubVerdicts: hubVerdicts, staticProbe: staticProbe, stripProbe: stripProbe,
  collapsedVerdict: collapsedVerdict, revealedVerdict: revealedVerdict
};

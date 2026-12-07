'use strict';

/* T-1160 (P2b): the hub's and the Priority strips' verdicts held in lib/wire-hub.js, proved without a browser.

   Each verdict is a pure function of a probe of the hub and the facts read from the static pages, so the test can do what the gate's
   "control:" rows do in a real browser: damage the probe in one way and require that verdict to FAIL, beside a control that it passes
   on the undamaged probe. A verdict that never fails reads nothing. The same functions drive LIVE mode (staticProbe), so the LIVE
   rows are covered here too. HL_WIRE_SITE (a built _site) adds the same run over the real built Wire and says NOT CHECKED when unset. */

var test = require('node:test');
var assert = require('node:assert');
var fs = require('node:fs');
var path = require('node:path');
var JSDOM = require('jsdom').JSDOM;
var WH = require('../lib/wire-harness.js');
var HUB = require('../lib/wire-hub.js');

function pagesFrom(dir) {
  var read = function (p) { return fs.readFileSync(path.join(dir, p, 'index.html'), 'utf8'); };
  return { hub: read('wire'), headlines: read('wire/headlines'), vulns: read('wire/nkevs'), cves: read('wire/cves') };
}
function factsOf(pages) {
  var f = WH.readPages(JSDOM, pages);
  return { f: f, F: { sections: f.sections, strips: f.strips, hub: f.hub, headlineHrefs: f.sections.headlines.rows.map(function (r) { return r.href; }) } };
}
function probeOf(f) { return HUB.staticProbe(f.hub); }

/* The damage each hub verdict must catch, the same defects the gate injects into a rendered hub (check-browser-wire.js HUB_CONTROLS). */
var DAMAGE = {
  cards: function (p) { p.cards[0].to = '/wire/cves/'; },
  explainer: function (p) { p.callout.text = p.callout.text.replace(HUB.EXPLAINER_END, ''); },
  rows: function (p) { for (var i = 0; i < 12; i++) p.rows.push(p.rows[0]); },
  order: function (p) { p.rows[0].kind = 'news'; p.rows[p.rows.length - 1].kind = 'research'; },
  nkev: function (p) { p.nkevS.links.pop(); },
  cve: function (p) { p.cveS.links.pop(); },
  more: function (p) { p.more[0].to = '/wire/cves/'; },
  light: function (p) { p.elements += 2100; }
};

function exercise(label, pages) {
  var x = factsOf(pages);
  var base = HUB.hubVerdicts(probeOf(x.f), x.F);
  Object.keys(DAMAGE).forEach(function (k) {
    assert.equal(base[k].ok, true, label + ': control, the undamaged hub passes ' + k + ': ' + base[k].detail);
    assert.ok(base[k].n > 0, label + ': ' + k + ' examined something (n=' + base[k].n + ')');
    var p = probeOf(x.f);
    DAMAGE[k](p);
    var v = HUB.hubVerdicts(p, x.F)[k];
    assert.equal(v.ok, false, label + ': damage to ' + k + ' must fail it: ' + v.detail);
  });
  assert.deepEqual(Object.keys(base).sort(), Object.keys(DAMAGE).sort(), 'every verdict hubVerdicts returns has a damage case here');
}

// Fixture pages: the same shape the gate's own unit fixture uses (test/browser-gate-wire-built.test.js), built from the built-in markup.
var SYNTH = (function () {
  var row = function (cls, attrs, title) { return '<div class="' + cls + '" ' + attrs + '><a class="hl-wire__item" href="https://pub.example/' + title + '">' + title + '</a></div>'; };
  var card = function (href, n, cap) { return '<a class="hl-d-kpi" href="' + href + '"><span class="hl-d-kpi__n">' + n + '</span><span class="hl-d-kpi__cap">' + cap + '</span></a>'; };
  var nav = '<div class="hl-d-kpis hl-d-kpis--wire"><a class="hl-d-kpi" href="/wire/headlines/"><span class="hl-d-kpi__n">2</span><span class="hl-d-kpi__cap">Headlines</span></a></div>';
  var headlines = '<html><body>' + nav + '<section id="headlines" class="hl-wtabs__sec"><div class="hl-wire" data-filter-grid data-filter-item=".hl-wire__row">' +
    '<div class="hl-wire__day" data-filter-group>Monday 2 November 2026</div>' +
    row('hl-wire__row', 'id="h-a" data-kind="news" data-day="2026-11-02"', 'a') + row('hl-wire__row', 'id="h-b" data-kind="research" data-day="2026-11-02"', 'b') + '</div></section></body></html>';
  var vulns = '<html><body><section id="vulns" class="hl-wtabs__sec"><nav class="hl-pstrip" id="vulns-priority"><span class="hl-pstrip__label"><span class="hl-pstrip__n">1</span></span><ul class="hl-pstrip__list"><li><a href="#cve-cve-2026-1">x</a></li></ul></nav>' +
    '<div class="hl-wire" data-filter-grid data-filter-item=".hl-vuln"><div class="hl-wire__day" data-filter-group>Monday 2 November 2026</div>' +
    row('hl-vuln', 'id="cve-cve-2026-1" data-sig="np" data-day="2026-11-02"', 'x') + '</div></section></body></html>';
  var cves = '<html><body><section id="cves" class="hl-wtabs__sec"><nav class="hl-pstrip" id="cves-priority-picks"><span class="hl-pstrip__label"><span class="hl-pstrip__n">1</span></span><ul class="hl-pstrip__list"><li><a href="#cves-cve-2026-3">z</a></li><li><button class="hl-pstrip__all" hidden>All 1 picks</button></li></ul></nav>' +
    '<div class="hl-wire" data-filter-grid data-filter-item=".hl-vuln"><div class="hl-wire__day" data-filter-group>Monday 2 November 2026</div>' +
    row('hl-vuln', 'id="cves-cve-2026-3" data-sig="pick" data-day="2026-11-02"', 'z') + '</div></section></body></html>';
  var hub = '<html><body><div class="hl-d-kpis">' + card('/wire/headlines/', 2, 'Headlines') + card('/wire/nkevs/', 1, 'nKEVs') + card('/wire/cves/', 1, 'CVEs') + '</div>' +
    '<div class="hl-wire__callout">The Wire is my feed. Headlines, nKEVs and CVEs each have a page. ' + HUB.EXPLAINER_END + '</div>' +
    '<div class="hl-wire">' + row('hl-wire__row', 'data-kind="research" data-day="2026-11-02"', 'b') + row('hl-wire__row', 'data-kind="news" data-day="2026-11-02"', 'a') + '</div>' +
    '<a class="hl-wire__more" href="/wire/headlines/">See all 2 headlines</a>' +
    '<nav class="hl-pstrip" id="hub-nkev-priority"><span class="hl-pstrip__label"><span class="hl-pstrip__n">1</span></span><ul class="hl-pstrip__list"><li><a href="/wire/nkevs/#cve-cve-2026-1">x</a></li></ul></nav>' +
    '<a class="hl-wire__more" href="/wire/nkevs/">See all 1 nKEVs</a>' +
    '<nav class="hl-pstrip" id="hub-cve-picks"><span class="hl-pstrip__label"><span class="hl-pstrip__n">1</span></span><ul class="hl-pstrip__list"><li><a href="/wire/cves/#cves-cve-2026-3">z</a></li></ul></nav>' +
    '<a class="hl-wire__more" href="/wire/cves/">See all 1 CVEs</a></body></html>';
  return { hub: hub, headlines: headlines, vulns: vulns, cves: cves };
})();

test('T-1160 every hub verdict passes on a hub that meets D2 to D8 and fails on its own damage (small fixture)', function () {
  exercise('fixture', SYNTH);
});

test('T-1160 hub verdicts over the real built Wire (HL_WIRE_SITE): each passes, each fails on its damage', function (t) {
  var dir = process.env.HL_WIRE_SITE;
  if (!dir) { t.skip('NOT CHECKED: set HL_WIRE_SITE to a built _site (hub plus the three pages) to run the verdicts over the real build'); return; }
  exercise('built site', pagesFrom(dir));
});

test('T-1160 the hub explainer verdict is pinned by its stable parts: a rewording that keeps them passes, a missing page name or a long text fails', function () {
  var x = factsOf(SYNTH);
  var p = probeOf(x.f);
  p.callout.text = 'Changed wording about Headlines, nKEVs and CVEs. ' + HUB.EXPLAINER_END;
  assert.equal(HUB.hubVerdicts(p, x.F).explainer.ok, true, 'Joseph may reword it');
  p.callout.text = 'Headlines and nKEVs only. ' + HUB.EXPLAINER_END;
  assert.equal(HUB.hubVerdicts(p, x.F).explainer.ok, false, 'a page name missing');
  p.callout.text = new Array(100).join('Headlines nKEVs CVEs. ') + HUB.EXPLAINER_END;
  assert.equal(HUB.hubVerdicts(p, x.F).explainer.ok, false, 'not concise (D4)');
});

test('T-1160 the hub with no research item passes the order check on its news alone and says so (D6: no fallback)', function () {
  var pages = Object.assign({}, SYNTH, { hub: SYNTH.hub.replace('data-kind="research"', 'data-kind="news"') });
  var x = factsOf(pages);
  var v = HUB.hubVerdicts(probeOf(x.f), x.F).order;
  assert.equal(v.ok, true);
  assert.match(v.detail, /no research item in the window/);
});

/* The strip verdicts: the collapsed state and the state after the "All N" click, as the gate probes them around a real click. */
test('T-1160 collapsedVerdict and revealedVerdict pass on the right states and fail on the wrong ones', function () {
  var collapsed = { present: true, links: 5, label: 23, btn: true, btnShown: true, btnText: 'All 23 priority', line: 'Showing 478 of 478' };
  assert.equal(HUB.collapsedVerdict(collapsed, 23, 'priority', true).ok, true);
  assert.equal(HUB.collapsedVerdict(Object.assign({}, collapsed, { btnShown: false }), 23, 'priority', true).ok, false, 'button not shown');
  assert.equal(HUB.collapsedVerdict(Object.assign({}, collapsed, { btn: false }), 23, 'priority', true).ok, false, 'no button');
  assert.equal(HUB.collapsedVerdict(Object.assign({}, collapsed, { links: 23 }), 23, 'priority', true).ok, false, 'not collapsed: every link is drawn');
  assert.equal(HUB.collapsedVerdict(Object.assign({}, collapsed, { btnText: 'All 22 priority' }), 23, 'priority', true).ok, false, 'button names the wrong N');
  assert.equal(HUB.collapsedVerdict({ present: false }, 23, 'priority', true).ok, false, 'no strip');
  var picks = { present: true, links: 3, label: 3, btn: true, btnShown: true, btnText: 'All 51 picks', line: '' };
  assert.equal(HUB.collapsedVerdict(picks, 51, 'picks', false).ok, true, 'the CVE strip labels the top picks, not the total');
  assert.equal(HUB.collapsedVerdict(Object.assign({}, picks, { label: 9 }), 51, 'picks', false).ok, false);
  var after = { line: 'Showing 23 of 478' };
  assert.equal(HUB.revealedVerdict(after, 23, 23, 23, 478).ok, true);
  assert.equal(HUB.revealedVerdict(after, 478, 23, 23, 478).ok, false, 'the state before the click is not the state after it');
  assert.equal(HUB.revealedVerdict(after, 22, 23, 23, 478).ok, false, 'a row short');
  assert.equal(HUB.revealedVerdict({ line: 'Showing 478 of 478' }, 23, 23, 23, 478).ok, false, 'the count line must say so');
});

test('T-1160 the gate gives every hub verdict a control row, and the Priority strips theirs', function () {
  var src = fs.readFileSync(path.join(__dirname, '..', 'check-browser-wire.js'), 'utf8');
  Object.keys(DAMAGE).forEach(function (k) {
    assert.ok(new RegExp("\\['" + k + "', '[^']+', ").test(src), 'HUB_CONTROLS holds a damage case for ' + k);
  });
  assert.ok(/chk\('control: the ' \+ SP\.name \+ ' before the click fails the "after the click" check'/.test(src), 'strip: the before-click control');
  assert.ok(/chk\('control: the ' \+ SP\.name \+ ' with its "All N" button removed fails the collapsed check'/.test(src), 'strip: the button-removed control');
  ['a landing checked against the wrong page', 'a link that did forward fails the stay-on-the-hub', 'an old anchor that names a row the page does not have', 'a forward that leaves a query filter unapplied', 'a /wire/ address that names nothing old', 'an anchor naming no row fails the deep-link'].forEach(function (c) {
    assert.ok(src.indexOf(c) > -1, 'the forwarding and landing control "' + c + '" is in the gate');
  });
});

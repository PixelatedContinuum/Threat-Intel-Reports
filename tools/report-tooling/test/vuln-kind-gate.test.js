'use strict';
/* T-0721 P4d: the real-browser gate (check-browser-report.js) judges a vulnerability research page on its own tab vocabulary
   (overview, defend, findings, method, disclosure, confidence) and a threat page exactly as before. The rows that read the tab that
   holds the chronology and the detection guidance read `timeline` and `indicators` on a threat report and `disclosure` and `defend`
   on this kind; a row with no meaning for the kind is NOT APPLICABLE, a fourth state that is not a PASS. jsdom runs the real
   hl-report-tabs.js and the gate's own page functions (the strings the gate sends to the browser). Every change has a known
   positive (the vulnerability research page, read with its kind) and a known negative (the same page read as a threat page, which
   is what the gate did before: it finds no chronology, no detection sentence and one fact), and a threat fixture that must read
   as it always did. The tab order is checked here too: defend before findings. */
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');
const script = fs.readFileSync(path.join(__dirname, '../../../assets/js/hl-report-tabs.js'), 'utf8');
const G = require('../check-browser-report.js');
const CT = require('../check-tabs.js');

const json = (v) => JSON.parse(JSON.stringify(v));
const VULN_HEADER = [
  '<p><strong>Advisory:</strong> Four vulnerabilities in ExampleServer 4: CVE-2026-1001, CVE-2026-1002, CVE-2026-1003, CVE-2026-1004<br />',
  '<strong>Fixed In:</strong> 9.20, released December 10, 2026<br />',
  '<strong>Tested Vulnerable:</strong> 9.19<br />',
  '<strong>Last Updated:</strong> December 10, 2026<br />',
  '<strong>Highest Severity:</strong> CRITICAL</p>',
  '<blockquote><p><strong>How severity is set here:</strong> each finding carries its own CVSS 3.1 score. The header gives the most severe, 9.8 by the vendor.</p></blockquote>'
].join('\n');
const FINDING = (n, mine, theirs) => '<h3 id="f' + n + '">6.' + n + ' Finding ' + n + '</h3><p>Cause.</p><p>I scored it ' + mine + ' and the vendor scored it ' + theirs + '.</p>';
const VULN_SECTIONS = (findingsFirst) => {
  const defend = '<h2 class="hl-tab-defend" id="s2">2. What Defenders Should Do</h2><p>Upgrade.</p>' +
    '<h2 class="hl-tab-defend" id="s3">3. Detection and Hunting Rules</h2><p>This page carries 4 rules: 4 Sigma (2 detection, 2 hunting).</p>';
  const findings = '<h2 class="hl-tab-findings" id="s4">4. The Findings</h2><p>Intro.</p>' + [FINDING(1, '9.1', '9.8'), FINDING(2, '7.1', '8.1'), FINDING(3, '4.3', '5.4'), FINDING(4, '4.3', '4.3')].join('');
  return '<h2 class="hl-tab-overview" id="s1">1. Executive Summary</h2><p>The bottom line.</p>' + (findingsFirst ? findings + defend : defend + findings) +
    '<h2 class="hl-tab-method" id="s5">5. How the Audit Ran</h2><p>Method.</p>' +
    '<h2 class="hl-tab-disclosure" id="s6">6. Disclosure Timeline</h2><table><thead><tr><th>Date (UTC)</th><th>Observation</th></tr></thead><tbody><tr><td>2026-11-24</td><td>I reported them.</td></tr><tr><td>2026-12-10</td><td>The fix shipped.</td></tr></tbody></table>' +
    '<h2 class="hl-tab-confidence" id="s7">7. Confidence Summary</h2><p>Confidence.</p>';
};
const THREAT_HEADER = [
  '<p><strong>Campaign Identifier:</strong> Example-Campaign-198.51.100.7<br />',
  '<strong>Last Updated:</strong> June 1, 2026<br />',
  '<strong>Threat Level:</strong> HIGH</p>'
].join('\n');
const THREAT_SECTIONS = '<h2 class="hl-tab-overview" id="t1">1. Executive Summary</h2><p>The bottom line.</p>' +
  '<h2 class="hl-tab-timeline" id="t2">2. Timeline</h2><table><thead><tr><th>Date</th><th>Observation</th></tr></thead><tbody><tr><td>2026-05-01</td><td>First seen.</td></tr><tr><td>2026-05-04</td><td>Removed.</td></tr><tr><td>2026-05-09</td><td>Back.</td></tr></tbody></table>' +
  '<h2 class="hl-tab-indicators" id="t3">3. Detection and Hunting Rules</h2><p>This page carries 6 rules: 6 Sigma (4 detection, 2 hunting).</p>';
function build(header, sections) {
  const dom = new JSDOM('<div class="hl-post-header"><div class="hl-post-header__eyebrow"></div></div><div class="hl-report-page hl-figs-inline"><div class="hl-post-content">' + header + sections + '</div></div>',
    { url: 'https://example.test/report/', runScripts: 'outside-only' });
  const w = dom.window; w.matchMedia = () => ({ matches: false, addEventListener() {} }); w.ResizeObserver = class { observe() {} }; w.HTMLElement.prototype.scrollIntoView = function () {};
  w.eval(script);
  assert.ok(w.document.documentElement.classList.contains('hl-rv-ready'), 'the script enhanced the page');
  return w;
}

test('the kind is read the way the page reads it: one vulnerability-only token in the built tabs makes it that kind', () => {
  assert.equal(G.kindOfTokens(['overview', 'defend', 'findings', 'confidence']), 'vuln');
  assert.equal(G.kindOfTokens(['overview', 'disclosure']), 'vuln');
  assert.equal(G.kindOfTokens(['overview', 'victims', 'chain', 'timeline', 'attribution', 'indicators', 'confidence']), 'threat');
  assert.equal(G.kindOfTokens(['overview', 'confidence']), 'threat', 'the two shared tokens alone read as a threat report, as in the page script');
  assert.deepEqual([G.KIND_TABS.vuln.ind, G.KIND_TABS.vuln.chron], ['defend', 'disclosure']);
  assert.deepEqual([G.KIND_TABS.threat.ind, G.KIND_TABS.threat.chron], ['indicators', 'timeline']);
});

test('tab order, known positive: the gate fixes defend before findings, whatever order the report tags them in', () => {
  assert.deepEqual(G.VULN_TAB_TOKENS, ['overview', 'defend', 'findings', 'method', 'disclosure', 'confidence']);
  assert.deepEqual(G.orderedTokens(['confidence', 'findings', 'defend', 'overview']), ['overview', 'defend', 'findings', 'confidence']);
  assert.deepEqual(CT.VULN_TOKENS, G.VULN_TAB_TOKENS, 'check-tabs.js and the gate fix the same order');
  for (const findingsFirst of [false, true]) {
    const w = build(VULN_HEADER, VULN_SECTIONS(findingsFirst));
    try { assert.deepEqual([...w.document.querySelectorAll('[role=tab]')].map((t) => t.id.replace('tabbtn-', '')), ['overview', 'defend', 'findings', 'method', 'disclosure', 'confidence'], 'findings tagged ' + (findingsFirst ? 'before' : 'after') + ' defend in the document'); } finally { w.close(); }
  }
});

test('tab order, known negative: a page built in the old order (findings before defend) FAILS the gate\'s tab-set row, the new order PASSES it', () => {
  const tab = (token) => ({ token, panel: true, sections: 1, headed: 1 });
  const tags = ['overview', 'defend', 'findings', 'method', 'disclosure', 'confidence'];
  const good = G.tabSetVsReportVerdict(tags.map(tab), tags);
  assert.equal(good.ok, true);
  const old = ['overview', 'findings', 'defend', 'method', 'disclosure', 'confidence'];
  const bad = G.tabSetVsReportVerdict(old.map(tab), tags);
  assert.equal(bad.ok, false);
  assert.match(bad.detail, /built out of the fixed order/);
});

test('known positive: read with its own kind, the vulnerability research page gives the five facts the Overview draws, its chronology in Disclosure and its rule count in Defend', () => {
  const w = build(VULN_HEADER, VULN_SECTIONS(false));
  try {
    const s = json(w.eval(G.shapesExprFor(G.KIND_TABS.vuln)));
    assert.deepEqual(s.overview.tiles, ['4', 'CRITICAL', '9.20', '4', '4']);
    assert.equal(s.timeline.tab, true, 'the chronology tab exists (disclosure)');
    assert.equal(s.timeline.shape, true);
    assert.equal(s.timeline.rows, 2);
    const drawn = [...w.document.querySelectorAll('#tab-overview .hl-facts .hl-fact strong')].map((n) => n.textContent.trim());
    assert.deepEqual(drawn, s.overview.tiles, 'what the page draws is what the independent read of its source says');
    const m = json(w.eval(G.inlineExprFor(G.KIND_TABS.vuln)));
    assert.equal(m.rule, 4, 'the detection sentence is read from the defend tab');
    assert.equal(typeof m.found.chron, 'number', 'the chronology table is found in the disclosure tab');
    const placement = G.inlinePlacementVerdict(m, s);
    assert.equal(placement.ok, true, 'the figures-drawn row passes on the page read with its kind: ' + placement.detail);
    assert.match(placement.detail, /facts line/);
  } finally { w.close(); }
});

test('known negative, the state before this change: the same page read as a threat page finds no chronology, no detection sentence and one fact', () => {
  const w = build(VULN_HEADER, VULN_SECTIONS(false));
  try {
    const s = json(w.eval(G.SHAPES_EXPR));
    assert.deepEqual(s.overview.tiles, ['CRITICAL'], 'the threat reading expected one fact where the page draws five');
    assert.equal(s.timeline.shape, false);
    const m = json(w.eval(G.INLINE_EXPR));
    assert.equal(m.rule, null);
    assert.equal(m.found.chron, null);
    const old = G.inlinePlacementVerdict(m, s);
    assert.equal(old.ok, false, 'the row the real gate failed on the pgAdmin page fails here too');
    assert.match(old.detail, /rule counts are drawn but the detection sentence does not reconcile/);
    assert.match(old.detail, /the facts line reads \[4 \| CRITICAL \| 9\.20 \| 4 \| 4\], the report's tables give \[CRITICAL\]/);
  } finally { w.close(); }
});

test('threat fixture, unaffected: a threat page is read as before with the threat role, and the vulnerability research role reads none of it', () => {
  const w = build(THREAT_HEADER, THREAT_SECTIONS);
  try {
    const before = json(w.eval(G.SHAPES_EXPR));
    const withRole = json(w.eval(G.shapesExprFor(G.KIND_TABS.threat)));
    assert.deepEqual(withRole, before, 'the explicit threat role is the default reading');
    assert.equal(before.timeline.shape, true);
    assert.equal(before.timeline.rows, 3);
    assert.deepEqual(before.overview.tiles, ['HIGH', '6'], 'threat level, then the rule count read from the indicators tab');
    const m = json(w.eval(G.INLINE_EXPR));
    assert.equal(m.rule, 6);
    assert.equal(typeof m.found.chron, 'number');
    const asVuln = json(w.eval(G.shapesExprFor(G.KIND_TABS.vuln)));
    assert.equal(asVuln.timeline.shape, false, 'known negative: the vulnerability research reading finds no chronology in a threat page');
  } finally { w.close(); }
});

test('NOT APPLICABLE is a fourth state: printed as such, never a PASS, never a FAIL and never moving the exit code', () => {
  const rows = [{ name: 'a', pass: true }, { name: 'NOT APPLICABLE: b', pass: false, notApplicable: true }, { name: 'NOT CHECKED: c', pass: false, notChecked: true }, { name: 'd', pass: true }];
  const s = G.summarise(rows);
  assert.deepEqual([s.total, s.pass, s.fail, s.notChecked, s.notApplicable], [4, 2, 0, 1, 1]);
  assert.equal(s.exit, 2, 'the NOT CHECKED still decides the exit');
  const clean = G.summarise([{ name: 'a', pass: true }, { name: 'NOT APPLICABLE: b', pass: false }]);
  assert.deepEqual([clean.pass, clean.fail, clean.notChecked, clean.notApplicable, clean.exit, clean.label], [1, 0, 0, 1, 0, 'PASS']);
  const failing = G.summarise([{ name: 'a', pass: false }, { name: 'NOT APPLICABLE: b', pass: false }]);
  assert.deepEqual([failing.fail, failing.notApplicable, failing.exit], [1, 1, 1], 'a FAIL is not hidden by a NOT APPLICABLE beside it');
  const none = G.summarise([{ name: 'a', pass: true }]);
  assert.equal(none.notApplicable, 0, 'a threat run with no such row reports none');
  const lines = []; const log = console.log; console.log = (x) => lines.push(String(x));
  const keep = G.results.length;
  try { G.check('NOT APPLICABLE: the Attack chain rows', false, 'reason'); } finally { console.log = log; }
  const row = G.results.splice(keep)[0];
  assert.equal(lines[0], '   NOT APPLICABLE  the Attack chain rows');
  assert.equal(row.pass, false); assert.equal(row.notApplicable, true); assert.equal(row.notChecked, false);
});

test('the strip rows are NOT APPLICABLE only when the source tables were read and held no ATT&CK mapping: a mapping table keeps the rows running', () => {
  const none = G.attackStripVerdict({ sourceBlocks: 3, tablesRead: 4, tables: [{ index: 1, mapped: false, withId: 0 }] });
  assert.equal(none.notChecked, true); assert.equal(none.noMapping, true);
  assert.match(none.detail, /4 source table\(s\)/);
  const unread = G.attackStripVerdict({ sourceBlocks: 0, tablesRead: 0, tables: [] });
  assert.equal(unread.notChecked, true); assert.equal(unread.noMapping, undefined, 'a page with no report text is NOT CHECKED, not NOT APPLICABLE');
  const nothing = G.attackStripVerdict(null);
  assert.equal(nothing.noMapping, undefined);
});

test('the empty-tab control and the timeline fixture follow the kind', () => {
  const keep = G.setLiveTokens;
  try {
    keep(['overview', 'defend', 'findings', 'method', 'disclosure', 'confidence']);
    assert.deepEqual([G.kindTabs().emptyFrom, G.kindTabs().emptyTo, G.kindTabs().chronName], ['disclosure', 'method', 'Disclosure']);
    assert.equal(G.isVulnKind(), true);
    keep(null);
    assert.equal(G.isVulnKind(), false, 'with no tabs read the default is the threat vocabulary');
    assert.deepEqual([G.kindTabs().emptyFrom, G.kindTabs().emptyTo], ['timeline', 'chain']);
  } finally { keep(null); }
  const page = '<html><body><h2 class="hl-tab-overview">x</h2></body></html>';
  assert.match(G.timelineInjectedFixtureHtml(page, 'disclosure'), /class="hl-tab-disclosure">Fixture chronology/);
  assert.match(G.timelineInjectedFixtureHtml(page), /class="hl-tab-timeline">Fixture chronology/, 'the default is the threat tab, as before');
  const noTab = G.timelineFixturePlan('<html><body><p>no tab sections</p></body></html>', null, false, 'disclosure');
  assert.equal(noTab.kind, 'none'); assert.match(noTab.reason, /no Disclosure tab/);
  const threatNoTab = G.timelineFixturePlan('<html><body><p>x</p></body></html>', null, false);
  assert.match(threatNoTab.reason, /no Timeline tab/);
});

test('every page expression that names the chronology or detection tab takes it from the kind: no raw threat tab id reaches the browser for a vulnerability research page', () => {
  const exprs = {
    shapes: G.shapesExprFor(G.KIND_TABS.vuln), inline: G.inlineExprFor(G.KIND_TABS.vuln),
    inlineTimeline: G.inlineTimelineExprFor('disclosure'), timeline: G.timelineExprFor('disclosure')
  };
  for (const [name, e] of Object.entries(exprs)) {
    assert.doesNotMatch(e, /#tab-(timeline|indicators)\b/, name + ' names a threat-only tab id');
    assert.doesNotMatch(e, /tabs\.timeline\b|pick\('timeline'|pick\('indicators'/, name + ' reads a threat-only tab by name');
  }
  assert.match(exprs.timeline, /#tab-disclosure \.hl-rv-source table/);
  assert.match(G.timelineExprFor('timeline'), /#tab-timeline \.hl-rv-source table/, 'the threat reading is unchanged');
  assert.equal(G.TIMELINE_EXPR, G.timelineExprFor('timeline'));
  assert.equal(G.INLINE_TIMELINE_EXPR, G.inlineTimelineExprFor('timeline'));
  assert.equal(G.SHAPES_EXPR, G.shapesExprFor(G.KIND_TABS.threat));
  assert.equal(G.INLINE_EXPR, G.inlineExprFor(G.KIND_TABS.threat));
});

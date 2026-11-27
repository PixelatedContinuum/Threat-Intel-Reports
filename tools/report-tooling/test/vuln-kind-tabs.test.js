'use strict';
/* T-0721 P4c: the vulnerability research report kind on the tabbed layout (report-structure-template, "Vulnerability research
   reports"). Its own six tab tokens (overview and confidence are shared; findings, defend, method and disclosure are its alone),
   its own dashboard tiles (CVE IDs, highest severity with its CVSS figure, fixed version, findings by CVSS band, detection rules),
   and the scoping both ways: a threat report cannot tag the four, and this kind cannot tag the five threat-only tokens.
   jsdom runs the real hl-report-tabs.js; check-tabs.js and propose-tabs.js are called on the markdown. The known positive is the
   header block and the findings shape of threat-intel-vault/reports/pgadmin4-four-cves-2026/index.md with CVE IDs and a version
   filled in (the report itself still carries placeholders until the vendor's release); known negatives are the same page with the
   placeholders empty (what Liquid renders them as), a finding with no score, and a threat report. */
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');
const script = fs.readFileSync(path.join(__dirname, '../../../assets/js/hl-report-tabs.js'), 'utf8');
const CT = require('../check-tabs.js');
const PT = require('../propose-tabs.js');

const txt = (n) => (n ? n.textContent : '').replace(/\s+/g, ' ').trim();
const HEADER = (cves, fixed) => [
  '<p><strong>Advisory:</strong> Four vulnerabilities in ExampleServer 4: ' + cves + '<br />',
  '<strong>Fixed In:</strong> ' + fixed + '<br />',
  '<strong>Tested Vulnerable:</strong> 9.19 and the main branch<br />',
  '<strong>Credit:</strong> Someone<br />',
  '<strong>Last Updated:</strong> December 10, 2026<br />',
  '<strong>Highest Severity:</strong> CRITICAL</p>',
  '<blockquote><p><strong>How severity is set here:</strong> each finding carries its own CVSS 3.1 score. The header gives the most severe, the first finding (9.8 by the vendor, 9.1 by mine). The others are High 8.1 and Medium 5.4 and 4.3.</p></blockquote>'
].join('\n');
const FINDING = (n, mine, theirs) => '<h3 id="f' + n + '">6.' + n + ' Finding ' + n + '</h3><p>Cause.</p>' +
  (mine === null ? '<p>No score was written for this one.</p>' : '<p>I scored it ' + mine + ' (<code>AV:N</code>) and the vendor scored it ' + theirs + ' (<code>AV:N</code>).</p>');
const SECTIONS = (opts) => {
  opts = opts || {};
  const f = opts.findings || [FINDING(1, '9.1', '9.8'), FINDING(2, '7.1', '8.1'), FINDING(3, '4.3', '5.4'), FINDING(4, '4.3', '4.3')];
  return '<h2 class="hl-tab-overview" id="s1">1. Executive Summary</h2><p>The bottom line.</p>' +
    '<h2 class="hl-tab-defend" id="s2">2. What Defenders Should Do</h2><p>Upgrade.</p>' +
    '<h2 class="hl-tab-defend" id="s3">3. Detection and Hunting Rules</h2><p>This page carries 4 rules: 4 Sigma (2 detection, 2 hunting).</p>' +
    '<h2 class="hl-tab-' + (opts.findingsTab || 'findings') + '" id="s4">4. The Findings</h2><p>Intro.</p>' + f.join('') +
    '<h2 class="hl-tab-method" id="s5">5. How the Audit Ran</h2><p>Method.</p>' +
    '<h2 class="hl-tab-disclosure" id="s6">6. Disclosure Timeline</h2><table><thead><tr><th>Date (UTC)</th><th>Observation</th></tr></thead><tbody><tr><td>2026-11-24</td><td>I reported them.</td></tr><tr><td>2026-12-10</td><td>The vendor released.</td></tr></tbody></table>' +
    '<h2 class="hl-tab-confidence" id="s7">7. Confidence Summary</h2><p>Confidence.</p>';
};
function build(header, sections, opts) {
  opts = opts || {};
  const dom = new JSDOM('<div class="hl-post-header"><div class="hl-post-header__eyebrow"></div></div><div class="hl-report-page' + (opts.dashboard ? '' : ' hl-figs-inline') + '"><div class="hl-post-content">' + header + sections + '</div></div>' +
    (opts.siteData ? '<script type="application/json" id="hl-report-site-data">' + JSON.stringify(opts.siteData) + '</script>' : ''),
    { url: 'https://example.test/report/', runScripts: 'outside-only' });
  const w = dom.window; w.matchMedia = () => ({ matches: false, addEventListener() {} }); w.ResizeObserver = class { observe() {} }; w.HTMLElement.prototype.scrollIntoView = function () {};
  w.eval(script);
  return { w, d: w.document, ready: w.document.documentElement.classList.contains('hl-rv-ready') };
}
const CVES = 'CVE-2026-1001, CVE-2026-1002, CVE-2026-1003, CVE-2026-1004';

test('known positive: a vulnerability research page builds exactly its six tabs, in order, with its own names', () => {
  const f = build(HEADER(CVES, '9.20, released December 10, 2026'), SECTIONS());
  try {
    assert.ok(f.ready, 'the script enhanced the page');
    const ids = [...f.d.querySelectorAll('[role=tab]')].map((t) => t.id);
    assert.deepEqual(ids, ['tabbtn-overview', 'tabbtn-defend', 'tabbtn-findings', 'tabbtn-method', 'tabbtn-disclosure', 'tabbtn-confidence']);
    assert.deepEqual([...f.d.querySelectorAll('[role=tab] .hl-rv-tab-full')].map(txt), ['Overview', 'Defend and detect', 'The findings', 'How it was found', 'Disclosure', 'Confidence and gaps']);
    assert.equal(f.d.querySelectorAll('[role=tab] svg').length, 6, 'each tab has its icon');
    assert.equal(f.d.querySelector('#tab-findings').querySelectorAll('h2').length >= 1, true, 'the findings section sits in the findings panel');
  } finally { f.w.close(); }
});

test('known positive: the Overview facts line draws CVE IDs, highest severity with its CVSS figure, the fixed version, the findings by CVSS band and nothing from a threat report', () => {
  const f = build(HEADER(CVES, '9.20, released December 10, 2026'), SECTIONS());
  try {
    const facts = [...f.d.querySelectorAll('.hl-fact')];
    const by = (k) => facts.find((x) => x.dataset.rvTile === k);
    assert.equal(txt(by('cves').querySelector('strong')), '4');
    assert.equal(txt(by('cves').querySelector('.hl-fact-l')), 'CVE IDs');
    assert.equal(txt(by('threat').querySelector('strong')), 'CRITICAL');
    assert.equal(txt(by('threat').querySelector('.hl-fact-l')), 'highest severity');
    assert.equal(by('threat').dataset.rvLevel, 'critical');
    assert.equal(txt(by('fixed').querySelector('strong')), '9.20');
    assert.equal(txt(by('findings').querySelector('strong')), '4');
    assert.equal(facts.filter((x) => ['inside', 'techniques', 'procedures', 'iocs', 'risk', 'window'].includes(x.dataset.rvTile)).length, 0, 'no victims, ATT&CK, IOC, risk or window tile');
    assert.match(by('findings').title, /4 findings \(1 critical, 1 high, 2 medium\)\. How counted: .*last "scored it N\.N"/);
    // P5d-B F4: the default (inline) layout carries the same two sub-lines the dashboard tile does, in a span of its own so .hl-fact-l is still the label
    assert.equal(txt(by('threat').querySelector('.hl-fact-sub')), '(CVSS 9.8)');
    assert.equal(txt(by('findings').querySelector('.hl-fact-sub')), '(1 critical, 1 high, 2 medium)');
    assert.equal(txt(by('findings')), '4 findings (1 critical, 1 high, 2 medium)');
    assert.equal(txt(by('threat')), 'CRITICAL highest severity (CVSS 9.8)');
    assert.equal(by('cves').querySelector('.hl-fact-sub'), null, 'a tile with no sub-line draws none');
    assert.equal(by('fixed').querySelector('.hl-fact-sub'), null);
  } finally { f.w.close(); }
});

test('P5d-B F4: the inline and dashboard layouts state the same CVSS figure and band split; a finding without a score gives no split inline, as on the dashboard', () => {
  const grab = (o, scored) => { const f = build(HEADER(CVES, '9.20, released December 10, 2026'), SECTIONS(scored), o); try {
    return { cvss: o.dashboard ? txt(f.d.querySelector('.hl-rv-tile[data-rv-tile=threat] .hl-rv-tile-sub')) : txt(f.d.querySelector('.hl-fact[data-rv-tile=threat] .hl-fact-sub')),
      bands: o.dashboard ? txt(f.d.querySelector('.hl-rv-tile[data-rv-tile=findings] .hl-rv-tile-sub')) : txt(f.d.querySelector('.hl-fact[data-rv-tile=findings] .hl-fact-sub')) }; } finally { f.w.close(); } };
  const inl = grab({}), dash = grab({ dashboard: true });
  assert.match(inl.cvss, /CVSS 9\.8/); assert.match(dash.cvss, /CVSS 9\.8/); assert.equal(inl.bands, '(' + dash.bands + ')');
  const part = { findings: [FINDING(1, '9.1', '9.8'), FINDING(2, null, null)] };
  const f = build(HEADER(CVES, '9.20, released December 10, 2026'), SECTIONS(part));
  try { assert.equal(f.d.querySelector('.hl-fact[data-rv-tile=findings] .hl-fact-sub'), null, 'control: a finding with no score, no split inline, as on the dashboard'); assert.equal(txt(f.d.querySelector('.hl-fact[data-rv-tile=findings]')), '2 findings'); } finally { f.w.close(); }
});

test('dashboard layout: the tiles carry the CVSS sub-line, the fixed-version sub-line and the findings split by band', () => {
  const f = build(HEADER(CVES, '9.20, released December 10, 2026'), SECTIONS(), { dashboard: true });
  try {
    const tile = (k) => f.d.querySelector('.hl-rv-tile[data-rv-tile=' + k + ']');
    assert.match(txt(tile('threat').querySelector('.hl-rv-tile-sub')), /CVSS 9\.8 in the severity note/);
    assert.match(txt(tile('fixed').querySelector('.hl-rv-tile-sub')), /released December 10, 2026/);
    assert.equal(txt(tile('findings').querySelector('.hl-rv-tile-sub')), '1 critical, 1 high, 2 medium');
    assert.equal(txt(tile('cves').querySelector('strong')), '4');
    assert.equal(tile('cves').getAttribute('href'), null, 'the CVE tile is not a link (no destination tab)');
  } finally { f.w.close(); }
});

test('known negative: placeholders that Liquid rendered empty draw no CVE tile and no fixed-version tile, and the tiles that have a source remain', () => {
  const f = build(HEADER(', , , ', ', released '), SECTIONS());
  try {
    const kinds = [...f.d.querySelectorAll('.hl-fact')].map((x) => x.dataset.rvTile);
    assert.equal(kinds.includes('cves'), false);
    assert.equal(kinds.includes('fixed'), false);
    assert.equal(kinds.includes('threat'), true);
    assert.equal(kinds.includes('findings'), true);
  } finally { f.w.close(); }
});

test('known negative: a finding that states no score gets the count but no band split, and the note says how many state one', () => {
  const f = build(HEADER(CVES, '9.20, released December 10, 2026'), SECTIONS({ findings: [FINDING(1, '9.1', '9.8'), FINDING(2, null, null)] }), { dashboard: true });
  try {
    const t = f.d.querySelector('.hl-rv-tile[data-rv-tile=findings]');
    assert.equal(txt(t.querySelector('strong')), '2');
    assert.equal(t.querySelector('.hl-rv-tile-sub'), null);
    assert.match(txt(f.d.querySelector('.hl-rv-tile-note')) + [...f.d.querySelectorAll('.hl-rv-tile-note')].map(txt).join(' '), /1 of 2 state a score/);
  } finally { f.w.close(); }
});

test('a rule count with no detection paragraph is read from the page\'s own rule manifest (site data), and drawn only from it', () => {
  const sections = SECTIONS().replace('<p>This page carries 4 rules: 4 Sigma (2 detection, 2 hunting).</p>', '<p>Rules follow.</p>');
  const withData = build(HEADER(CVES, '9.20'), sections, { siteData: { rules: { total: 4, sigma: 4, detection: 2, hunting: 2 }, detection_page: '/hunting-detections/x-detections/' } });
  const without = build(HEADER(CVES, '9.20'), sections);
  try {
    const r = [...withData.d.querySelectorAll('.hl-fact')].find((x) => /^(rules|drules)$/.test(x.dataset.rvTile));
    assert.equal(txt(r.querySelector('strong')), '4');
    assert.equal([...without.d.querySelectorAll('.hl-fact')].some((x) => /^(rules|drules)$/.test(x.dataset.rvTile)), false);
  } finally { withData.w.close(); without.w.close(); }
});

test('the disclosure tab draws the event timeline from its Date / Observation table, and the defend tab the rule figure from its detection paragraph', () => {
  const f = build(HEADER(CVES, '9.20'), SECTIONS());
  try {
    assert.ok(f.d.querySelector('#tab-disclosure .hl-fig'), 'a figure sits in the disclosure panel');
    assert.match(txt(f.d.querySelector('#tab-disclosure .hl-fig-title')), /Event timeline/);
    assert.match(txt(f.d.querySelector('#tab-defend .hl-fig')), /Detection rules by engine/);
  } finally { f.w.close(); }
});

test('scoping, vulnerability research side: a page that tags a threat-only token alongside findings keeps the complete article, no tabs', () => {
  const f = build(HEADER(CVES, '9.20'), SECTIONS().replace('hl-tab-method', 'hl-tab-victims'));
  try { assert.equal(f.ready, false); assert.equal(f.d.querySelectorAll('[role=tab]').length, 0); } finally { f.w.close(); }
});

test('scoping, threat side: a threat report that tags findings builds no tabs either, while the same threat report with threat tokens still builds seven', () => {
  const threat = '<h2 class="hl-tab-overview" id="a">1. Summary</h2><p>x</p><h2 class="hl-tab-chain" id="b">2. Chain</h2><p>y</p><h2 class="hl-tab-victims" id="c">3. Victims</h2><p>z</p>';
  const THREAT_HDR = '<p><strong>Campaign Identifier:</strong> X-1<br />\n<strong>Last Updated:</strong> June 1, 2026<br />\n<strong>Threat Level:</strong> HIGH</p>';
  const ok = build(THREAT_HDR, threat);
  const bad = build(THREAT_HDR, threat.replace('hl-tab-chain', 'hl-tab-findings'));
  try {
    assert.equal(ok.ready, true);
    assert.deepEqual([...ok.d.querySelectorAll('[role=tab]')].map((t) => t.id), ['tabbtn-overview', 'tabbtn-victims', 'tabbtn-chain']);
    assert.equal(ok.d.querySelector('.hl-fact[data-rv-tile=cves]'), null, 'no vulnerability tile on a threat report');
    assert.equal(ok.d.querySelector('.hl-fact[data-rv-tile=threat]') !== null, true, 'the threat report keeps its threat-level tile');
    assert.equal(bad.ready, false, 'the vulnerability-only token does not make a threat report tabbed');
  } finally { ok.w.close(); bad.w.close(); }
});

// ---- check-tabs.js ----------------------------------------------------------------------------------------------

const MD = (header, tabs) => header + '\n\n' + tabs.map((t, i) => '## ' + (i + 1) + '. Section ' + (i + 1) + '\n{: .hl-tier-1}\n{: .hl-tab-' + t + '}\n\nText.\n').join('\n');
const ADV = '---\ntitle: t\n---\n\n**Advisory:** x<br>\n**Fixed In:** 1<br>\n**Tested Vulnerable:** 1<br>\n**Credit:** y<br>\n**Last Updated:** June 1, 2026<br>\n**Highest Severity:** HIGH\n';
const THR = '---\ntitle: t\n---\n\n**Campaign Identifier:** X<br>\n**Last Updated:** June 1, 2026<br>\n**Threat Level:** HIGH\n';

test('check-tabs: the kind is read from the Advisory line, and only from it', () => {
  assert.equal(CT.kindOf(ADV), 'vulnerability research');
  assert.equal(CT.kindOf(THR), 'threat');
  assert.equal(CT.kindOf('---\ntitle: t\n---\n\n' + 'filler\n'.repeat(50) + '**Advisory:** late\n'), 'threat', 'an Advisory line 50 lines down is not the header block');
});

test('check-tabs: known positive, a vulnerability research report with all six tokens PASSES and counts each', () => {
  const r = CT.checkMarkdown(MD(ADV, ['overview', 'findings', 'defend', 'method', 'disclosure', 'confidence']), 'v', { require: true });
  assert.equal(r.status, 'PASS');
  assert.equal(r.kind, 'vulnerability research');
  assert.deepEqual(r.byTab, { overview: 1, findings: 1, defend: 1, method: 1, disclosure: 1, confidence: 1 });
});

test('check-tabs: a vulnerability research report that tags a threat-only token FAILS and names the kind the token belongs to', () => {
  for (const tok of CT.THREAT_ONLY) {
    const r = CT.checkMarkdown(MD(ADV, ['overview', tok]), 'v', { require: true });
    assert.equal(r.status, 'FAIL', tok);
    assert.match(r.problems.join(' '), new RegExp('"' + tok + '" belongs to threat reports'));
  }
});

test('check-tabs: a threat report that tags a vulnerability-only token FAILS and says it has no Advisory header', () => {
  for (const tok of CT.VULN_ONLY) {
    const r = CT.checkMarkdown(MD(THR, ['overview', tok]), 'v', { require: true });
    assert.equal(r.status, 'FAIL', tok);
    assert.match(r.problems.join(' '), new RegExp('"' + tok + '" belongs to vulnerability research reports'));
    assert.match(r.problems.join(' '), /no \*\*Advisory:\*\* header/);
  }
});

test('check-tabs control: a threat report with the seven threat tokens still PASSES with its seven-token count, unchanged', () => {
  const r = CT.checkMarkdown(MD(THR, CT.TOKENS), 'v', { require: true });
  assert.equal(r.status, 'PASS');
  assert.equal(r.kind, 'threat');
  assert.deepEqual(Object.keys(r.byTab), CT.TOKENS);
  assert.deepEqual(CT.TOKENS, ['overview', 'victims', 'chain', 'timeline', 'attribution', 'indicators', 'confidence']);
});

test('check-tabs: the rendered page (DOM path) reads the kind from its tokens', () => {
  const mk = (cls) => new JSDOM('<div class="hl-post-content">' + cls.map((c, i) => '<h2 class="hl-tab-' + c + '" id="h' + i + '">H' + i + '</h2>').join('') + '</div>').window.document;
  assert.equal(CT.checkDom(mk(['overview', 'findings', 'confidence']), 'd').status, 'PASS');
  assert.equal(CT.checkDom(mk(['overview', 'findings', 'victims']), 'd').status, 'FAIL');
  assert.equal(CT.checkDom(mk(['overview', 'chain', 'confidence']), 'd').status, 'PASS');
});

// ---- propose-tabs.js --------------------------------------------------------------------------------------------

test('propose-tabs: the pgAdmin report\'s eleven headings are proposed onto the six tokens by name, and no threat-only token appears', () => {
  const heads = ['Executive Summary', 'Who Is Affected', 'Why It Matters', 'What Defenders Should Do', 'Detection and Hunting Rules', 'The Four Findings',
    'How the Audit Ran', 'Disclosure Timeline', 'Where My Scoring Came Out Low', 'Confidence Summary and What I Did Not Test', 'Credit and Thanks'];
  const md = ADV + '\n' + heads.map((h, i) => '## ' + (i + 1) + '. ' + h + '\n{: .hl-tier-1}\n\nText.\n').join('\n');
  const want = ['overview', 'overview', 'overview', 'defend', 'defend', 'findings', 'method', 'disclosure', 'confidence', 'confidence', 'disclosure'];
  const got = PT.proposeFor(md).map((p) => p.tab);
  assert.deepEqual(got, want);
});

test('propose-tabs control: the same headings under a threat header still go through the threat rules, so "Detection and Hunting Rules" is not defend', () => {
  const md = THR + '\n## 1. Executive Summary\n{: .hl-tier-1}\n\nx\n\n## 2. Detection and Hunting Rules\n{: .hl-tier-1}\n\ny\n';
  const got = PT.proposeFor(md).map((p) => p.tab);
  assert.equal(got[0], 'overview');
  assert.notEqual(got[1], 'defend');
});

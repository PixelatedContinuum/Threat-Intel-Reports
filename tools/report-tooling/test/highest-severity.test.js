'use strict';
/* T-0721 P4b: a vulnerability research report carries "Highest Severity: X" where a threat report carries "Threat Level: X"
   (report-structure-template, "Vulnerability research reports"). The layout (hl-report-tabs.js) and the browser gate
   (check-browser-report.js) read the two lines the same way: the masthead badge, the Overview tile and its colour, labelled by the line it came
   from. jsdom runs the real script. The known positive is the header block of threat-intel-vault/reports/pgadmin4-four-cves-2026/index.md,
   rendered by kramdown (the site's own Markdown engine), so the fixture is the page the real report produces and not a hand-written
   stand-in; the known negatives are a report with neither line and the same report as a threat report. */
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');
const script = fs.readFileSync(path.join(__dirname, '../../../assets/js/hl-report-tabs.js'), 'utf8');
const G = require('../check-browser-report.js');

const txt = (n) => (n ? n.textContent : '').replace(/\s+/g, ' ').trim();
/* kramdown output of the pgAdmin header block, verbatim from the render (the <br /> is followed by a newline, as kramdown writes it) */
const ADVISORY_HEADER = [
  '<p><strong>Advisory:</strong> Four vulnerabilities in pgAdmin 4 server mode: {{CVE-F-03}}, {{CVE-F-01}}, {{CVE-F-04}}, {{CVE-F-02}}<br />',
  '<strong>Fixed In:</strong> {{FIXED_VERSION}}, released {{RELEASE_DATE}}<br />',
  '<strong>Tested Vulnerable:</strong> 9.19 and the main branch at commit <code>ccabf7e</code>; earlier releases not tested<br />',
  '<strong>Credit:</strong> Joseph Harrison of The Hunter’s Ledger<br />',
  '<strong>Last Updated:</strong> {{RELEASE_DATE}}<br />',
  '<strong>Highest Severity:</strong> CRITICAL</p>',
  '<blockquote><p><strong>How severity is set here:</strong> each finding carries its own CVSS 3.1 score. The header gives the most severe of the four (9.8 by pgAdmin).</p></blockquote>'
].join('\n');
const THREAT_HEADER = [
  '<p><strong>Campaign Identifier:</strong> Example-Campaign-198.51.100.7<br />',
  '<strong>Last Updated:</strong> June 1, 2026<br />',
  '<strong>Threat Level:</strong> HIGH</p>'
].join('\n');
const SECTIONS = '<h2 class="hl-tab-overview" id="s1">1. Executive Summary</h2><p>The bottom line.</p><h2 class="hl-tab-chain" id="s2">2. The Findings</h2><p>Findings.</p>';

/* the real tabs script over a page with the masthead eyebrow the layout provides; inline = the default tabbed layout (hl-figs-inline) */
function build(header, opts) {
  opts = opts || {};
  const dom = new JSDOM('<div class="hl-post-header"><div class="hl-post-header__eyebrow"></div></div><div class="hl-report-page' + (opts.inline ? ' hl-figs-inline' : '') + '"><div class="hl-post-content">' + header + SECTIONS + '</div></div>',
    { url: 'https://example.test/report/', runScripts: 'outside-only' });
  const w = dom.window; w.matchMedia = () => ({ matches: false, addEventListener() {} }); w.ResizeObserver = class { observe() {} }; w.HTMLElement.prototype.scrollIntoView = function () {};
  w.eval(script); assert.ok(w.document.documentElement.classList.contains('hl-rv-ready'), 'the script enhanced the page');
  return { w, d: w.document };
}
const json = (v) => JSON.parse(JSON.stringify(v));

test('control, the state before this change: the old paragraph filter does not select the Advisory header paragraph and the old Threat Level match finds no level in it', () => {
  const oldFilter = /^(Campaign Identifier|Last Updated|Threat Level):/;
  const oldMatch = /(?:^|\s)Threat Level:\s*(CRITICAL|HIGH|MEDIUM|MODERATE|LOW)\b/i;
  const f = build(ADVISORY_HEADER);
  try {
    const p = [...f.d.querySelectorAll('.hl-post-content p, .hl-rv-source p')].find((n) => /^Advisory:/.test(txt(n)));
    assert.ok(p, 'the header paragraph is on the page');
    assert.equal(oldFilter.test(txt(p)), false, 'the old filter would skip the paragraph');
    assert.equal(oldMatch.exec(txt(p)), null, 'and the old match finds no level in the header text');
  } finally { f.w.close(); }
});

test('known positive: the pgAdmin advisory header draws a Highest Severity masthead badge and a "highest severity" tile with the word CRITICAL (dashboard layout)', () => {
  const f = build(ADVISORY_HEADER);
  try {
    assert.equal(txt(f.d.querySelector('.hl-post-header__eyebrow .hl-rv-threat')), 'Highest Severity: CRITICAL');
    const tile = f.d.querySelector('.hl-rv-tile[data-rv-tile=threat]');
    assert.ok(tile, 'a severity tile is drawn');
    assert.equal(txt(tile.querySelector('strong')), 'CRITICAL');
    assert.match(txt(tile), /highest severity/);
    assert.doesNotMatch(txt(tile), /threat level/i, 'a vulnerability research report has no threat level to name');
    assert.equal(tile.dataset.rvShort, 'highest severity');
    assert.match(txt(f.d.querySelector('.hl-rv-tile-note')) + ' ' + [...f.d.querySelectorAll('.hl-rv-tile-note')].map(txt).join(' '), /The Highest Severity line at the top of the report/);
  } finally { f.w.close(); }
});

test('known positive, inline layout: the severity fact carries the level, so the stylesheet colours it, and its label reads "highest severity"', () => {
  const f = build(ADVISORY_HEADER, { inline: true });
  try {
    const fact = f.d.querySelector('.hl-fact[data-rv-tile="threat"]');
    assert.ok(fact, 'the fact is drawn');
    assert.equal(txt(fact.querySelector('strong')), 'CRITICAL');
    assert.equal(fact.dataset.rvLevel, 'critical');
    assert.equal(txt(fact.querySelector('.hl-fact-l')), 'highest severity');
    assert.match(fact.title, /CRITICAL highest severity\. How counted: The Highest Severity line/);
  } finally { f.w.close(); }
});

test('T-1402.2.2: a provisional threat level shows (provisional) on the header badge, and the tile and colour keep the bare level', () => {
  const PROVISIONAL_HEADER = THREAT_HEADER.replace('</strong> HIGH</p>', '</strong> CRITICAL (provisional)</p>');
  for (const inline of [false, true]) {
    const f = build(PROVISIONAL_HEADER, { inline });
    try {
      assert.equal(txt(f.d.querySelector('.hl-post-header__eyebrow .hl-rv-threat')), 'Threat Level: CRITICAL (provisional)');
      assert.equal(txt(f.d.querySelector(inline ? '.hl-fact[data-rv-tile="threat"] strong' : '.hl-rv-tile[data-rv-tile=threat] strong')), 'CRITICAL', 'the tile keeps the bare level');
      if (inline) assert.equal(f.d.querySelector('.hl-fact[data-rv-tile="threat"]').dataset.rvLevel, 'critical', 'the colour stays the bare level');
    } finally { f.w.close(); }
  }
});

test('T-1402.2.2 control: a plain threat level badge and tile stay bare (nothing is added)', () => {
  const f = build(THREAT_HEADER);
  try {
    assert.equal(txt(f.d.querySelector('.hl-rv-threat')), 'Threat Level: HIGH');
    assert.equal(txt(f.d.querySelector('.hl-rv-tile[data-rv-tile=threat] strong')), 'HIGH');
  } finally { f.w.close(); }
});

test('every word reads from the Highest Severity line (LOW, MEDIUM, MODERATE, HIGH, CRITICAL) and its level attribute is the same one Threat Level gives', () => {
  const levels = { LOW: 'low', MEDIUM: 'medium', MODERATE: 'medium', HIGH: 'high', CRITICAL: 'critical' };
  for (const [word, level] of Object.entries(levels)) {
    const f = build(ADVISORY_HEADER.replace('</strong> CRITICAL</p>', '</strong> ' + word + '</p>'), { inline: true });
    try {
      const fact = f.d.querySelector('.hl-fact[data-rv-tile="threat"]');
      assert.equal(txt(fact.querySelector('strong')), word);
      assert.equal(fact.dataset.rvLevel, level, word);
      assert.equal(txt(f.d.querySelector('.hl-rv-threat')), 'Highest Severity: ' + word);
    } finally { f.w.close(); }
  }
});

test('a Highest Severity word the page cannot read (SEVERE) draws no tile and no badge: nothing is invented', () => {
  const f = build(ADVISORY_HEADER.replace('</strong> CRITICAL</p>', '</strong> SEVERE</p>'), { inline: true });
  try {
    assert.equal(f.d.querySelectorAll('[data-rv-tile=threat]').length, 0);
    assert.equal(f.d.querySelectorAll('.hl-rv-threat').length, 0);
  } finally { f.w.close(); }
});

test('known negative: a report with neither line draws no severity tile and no badge', () => {
  for (const inline of [false, true]) {
    const f = build('<p><strong>Last Updated:</strong> June 1, 2026</p>', { inline });
    try {
      assert.equal(f.d.querySelectorAll('[data-rv-tile=threat]').length, 0, 'no tile (inline ' + inline + ')');
      assert.equal(f.d.querySelectorAll('.hl-rv-threat').length, 0, 'no badge (inline ' + inline + ')');
    } finally { f.w.close(); }
  }
});

test('control: a threat report is unchanged, still labelled "threat level", with the Threat Level badge and tile', () => {
  const f = build(THREAT_HEADER);
  try {
    assert.equal(txt(f.d.querySelector('.hl-rv-threat')), 'Threat Level: HIGH');
    const tile = f.d.querySelector('.hl-rv-tile[data-rv-tile=threat]');
    assert.equal(txt(tile.querySelector('strong')), 'HIGH');
    assert.match(txt(tile), /threat level/);
    assert.doesNotMatch(txt(tile), /highest severity/);
  } finally { f.w.close(); }
  const g = build(THREAT_HEADER, { inline: true });
  try { assert.equal(txt(g.d.querySelector('.hl-fact[data-rv-tile="threat"] .hl-fact-l')), 'threat level'); } finally { g.w.close(); }
});

test('the advisory header paragraph is styled as the report metadata block, as the campaign block is', () => {
  const f = build(ADVISORY_HEADER);
  try {
    const meta = [...f.d.querySelectorAll('.hl-rv-metadata')];
    assert.equal(meta.length, 1);
    assert.match(txt(meta[0]), /^Advisory: Four vulnerabilities/);
  } finally { f.w.close(); }
});

test('the browser gate reads Highest Severity as the first Overview tile, as it reads Threat Level, and reads none where there is no line', () => {
  const tilesOf = (header) => { const f = build(header, { inline: true }); try { return json(f.w.eval(G.SHAPES_EXPR)).overview.tiles; } finally { f.w.close(); } };
  assert.deepEqual(tilesOf(ADVISORY_HEADER), ['CRITICAL'], 'known positive: the pgAdmin header');
  assert.deepEqual(tilesOf(THREAT_HEADER), ['HIGH'], 'control: a Threat Level header still reads');
  assert.deepEqual(tilesOf('<p><strong>Last Updated:</strong> June 1, 2026</p>'), [], 'known negative: neither line, no tile expected');
});

test('the gate expects what the layout draws: the tile word the gate reads equals the word the page prints, for both lines', () => {
  for (const header of [ADVISORY_HEADER, THREAT_HEADER]) {
    const f = build(header, { inline: true });
    try {
      const expected = json(f.w.eval(G.SHAPES_EXPR)).overview.tiles[0];
      assert.equal(txt(f.d.querySelector('.hl-fact[data-rv-tile="threat"] strong')), expected);
    } finally { f.w.close(); }
  }
});

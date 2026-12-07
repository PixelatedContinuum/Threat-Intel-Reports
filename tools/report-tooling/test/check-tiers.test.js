'use strict';
var test = require('node:test');
var assert = require('node:assert');
var CT = require('../lib/check-tiers.js');
var JSDOM = require('jsdom').JSDOM;

var BODY = '## 1. Brief\n{: .hl-tier-1}\n\ntext\n\n## 2. Tradecraft\n{: .hl-tier-2}\n\ntext\n';
function doc(b) { return '---\ntitle: "t"\n---\n\n' + b; }

test('an unmarked report is PASS with a reason, never NOT CHECKED', function () {
  var r = CT.checkMarkdown(doc('## One\n\ntext\n\n## Two\n\ntext\n'));
  assert.strictEqual(r.status, 'PASS');
  assert.match(r.reason, /no tier markers/);
  assert.strictEqual(r.marked, 0);
});

test('a fully marked report passes and counts its tiers', function () {
  var r = CT.checkMarkdown(doc(BODY));
  assert.strictEqual(r.status, 'PASS', JSON.stringify(r.problems));
  assert.strictEqual(r.marked, 2);
  assert.deepStrictEqual(r.byTier, { 1: 1, 2: 1, 3: 0 });
});

test('partial marking FAILS and names the unmarked heading', function () {
  var r = CT.checkMarkdown(doc(BODY + '\n## 3. Teardown\n\ntext\n'));
  assert.strictEqual(r.status, 'FAIL');
  assert.match(r.problems.join(' '), /3\. Teardown/);
});

test('an unknown tier value FAILS and names it', function () {
  var r = CT.checkMarkdown(doc(BODY.replace('hl-tier-2', 'hl-tier-4')));
  assert.strictEqual(r.status, 'FAIL');
  assert.match(r.problems.join(' '), /hl-tier-4/);
});

test('no Tier 1 section FAILS, because Brief would render an empty page', function () {
  var r = CT.checkMarkdown(doc(BODY.replace('hl-tier-1', 'hl-tier-3')));
  assert.strictEqual(r.status, 'FAIL');
  assert.match(r.problems.join(' '), /Tier 1/);
});

test('a single tier throughout FAILS, because every view would be identical', function () {
  var r = CT.checkMarkdown(doc('## A\n{: .hl-tier-1}\n\nx\n\n## B\n{: .hl-tier-1}\n\nx\n'));
  assert.strictEqual(r.status, 'FAIL');
  assert.match(r.problems.join(' '), /identical/);
});

test('a same-line marker FAILS, because it applies no class and corrupts the anchor', function () {
  var r = CT.checkMarkdown(doc('## A {: .hl-tier-1}\n\nx\n\n## B\n{: .hl-tier-2}\n\nx\n'));
  assert.strictEqual(r.status, 'FAIL');
  assert.match(r.problems.join(' '), /following line/i);
});

test('the bare-brace same-line form is caught too', function () {
  var r = CT.checkMarkdown(doc('## A {.hl-tier-1}\n\nx\n\n## B\n{: .hl-tier-2}\n\nx\n'));
  assert.strictEqual(r.status, 'FAIL');
  assert.match(r.problems.join(' '), /following line/i);
});

test('headings inside fenced code are not counted', function () {
  var r = CT.checkMarkdown(doc(BODY + '\n```\n## Not A Heading\n```\n'));
  assert.strictEqual(r.status, 'PASS', JSON.stringify(r.problems));
});

test('a blank line between heading and marker is still accepted', function () {
  var r = CT.checkMarkdown(doc('## A\n\n{: .hl-tier-1}\n\nx\n\n## B\n{: .hl-tier-2}\n\nx\n'));
  assert.strictEqual(r.status, 'PASS', JSON.stringify(r.problems));
});

test('h3 markers are ignored; the switch works on chapters', function () {
  var r = CT.checkMarkdown(doc(BODY + '\n### Sub\n{: .hl-tier-3}\n\nx\n'));
  assert.strictEqual(r.status, 'PASS', JSON.stringify(r.problems));
  assert.strictEqual(r.marked, 2);
});

test('the DOM path reads the classes the site actually rendered', function () {
  var d = new JSDOM('<div class="hl-post-content">' +
    '<h2 id="a" class="hl-tier-1">A</h2><p>x</p>' +
    '<h2 id="b" class="hl-tier-2">B</h2><p>x</p></div>').window.document;
  var r = CT.checkDom(d);
  assert.strictEqual(r.status, 'PASS', JSON.stringify(r.problems));
  assert.strictEqual(r.marked, 2);
});

test('the DOM path FAILS a page where kramdown applied no class', function () {
  var d = new JSDOM('<div class="hl-post-content">' +
    '<h2 id="a" class="hl-tier-1">A</h2><p>x</p>' +
    '<h2 id="b">B</h2><p>x</p></div>').window.document;
  assert.strictEqual(CT.checkDom(d).status, 'FAIL');
});

test('an unmarked page is PASS on the DOM path too', function () {
  var d = new JSDOM('<div class="hl-post-content"><h2 id="a">A</h2><p>x</p>' +
    '<h2 id="b">B</h2></div>').window.document;
  var r = CT.checkDom(d);
  assert.strictEqual(r.status, 'PASS');
  assert.match(r.reason, /no tier markers/);
});

// --- tier SEQUENCE visibility (D24 item 2, added 2026-09-17) ---------------------------
// The gate used to check marker presence, validity, a Tier 1 and two tiers, and never the
// ORDER. INV-2026-063 ran `1,2,3,3,1,2,2,2,2,2,2,1,2,3` and passed. The sequence is now
// printed and a shape advisory is attached; neither ever changes the verdict.

var INV_SEQ = ['1', '2', '3', '3', '1', '2', '2', '2', '2', '2', '2', '1', '2', '3'];
function seqDoc(seq) {
  return seq.map(function (t, i) {
    return '## ' + (i + 1) + '. Section ' + (i + 1) + '\n{: .hl-tier-' + t + '}\n\ntext\n';
  }).join('\n');
}

test('the sequence is exposed in document order with titles', function () {
  var r = CT.checkMarkdown(doc('## A\n{: .hl-tier-1}\n\nx\n\n## B\n{: .hl-tier-2}\n\nx\n\n## C\n{: .hl-tier-3}\n\nx\n'));
  assert.strictEqual(r.status, 'PASS', JSON.stringify(r.problems));
  assert.strictEqual(r.sequence.length, 3);
  assert.deepStrictEqual(r.sequence.map(function (s) { return s.tier; }), ['1', '2', '3']);
  assert.strictEqual(r.sequence[0].text, 'A');
});

test('the INV-2026-063 sequence still PASSES but raises the early-teardown advisory', function () {
  var r = CT.checkMarkdown(doc(seqDoc(INV_SEQ)));
  assert.strictEqual(r.status, 'PASS', JSON.stringify(r.problems));
  assert.strictEqual(r.sequence.length, 14);
  assert.strictEqual(r.advisories.length, 1);
  assert.match(r.advisories[0], /first third/);
  assert.match(r.advisories[0], /Section 3/);
});

test('a Tier 3 before any Tier 2 raises the named advisory, and never a failure', function () {
  var r = CT.checkMarkdown(doc('## A\n{: .hl-tier-1}\n\nx\n\n## B\n{: .hl-tier-3}\n\nx\n\n## C\n{: .hl-tier-2}\n\nx\n'));
  assert.strictEqual(r.status, 'PASS', JSON.stringify(r.problems));
  assert.match(r.advisories.join(' '), /before any Tier 2/);
});

test('a well-ordered report carries no sequence advisory', function () {
  var r = CT.checkMarkdown(doc('## A\n{: .hl-tier-1}\n\nx\n\n## B\n{: .hl-tier-2}\n\nx\n\n## C\n{: .hl-tier-2}\n\nx\n\n## D\n{: .hl-tier-3}\n\nx\n'));
  assert.strictEqual(r.status, 'PASS', JSON.stringify(r.problems));
  assert.deepStrictEqual(r.advisories, []);
});

test('an unmarked report carries an empty sequence and no advisory', function () {
  var r = CT.checkMarkdown(doc('## A\n\nx\n\n## B\n\nx\n'));
  assert.strictEqual(r.status, 'PASS');
  assert.deepStrictEqual(r.sequence, []);
  assert.deepStrictEqual(r.advisories, []);
});

// An advisory is either applied to the report or recorded in data/tier-advisory-exceptions.json,
// so the printed list is empty or every line is explained (T-0213).
test('a recorded exception moves the advisory from advisories to accepted, with its reason', function () {
  var seq = [{ tier: '1', text: 'BLUF' }, { tier: '3', text: 'Teardown' }, { tier: '2', text: 'Reference' }];
  var fs = require('node:fs');
  var orig = fs.readFileSync;
  fs.readFileSync = function (p) {
    if (String(p).indexOf('tier-advisory-exceptions.json') !== -1) {
      return JSON.stringify({ 'demo-report': { section: 'Teardown', reason: 'intentional for the test' } });
    }
    return orig.apply(this, arguments);
  };
  try {
    var hit = CT.applyExceptions(seq, 'reports/demo-report/index.md');
    assert.deepStrictEqual(hit.advisories, []);
    assert.strictEqual(hit.accepted.length, 1);
    assert.strictEqual(hit.accepted[0].reason, 'intentional for the test');
    var other = CT.applyExceptions(seq, 'reports/another-report/index.md');
    assert.strictEqual(other.advisories.length, 1);
    assert.deepStrictEqual(other.accepted, []);
    var renamed = CT.applyExceptions([{ tier: '1', text: 'BLUF' }, { tier: '3', text: 'Renamed' }, { tier: '2', text: 'Reference' }],
      'reports/demo-report/index.md');
    assert.strictEqual(renamed.accepted.length, 0);
    assert.strictEqual(renamed.advisories.length, 2, 'the new advisory and the stale-exception note both print');
    assert.match(renamed.advisories.join(' '), /no longer matches/);
  } finally { fs.readFileSync = orig; }
});

/* T-0842 R3-07: the DOM path (the URL check after push, and check-report.js's
   post-push roll-up) never applied the accepted-exceptions file, so an advisory
   T-0213 had already reviewed printed again with no ACCEPTED line. reportKey now
   reads the /reports/<slug>/ URL shape too, and checkDom applies the exceptions
   exactly as checkMarkdown does. */
test('the DOM path applies the accepted-exceptions file too, keyed from a URL label', function () {
  var d = new JSDOM('<div class="hl-post-content">' +
    '<h2 class="hl-tier-1">BLUF</h2><p>x</p>' +
    '<h2 class="hl-tier-3">Teardown</h2><p>x</p>' +
    '<h2 class="hl-tier-2">Reference</h2><p>x</p></div>').window.document;
  var fs = require('node:fs');
  var orig = fs.readFileSync;
  fs.readFileSync = function (p) {
    if (String(p).indexOf('tier-advisory-exceptions.json') !== -1) {
      return JSON.stringify({ 'demo-report': { section: 'Teardown', reason: 'intentional for the test' } });
    }
    return orig.apply(this, arguments);
  };
  try {
    var r = CT.checkDom(d, 'https://the-hunters-ledger.com/reports/demo-report/');
    assert.deepStrictEqual(r.advisories, [], 'the accepted advisory does not print again');
    assert.strictEqual(r.accepted.length, 1);
    assert.strictEqual(r.accepted[0].reason, 'intentional for the test');
    // Control: a URL that names no recorded exception still prints the advisory.
    var other = CT.checkDom(d, 'https://the-hunters-ledger.com/reports/another-report/');
    assert.strictEqual(other.advisories.length, 1);
    assert.deepStrictEqual(other.accepted, []);
    // Control: a path label keeps working on the DOM path as before.
    assert.strictEqual(CT.checkDom(d).advisories.length, 1, 'no label: every advisory stays open');
  } finally { fs.readFileSync = orig; }
});

/* T-1070: exceptions are pinned to the tier sequence, not to a section's text. One entry
   of 32 went stale within six weeks of the T-0213 review because a defang pass changed
   its section text (T-0842 R3-01). The advisory is a statement about the shape, so the
   shape is the key; a heading rename or a defang keeps matching and a changed shape does not. */
function withExceptions(obj, fn) {
  var fs = require('node:fs');
  var orig = fs.readFileSync;
  fs.readFileSync = function (p) {
    if (String(p).indexOf('tier-advisory-exceptions.json') !== -1) return JSON.stringify(obj);
    return orig.apply(this, arguments);
  };
  try { return fn(); } finally { fs.readFileSync = orig; }
}

test('T-1070: an exception keyed on the tier sequence survives a defang or heading rename', function () {
  var entry = { 'demo-report': { section: 'Analysis of 1.2.3.4', sequence: '132', reason: 'intentional for the test' } };
  withExceptions(entry, function () {
    var defanged = CT.applyExceptions([{ tier: '1', text: 'BLUF' }, { tier: '3', text: 'Analysis of 1[.]2[.]3[.]4' },
      { tier: '2', text: 'Reference' }], 'reports/demo-report/index.md');
    assert.deepStrictEqual(defanged.advisories, [], 'a defang of the section text does not reopen the advisory');
    assert.strictEqual(defanged.accepted.length, 1);
    var renamed = CT.applyExceptions([{ tier: '1', text: 'Summary' }, { tier: '3', text: '4. Teardown' },
      { tier: '2', text: 'Appendix' }], 'reports/demo-report/index.md');
    assert.deepStrictEqual(renamed.advisories, [], 'renaming headings does not reopen the advisory');
    assert.strictEqual(renamed.accepted.length, 1);
    assert.strictEqual(renamed.accepted[0].reason, 'intentional for the test');
  });
});

test('T-1070 control: a keyed exception does not match a report whose tier sequence changed', function () {
  var entry = { 'demo-report': { section: 'Teardown', sequence: '132', reason: 'intentional for the test' } };
  withExceptions(entry, function () {
    // Same section text as recorded, but a Tier 2 section was added ahead of it: shape 1232 raises
    // no first-Tier-3-before-Tier-2 advisory, so the entry is stale and says so.
    var moved = CT.applyExceptions([{ tier: '1', text: 'BLUF' }, { tier: '2', text: 'Scope' },
      { tier: '3', text: 'Teardown' }, { tier: '2', text: 'Reference' }], 'reports/demo-report/index.md');
    assert.strictEqual(moved.accepted.length, 0);
    assert.match(moved.advisories.join(' '), /no longer matches/);
    assert.match(moved.advisories.join(' '), /tier sequence is no longer 132/);
    // A different shape that still raises an advisory (a second Tier 3 first): not accepted either.
    var other = CT.applyExceptions([{ tier: '1', text: 'BLUF' }, { tier: '3', text: 'Teardown' },
      { tier: '3', text: 'More' }, { tier: '2', text: 'Reference' }], 'reports/demo-report/index.md');
    assert.strictEqual(other.accepted.length, 0);
    assert.strictEqual(other.advisories.length, 2, 'the advisory and the stale-entry note both print');
  });
});

test('T-1070: every recorded exception carries a sequence and the live report still has it', function () {
  var fs = require('node:fs');
  var path = require('node:path');
  var ex = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'data', 'tier-advisory-exceptions.json'), 'utf8'));
  var keys = Object.keys(ex);
  assert.ok(keys.length > 0, 'denominator: the exceptions file is not empty');
  keys.forEach(function (slug) {
    assert.match(String(ex[slug].sequence), /^[0-9]+$/, slug + ' has a tier-sequence key');
    var f = path.join(__dirname, '..', '..', '..', 'reports', slug, 'index.md');
    var r = CT.checkMarkdown(fs.readFileSync(f, 'utf8'), 'reports/' + slug + '/index.md');
    assert.strictEqual(CT.sequenceKey(r.sequence), ex[slug].sequence, slug + ': the report still has the recorded shape');
    assert.strictEqual(r.accepted.length, 1, slug + ': the exception applies on the live report');
  });
});

'use strict';
/* T-0721 P7b: two gate changes for a report whose teardowns hold lists, tables and code and whose source declares no figure_nav and
   carries no glossary term.

   1. check-report-text.js --control-teardown removes a block that is there (any leaf li, td, th, dd, dt, p, pre, blockquote of
      8 words or more) when no teardown holds a paragraph of 20 words or more, and the word diff must lose exactly that block.
   2. check-browser-report.js reports NOT APPLICABLE (with its reason) for the rows "an id inside a collapsed teardown", "this report
      declares no figure-nav chips" and "this report carries no glossary marks" only when the SOURCE (or every teardown on the page)
      shows the subject is absent. A declared-but-unrendered figure_nav, a source that holds a glossary term with no mark on the page,
      a teardown that holds an id but could not be exercised, and an unreadable source all stay NOT CHECKED. That is the control: each
      NOT APPLICABLE case is paired with the near-identical input that must stay NOT CHECKED. */
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const yaml = require('js-yaml');
const { JSDOM } = require('jsdom');
const C = require('../check-report-text.js');
const G = require('../check-browser-report.js');

const TERMS = yaml.load(fs.readFileSync(path.join(__dirname, '../../../_data/glossary.yml'), 'utf8'));
const WORDS = (n) => Array.from({ length: n }, (_, i) => 'w' + i).join(' ');

function dom(html) {
  const d = new JSDOM('<div class="hl-post-content">' + html.replace(/(<\/(?:li|td|p|pre|ul|table|details|summary|div)>)/g, '$1\n') + '</div>', { runScripts: 'outside-only' });
  return d.window;
}
function wordsOf(w) { return (w.document.querySelector('.hl-post-content').textContent || '').replace(/\s+/g, ' ').trim().split(' '); }
/* Run the control on a page and report what the ordered word diff sees: the control "fires" when exactly the removed block's words are missing. */
function runControl(html) {
  const w = dom(html);
  const before = wordsOf(w);
  const del = JSON.parse(w.eval(C.DELETE_TEARDOWN_JS));
  const after = wordsOf(w);
  const d = C.diffWords(before, after);
  return { del, missing: d.missing, added: d.added };
}

// ---- check-report-text.js: the teardown control ---------------------------------------------------------------------------------

test('a teardown of a list, a table and code (no 20-word paragraph) gives the control a block, and the diff loses exactly its words', () => {
  const r = runControl('<p>Intro.</p><details class="hl-teardown"><summary>Open</summary><ul><li>' + WORDS(12) + '</li><li>short</li></ul>' +
    '<table><tr><td>cell</td><td>' + WORDS(9) + '</td></tr></table><pre>' + WORDS(10) + '</pre></details>');
  assert.equal(r.del.block, 'li', 'first leaf block in document order');
  assert.equal(r.del.words, 12);
  assert.equal(r.del.wasOpen, false);
  assert.deepEqual([r.missing, r.added], [12, 0], 'the ordered diff loses exactly the removed block');
});

test('every block type the brief names can be the removed block: li, td, p, pre', () => {
  const cases = [['li', '<ul><li>' + WORDS(9) + '</li></ul>'], ['td', '<table><tr><td>' + WORDS(9) + '</td></tr></table>'],
    ['p', '<p>' + WORDS(9) + '</p>'], ['pre', '<pre>' + WORDS(9) + '</pre>']];
  cases.forEach(([tag, inner]) => {
    const r = runControl('<details class="hl-teardown"><summary>s</summary>' + inner + '</details>');
    assert.equal(r.del.block, tag, tag);
    assert.deepEqual([r.del.words, r.missing, r.added], [9, 9, 0], tag);
  });
});

test('a paragraph of 20 words or more still wins, so a report that has one is measured exactly as before', () => {
  const r = runControl('<details class="hl-teardown"><summary>s</summary><ul><li>' + WORDS(15) + '</li></ul><p>' + WORDS(25) + '</p></details>');
  assert.equal(r.del.block, 'p');
  assert.equal(r.del.words, 25);
  assert.deepEqual([r.missing, r.added], [25, 0]);
});

test('a nested block is not removed twice over: the leaf is, and the diff loses only the leaf', () => {
  const r = runControl('<details class="hl-teardown"><summary>s</summary><ul><li>' + WORDS(8) + '\n<ul><li>' + WORDS(9) + '</li></ul></li></ul></details>');
  assert.equal(r.del.words, 9, 'the inner leaf, not the outer li that contains it');
  assert.deepEqual([r.missing, r.added], [9, 0]);
});

test('a block below the floor is not enough: a teardown of short cells is still NOT CHECKED, never a pass', () => {
  const w = dom('<details class="hl-teardown"><summary>s</summary><ul><li>' + WORDS(7) + '</li></ul><table><tr><td>a</td><td>b</td></tr></table></details>');
  const del = JSON.parse(w.eval(C.DELETE_TEARDOWN_JS));
  assert.equal(del.words, 0);
  assert.match(del.why, /1 teardown\(s\) but none holds a block .* of 8 words or more/);
});

test('a page with no teardown at all is still NOT CHECKED, with its own reason', () => {
  const del = JSON.parse(dom('<p>' + WORDS(30) + '</p><ul><li>' + WORDS(12) + '</li></ul>').eval(C.DELETE_TEARDOWN_JS));
  assert.equal(del.words, 0);
  assert.match(del.why, /no details\.hl-teardown/);
});

test('generated chrome inside a teardown is never the block removed', () => {
  const r = runControl('<details class="hl-teardown"><summary>s</summary><div data-rv-chrome><p>' + WORDS(30) + '</p><ul><li>' + WORDS(12) + '</li></ul></div>\n' +
    '<ul><li>' + WORDS(9) + ' real</li></ul></details>');
  assert.equal(r.del.words, 10, 'the real item, not the 30-word chrome paragraph nor the chrome item');
  assert.deepEqual([r.missing, r.added], [10, 0]);
});

test('a closed teardown is used before an open one, and an open-only page says so (wasOpen), which the gate turns into NOT CHECKED', () => {
  const both = runControl('<details class="hl-teardown" open><summary>s</summary><ul><li>' + WORDS(9) + ' open</li></ul></details>' +
    '<details class="hl-teardown"><summary>s</summary><ul><li>' + WORDS(11) + ' closed</li></ul></details>');
  assert.equal(both.del.wasOpen, false);
  assert.equal(both.del.words, 12);
  const openOnly = runControl('<details class="hl-teardown" open><summary>s</summary><ul><li>' + WORDS(9) + '</li></ul></details>');
  assert.equal(openOnly.del.wasOpen, true);
});

// ---- check-browser-report.js: the three rows -------------------------------------------------------------------------------------

test('figure-nav: NOT APPLICABLE only when the front matter declares no figure_nav', () => {
  const none = G.sourceDeclarations('---\ntitle: x\nglossary: true\n---\n# body\nfigure_nav: not in the front matter\n', TERMS);
  assert.equal(none.figureNav, false, 'a figure_nav line in the BODY is not a declaration');
  const v = G.figureNavRowVerdict(Object.assign({ path: '/r/index.md' }, none), 3);
  assert.equal(v.na, true);
  assert.match(v.reason, /declares no figure_nav/);
  assert.match(v.reason, /3 figures/);
});

test('figure-nav control: a declared figure_nav whose page built no chip row stays NOT CHECKED (a miss is not NOT APPLICABLE)', () => {
  const d = G.sourceDeclarations('---\ntitle: x\nfigure_nav:\n  - image: a.png\n    anchor: s1\n---\nbody\n', TERMS);
  assert.equal(d.figureNav, true);
  const v = G.figureNavRowVerdict(Object.assign({ path: '/r/index.md' }, d), 3);
  assert.equal(v.na, false);
  assert.match(v.reason, /declares figure_nav/);
  const empty = G.sourceDeclarations('---\nfigure_nav:\n---\nbody\n', TERMS);
  assert.equal(G.figureNavRowVerdict(Object.assign({ path: 'p' }, empty), 1).na, false, 'an empty key is still a declaration');
});

test('figure-nav control: an unreadable source is NOT CHECKED, never NOT APPLICABLE', () => {
  assert.equal(G.figureNavRowVerdict(null, 3).na, false);
  assert.equal(G.figureNavRowVerdict({ path: null, why: 'no report markdown resolved' }, 3).na, false);
  assert.match(G.figureNavRowVerdict({ path: 'p', why: 'could not be read: EACCES' }, 3).reason, /could not be read/);
});

test('glossary: NOT APPLICABLE only when no term or alias of the glossary occurs anywhere in the source', () => {
  const d = G.sourceDeclarations('---\ntitle: x\n---\nA vendor fixed four bugs in an admin tool and nothing else of note.\n', TERMS);
  assert.deepEqual(d.glossary.hits, []);
  assert.equal(d.glossary.terms, TERMS.length);
  const v = G.glossaryRowVerdict(Object.assign({ path: '/r/index.md' }, d));
  assert.equal(v.na, true);
  assert.match(v.reason, new RegExp('no term or alias of its ' + TERMS.length + ' terms'));
});

test('glossary control: a source that holds a glossary term whose page shows no mark stays NOT CHECKED, even when the term sits where the page would not mark it', () => {
  const term = TERMS.find((t) => !t.case_sensitive).term;
  const inProse = G.sourceDeclarations('---\n---\nThe operator used ' + term + ' here.\n', TERMS);
  assert.deepEqual(inProse.glossary.hits, [term]);
  assert.equal(G.glossaryRowVerdict(Object.assign({ path: 'p' }, inProse)).na, false);
  const inCode = G.sourceDeclarations('---\n---\n```\n' + term + '\n```\n', TERMS);
  assert.equal(G.glossaryRowVerdict(Object.assign({ path: 'p' }, inCode)).na, false, 'wider than the page exclusions on purpose');
  const cs = TERMS.find((t) => t.case_sensitive);
  const wrongCase = G.sourceDeclarations('---\n---\n' + cs.term.toLowerCase() + ' only in the wrong case\n', TERMS);
  if (cs.term.toLowerCase() !== cs.term) assert.deepEqual(wrongCase.glossary.hits.filter((h) => h === cs.term), [], 'the term\'s own case rule is the page module\'s');
  const alias = TERMS.find((t) => (t.aliases || []).length);
  assert.deepEqual(G.sourceDeclarations('---\n---\nsee ' + alias.aliases[0] + ' now\n', TERMS).glossary.hits.indexOf(alias.term) >= 0, true, 'an alias counts');
});

test('glossary control: an unreadable term file or source is NOT CHECKED, never NOT APPLICABLE', () => {
  const noTerms = G.sourceDeclarations('---\n---\nplain\n', null);
  assert.equal(noTerms.glossary, null);
  assert.equal(G.glossaryRowVerdict(Object.assign({ path: 'p' }, noTerms)).na, false);
  assert.equal(G.glossaryRowVerdict(null).na, false);
  assert.equal(G.glossaryRowVerdict({ path: null, why: 'no report markdown resolved' }).na, false);
});

test('id inside a teardown: NOT APPLICABLE only when no details of the report holds an id', () => {
  const none = JSON.parse(JSON.stringify(dom('<details class="hl-teardown"><summary>s</summary><p>x</p></details><details><summary>t</summary><ul><li>y</li></ul></details>')
    .eval(G.TEARDOWN_IDS_EXPR)));
  assert.deepEqual(none, { details: 2, withId: 0, closedWithId: 0 });
  const v = G.teardownIdRowVerdict(none);
  assert.equal(v.na, true);
  assert.match(v.reason, /none of the report's 2 <details> element\(s\) .* holds an element id/);
  const zero = G.teardownIdRowVerdict({ details: 0, withId: 0, closedWithId: 0 });
  assert.equal(zero.na, true);
  assert.match(zero.reason, /no teardown at all/);
});

test('id inside a teardown control: an id inside any teardown, closed or open, keeps the row NOT CHECKED', () => {
  const closed = JSON.parse(JSON.stringify(dom('<details class="hl-teardown"><summary>s</summary><p id="hit">x</p></details>').eval(G.TEARDOWN_IDS_EXPR)));
  assert.deepEqual(closed, { details: 1, withId: 1, closedWithId: 1 });
  assert.equal(G.teardownIdRowVerdict(closed).na, false);
  const open = JSON.parse(JSON.stringify(dom('<details class="hl-teardown" open><summary>s</summary><p id="hit">x</p></details>').eval(G.TEARDOWN_IDS_EXPR)));
  assert.deepEqual(open, { details: 1, withId: 1, closedWithId: 0 });
  const vo = G.teardownIdRowVerdict(open);
  assert.equal(vo.na, false);
  assert.match(vo.reason, /1 of 1 <details> element\(s\) hold an id \(0 closed\)/);
  const own = JSON.parse(JSON.stringify(dom('<details id="d1"><summary>s</summary><p>x</p></details>').eval(G.TEARDOWN_IDS_EXPR)));
  assert.equal(own.withId, 1, 'an id on the details itself counts');
  assert.equal(G.teardownIdRowVerdict(null).na, false, 'a count that could not be read is NOT CHECKED');
});

test('the three rows print through the gate\'s own check(): NOT APPLICABLE is its own state and never moves the exit code, NOT CHECKED does', () => {
  const before = G.results.length;
  G.check('NOT APPLICABLE: this report declares no figure-nav chips', false, 'reason');
  G.check('NOT CHECKED: this report declares no figure-nav chips', false, 'reason');
  const added = G.results.slice(before);
  assert.deepEqual(added.map((r) => [r.notApplicable, r.notChecked]), [[true, false], [false, true]]);
  const s = G.summarise([{ name: 'ok', pass: true }, added[0]]);
  assert.deepEqual([s.notApplicable, s.notChecked, s.exit], [1, 0, 0]);
  const t = G.summarise([{ name: 'ok', pass: true }, added[1]]);
  assert.deepEqual([t.notApplicable, t.notChecked, t.exit], [0, 1, 2]);
});

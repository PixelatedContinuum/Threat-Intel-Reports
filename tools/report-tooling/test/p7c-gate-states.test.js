'use strict';
/* T-0721 P7c: two gate rows that read the wrong state.

   1. figure-nav: a source that DECLARES figure_nav while the page built no chip row is a page defect, so the row is FAIL (not NOT CHECKED).
      No figure_nav in the front matter stays NOT APPLICABLE; an unreadable source stays NOT CHECKED.
   2. an id inside a collapsed teardown: a closed <details> carrying its OWN id (hl-imodes-card, hl-capaxes-card) is an id in a collapsed
      block and is picked for the reveal check like a descendant id, so the row's probe count and its pick agree. */
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const yaml = require('js-yaml');
const { JSDOM } = require('jsdom');
const G = require('../check-browser-report.js');

const TERMS = yaml.load(fs.readFileSync(path.join(__dirname, '../../../_data/glossary.yml'), 'utf8'));
function dom(html) {
  return new JSDOM('<div class="hl-post-content">' + html + '</div>', { runScripts: 'outside-only' }).window;
}
const plain = (v) => JSON.parse(JSON.stringify(v));

test('figure-nav: a declared figure_nav with no chip row is a FAIL verdict with a reason', () => {
  const d = G.sourceDeclarations('---\ntitle: x\nfigure_nav:\n  - image: a.png\n    anchor: s1\n---\nbody\n', TERMS);
  const v = G.figureNavRowVerdict(Object.assign({ path: '/r/index.md' }, d), 3);
  assert.equal(v.fail, true, 'a declared figure_nav and no chip row is a page defect');
  assert.equal(v.na, false);
  assert.match(v.reason, /source declares figure_nav/);
  const empty = G.sourceDeclarations('---\nfigure_nav:\n---\nbody\n', TERMS);
  assert.equal(G.figureNavRowVerdict(Object.assign({ path: 'p' }, empty), 1).fail, true, 'an empty key is still a declaration');
});

test('figure-nav control: no declaration stays NOT APPLICABLE, an unreadable source stays NOT CHECKED (neither is a FAIL)', () => {
  const none = G.sourceDeclarations('---\ntitle: x\n---\n# body\nfigure_nav: in the body is not a declaration\n', TERMS);
  const na = G.figureNavRowVerdict(Object.assign({ path: '/r/index.md' }, none), 3);
  assert.equal(na.na, true);
  assert.ok(!na.fail);
  for (const bad of [null, { path: null, why: 'no report markdown resolved' }, { path: 'p', why: 'could not be read: EACCES' }]) {
    const v = G.figureNavRowVerdict(bad, 3);
    assert.equal(v.na, false);
    assert.ok(!v.fail, 'an unreadable source cannot FAIL a page');
  }
});

test('figure-nav: verdictRow prints the FAIL under the chip row name and it moves the exit code; NOT CHECKED rows keep their prefix', () => {
  const before = G.results.length;
  G.verdictRow('this report declares no figure-nav chips', { na: false, fail: true, reason: 'r' }, 'the figure-nav chips are built and painted');
  G.verdictRow('this report declares no figure-nav chips', { na: false, reason: 'r2' }, 'the figure-nav chips are built and painted');
  const [f, n] = G.results.slice(before);
  assert.equal(f.pass, false);
  assert.equal(f.notChecked, false);
  assert.equal(f.name, 'the figure-nav chips are built and painted', 'no NOT CHECKED prefix: a FAIL row');
  assert.match(n.name, /^NOT CHECKED: /);
});

test('teardown pick: a closed details with its OWN id is picked, like a descendant id', () => {
  const own = plain(dom('<details id="hl-imodes-card"><summary>s</summary><p>x</p></details>').eval(G.TEARDOWN_PICK_EXPR));
  assert.ok(own, 'an own-id closed details must be picked');
  assert.equal(own.id, 'hl-imodes-card');
  assert.equal(own.own, true);
  const child = plain(dom('<details><summary>s</summary><p id="hit">x</p></details>').eval(G.TEARDOWN_PICK_EXPR));
  assert.equal(child.id, 'hit');
  assert.equal(child.own, false);
});

test('teardown pick control: an open details with an id, and a closed details with no id anywhere, are not picked', () => {
  assert.equal(dom('<details id="a" open><summary>s</summary><p>x</p></details>').eval(G.TEARDOWN_PICK_EXPR), null);
  assert.equal(dom('<details><summary>s</summary><p>x</p></details>').eval(G.TEARDOWN_PICK_EXPR), null);
});

test('teardown pick and probe agree: whenever the probe counts a closed details with an id the pick finds one', () => {
  const cases = [
    '<details id="own"><summary>s</summary><p>x</p></details>',
    '<details><summary>s</summary><p id="d">x</p></details>',
    '<details id="o1"><summary>s</summary></details><details id="o2"><summary>s</summary></details>',
    '<details open id="o"><summary>s</summary></details>',
    '<details><summary>s</summary></details>'
  ];
  for (const html of cases) {
    const w = dom(html);
    const probe = plain(w.eval(G.TEARDOWN_IDS_EXPR));
    const pick = w.eval(G.TEARDOWN_PICK_EXPR);
    assert.equal(probe.closedWithId > 0, pick !== null, html);
  }
});

test('own-id sweep: every closed details that carries its own id is listed, once; open ones and descendant-only ones are not', () => {
  const html = '<details id="o1"><summary>s</summary><p>x</p></details>' +
    '<details id="o2" class="hl-imodes-card"><summary>s</summary><p id="inner">x</p></details>' +
    '<details id="o3" open><summary>s</summary></details>' +
    '<details><summary>s</summary><p id="d">x</p></details>';
  const list = plain(dom(html).eval(G.TEARDOWN_OWN_IDS_EXPR));
  assert.deepEqual(list.map((r) => r.id), ['o1', 'o2']);
  assert.equal(list[1].cls, 'hl-imodes-card');
  assert.deepEqual(plain(dom('<details><summary>s</summary><p id="d">x</p></details>').eval(G.TEARDOWN_OWN_IDS_EXPR)), []);
});

test('own-id sweep agrees with the probe on the count of own-id closed details', () => {
  const html = '<details id="a"><summary>s</summary></details><details id="b"><summary>s</summary></details><details><summary>s</summary><p id="c">x</p></details>';
  const w = dom(html);
  assert.equal(plain(w.eval(G.TEARDOWN_OWN_IDS_EXPR)).length, 2);
  assert.equal(plain(w.eval(G.TEARDOWN_IDS_EXPR)).closedWithId, 3, 'the probe counts the descendant-id one too; the sweep lists only the own-id ones');
});

test('own-id sweep: the gate source prints no sweep row when the sweep holds only the first pick (no vacuous PASS)', () => {
  const src = fs.readFileSync(path.join(__dirname, '../check-browser-report.js'), 'utf8');
  assert.match(src, /if \(ownIds\.length\) \{\s*var ownBad/, 'the sweep row is guarded by the count of OTHER own-id details');
});

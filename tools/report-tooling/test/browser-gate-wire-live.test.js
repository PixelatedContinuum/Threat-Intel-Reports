'use strict';

/* T-0632: the LIVE run of check-browser-wire.js (the default: no HL_SITE_DIR) used to fold a NOT CHECKED
   into FAIL. Its no-quiet-day branch called check(name, false) and the run's own tally counted every
   false as a failure, so a corpus in which every day of the window carried a row exited 1 and read as a
   broken Wire. homelab-soc/docs/gate-honesty-contract.md: NOT CHECKED is its own state, never PASS, never
   FAIL, and a run with a FAIL outranks it.

   The decision is held in lib/wire-live.js so it can be proved here without a browser or a corpus, the
   way lib/gate-ledger.js holds the BUILT verdict (test/browser-defang-core.test.js, "S1 gate-ledger").
   That the gate itself calls these functions is shown by the LIVE run in tasks/runs/T-0632/, not here;
   this file proves the decision they make. Nothing here drives Chromium. */

var test = require('node:test');
var assert = require('node:assert');
var LEDGER = require('../lib/gate-ledger.js');
var LIVE = require('../lib/wire-live.js');

function harness() {
  var lines = [];
  var L = LEDGER.makeLedger(function (l) { lines.push(l); });
  return { L: L, lines: lines, finish: function () { return LIVE.finish(L, function (l) { lines.push(l); }); } };
}

/* The fourteen other LIVE checks of the 2026-11-19 run, reduced to what they contribute here: passes with
   a real denominator where one exists (rows), plain property checks otherwise. */
function ordinaryChecks(h, failOne) {
  h.L.chk('every row on the live page loaded', !failOne, 742, 'rows');
  h.L.chk('picking the busiest day shows exactly its rows under one heading', true, 40, 'rows');
  h.L.plain('the date control renders with real geometry', true);
  h.L.plain('the native picker glyph is legible on the dark field', true);
  h.L.plain('nothing was transmitted while the reader filtered', true);
}

test('T-0632 a LIVE corpus with no quiet day is NOT CHECKED (exit 2), not FAIL (exit 1)', function () {
  var h = harness();
  ordinaryChecks(h, false);
  assert.equal(h.L.verdict().code, 0, 'control: the ordinary checks alone are a PASS, so the next line is what changes the verdict');

  LIVE.quietDay(h.L, null, null);

  var V = h.L.verdict();
  assert.equal(V.notChecked, 1, 'the unexercised empty state is NOT CHECKED');
  assert.equal(V.fails, 0, 'nothing about the page failed');
  assert.deepEqual([V.verdict, V.code], ['NOT CHECKED', 2]);

  var code = h.finish();
  assert.equal(code, 2);
  assert.ok(h.lines.some(function (l) { return /NOT CHECKED {2}a quiet day inside the window says so and names the date/.test(l); }),
    'the check is named as NOT CHECKED in the run log: ' + h.lines.join('\n'));
  assert.ok(h.lines.some(function (l) { return /every day in the corpus currently carries at least one item/.test(l); }),
    'the reason is printed, not just the state');
  assert.match(h.lines.join('\n'), /^NOT CHECKED {2}\/wire\/ in a real browser/m,
    'the summary line leads with NOT CHECKED');
  assert.match(h.lines.join('\n'), /1 NOT CHECKED/, 'the summary line prints the NOT CHECKED count');
  assert.doesNotMatch(h.lines.join('\n'), /^FAIL/m, 'no FAIL is printed anywhere');
});

test('T-0632 one real FAIL still ends the LIVE run at exit 1, and outranks the quiet-day NOT CHECKED', function () {
  var h = harness();
  ordinaryChecks(h, true);            // 741 of 742 rows loaded: a genuine defect of the page
  LIVE.quietDay(h.L, null, null);     // and one check that could not run

  var V = h.L.verdict();
  assert.equal(V.fails, 1);
  assert.equal(V.notChecked, 1);
  assert.deepEqual([V.verdict, V.code], ['FAIL', 1]);

  assert.equal(h.finish(), 1);
  assert.match(h.lines.join('\n'), /^FAIL {2}\/wire\/ in a real browser/m);
  assert.match(h.lines.join('\n'), /4 PASS, 1 FAIL, 1 NOT CHECKED, of 6 checks/,
    'the summary counts all three states, so neither hides behind the other');
});

test('T-0632 control: a corpus with a quiet day passes the check, and a wrong message fails it', function () {
  var ok = harness();
  LIVE.quietDay(ok.L, '2026-11-05', 'No headlines on 5 November 2026. The Wire is quiet some days.');
  assert.deepEqual([ok.L.verdict().verdict, ok.L.verdict().code], ['PASS', 0], 'the branch still passes when it can run');

  var bad = harness();
  LIVE.quietDay(bad.L, '2026-11-05', 'No headlines match that filter.');
  assert.deepEqual([bad.L.verdict().verdict, bad.L.verdict().code], ['FAIL', 1], 'a quiet day that is not named is a real failure');
  assert.match(bad.lines.join('\n'), /No headlines match that filter/, 'the message is quoted in the FAIL detail');
});

test('T-0632 plain(): a LIVE property check has no denominator and is never NOT CHECKED for want of a count', function () {
  var h = harness();
  h.L.plain('the clear-date control appears once a date is set', true);
  assert.deepEqual([h.L.verdict().verdict, h.L.verdict().code, h.L.checks[0].verdict], ['PASS', 0, 'PASS']);
  h.L.plain('the clear-date control is truly invisible before a date is picked', false);
  assert.deepEqual([h.L.verdict().verdict, h.L.verdict().code], ['FAIL', 1]);
  assert.ok(h.lines.some(function (l) { return /\[no denominator\]/.test(l); }),
    'the log says the check carries no count, so a reader is not told it covered items it did not');
});

/* T-0842 (card R8-07): the LIVE chip probe's absence decision, held in lib/wire-live.js
   (the T-0632 pattern) so `npm test` can prove it without a browser. The probe was
   `getComputedStyle(document.querySelector(".hl-chip-btn")).fontSize` with no guard:
   a live page that renders no topic chip (a redesign, or a corpus with no labels) threw,
   and the run's top-level handler ended it as "FAIL gate crashed" - verdict class FAIL
   with no check name - where a missing page element is a fact the run must name as NOT
   CHECKED, the contract's third state, exactly as the T-0678 note separates an
   instrument failure from a page fact. */
test('T-0842 a live page with no topic chip names the check NOT CHECKED, never "gate crashed"', function () {
  var h = harness();
  ordinaryChecks(h, false);
  assert.equal(h.L.verdict().code, 0, 'control: the ordinary checks alone are a PASS, so the next line is what changes the verdict');

  LIVE.chipAbsent(h.L);

  var V = h.L.verdict();
  assert.equal(V.notChecked, 1, 'the chip comparison could not run and says so');
  assert.equal(V.fails, 0, 'nothing about the page failed');
  assert.deepEqual([V.verdict, V.code], ['NOT CHECKED', 2]);

  var code = h.finish();
  assert.equal(code, 2);
  assert.ok(h.lines.some(function (l) { return /NOT CHECKED {2}the date control is sized in em like its neighbours, not rem/.test(l); }),
    'the check is named as NOT CHECKED in the run log: ' + h.lines.join('\n'));
  assert.ok(h.lines.some(function (l) { return /no topic chip \(\.hl-chip-btn\) on the page/.test(l); }),
    'the reason is printed, not just the state');
  assert.match(h.lines.join('\n'), /^NOT CHECKED {2}\/wire\/ in a real browser/m,
    'the summary line leads with NOT CHECKED');
  assert.doesNotMatch(h.lines.join('\n'), /gate crashed/, 'the old crash line is gone from this path');
});

test('T-0842 control: the gate hands chip absence to lib/wire-live.js and keeps the same check name when the chip is present', function () {
  var fs = require('node:fs');
  var path = require('node:path');
  var gate = fs.readFileSync(path.join(__dirname, '..', 'check-browser-wire.js'), 'utf8');
  assert.ok(gate.indexOf('!!document.querySelector(".hl-chip-btn")') > -1,
    'the LIVE branch probes for the chip before reading its computed style');
  assert.ok(gate.indexOf('WIRE_LIVE.chipAbsent(L)') > -1,
    'and hands the absent case to the held decision rather than letting the evaluate throw');
  assert.ok(gate.indexOf("livePlain('the date control is sized in em like its neighbours, not rem'") > -1,
    'the present case still runs the comparison under the exact name chipAbsent reports');
});

/* T-0913 A8: the remaining unguarded LIVE probes (min/max getAttribute on [data-filter-date], the [data-filter-count] and
   [data-filter-date] reads, the three [data-filter-empty-msg] reads, .hl-filter__search .value), in the R8-07 style. The presence probe is
   run for real, as page.json would run it, against a jsdom document that lacks one control; the control is the same document with every
   control present. */
function liveDoc(missing) {
  var JSDOM = require('jsdom').JSDOM;
  var parts = { date: '<input data-filter-date min="a" max="b">', clear: '<button data-filter-date-clear></button>',
    count: '<p data-filter-count>Showing 1 of 1</p>', empty: '<p data-filter-empty-msg></p>', search: '<input class="hl-filter__search">' };
  var html = Object.keys(parts).filter(function (k) { return k !== missing; }).map(function (k) { return parts[k]; }).join('');
  var win = new JSDOM('<!doctype html><body>' + html + '</body>', { runScripts: 'outside-only' }).window;
  return { json: function (expr) { return Promise.resolve(win.eval(expr)); } };
}

test('T-0913 A8 a live page missing [data-filter-empty-msg] names the three reads NOT CHECKED instead of throwing', async function () {
  var h = harness();
  ordinaryChecks(h, false);
  var pres = await LIVE.probeControls(liveDoc('empty'));
  assert.deepEqual(pres, { date: true, clear: true, count: true, empty: false, search: true });

  assert.equal(LIVE.need(h.L, pres, 'empty', 'a quiet day inside the window says so and names the date'), false);
  assert.equal(LIVE.need(h.L, pres, 'empty', 'a date outside the window states the real bounds instead'), false);
  assert.equal(LIVE.need(h.L, pres, 'empty', 'a day with headlines is not called quiet when another filter emptied it'), false);
  assert.equal(LIVE.need(h.L, pres, 'date', 'min and max bound the input to the real corpus'), true, 'a present control is read as before');

  var V = h.L.verdict();
  assert.equal(V.notChecked, 3);
  assert.equal(V.fails, 0);
  assert.equal(h.finish(), 2);
  assert.ok(/NOT CHECKED {2}a date outside the window states the real bounds instead\n\s+no \[data-filter-empty-msg\] on the page/.test(h.lines.join('\n')),
    'the check is named with the missing element: ' + h.lines.join('\n'));
  assert.doesNotMatch(h.lines.join('\n'), /gate crashed/);
});

test('T-0913 A8 control: a page with every control present records nothing; each control, missing in turn, is detected', async function () {
  var h = harness();
  var all = await LIVE.probeControls(liveDoc(null));
  Object.keys(LIVE.PROBES).forEach(function (k) { assert.equal(all[k], true, k + ' present'); assert.equal(LIVE.need(h.L, all, k, 'x'), true); });
  assert.equal(h.L.verdict().notChecked, 0);
  for (var k in LIVE.PROBES) {
    var p = await LIVE.probeControls(liveDoc(k));
    assert.equal(p[k], false, k + ' missing is seen');
  }
});

test('T-0913 A8 the gate reads those controls only behind the presence guard', function () {
  var gate = require('node:fs').readFileSync(require('node:path').join(__dirname, '..', 'check-browser-wire.js'), 'utf8');
  var live = gate.slice(gate.indexOf('async function runLive'));
  var reads = ['getAttribute("min")', '[data-filter-count]").textContent', '[data-filter-date]").value', '[data-filter-empty-msg]").textContent', 'hl-filter__search'];
  reads.forEach(function (r) {
    var i = live.indexOf(r);
    assert.ok(i > -1, r);
    assert.ok(live.lastIndexOf('WIRE_LIVE.need(', i) > live.lastIndexOf('livePlain(', i - 1) - 400, 'guarded: ' + r);
  });
});

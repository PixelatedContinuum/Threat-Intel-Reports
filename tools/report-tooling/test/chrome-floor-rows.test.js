'use strict';

/* T-0842 R6-01: the two chrome-floor rows aggregated over all tabs and viewports.
   The 44 px control row used to PASS on a zero denominator (targetSmall === 0 with
   targetStates === 0, printed as "0 control measurements across 0 tab/viewport
   states") while its sibling 13 px text row recorded NOT CHECKED for the same
   case. The verdicts are pure functions for the same reason targetRowVerdict is:
   no test can reach the inline rows without a browser, and a row that measured
   nothing must say so on both floors, not on one of the two.

   Every FAIL case below is driven with the measurement a broken layout would
   produce, not the good one: a row added to a gate is worth nothing until
   something proves it can FAIL. See homelab-soc/docs/gate-honesty-contract.md. */

var test = require('node:test');
var assert = require('node:assert');
var G = require('../check-browser-report.js');

/* ---- the 44 px control floor ------------------------------------------- */

test('the 44 px row passes when every measured control is at least 44 by 44, and says how many', function () {
  var v = G.chromeTargetFloorVerdict(14, 96, 0);
  assert.equal(v.ok, true, v.detail);
  assert.equal(v.notChecked, false);
  assert.match(v.detail, /^96 control measurements across 14 tab\/viewport states with dashboard folds open, 0 under 44$/);
});

test('the 44 px row FAILs a state with an under-sized control, naming the count', function () {
  var v = G.chromeTargetFloorVerdict(14, 96, 2);
  assert.equal(v.ok, false);
  assert.equal(v.notChecked, false);
  assert.match(v.detail, /2 under 44/);
});

test('the 44 px row is NOT CHECKED, never a pass, when it measured no state at all (the zero denominator)', function () {
  var v = G.chromeTargetFloorVerdict(0, 0, 0);
  assert.equal(v.notChecked, true, '0 states measured must not read as a clean pass');
  assert.equal(v.ok, false);
  assert.match(v.detail, /0 control measurements/);
  assert.match(v.detail, /measured nothing/);
});

test('the 44 px row is NOT CHECKED when states were read but no control was found in any of them', function () {
  var v = G.chromeTargetFloorVerdict(14, 0, 0);
  assert.equal(v.notChecked, true, '14 states with 0 controls is still a row that measured nothing');
  assert.equal(v.ok, false);
});

/* ---- the 13 px text floor (the sibling, as the control) ---------------- */

test('the 13 px row passes a clean measurement, and says how many nodes and labels', function () {
  var v = G.chromeTextFloorVerdict(14, 240, 31, []);
  assert.equal(v.ok, true, v.detail);
  assert.equal(v.notChecked, false);
  assert.match(v.detail, /^240 chrome text nodes and 31 generated labels measured across 14 tab\/viewport states with dashboard folds open, 0 under 13 px$/);
});

test('the 13 px row FAILs and lists the first under-sized texts', function () {
  var v = G.chromeTextFloorVerdict(14, 240, 31, ['390 overview: 11px "Open" (.hl-rv-bar)', '390 chain: 12px "Share" (.hl-rv-bar)']);
  assert.equal(v.ok, false);
  assert.match(v.detail, /2 under 13 px: 390 overview: 11px/);
});

test('the 13 px row is NOT CHECKED when nothing was measured, as it already was', function () {
  var v = G.chromeTextFloorVerdict(0, 0, 0, []);
  assert.equal(v.notChecked, true);
  assert.equal(v.ok, false);
  assert.match(v.detail, /0 text nodes or generated labels were measured/);
});

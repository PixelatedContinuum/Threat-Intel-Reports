'use strict';

/* T-0842 R6-04: the real-click chip row required scrollY to change
   (`after.y !== before`), so a report whose content fits one viewport could not
   pass it even with a working chip: the browser cannot scroll a page shorter
   than the viewport, and the row asserted a mechanism the geometry made
   impossible. Fail-closed noise, not a false pass -- but the sibling row right
   below already asserts the outcome that matters (target in view, teardown
   open), so this row keeps the movement assertion for the tall pages it was
   written for and accepts a target already in view.

   The verdict is pure: no test drives the inline click without a browser, and
   the FAIL cases below are driven with the measurement a broken chip would
   produce. See homelab-soc/docs/gate-honesty-contract.md. */

var test = require('node:test');
var assert = require('node:assert');
var G = require('../check-browser-report.js');

test('a tall page passes when the click moved the page to the target', function () {
  var v = G.chipScrollVerdict(0, { found: true, y: 8430, inView: true }, 'chain');
  assert.equal(v.ok, true, v.detail);
  assert.match(v.detail, /^scrollY 0 -> 8430, target #chain$/);
});

test('a page shorter than the viewport passes with a working chip: the target was already in view, no scroll needed', function () {
  var v = G.chipScrollVerdict(0, { found: true, y: 0, inView: true }, 'overview');
  assert.equal(v.ok, true, 'geometry the page cannot produce must not FAIL a working chip: ' + v.detail);
  assert.match(v.detail, /no scroll was needed: the target was already in view/);
});

test('control: a chip that neither moved the page nor put its target in view FAILs', function () {
  var v = G.chipScrollVerdict(0, { found: true, y: 0, inView: false }, 'chain');
  assert.equal(v.ok, false, 'the fix must not turn a dead chip into a pass');
  assert.match(v.detail, /the target is not in view and scrollY did not move/);
});

test('a target missing from the DOM FAILs, with the reason named', function () {
  var v = G.chipScrollVerdict(0, { found: false, y: 0 }, 'gone');
  assert.equal(v.ok, false);
  assert.match(v.detail, /NOT FOUND IN DOM/);
});

test('a null measurement (no read at all) FAILs rather than throwing', function () {
  var v = G.chipScrollVerdict(0, null, 'x');
  assert.equal(v.ok, false);
  assert.match(v.detail, /NOT FOUND IN DOM/);
});

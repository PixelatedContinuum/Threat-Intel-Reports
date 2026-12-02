'use strict';

/* T-0842 R6-02: the console-triage row ("no script error blocked the report
   modules") reads errors bounded only by waitForStableInputs' DOM-count
   settle. DOM-count stability is not script or network quiescence, so a page
   that never settled may not have delivered a late module's error yet, and a
   clean triage read there was a PASS that measured "errors so far". The
   verdict is pure: no test can drive the browser loop, but the class decision
   -- NOT CHECKED when unsettled and clean, FAIL when an error was actually
   read -- is exactly what a unit case can pin.

   The FAIL cases are driven with the measurement a broken page would produce.
   See homelab-soc/docs/gate-honesty-contract.md. */

var test = require('node:test');
var assert = require('node:assert');
var G = require('../check-browser-report.js');

test('a settled page with no failing error passes, and the row stays a normal row', function () {
  var v = G.consoleErrorRowVerdict(true, 0, 500, 3);
  assert.equal(v.notChecked, false);
  assert.equal(v.ok, true);
});

test('a settled page with a failing error FAILs', function () {
  var v = G.consoleErrorRowVerdict(true, 2, 500, 3);
  assert.equal(v.notChecked, false);
  assert.equal(v.ok, false);
});

test('an unsettled page with a failing error still FAILs: an observed error is a finding whatever the settle did', function () {
  var v = G.consoleErrorRowVerdict(false, 1, 8000, 33);
  assert.equal(v.notChecked, false, 'the fix must not hide an error that was actually read');
  assert.equal(v.ok, false);
});

test('an unsettled page with nothing failing is NOT CHECKED, never a clean pass (the DEADLINE HIT case)', function () {
  var v = G.consoleErrorRowVerdict(false, 0, 8000, 33);
  assert.equal(v.notChecked, true, 'a clean read on a page that never settled measured errors-so-far, not a quiet page');
  assert.equal(v.ok, false);
  assert.match(v.detail, /never reached two agreeing input reads/);
  assert.match(v.detail, /a late script error may not have arrived yet/);
});

test('the NOT CHECKED detail names the deadline and the read count, so the row can be audited', function () {
  var v = G.consoleErrorRowVerdict(false, 0, 8000, 33);
  assert.match(v.detail, /8000ms \(33 reads\)/);
});

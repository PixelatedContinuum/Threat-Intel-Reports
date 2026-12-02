'use strict';
/* T-0842 R7-06: the home gate's header claims "Every check has a CONTROL", but the gate measures 9 kinds and CONTROLS
   held 7 — no clip, no lead. Separately the hang control passed vacuously when its measurement came back notChecked:
   judge returned ok:false for it, the control row read "failed as designed" and PASS with a false [n=1], proving
   nothing about a check that had measured nothing.

   The gate module is requireable for these tests (its main() runs only when it is the script), the shape
   check-browser-hero.js already has; HL_SITE_BASE is set first because the module checks it at load. The live
   control runs (each injected defect really failing its measurement) remain the gate's own, in a real browser.

   T-0842 RV-S1 (review round 1): judge() also returns ok:false for a measurement whose subject was missing (a page
   with no lead panel), so the lead CONTROL read "failed as designed: none" with an invented [n=1] and passed,
   proving a check that had measured nothing. A control now passes only on a positive measurement that saw the
   defect; anything else carries 'could not measure' and the real denominator. */
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const cp = require('node:child_process');

process.env.HL_SITE_BASE = process.env.HL_SITE_BASE || 'http://127.0.0.1:9';
const H = require('../check-browser-home.js');

test('every measured kind has a control that must fail, including clip and lead (T-0842 R7-06)', () => {
  const names = H.CONTROLS.map((c) => c.name);
  H.KINDS.forEach((k) => assert.ok(names.indexOf(k) > -1, 'no control for ' + k));
  const clip = H.CONTROLS.find((c) => c.name === 'clip');
  assert.equal(clip.expr, 'clip');
  assert.match(clip.inject, /overflow:hidden/, 'the clip control injects a box that hides overflow, the sweep gate\'s own working control shape');
  const lead = H.CONTROLS.find((c) => c.name === 'lead');
  assert.equal(lead.expr, 'lead');
  assert.match(lead.inject, /c3-lead__h/, 'the lead control moves the lead panel\'s title out of the panel');
});

test('a hang measurement that came back notChecked does not pass its control: the row carries "could not measure" and its real denominator (T-0842 R7-06, RV-S1)', () => {
  const j = H.judge('hang', { notChecked: 'no .c3-home on the page' });
  assert.equal(j.notChecked, true, 'judge names the notChecked measurement instead of only ok:false');
  const cr = H.controlRow(j);
  assert.equal(cr.pass, false, 'a control that could not measure is a control that did not fail: the row never passes');
  assert.match(cr.detail, /the control could not measure: no \.c3-home/);
  assert.equal(cr.n, 0, 'RV-S1: the real denominator is kept — the ledger renders the row NOT CHECKED at [n=0], never an invented [n=1]');
  assert.equal(cr.unit, 'measurements');
});

test('T-0842 RV-S1: a control whose subject was missing (a page with no lead panel) does not pass on a measurement that read nothing', () => {
  const j = H.judge('lead', { n: 0, bad: [], missing: true });
  assert.equal(j.ok, false, 'the lead judge fails a page whose lead panel is missing');
  assert.equal(j.n, 0);
  assert.match(j.detail, /lead panel was not on the page/, 'the judge names the missing subject, not "none"');
  const cr = H.controlRow(j);
  assert.equal(cr.pass, false, 'a control that measured nothing never reads "failed as designed": the planted defect was not seen');
  assert.match(cr.detail, /the control could not measure: the lead panel was not on the page/);
  assert.equal(cr.n, 0, 'the real denominator: a measurement of nothing is reported as zero, never invented up to 1');
});

test('controlRow: a control that failed as designed passes its row; one that did not fail fails it (controls)', () => {
  const good = H.controlRow({ ok: false, n: 4, detail: '1 clipped text run(s)' });
  assert.equal(good.pass, true);
  assert.match(good.detail, /failed as designed: 1 clipped/);
  const vacuous = H.controlRow({ ok: true, n: 4, detail: 'none' });
  assert.equal(vacuous.pass, false);
  assert.match(vacuous.detail, /did NOT fail: this check reads nothing/);
});

test('the gate still runs as a script: no site is NOT CHECKED exit 2, unchanged for every caller', () => {
  const r = cp.spawnSync(process.execPath, [path.join(__dirname, '..', 'check-browser-home.js')],
    { encoding: 'utf8', env: Object.assign({}, process.env, { HL_SITE_DIR: '', HL_SITE_BASE: '' }) });
  assert.equal(r.status, 2);
  assert.match(r.stdout, /^NOT CHECKED/m);
  assert.match(r.stdout, /set HL_SITE_DIR/);
});

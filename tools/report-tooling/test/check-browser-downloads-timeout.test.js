'use strict';

/* T-0842 R7-08: check-browser-downloads.js fetchText() had no bound on its live-site fetch, so a
   connection that accepts and never answers held the gate open with no verdict. The fetch runs
   BEFORE CDP.open(), so the 15-minute run budget never starts; cdp.js added a timeout to its own
   getJSON for exactly this defect ("a listener that accepts and never answers must not hold the
   run"), and this is the same rule at the two remaining live-fetch sites.

   This runs the real gate as a child against a stub base that accepts and never answers. The
   gate must come back NOT CHECKED (exit 2) through its existing "could not fetch" note path —
   asserting the note keeps the test honest: if _data ever offers no candidate page, the gate
   exits 2 before fetching, and the missing note fails the test instead of passing vacuously.
   A child process keeps an unfixed hang from wedging the test runner; the watchdog turns
   "still hanging" into a failure. No browser is involved: the gate never reaches CDP.open(). */

var test = require('node:test');
var assert = require('node:assert');
var cp = require('node:child_process');
var net = require('node:net');
var path = require('node:path');

test('R7-08 (T-0842): the downloads gate bounds a live-site fetch that never answers (NOT CHECKED, not a hang)', async function () {
  var hang = net.createServer(function (s) { s.resume(); }); // accepts, never answers
  var port = await new Promise(function (resolve) {
    hang.listen(0, '127.0.0.1', function () { resolve(hang.address().port); });
  });
  var gate = path.join(__dirname, '..', 'check-browser-downloads.js');
  try {
    var out = await new Promise(function (resolve) {
      cp.execFile(process.execPath, [gate], {
        timeout: 25000,
        env: Object.assign({}, process.env, { HL_SITE_BASE: 'https://127.0.0.1:' + port })
      }, function (e, stdout, stderr) {
        resolve({ e: e, stdout: String(stdout), stderr: String(stderr) });
      });
    });
    assert.ok(!(out.e && out.e.killed), 'the gate must come back on its own; it ' +
      (out.e && out.e.killed ? 'was still hanging when the watchdog killed it (fetchText has no bound)' : 'died some other way: ' + out.stderr.slice(0, 300)));
    assert.match(out.stdout, /could not fetch/, 'the existing fetch-failure note names the lost page');
    assert.match(out.stdout, /NOT CHECKED/, 'nothing about the site was read, so the verdict is NOT CHECKED');
    assert.strictEqual(out.e ? out.e.code : 0, 2, 'exit 2, the NOT CHECKED code (execFile reports a non-zero exit as an error with that code)');
  } finally {
    hang.close(); // the gate child is gone by now (it exited or the watchdog killed it), so this completes
  }
});

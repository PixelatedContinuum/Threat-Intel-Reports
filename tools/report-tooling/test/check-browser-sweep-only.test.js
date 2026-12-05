'use strict';

/* T-0913 A6: check-browser-sweep.js --only takes a list of passes. An unknown value must exit 2 with a usage line that names the allowed
   values, before any browser starts (no HL_SITE_DIR is set here, so a launch is impossible; the bad value must be the reason given, not the
   missing site dir). The control: valid values are not rejected as bad arguments. */

var test = require('node:test');
var assert = require('node:assert');
var path = require('node:path');
var cp = require('node:child_process');

var GATE = path.join(__dirname, '..', 'check-browser-sweep.js');
function run(args) {
  var env = Object.assign({}, process.env); delete env.HL_SITE_DIR;
  return cp.spawnSync(process.execPath, [GATE].concat(args), { env: env, encoding: 'utf8', timeout: 20000 });
}

test('--only with an unknown value exits 2 and the usage line names the allowed values', function () {
  var r = run(['--only', 'overflow,bogus']);
  assert.equal(r.status, 2, r.stdout + r.stderr);
  assert.match(r.stdout, /unknown --only value/);
  assert.match(r.stdout, /"bogus"/);
  assert.match(r.stdout, /allowed values: overflow, contrast, keyboard/);
});

test('control: valid --only values are not rejected as bad arguments', function () {
  var r = run(['--only', 'overflow,keyboard']);
  assert.doesNotMatch(r.stdout, /unknown --only value/);
  assert.match(r.stdout, /HL_SITE_DIR/, 'it proceeds to the next precondition');
});

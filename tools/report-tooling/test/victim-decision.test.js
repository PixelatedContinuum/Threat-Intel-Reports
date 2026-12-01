'use strict';

var test = require('node:test');
var assert = require('node:assert');
var VD = require('../lib/victim-decision.js');

test('a verified ALLOW is PASS', function () {
  assert.equal(VD.statusFor(0, 'publish gate: ALLOW, 12 identifier(s) verified across 4 artifact(s)'), 'PASS');
});

test('an ALLOW that verified nothing is NOT CHECKED, one case per line the gate prints', function () {
  [
    'publish gate: ALLOW, victim gate NOT APPLICABLE to a vulnerability research report. Nothing was verified',
    'publish gate: ALLOW on an explicit declaration, the feed states `victim_names: []`. Nothing was verified',
    'publish gate: ALLOW, LEGACY EXEMPT. This campaign published 2026-05-01. Still NOT CHECKED, not a pass',
    ''
  ].forEach(function (line) {
    assert.equal(VD.statusFor(0, line), 'NOT CHECKED', line);
  });
});

test('any non-zero exit is FAIL', function () {
  assert.equal(VD.statusFor(1, 'publish gate: BLOCK, 2 victim identifier(s)'), 'FAIL');
  assert.equal(VD.statusFor(2, ''), 'FAIL');
});

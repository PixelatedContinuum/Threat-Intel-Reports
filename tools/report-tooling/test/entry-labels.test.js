'use strict';

/* T-0899 R4-07: the role/caveat rules of the IOC viewer tables (lib/ioc-table-extract.js) and the search index
   (generate-ioc-index.js) are one module, lib/entry-labels.js. The two surfaces differ in exactly one choice,
   stated there: the index takes a `type` string as a last-resort label, the tables do not. These tests pin
   that choice on both surfaces, and pin the shared rules once. */

var test = require('node:test');
var assert = require('node:assert');
var EL = require('../lib/entry-labels.js');
var X = require('../lib/ioc-table-extract.js');
var G = require('../generate-ioc-index.js');

var IP = '185.38.150.7';
var CATALOG = ['entries:', '  - title: "Live"', '    date: 2026-07-28', '    severity: high',
  '    report_url: /reports/live/', '    ioc_url: /ioc-feeds/live-iocs.json'].join('\n');

function indexRole(entry) {
  var idx = G.build({ 'live-iocs.json': { network_indicators: { ips: [entry] } } }, CATALOG, {});
  var k = Object.keys(idx.indicators)[0];
  return idx.indicators[k][0].role;
}
function tableRole(entry) {
  var rows = X.extract({ network_indicators: { ips: [entry] } });
  return rows[0].context;
}

test('an entry with only a type field: the index labels it with the type, the table does not', function () {
  var e = { value: IP, type: 'C2 server' };
  assert.strictEqual(indexRole(e), 'C2 server');
  assert.ok(!tableRole(e), 'table role must stay empty, got ' + tableRole(e));
});

test('a real label outranks type on both surfaces', function () {
  var e = { value: IP, type: 'C2 server', context: 'staging host' };
  assert.strictEqual(indexRole(e), 'staging host');
  assert.strictEqual(tableRole(e), 'staging host');
});

test('roleKeys: the base list has no type, the option adds it last, and neither call mutates the shared list', function () {
  assert.ok(EL.roleKeys().indexOf('type') === -1);
  var k = EL.roleKeys({ withType: true });
  assert.strictEqual(k[k.length - 1], 'type');
  assert.ok(EL.ROLE_KEYS.indexOf('type') === -1);
});

test('a BLOCK caveat is combined with the plain label identically on both surfaces', function () {
  var e = { value: IP, role: 'Operator host', action: 'BLOCK', notes: 'Shared hosting: check the vhost first' };
  var want = 'Operator host | Shared hosting: check the vhost first';
  assert.strictEqual(tableRole(e), want);
  assert.strictEqual(indexRole(e), want);
});

test('rating shapes: bare, parenthetical and comma-led are rating-only; prose is not', function () {
  assert.ok(EL.isRatingOnly('low'));
  assert.ok(EL.isRatingOnly('LOW (specific operator-controlled domain)'));
  assert.ok(EL.isRatingOnly('NONE, confirmed operator-owned infrastructure'));
  assert.ok(!EL.isRatingOnly('low; escalate. now'));
  assert.ok(!EL.isRatingShaped('LOW, do not block before notifying the operator'));
});

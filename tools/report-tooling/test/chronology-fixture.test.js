'use strict';

/* T-1106: lib/chronology-fixture.js, the chronology the gate injects so the timeline strip's equal-pitch control can run on any report. */

var test = require('node:test');
var assert = require('node:assert');
var CF = require('../lib/chronology-fixture.js');

var TABLE = '<table><thead><tr><th>Date (UTC)</th><th>Observation</th></tr></thead><tbody>' +
  ['Aug 20', 'Sep 04 to Sep 14', 'Sep 14 (year inferred)', '2026-09-26 / 2026-09-27'].map(function (d, i) { return '<tr><td>' + d + '</td><td>event ' + i + ' <code>x</code></td></tr>'; }).join('') + '</tbody></table>';
var PAGE = '<html><table><thead><tr><th>Tactic</th><th>T</th></tr></thead><tbody><tr><td>a</td><td>b</td></tr></tbody></table>' + TABLE + '<p>after</p></html>';

test('rewrites the date cells of the chronology table and nothing else', function () {
  var r = CF.rewrite(PAGE);
  assert.ok(r, 'a chronology table is found');
  assert.strictEqual(r.rows, 4);
  assert.match(r.html, /<td>2026-01-01 00:00<\/td><td>event 0 <code>x<\/code><\/td>/);
  assert.match(r.html, /<td>a<\/td><td>b<\/td>/, 'the other table is untouched');
  assert.ok(r.html.indexOf('year inferred') === -1, 'the old date text is gone');
  assert.strictEqual((r.html.match(/<tr>/g) || []).length, (PAGE.match(/<tr>/g) || []).length, 'the row count is unchanged');
  assert.ok(r.html.indexOf('<p>after</p>') > -1);
});

test('the injected dates hold a pair of gaps a factor of ten apart, in order', function () {
  var d = CF.fixtureDates(10).map(function (s) { return Date.parse(s.replace(' ', 'T') + ':00Z'); });
  var gaps = [];
  for (var i = 1; i < d.length; i++) { assert.ok(d[i] > d[i - 1], 'ascending'); gaps.push((d[i] - d[i - 1]) / 3600000); }
  var pair = 0;
  gaps.forEach(function (a) { gaps.forEach(function (b) { if (10 * (a + 1) <= b + 1) pair++; }); });
  assert.ok(pair > 0, 'gaps ' + gaps.join(','));
  // a three-row chronology already holds the pair
  var d3 = CF.fixtureDates(3).map(function (s) { return Date.parse(s.replace(' ', 'T') + ':00Z'); });
  assert.strictEqual((d3[2] - d3[1]) / 3600000, 48);
});

test('a page with no chronology table, or fewer than three rows, is not rewritten (null, never a partial fixture)', function () {
  assert.strictEqual(CF.rewrite('<html><p>none</p></html>'), null);
  assert.strictEqual(CF.rewrite('<table><thead><tr><th>Date</th></tr></thead><tbody><tr><td>a</td></tr><tr><td>b</td></tr></tbody></table>'), null);
  assert.strictEqual(CF.rewrite('<table><thead><tr><th>Tactic</th></tr></thead><tbody><tr><td>a</td></tr><tr><td>b</td></tr><tr><td>c</td></tr></tbody></table>'), null);
});

test('a date column that is not the first is rewritten in its own column', function () {
  var t = '<table><thead><tr><th>Event</th><th>When</th></tr></thead><tbody><tr><td>e1</td><td>x</td></tr><tr><td>e2</td><td>y</td></tr><tr><td>e3</td><td>z</td></tr></tbody></table>';
  var r = CF.rewrite(t);
  assert.match(r.html, /<td>e1<\/td><td>2026-01-01 00:00<\/td>/);
  assert.match(r.html, /<td>e3<\/td><td>2026-01-03 01:00<\/td>/);
});

'use strict';

/* T-1099: the partial-loss strip control ("does not draw the strip of the last mapping table") demanded exactly one why line. On the
   Brazil report the last mapping table is a technique heat map with no strip; skipping it leaves that table without a Navigator layer
   button on its source line and without a data-hl-attack-id, so the other table's strip button is also counted as drawn outside the
   source line: two lines, both about the last table. The verdict now asks for a FAIL whose every line names the last mapped table, with
   a missing strip or missing button among them, and stays a FAIL for a wrong-element or no-loss result. Pure: no browser. */

var test = require('node:test');
var assert = require('node:assert');
var G = require('../check-browser-report.js');

var pm = { tables: [{ index: 5, mapped: true }, { index: 6, mapped: true }, { index: 7, mapped: false }] };
function bad(why) { return { ok: false, why: why }; }

test('a lost strip on the last mapping table passes with its single line (a report whose last table has a strip)', function () {
  assert.equal(G.lastStripLossOk(bad(['mapping table 6 (13. MITRE ATT&CK Mapping§) in tab-chain has no coverage strip (1 strip(s) on the page for 2 mapping table(s))']), pm), true);
});
test('a lost button on a heat map\'s source line passes with both of its lines (the Brazil report)', function () {
  assert.equal(G.lastStripLossOk(bad([
    'mapping table 6 (13. MITRE ATT&CK Mapping§) in tab-chain: has no Navigator layer button on its heat map\'s source line',
    'mapping table 6 (13. MITRE ATT&CK Mapping§) in tab-chain: 1 further Navigator layer button(s) are drawn outside the heat map\'s source line']), pm), true);
});
test('a FAIL that blames another table fails the control', function () {
  assert.equal(G.lastStripLossOk(bad(['mapping table 5 (x) in tab-chain has no coverage strip (1 strip(s) on the page for 2 mapping table(s))']), pm), false);
  assert.equal(G.lastStripLossOk(bad([
    'mapping table 6 (x) in tab-chain has no coverage strip (1 strip(s) on the page for 2 mapping table(s))',
    'mapping table 5 (x) in tab-chain: the strip is not painted']), pm), false);
});
test('a FAIL for another reason on the last table (no loss among its lines) fails the control', function () {
  assert.equal(G.lastStripLossOk(bad(['mapping table 6 (x) in tab-chain: the strip is not painted']), pm), false);
});
test('a row that PASSES the copy (it cannot see the loss), or has no mapped table, fails the control', function () {
  assert.equal(G.lastStripLossOk({ ok: true, why: [] }, pm), false);
  assert.equal(G.lastStripLossOk(bad(['mapping table 6 has no coverage strip']), { tables: [] }), false);
  assert.equal(G.lastStripLossOk(null, pm), false);
});
test('table 6 is not mistaken for table 60 or 16 by prefix', function () {
  assert.equal(G.lastStripLossOk(bad(['mapping table 60 (x) has no coverage strip']), pm), false);
  assert.equal(G.lastStripLossOk(bad(['mapping table 16 (x) has no coverage strip']), pm), false);
});

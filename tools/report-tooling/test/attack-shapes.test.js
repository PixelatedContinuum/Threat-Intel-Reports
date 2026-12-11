'use strict';

/* T-1082: one shared definition of the ATT&CK mapping-table shapes and tactics (_data/attack_shapes.json),
   read by the browser module (assets/js/attack-coverage.js), the publish gate (check-report.js) and the
   report layout (_includes/compact-attack-chart.html, with the data handed to the browser by _layouts/post.html).
   The browser branch of the module is exercised here in a vm sandbox with a `self` that carries
   HL_ATTACK_SHAPES, the way the page does; a real browser run is not part of this test. */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { JSDOM } = require('jsdom');

const SITE = path.join(__dirname, '..', '..', '..');
const read = (p) => fs.readFileSync(path.join(SITE, p), 'utf8');
const SHARED_PATH = path.join(SITE, '_data', 'attack_shapes.json');
const fixtures = require('./fixtures/tables.js');

function shared() { return JSON.parse(fs.readFileSync(SHARED_PATH, 'utf8')); }

test('the shared definition exists and carries the tactics, aliases, header rule, preview-row rule and the 8 shapes', () => {
  const s = shared();
  assert.equal(s.tactics.length, 15);
  assert.equal(s.tactics[0], 'Reconnaissance');
  assert.equal(s.tactics[14], 'Impact');
  assert.deepEqual(Object.keys(s.aliases).sort(), ['c&c', 'defense evasion', 'priv. escalation']);
  assert.equal(s.aliases['defense evasion'], 'Stealth');
  assert.equal(s.tactic_header.pattern, '^\\s*tactic');
  assert.equal(s.tactic_header.flags, 'i');
  assert.equal(s.preview_row_separator, ' / T');
  assert.equal(s.shapes.length, 8);
});

test('the browser module reads the shared file: TACTIC_ORDER equals it, and so does what the module resolves', () => {
  const AC = require('../../../assets/js/attack-coverage.js');
  const s = shared();
  assert.deepEqual(AC.TACTIC_ORDER, s.tactics);
  const doc = new JSDOM(fixtures.abbreviatedTactic).window.document;
  const r = AC.parseTable(doc.querySelector('table'));
  assert.ok(r.techniques.length > 0 && r.unmapped.length === 0, 'aliases resolve through the shared file');
});

test('the browser branch of the module reads window.HL_ATTACK_SHAPES, and refuses to start without it', () => {
  const src = read('assets/js/attack-coverage.js');
  const s = shared();
  const dom = new JSDOM('<body></body>');
  const sandbox = { self: dom.window, document: dom.window.document, console };
  sandbox.self.HL_ATTACK_SHAPES = s;
  vm.createContext(sandbox);
  vm.runInContext(src, sandbox);
  const api = dom.window.HLAttackCoverage;
  assert.ok(api, 'module registered on the page global');
  assert.deepEqual(Array.from(api.TACTIC_ORDER), s.tactics);
  const t = new JSDOM(fixtures.rowspanTactic).window.document.querySelector('table');
  const parsed = api.parseTable(t);
  assert.ok(parsed.techniques.length >= 3, 'rowspan table parsed through the browser branch');
  // control: a page whose layout forgot the data must not quietly run on a private copy
  const dom2 = new JSDOM('<body></body>');
  const sb2 = { self: dom2.window, document: dom2.window.document, console };
  vm.createContext(sb2);
  assert.throws(() => vm.runInContext(src, sb2), /HL_ATTACK_SHAPES/);
});

test('check-report.js reads the header rule from the shared file', () => {
  const CR = require('../check-report.js');
  const s = shared();
  assert.ok(CR.TACTIC_HEADER instanceof RegExp);
  assert.equal(CR.TACTIC_HEADER.source, new RegExp(s.tactic_header.pattern, s.tactic_header.flags).source);
  assert.equal(CR.TACTIC_HEADER.flags, s.tactic_header.flags);
});

test('C1: no reader keeps a private copy of the tactic list, the aliases, the header rule or the row marker', () => {
  const ac = read('assets/js/attack-coverage.js');
  const cr = read('tools/report-tooling/check-report.js');
  const chart = read('_includes/compact-attack-chart.html');
  const bb = read('tools/report-tooling/check-browser-report.js');
  assert.equal(/Resource Development/.test(ac), false, 'attack-coverage.js lists no tactic');
  assert.equal(/priv\. escalation/i.test(ac), false, 'attack-coverage.js lists no alias');
  assert.equal(/\^\\s\*tactic/.test(cr), false, 'check-report.js holds no header regex of its own');
  assert.equal(/' \/ T'/.test(chart), false, 'the chart include holds no row marker of its own');
  assert.match(chart, /site\.data\.attack_shapes/);
  assert.equal(/Resource Development/.test(bb), false, 'check-browser-report.js lists no tactic');
});

test('the layout hands the shared data to the browser module before it loads', () => {
  const layout = read('_layouts/post.html');
  const data = layout.indexOf('window.HL_ATTACK_SHAPES = {{ site.data.attack_shapes | jsonify }}');
  const mod = layout.indexOf("attack-coverage.js' | relative_url }}?v=");
  assert.ok(data > 0 && mod > data, 'inline data precedes the module script tag');
});

test('SHAPES.md and the shared file list the same shapes, in order', () => {
  const md = read('tools/report-tooling/SHAPES.md');
  const rows = md.split('\n').filter((l) => /^\| \d+ \|/.test(l));
  const s = shared();
  assert.equal(rows.length, s.shapes.length);
  rows.forEach((l, i) => {
    const m = l.match(/^\| (\d+) \| (.*?) \| (.*) \|$/);
    const header = m[2].replace(/^`|`$/g, '').replace(/\\\|/g, '|');
    assert.equal(Number(m[1]), s.shapes[i].id);
    assert.equal(header, s.shapes[i].header);
  });
});

test('shapes 1 to 7: the fixture table carries the shared file\'s header and parses to mapped techniques; shape 8 is the rowspan fixture', () => {
  const AC = require('../../../assets/js/attack-coverage.js');
  const s = shared();
  const fx = { 1: 'current3col', 2: 'current4col', 3: 'legacyIdInTechnique', 4: 'legacySplitIdName', 5: 'legacyEvidenceObserved', 6: 'legacy5colConfidence', 7: 'legacy5colComponent', 8: 'rowspanTactic' };
  let checked = 0;
  for (const sh of s.shapes) {
    const name = fx[sh.id];
    assert.ok(fixtures[name], 'a fixture named ' + name + ' exists for shape ' + sh.id);
    const t = new JSDOM(fixtures[name]).window.document.querySelector('table');
    if (sh.id < 8) {
      const hdr = [].map.call(t.querySelectorAll('th'), (th) => th.textContent.trim()).join(' | ');
      assert.equal(hdr, sh.header, 'fixture header for shape ' + sh.id);
    } else {
      assert.ok(t.querySelector('[rowspan]'), 'shape 8 fixture uses rowspan');
    }
    const r = AC.parseTable(t);
    assert.ok(r.techniques.length > 0 && r.unmapped.length === 0, 'shape ' + sh.id + ' maps');
    checked++;
  }
  assert.equal(checked, 8);
});

test('control: the rowspan shape still maps every row (the 11-vs-47 failure), and the gate fails it when the span expansion is removed', () => {
  const { checkMarkdown } = require('../check-report.js');
  const PULSAR = [
    '<table><thead><tr><th>Tactic</th><th>Technique ID</th><th>Technique Name</th></tr></thead><tbody>',
    '<tr><td rowspan="3">Initial Access</td><td>T1566.001</td><td>Spearphishing Attachment</td></tr>',
    '<tr><td>T1566.002</td><td>Spearphishing Link</td></tr>',
    '<tr><td>T1189</td><td>Drive-by Compromise</td></tr>',
    '</tbody></table>'
  ].join('\n');
  const ok = checkMarkdown(PULSAR, 'p.md');
  assert.equal(ok.status, 'PASS');
  assert.equal(ok.techniques, 3);
  // the mutated module: tableGrid reads the cells as they are, with no rowspan expansion
  const src = read('assets/js/attack-coverage.js');
  const mutated = src.replace("if (rs > 1) pending[c] = { cell: cell, remaining: rs - 1 };", '/* mutation: no rowspan */');
  assert.notEqual(mutated, src, 'the control mutation must apply');
  const dom = new JSDOM('<body></body>');
  const sb = { self: dom.window, document: dom.window.document, console };
  sb.self.HL_ATTACK_SHAPES = shared();
  vm.createContext(sb);
  vm.runInContext(mutated, sb);
  const t = new JSDOM(PULSAR).window.document.querySelector('table');
  const p = sb.self.HLAttackCoverage.parseTable(t);
  assert.equal(p.techniques.length, 1, 'without the expansion only the span starter maps');
  assert.equal(p.unmapped.length, 2, 'and the other two rows are unmapped, which check-report.js turns into a FAIL');
});

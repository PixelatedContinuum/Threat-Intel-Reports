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

/* T-1082 r1 F5: the module's start guard held presence only. An empty tactic list, or an alias that points at a tactic not in the list, would
   start and then drop techniques from the bars while the count still includes them. It now refuses to start. */
function startsWith(sharedObj) {
  const src = read('assets/js/attack-coverage.js');
  const dom = new JSDOM('<body></body>');
  const sb = { self: dom.window, document: dom.window.document, console };
  sb.self.HL_ATTACK_SHAPES = sharedObj;
  vm.createContext(sb);
  vm.runInContext(src, sb);
  return dom.window.HLAttackCoverage;
}
test('F5: the module refuses an empty tactic list and an alias whose target is not a tactic; the shipped file starts', () => {
  const ok = shared();
  assert.ok(startsWith(ok), 'control: the shipped file starts');
  const empty = shared(); empty.tactics = [];
  assert.throws(() => startsWith(empty), /HL_ATTACK_SHAPES/, 'empty tactics');
  const orphan = shared(); orphan.aliases['made up'] = 'Not A Tactic';
  assert.throws(() => startsWith(orphan), /HL_ATTACK_SHAPES/, 'alias target not in tactics');
  const nonString = shared(); nonString.aliases.x = 5;
  assert.throws(() => startsWith(nonString), /HL_ATTACK_SHAPES/, 'alias target not a string');
});

test('F5: the preview include emits a visible note, not a silent zero, when preview_row_separator is blank', () => {
  const chart = read('_includes/compact-attack-chart.html');
  assert.match(chart, /cc_sep == blank/);
  assert.match(chart, /<!-- compact-attack-chart: preview_row_separator is blank/);
});

test('check-report.js reads the header rule from the shared file', () => {
  const CR = require('../check-report.js');
  const s = shared();
  assert.ok(CR.TACTIC_HEADER instanceof RegExp);
  assert.equal(CR.TACTIC_HEADER.source, new RegExp(s.tactic_header.pattern, s.tactic_header.flags).source);
  assert.equal(CR.TACTIC_HEADER.flags, s.tactic_header.flags);
});

/* T-1082 r1 (A2-2): a sweep, not a list of four files. It walks every source file (.js .html .py .rb .sh) under assets/js, _layouts,
   _includes and tools/report-tooling, except tests, fixtures, node_modules, cdp-fixtures and data tables, and flags a file that carries
   a private copy: 4 or more of the shared tactic names as quoted strings, an alias key as a quoted string, the header rule's pattern,
   or the preview-row separator as a quoted literal. The two copies the task knowingly left are asserted BY NAME, so a third one fails
   and a removed one makes the exception list stale. Unit: source files swept. */
const KNOWN_COPIES = ['assets/js/hl-report-tabs.js', 'tools/report-tooling/generate-attack-catalog.py'];
const SWEEP_ROOTS = ['assets/js', '_layouts', '_includes', 'tools/report-tooling'];
const SKIP_DIRS = new Set(['node_modules', 'test', 'fixtures', 'cdp-fixtures', 'data']);
const SWEEP_EXT = /\.(js|html|py|rb|sh)$/;

function sweepFiles(base, roots) {
  const out = [];
  (function walk(dir) {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) walk(full); }
      else if (SWEEP_EXT.test(e.name)) out.push(full);
    }
  })(base);
  return out;
}
function stripComments(t) {
  return t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/<!--[\s\S]*?-->/g, '').replace(/\{%-?\s*comment\s*-?%\}[\s\S]*?\{%-?\s*endcomment\s*-?%\}/g, '')
    .replace(/(^|[^:'"])\/\/.*$/gm, '$1').replace(/^\s*#.*$/gm, '');
}
function privateCopy(rawText, s) {
  const text = stripComments(rawText); // a name quoted in a comment is prose, not a copy
  const q = (w) => new RegExp('[\'"`]' + w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '[\'"`]', 'i');
  const tacticHits = s.tactics.filter((t) => q(t).test(text)).length;
  const aliasHit = Object.keys(s.aliases).some((a) => q(a).test(text));
  const headerHit = text.includes(s.tactic_header.pattern) || text.includes(s.tactic_header.pattern.replace(/\\/g, '\\\\'));
  const sepHit = q(s.preview_row_separator).test(text);
  return tacticHits >= 4 || aliasHit || headerHit || sepHit;
}
function sweepHits(roots) {
  const s = shared();
  let n = 0; const hits = [];
  for (const r of roots) {
    for (const f of sweepFiles(path.join(SITE, r))) {
      n++;
      if (privateCopy(fs.readFileSync(f, 'utf8'), s)) hits.push(path.relative(SITE, f).split(path.sep).join('/'));
    }
  }
  return { n, hits: hits.sort() };
}

test('C1 (sweep): no source file under assets/js, _layouts, _includes or tools/report-tooling keeps a private copy, except the two known ones', () => {
  const { n, hits } = sweepHits(SWEEP_ROOTS);
  console.log('# sweep: ' + n + ' source files swept, hits: ' + JSON.stringify(hits));
  assert.ok(n > 40, 'a sweep of ' + n + ' files is too narrow to mean anything');
  assert.deepEqual(hits, KNOWN_COPIES.slice().sort(), 'a new private copy, or a known one that is gone (update KNOWN_COPIES)');
  // the readers themselves are in the swept set and clean
  for (const f of ['assets/js/attack-coverage.js', 'tools/report-tooling/check-report.js', 'tools/report-tooling/check-browser-report.js', '_includes/compact-attack-chart.html']) {
    assert.equal(hits.includes(f), false, f + ' keeps no private copy');
  }
  assert.match(read('_includes/compact-attack-chart.html'), /site\.data\.attack_shapes/);
});

test('C1 control: the sweep sees a planted private copy (each kind), so its empty result means something', () => {
  const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'hl-sweep-'));
  try {
    const s = shared();
    const plants = {
      tactics: 'var T = [' + s.tactics.slice(0, 5).map((t) => JSON.stringify(t)).join(',') + '];',
      alias: "var a = {'c&c': 'x'};",
      header: 'var re = /' + s.tactic_header.pattern + '/i;',
      sep: "var sep = ' / T';"
    };
    for (const [k, v] of Object.entries(plants)) fs.writeFileSync(path.join(dir, k + '.js'), v);
    fs.writeFileSync(path.join(dir, 'clean.js'), 'var x = 1; // mentions Resource Development only in a comment');
    const found = sweepFiles(dir).filter((f) => privateCopy(fs.readFileSync(f, 'utf8'), s)).map((f) => path.basename(f, '.js')).sort();
    assert.deepEqual(found, ['alias', 'header', 'sep', 'tactics']);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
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

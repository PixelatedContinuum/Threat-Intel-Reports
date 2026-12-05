'use strict';

/* Zero-denominator floors, exercised the way an operator meets them: the gate runs as a process
   (exit code and first word), not only through a helper. Each gate is copied into a temp tree
   that holds nothing to measure, so the root it derives from __dirname is empty.
   A gate that measured nothing is NOT CHECKED (exit 2), never PASS (T-0603, A6/M4). */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const TOOLING = path.join(__dirname, '..');
const SITE = path.join(TOOLING, '..', '..');

function tempTree() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-floor-'));
  const tooling = path.join(root, 'tools', 'report-tooling');
  fs.mkdirSync(tooling, { recursive: true });
  fs.cpSync(path.join(TOOLING, 'lib'), path.join(tooling, 'lib'), { recursive: true });
  fs.symlinkSync(path.join(TOOLING, 'node_modules'), path.join(tooling, 'node_modules'));
  fs.mkdirSync(path.join(root, 'assets', 'js'), { recursive: true });
  fs.copyFileSync(path.join(SITE, 'assets', 'js', 'attack-coverage.js'),
    path.join(root, 'assets', 'js', 'attack-coverage.js'));
  fs.mkdirSync(path.join(root, '_data'), { recursive: true });
  return { root, tooling };
}

function run(t, gate, args) {
  fs.copyFileSync(path.join(TOOLING, gate), path.join(t.tooling, gate));
  const env = Object.assign({}, process.env);
  delete env.NODE_PATH;
  return spawnSync(process.execPath, [path.join(t.tooling, gate)].concat(args || []),
    { encoding: 'utf8', env: env });
}

test('check-report.js on a zero-byte file is NOT CHECKED, exit 2', () => {
  const t = tempTree();
  try {
    const f = path.join(t.root, 'empty.md');
    fs.writeFileSync(f, '');
    const r = run(t, 'check-report.js', [f]);
    assert.strictEqual(r.status, 2, r.stdout + r.stderr);
    assert.match(r.stdout, /^NOT CHECKED/);
    fs.writeFileSync(f, '  \n\n');
    assert.strictEqual(run(t, 'check-report.js', [f]).status, 2, 'whitespace only is also empty');
  } finally { fs.rmSync(t.root, { recursive: true, force: true }); }
});

test('check-report.js control: a real report still passes', () => {
  const t = tempTree();
  try {
    const src = path.join(SITE, 'reports', 'PULSAR-RAT', 'index.md');
    const r = run(t, 'check-report.js', [src]);
    assert.strictEqual(r.status, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /^PASS/);
  } finally { fs.rmSync(t.root, { recursive: true, force: true }); }
});

test('check-tags.js with an empty catalog (0 of 0) is NOT CHECKED, exit 2', () => {
  const t = tempTree();
  try {
    fs.writeFileSync(path.join(t.root, '_data', 'catalog.yml'), 'entries: []\n');
    fs.writeFileSync(path.join(t.root, '_data', 'tags.yml'),
      'tags:\n  - tag: C2\n    color: blue\n');
    const r = run(t, 'check-tags.js');
    assert.strictEqual(r.status, 2, r.stdout + r.stderr);
    assert.match(r.stdout, /^NOT CHECKED/);
    /* control: one entry with one tag passes through the same copy */
    fs.writeFileSync(path.join(t.root, '_data', 'catalog.yml'),
      'entries:\n  - title: A\n    tags: [C2]\n');
    const c = run(t, 'check-tags.js');
    assert.strictEqual(c.status, 0, c.stdout);
    assert.match(c.stdout, /^PASS/);
  } finally { fs.rmSync(t.root, { recursive: true, force: true }); }
});

test('check-embargo-artifacts.js with no report read is NOT CHECKED, exit 2', () => {
  const t = tempTree();
  try {
    fs.mkdirSync(path.join(t.root, 'reports', 'no-index-here'), { recursive: true });
    const r = run(t, 'check-embargo-artifacts.js');
    assert.strictEqual(r.status, 2, r.stdout + r.stderr);
    assert.match(r.stdout, /^NOT CHECKED/);
    /* control: one report with an index.md and no embargo passes */
    fs.mkdirSync(path.join(t.root, 'reports', 'a'), { recursive: true });
    fs.writeFileSync(path.join(t.root, 'reports', 'a', 'index.md'),
      '---\ntitle: A\npermalink: /reports/a/\n---\nbody\n');
    const c = run(t, 'check-embargo-artifacts.js');
    assert.strictEqual(c.status, 0, c.stdout);
    assert.match(c.stdout, /^PASS  1 report\(s\) scanned/);
  } finally { fs.rmSync(t.root, { recursive: true, force: true }); }
});

test('check-ioc-feeds-attack.js with feeds that carry no technique ID is NOT CHECKED, exit 2', () => {
  const t = tempTree();
  try {
    fs.mkdirSync(path.join(t.root, 'ioc-feeds'), { recursive: true });
    fs.writeFileSync(path.join(t.root, 'ioc-feeds', 'x.json'), '{"indicators": []}');
    const r = run(t, 'check-ioc-feeds-attack.js');
    assert.strictEqual(r.status, 2, r.stdout + r.stderr);
    assert.match(r.stdout, /^NOT CHECKED/);
  } finally { fs.rmSync(t.root, { recursive: true, force: true }); }
});

/* T-0900 C1: the rest of pages.yml's source-gate loop, at process level. The gates below are
   regenerate-and-diff checkers: each requires its generator, so the one-file copy `run()` makes
   would exit 2 for the wrong reason (a missing sibling module). `fullTooling()` copies the
   whole tool directory and assets/js into the temp tree, and a floor is asserted only when the
   output is not a dependency-load failure. */
function fullTooling(t) {
  fs.readdirSync(TOOLING, { withFileTypes: true }).forEach((e) => {
    if (e.isFile() && /\.(js|py)$/.test(e.name)) {
      fs.copyFileSync(path.join(TOOLING, e.name), path.join(t.tooling, e.name));
    }
  });
  ['data', 'defang-allow'].forEach((d) => {
    fs.cpSync(path.join(TOOLING, d), path.join(t.tooling, d), { recursive: true });
  });
  fs.cpSync(path.join(SITE, 'assets', 'js'), path.join(t.root, 'assets', 'js'), { recursive: true });
}

function runFull(t, gate, args) {
  const env = Object.assign({}, process.env);
  delete env.NODE_PATH;
  return spawnSync(process.execPath, [path.join(t.tooling, gate)].concat(args || []),
    { encoding: 'utf8', env: env, cwd: t.root });
}

function assertFloor(r, why) {
  assert.strictEqual(r.status, 2, why + ': ' + r.stdout + r.stderr);
  assert.match(r.stdout, /^NOT CHECKED/);
  assert.doesNotMatch(r.stdout, /Cannot find module/, 'exit 2 for a missing module is not the floor');
}

['check-detection-manifest.js', 'check-ioc-index.js',
  'check-ioc-tables.js', 'check-ioc-feeds.js', 'check-actors.js', 'check-xref.js',
  'check-misp-feed.js', 'check-stix-manifest.js'].forEach((gate) => {
  test(gate + ' on an empty tree (nothing to measure) is NOT CHECKED, exit 2', () => {
    const t = tempTree();
    try {
      fullTooling(t);
      assertFloor(runFull(t, gate), gate);
    } finally { fs.rmSync(t.root, { recursive: true, force: true }); }
  });
});

/* One shared copy of the corpus each regenerate-and-diff gate reads (the committed generated file
   is the thing a planted defect edits). Built once; each case tampers one file, runs the gate and
   restores the file in a finally, so the control (the untouched copy PASSes) runs on the same
   copy the defect does. */
const CORPUS_DIRS = ['reports', 'ioc-feeds', 'hunting-detections', 'feeds', 'stix', 'actors',
  'techniques', 'families', '_data'];
let corpus = null;
function corpusCopy() {
  if (corpus) return corpus;
  const t = tempTree();
  fullTooling(t);
  CORPUS_DIRS.forEach((d) => {
    fs.cpSync(path.join(SITE, d), path.join(t.root, d), { recursive: true, force: true });
  });
  fs.mkdirSync(path.join(t.root, 'assets', 'data'), { recursive: true });
  fs.cpSync(path.join(SITE, 'assets', 'data'), path.join(t.root, 'assets', 'data'),
    { recursive: true });
  corpus = t;
  return t;
}
test.after(() => { if (corpus) fs.rmSync(corpus.root, { recursive: true, force: true }); });

/* Rewrites the committed generated file `rel` with edit(text), runs `gate`, restores the file. */
function plant(gate, rel, edit) {
  const t = corpusCopy();
  const f = path.join(t.root, rel);
  const orig = fs.readFileSync(f);
  try {
    fs.writeFileSync(f, edit(orig.toString('utf8')));
    return runFull(t, gate);
  } finally { fs.writeFileSync(f, orig); }
}

[
  ['check-detection-manifest.js', '_data/detection_manifests.yml'],
  ['check-ioc-index.js', 'assets/data/ioc-index.json', (txt) => {
    const d = JSON.parse(txt);
    delete d.indicators[Object.keys(d.indicators)[0]];   /* a lookup row the feeds still carry */
    return JSON.stringify(d, null, 1);
  }],
  ['check-actors.js', '_data/actors_index.yml'],
  ['check-xref.js', '_data/attack_index.yml'],
  ['check-misp-feed.js', 'feeds/misp/manifest.json'],
  ['check-stix-manifest.js', 'stix/manifest.json']
].map((c) => c.length === 3 ? c : c.concat((txt) => txt + '\n# planted drift\n')).forEach((c) => {
  test(c[0] + ': a stale committed ' + c[1] + ' FAILs (exit 1); the untouched copy PASSes', () => {
    const control = runFull(corpusCopy(), c[0]);
    assert.strictEqual(control.status, 0, 'control: ' + control.stdout + control.stderr);
    assert.match(control.stdout, /^PASS/);
    const r = plant(c[0], c[1], c[2]);
    assert.strictEqual(r.status, 1, r.stdout + r.stderr);
    assert.match(r.stdout, /^FAIL/);
  });
});

/* Planted-defect cases for the gates whose floor is above and whose exit-1 (or WARN) path no
   process-level test reached. Each plants one defect beside a PASS control run through the same
   copy of the gate. */
test('check-report.js: a technique row with no resolvable tactic FAILs (exit 1); the report without it PASSes', () => {
  const t = tempTree();
  try {
    const src = fs.readFileSync(path.join(SITE, 'reports', 'PULSAR-RAT', 'index.md'), 'utf8');
    const f = path.join(t.root, 'report.md');
    fs.writeFileSync(f, src);
    const control = run(t, 'check-report.js', [f]);
    assert.strictEqual(control.status, 0, control.stdout + control.stderr);
    fs.writeFileSync(f, src + '\n| Tactic / Technique | Name | Evidence |\n|---|---|---|\n' +
      '| Nonsense Tactic / T1055 | Injection | not a real tactic |\n');
    const r = run(t, 'check-report.js', [f]);
    assert.strictEqual(r.status, 1, r.stdout + r.stderr);
    assert.match(r.stdout, /FAIL/);
  } finally { fs.rmSync(t.root, { recursive: true, force: true }); }
});

test('check-tags.js: a case-drifted catalog tag FAILs (exit 1); the canonical tag PASSes', () => {
  const t = tempTree();
  try {
    fs.writeFileSync(path.join(t.root, '_data', 'tags.yml'), 'tags:\n  - tag: C2\n    color: blue\n');
    fs.writeFileSync(path.join(t.root, '_data', 'catalog.yml'),
      'entries:\n  - title: A\n    tags: [C2]\n');
    const c = run(t, 'check-tags.js');
    assert.strictEqual(c.status, 0, c.stdout + c.stderr);
    fs.writeFileSync(path.join(t.root, '_data', 'catalog.yml'),
      'entries:\n  - title: A\n    tags: [c2]\n');
    const r = run(t, 'check-tags.js');
    assert.strictEqual(r.status, 1, r.stdout + r.stderr);
    assert.match(r.stdout, /^FAIL/);
  } finally { fs.rmSync(t.root, { recursive: true, force: true }); }
});

test('check-ioc-feeds.js: a service host in an indicator bucket FAILs (exit 1); a clean feed PASSes', () => {
  const t = tempTree();
  try {
    fullTooling(t);
    fs.mkdirSync(path.join(t.root, 'ioc-feeds'), { recursive: true });
    const feed = path.join(t.root, 'ioc-feeds', 'x-iocs.json');
    fs.writeFileSync(feed, JSON.stringify({ network_indicators: { ipv4: ['185.49.126.140'] } }));
    const c = runFull(t, 'check-ioc-feeds.js');
    assert.strictEqual(c.status, 0, c.stdout + c.stderr);
    assert.match(c.stdout, /^PASS  1 feed\(s\)/m);
    fs.writeFileSync(feed, JSON.stringify({ network_indicators: { domains: ['pastebin.com'] } }));
    const r = runFull(t, 'check-ioc-feeds.js');
    assert.strictEqual(r.status, 1, r.stdout + r.stderr);
    assert.match(r.stdout, /pastebin\.com/);
  } finally { fs.rmSync(t.root, { recursive: true, force: true }); }
});

/* check-ioc-feeds-attack.js never exits 1 by design (its header: a WARN prints and the commit
   proceeds), so its "defect" case pins that: a revoked technique ID prints WARN and exits 0, and
   a current one PASSes. A change to exit 1 (or to a silent PASS) shows here. */
test('check-ioc-feeds-attack.js: a revoked technique ID is a WARN with exit 0, never exit 1; a current one PASSes', () => {
  const t = tempTree();
  try {
    fullTooling(t);
    fs.mkdirSync(path.join(t.root, 'ioc-feeds'), { recursive: true });
    const feed = path.join(t.root, 'ioc-feeds', 'x-iocs.json');
    fs.writeFileSync(feed, JSON.stringify({ mitre_attack: ['T1059'] }));
    const c = runFull(t, 'check-ioc-feeds-attack.js');
    assert.strictEqual(c.status, 0, c.stdout + c.stderr);
    assert.match(c.stdout, /^PASS  1 feed\(s\)/m);
    fs.writeFileSync(feed, JSON.stringify({ mitre_attack: ['T1562.001'] }));
    const r = runFull(t, 'check-ioc-feeds-attack.js');
    assert.strictEqual(r.status, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /WARN/);
  } finally { fs.rmSync(t.root, { recursive: true, force: true }); }
});

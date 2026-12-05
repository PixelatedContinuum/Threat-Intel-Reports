'use strict';

/* R1-04: check-embargo-artifacts.js enforced only the IOC feed half of the embargo rule,
   while its own FAIL argument -- "an IOC feed is a static file: it cannot be unlisted, cannot
   be noindexed, and is browsable in the repo whatever the site serves" -- is verbatim true
   of the same campaign's STIX bundle, stix/<slug>.json. A campaign flipped to embargo left
   its bundle (and its zip entry) in place with every gate green.

   The gate is run as a process from a COPY of the script inside each scratch tree, because
   it roots REPO at its own __dirname: the copy reads the scratch tree, and the copy is made
   from the real file at run time, so what is under test is always the current code. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const REAL = path.join(__dirname, '..', 'check-embargo-artifacts.js');

function mkRoot() { return fs.mkdtempSync(path.join(os.tmpdir(), 'hl-embargo-')); }

function write(root, rel, text) {
  const p = path.join(root, rel);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, text);
}

function run(root) {
  const dir = path.join(root, 'tools', 'report-tooling');
  fs.mkdirSync(dir, { recursive: true });
  fs.copyFileSync(REAL, path.join(dir, 'check-embargo-artifacts.js'));
  return spawnSync(process.execPath, [path.join(dir, 'check-embargo-artifacts.js')],
    { cwd: root, encoding: 'utf8' });
}

const EMBARGOED = '---\ntitle: X\npermalink: /reports/x/\nembargo: true\n---\nbody\n';

test('an embargoed campaign whose STIX bundle is still in the repo FAILs', function () {
  const root = mkRoot();
  try {
    write(root, 'reports/x/index.md', EMBARGOED);
    write(root, 'stix/x.json', '{"type":"bundle"}\n');
    const r = run(root);
    assert.strictEqual(r.status, 1, 'exit 1, FAIL: ' + r.stdout + r.stderr);
    assert.match(r.stdout, /FAIL\s+1 embargoed campaign\(s\)/, r.stdout);
    assert.match(r.stdout, /stix\/x\.json/, r.stdout);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('control: an embargoed campaign with neither feed nor bundle in the repo passes', function () {
  const root = mkRoot();
  try {
    write(root, 'reports/x/index.md', EMBARGOED);
    const r = run(root);
    assert.strictEqual(r.status, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /PASS\s+1 report\(s\) scanned, 1 embargoed/, r.stdout);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('control: an embargoed campaign whose IOC feed is still in the repo FAILs (the existing rule)', function () {
  const root = mkRoot();
  try {
    write(root, 'reports/x/index.md', EMBARGOED);
    write(root, 'ioc-feeds/x-iocs.json', '{}\n');
    const r = run(root);
    assert.strictEqual(r.status, 1, r.stdout + r.stderr);
    assert.match(r.stdout, /ioc-feeds\/x-iocs\.json/, r.stdout);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

const PUBLISHED = '---\ntitle: P\npermalink: /reports/p/\n---\nbody\n';

test('T-0913 A3: a feed with no report directory and no catalog entry is NOT CHECKED, slug named', function () {
  const root = mkRoot();
  try {
    write(root, 'reports/p/index.md', PUBLISHED);
    write(root, 'ioc-feeds/p-iocs.json', '{}\n');
    write(root, 'ioc-feeds/ghost-iocs.json', '{}\n');
    write(root, '_data/catalog.yml', '- title: P\n  ioc_url: /ioc-feeds/p-iocs.json\n');
    const r = run(root);
    assert.strictEqual(r.status, 2, 'exit 2, NOT CHECKED: ' + r.stdout + r.stderr);
    assert.match(r.stdout, /NOT CHECKED\s+1 IOC feed\(s\)/, r.stdout);
    assert.match(r.stdout, /ioc-feeds\/ghost: /, r.stdout);
    assert.doesNotMatch(r.stdout, /ioc-feeds\/p: /, r.stdout);
    assert.doesNotMatch(r.stdout, /^PASS/m, r.stdout);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('T-0913 A3 control: feeds matched by a report directory or a catalog entry keep the PASS verdict', function () {
  const root = mkRoot();
  try {
    write(root, 'reports/p/index.md', PUBLISHED);
    write(root, 'ioc-feeds/p-iocs.json', '{}\n');
    write(root, 'ioc-feeds/viacatalog.json', '{}\n');
    write(root, '_data/catalog.yml', '- title: V\n  ioc_url: /ioc-feeds/viacatalog.json\n');
    const r = run(root);
    assert.strictEqual(r.status, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /^PASS  1 report\(s\) scanned, 0 embargoed/m, r.stdout);
    assert.match(r.stdout, /2 feed file\(s\)/, r.stdout);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

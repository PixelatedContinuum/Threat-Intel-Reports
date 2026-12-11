'use strict';

/* T-1197: the all-bundles zip against the bundles beside it. Fixtures are throwaway dirs; the end-to-end cases copy the
   real check-stix-manifest.js, generate-stix-manifest.js and their libs under a fixture root so the REAL scripts run
   against a fixture catalog, stix/ and zip. The control is the zip T-1059 found stale (git 6882e373^), run against its own
   bundles: it must FAIL with 9 stale members. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const Z = require('../lib/stix-zip.js');

const TOOLS = path.join(__dirname, '..');
const REPO = path.join(TOOLS, '..', '..');
const mk = () => fs.mkdtempSync(path.join(os.tmpdir(), 't1197-'));
const bundle = (slug, n) => Buffer.from(JSON.stringify({ type: 'bundle', id: 'bundle--' + slug, objects: [{ type: 'report', id: 'report--' + slug, modified: '2026-01-0' + (n || 1) + 'T00:00:00.000Z' }] }, null, 2) + '\n');

function fixture(slugs, opts) {
  opts = opts || {};
  const dir = mk();
  const entries = slugs.map((s) => ({ name: s + '.json', data: bundle(s) }));
  entries.forEach((e) => fs.writeFileSync(path.join(dir, e.name), e.data));
  fs.writeFileSync(path.join(dir, 'manifest.json'), '{}\n');
  fs.writeFileSync(path.join(dir, 'index.md'), '# stix\n');
  fs.writeFileSync(path.join(dir, Z.ZIP_NAME), opts.zip || Z.buildZip(entries));
  return dir;
}
const cli = (dir) => spawnSync(process.execPath, [path.join(TOOLS, 'check-stix-zip.js'), '--stix-dir', dir], { encoding: 'utf8' });

test('a matching zip PASSes; manifest.json and index.md beside it are not bundles', () => {
  const d = fixture(['a', 'b', 'c']);
  const r = Z.compare(d);
  assert.strictEqual(r.status, 'PASS');
  assert.strictEqual(r.members, 3); assert.strictEqual(r.bundles, 3);
  const c = cli(d); assert.strictEqual(c.status, 0); assert.match(c.stdout, /PASS/);
});

test('a changed member FAILs and is named; the zip is otherwise intact', () => {
  const d = fixture(['a', 'b', 'c']);
  fs.writeFileSync(path.join(d, 'b.json'), bundle('b', 2));
  const r = Z.compare(d);
  assert.strictEqual(r.status, 'FAIL'); assert.deepStrictEqual(r.stale, ['b.json']);
  const c = cli(d); assert.strictEqual(c.status, 1); assert.match(c.stdout, /zip member b\.json differs/);
});

test('a bundle missing from the zip FAILs; a zip member with no bundle FAILs', () => {
  const d = fixture(['a', 'b']);
  fs.writeFileSync(path.join(d, 'z.json'), bundle('z'));
  let r = Z.compare(d); assert.strictEqual(r.status, 'FAIL'); assert.deepStrictEqual(r.missing, ['z.json']);
  fs.unlinkSync(path.join(d, 'z.json')); fs.unlinkSync(path.join(d, 'a.json'));
  r = Z.compare(d); assert.strictEqual(r.status, 'FAIL'); assert.deepStrictEqual(r.extra, ['a.json']);
  assert.strictEqual(cli(d).status, 1);
});

test('one changed member AND one missing member together FAIL, both named (the C1 fixture)', () => {
  const d = fixture(['a', 'b', 'c']);
  fs.writeFileSync(path.join(d, 'a.json'), bundle('a', 3));
  fs.writeFileSync(path.join(d, 'd.json'), bundle('d'));
  const r = Z.compare(d);
  assert.strictEqual(r.status, 'FAIL'); assert.deepStrictEqual(r.stale, ['a.json']); assert.deepStrictEqual(r.missing, ['d.json']);
  assert.strictEqual(cli(d).status, 1);
});

test('manifest.json inside the zip is an extra member (it is not a bundle)', () => {
  const entries = [{ name: 'a.json', data: bundle('a') }, { name: 'manifest.json', data: Buffer.from('{}\n') }];
  const d = fixture(['a'], { zip: Z.buildZip(entries) });
  const r = Z.compare(d); assert.strictEqual(r.status, 'FAIL'); assert.deepStrictEqual(r.extra, ['manifest.json']);
});

test('byte-for-byte: a whitespace-only difference still FAILs', () => {
  const d = fixture(['a']);
  fs.writeFileSync(path.join(d, 'a.json'), Buffer.concat([bundle('a'), Buffer.from('\n')]));
  assert.strictEqual(Z.compare(d).status, 'FAIL');
});

test('an unreadable zip is NOT CHECKED (exit 2), never a pass: garbage, truncated, absent', () => {
  const good = Z.buildZip([{ name: 'a.json', data: bundle('a') }]);
  [Buffer.from('this is not a zip file at all, just text'), good.subarray(0, good.length - 30), good.subarray(0, 40)].forEach((z) => {
    const d = fixture(['a'], { zip: z });
    assert.strictEqual(Z.compare(d).status, 'NOT CHECKED'); assert.strictEqual(cli(d).status, 2);
  });
  const d = fixture(['a']); fs.unlinkSync(path.join(d, Z.ZIP_NAME));
  assert.strictEqual(Z.compare(d).status, 'NOT CHECKED'); assert.strictEqual(cli(d).status, 2);
});

test('a flipped byte inside a member is caught by the CRC (NOT CHECKED), not read as a different bundle', () => {
  const good = Buffer.from(Z.buildZip([{ name: 'a.json', data: bundle('a') }]));
  good[40] ^= 0xFF;
  const d = fixture(['a'], { zip: good });
  assert.strictEqual(Z.compare(d).status, 'NOT CHECKED');
});

test('readZip reads a zip written by Python zipfile (the generator the go-live path uses)', () => {
  const d = mk();
  fs.writeFileSync(path.join(d, 'x.json'), bundle('x')); fs.writeFileSync(path.join(d, 'y.json'), bundle('y'));
  const py = spawnSync('/usr/bin/python3', ['-I', '-c', 'import zipfile,sys,pathlib\nd=pathlib.Path(sys.argv[1])\nz=zipfile.ZipFile(d/"o.zip","w",zipfile.ZIP_DEFLATED)\n[z.write(d/n,arcname=n) for n in ["x.json","y.json"]]\nz.close()', d]);
  assert.strictEqual(py.status, 0, String(py.stderr));
  const r = Z.readZip(fs.readFileSync(path.join(d, 'o.zip')));
  assert.deepStrictEqual(r.names, ['x.json', 'y.json']); assert.ok(r.members['x.json'].equals(bundle('x')));
});

test('buildZip is deterministic, and rebuildIfStale leaves a matching zip untouched and repairs a stale one', () => {
  const a = [{ name: 'b.json', data: bundle('b') }, { name: 'a.json', data: bundle('a') }];
  assert.ok(Z.buildZip(a).equals(Z.buildZip(a.slice().reverse())));
  const d = fixture(['a', 'b']);
  const before = fs.readFileSync(path.join(d, Z.ZIP_NAME));
  assert.strictEqual(Z.rebuildIfStale(d).rebuilt, false); assert.ok(fs.readFileSync(path.join(d, Z.ZIP_NAME)).equals(before));
  fs.writeFileSync(path.join(d, 'a.json'), bundle('a', 4));
  assert.strictEqual(Z.rebuildIfStale(d).rebuilt, true); assert.strictEqual(Z.compare(d).status, 'PASS');
});

const git = (args) => spawnSync('git', ['-C', REPO].concat(args), { encoding: null, maxBuffer: 64 * 1024 * 1024 });
test('CONTROL: the zip T-1059 found stale (6882e373^) against its own bundles FAILs with 9 stale members', (t) => {
  if (git(['cat-file', '-e', '6882e373^']).status !== 0) return t.skip('commit 6882e373 is not in this clone');
  const d = mk();
  const ar = git(['archive', '6882e373^', 'stix']);
  assert.strictEqual(ar.status, 0);
  const x = spawnSync('tar', ['-x', '-C', d], { input: ar.stdout });
  assert.strictEqual(x.status, 0);
  const r = Z.compare(path.join(d, 'stix'));
  assert.strictEqual(r.status, 'FAIL');
  assert.strictEqual(r.stale.length, 9, 'stale: ' + r.stale.join(','));
  assert.deepStrictEqual([r.missing.length, r.extra.length, r.members, r.bundles], [0, 0, 48, 48]);
  assert.ok(r.stale.includes('rovodev-mirai-matrix-c2-87.106.143.220.json'));
});

/* end to end: the real check-stix-manifest.js and generate-stix-manifest.js under a fixture root */
function e2eRoot() {
  const root = mk(), rt = path.join(root, 'tools', 'report-tooling');
  fs.mkdirSync(path.join(rt, 'lib'), { recursive: true }); fs.mkdirSync(path.join(root, '_data')); fs.mkdirSync(path.join(root, 'stix'));
  ['check-stix-manifest.js', 'generate-stix-manifest.js', 'check-stix-zip.js'].forEach((f) => fs.copyFileSync(path.join(TOOLS, f), path.join(rt, f)));
  ['actors.js', 'detection-stem.js', 'stix-zip.js'].forEach((f) => fs.copyFileSync(path.join(TOOLS, 'lib', f), path.join(rt, 'lib', f)));
  fs.symlinkSync(path.join(TOOLS, 'node_modules'), path.join(rt, 'node_modules'));
  const slugs = ['alpha', 'beta'];
  fs.writeFileSync(path.join(root, '_data', 'catalog.yml'), 'entries:\n' + slugs.map((s) => '  - title: ' + s + '\n    date: 2026-01-01\n    report_url: /reports/' + s + '/\n    stix_url: /stix/' + s + '.json\n').join(''));
  const entries = slugs.map((s) => ({ name: s + '.json', data: bundle(s) }));
  entries.forEach((e) => fs.writeFileSync(path.join(root, 'stix', e.name), e.data));
  fs.writeFileSync(path.join(root, 'stix', Z.ZIP_NAME), Z.buildZip(entries));
  const run = (f, args) => spawnSync(process.execPath, [path.join(rt, f)].concat(args || []), { encoding: 'utf8' });
  return { root, run };
}

test('end to end: check-stix-manifest FAILs on a stale zip even with a fresh manifest; generate rebuilds the zip and the manifest hash; check then PASSes', () => {
  const e = e2eRoot();
  let g = e.run('generate-stix-manifest.js'); assert.strictEqual(g.status, 0, g.stdout);
  assert.strictEqual(e.run('check-stix-manifest.js').status, 0);
  // a bundle regenerated outside go-live: the manifest is brought up to date by hand, the zip is not
  fs.writeFileSync(path.join(e.root, 'stix', 'beta.json'), bundle('beta', 5));
  const stale = Z.buildZip([{ name: 'alpha.json', data: bundle('alpha') }, { name: 'beta.json', data: bundle('beta') }]);
  assert.ok(fs.readFileSync(path.join(e.root, 'stix', Z.ZIP_NAME)).equals(stale));
  // manifest regenerated against the stale zip would hide it from a hash-only check: emulate by dry-run text compare
  let c = e.run('check-stix-manifest.js'); assert.strictEqual(c.status, 1); assert.match(c.stdout, /zip member beta\.json differs/);
  g = e.run('generate-stix-manifest.js'); assert.strictEqual(g.status, 0); assert.match(g.stdout, /zip rebuilt/);
  c = e.run('check-stix-manifest.js'); assert.strictEqual(c.status, 0, c.stdout);
  const man = JSON.parse(fs.readFileSync(path.join(e.root, 'stix', 'manifest.json'), 'utf8'));
  const sha = require('node:crypto').createHash('sha256').update(fs.readFileSync(path.join(e.root, 'stix', Z.ZIP_NAME))).digest('hex');
  assert.strictEqual(man.zip.sha256, sha);
});

test('end to end: a manifest regenerated BY HAND against a stale zip still FAILs the gate (hash-only checking is blind to it)', () => {
  const e = e2eRoot();
  fs.writeFileSync(path.join(e.root, 'stix', 'beta.json'), bundle('beta', 5));
  const dry = e.run('generate-stix-manifest.js', ['--dry-run']); assert.strictEqual(dry.status, 0);
  // write the manifest the old generator would have written: zip hash of the stale zip
  const G = require(path.join(e.root, 'tools', 'report-tooling', 'generate-stix-manifest.js'));
  fs.writeFileSync(G.MANIFEST, G.run({ dryRun: true }).text);
  const c = e.run('check-stix-manifest.js'); assert.strictEqual(c.status, 1); assert.match(c.stdout, /zip member beta\.json differs/);
  assert.doesNotMatch(c.stdout, /stix\/manifest\.json is stale/);
});

test('end to end: an unreadable zip is NOT CHECKED (exit 2) from check-stix-manifest', () => {
  const e = e2eRoot();
  e.run('generate-stix-manifest.js');
  fs.writeFileSync(path.join(e.root, 'stix', Z.ZIP_NAME), 'not a zip');
  const G = require(path.join(e.root, 'tools', 'report-tooling', 'generate-stix-manifest.js'));
  fs.writeFileSync(G.MANIFEST, G.run({ dryRun: true }).text);   // manifest agrees with the corrupt zip's hash: only the zip gate is left to speak
  const c = e.run('check-stix-manifest.js'); assert.strictEqual(c.status, 2); assert.match(c.stdout, /NOT CHECKED/);
});

/* round 1 review fixes (T-1197 P1b) */
test('A1-2: when build() FAILs (catalog lists a bundle that is not on disk), generate leaves the stale zip and the manifest untouched', () => {
  const e = e2eRoot();
  fs.writeFileSync(path.join(e.root, 'stix', 'beta.json'), bundle('beta', 5));           // zip is now stale
  fs.appendFileSync(path.join(e.root, '_data', 'catalog.yml'), '  - title: gamma\n    date: 2026-01-01\n    report_url: /reports/gamma/\n    stix_url: /stix/gamma.json\n');   // gamma.json is not on disk: build() FAILs
  const zp = path.join(e.root, 'stix', Z.ZIP_NAME), before = fs.readFileSync(zp);
  const g = e.run('generate-stix-manifest.js');
  assert.strictEqual(g.status, 1, g.stdout); assert.match(g.stdout, /gamma\.json/);
  assert.ok(fs.readFileSync(zp).equals(before), 'the zip was rewritten although the run FAILed');
  assert.ok(!fs.existsSync(path.join(e.root, 'stix', 'manifest.json')), 'a manifest was written although the run FAILed');
});

test('A1-3: an empty bundle set (0 stix/*.json) is NOT CHECKED (exit 2), never PASS', () => {
  const d = fixture([]);
  const r = Z.compare(d);
  assert.strictEqual(r.status, 'NOT CHECKED'); assert.match(r.reason, /no stix\/\*\.json/);
  const c = cli(d); assert.strictEqual(c.status, 2, c.stdout); assert.match(c.stdout, /NOT CHECKED/);
  assert.doesNotMatch(c.stdout, /PASS/);
});

test('A1-4: a zip carrying the same member name twice (the second differing) FAILs with the "more than once" message', () => {
  const entries = [{ name: 'a.json', data: bundle('a') }, { name: 'a.json', data: bundle('a', 7) }, { name: 'b.json', data: bundle('b') }];
  const d = fixture(['a', 'b'], { zip: Z.buildZip(entries) });
  const r = Z.compare(d);
  assert.strictEqual(r.status, 'FAIL');
  assert.ok(r.problems.some((p) => /a\.json more than once/.test(p)), r.problems.join('|'));
  const c = cli(d); assert.strictEqual(c.status, 1); assert.match(c.stdout, /more than once/);
});

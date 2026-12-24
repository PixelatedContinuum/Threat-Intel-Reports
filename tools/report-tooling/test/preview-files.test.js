'use strict';

/* T-0838 P2: the authoring preconditions of a preview (lib/preview-files.js, run by publish.sh as
   check-preview-files.js). Known positive: a report, its detection file (both copies) flagged
   unlisted and out of the sitemap, and a parked catalog block, PASS. Each known negative removes one
   thing and must FAIL at exactly that row; a missing vault is NOT CHECKED for the vault half, never a
   pass; a commented-out _config.yml example is not a sitemap exclusion. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const PF = require('../lib/preview-files.js');

const FLAGS = 'unlisted: true\nsitemap: false\n';
const REPORT = (extra) => '---\ntitle: T\ndetection_page: /hunting-detections/s-detections\n' + (extra === undefined ? FLAGS : extra) + '---\nbody UTA-2026-003 and UTA-2026-003\n';
const DET = (extra) => '---\npermalink: /hunting-detections/s-detections/\n' + (extra === undefined ? FLAGS : extra) + '---\nrules\n';
const PARKED = 'entries:\n  # ===== PENDING =====\n  #  - report_url: /reports/s/\n';

function mk(o) {
  o = o || {};
  const d = fs.mkdtempSync(path.join(process.env.HL_TEST_SCRATCH || os.tmpdir(), 'hl-pf-'));
  const w = (rel, t) => { fs.mkdirSync(path.dirname(path.join(d, rel)), { recursive: true }); fs.writeFileSync(path.join(d, rel), t); };
  w('repo/reports/s/index.md', o.report === undefined ? REPORT() : o.report);
  w('repo/hunting-detections/s-detections.md', o.det === undefined ? DET() : o.det);
  w('repo/_data/catalog.yml', o.catalog === undefined ? PARKED : o.catalog);
  if (o.config) w('repo/_config.yml', o.config);
  // o.commitConfig: the repo is a git repo and _config.yml is COMMITTED (the sitemap exclusion must be in what a push carries);
  // without it the repo is a git repo whose only commit holds no _config.yml, so a config on disk is working-tree-only
  const g = (...a) => { const r = spawnSync('git', a, { cwd: path.join(d, 'repo'), encoding: 'utf8' }); if (r.status !== 0) throw new Error(a.join(' ') + r.stderr); };
  g('init', '-q'); g('config', 'user.email', 't@example.invalid'); g('config', 'user.name', 't');
  if (o.commitConfig) g('add', '_config.yml');
  else g('add', 'reports', 'hunting-detections', '_data');
  g('commit', '-q', '--no-verify', '-m', 'base');
  if (!o.noVault) w('vault/hunting-detections/s-detections.md', o.vdet === undefined ? DET() : o.vdet);
  if (!o.noVault) w('vault/threat-actors/UTA-2026-003.md', o.uta || '# UTA\n| 2026-12-01 | s | note |\n');
  return { d, repo: path.join(d, 'repo'), vault: path.join(d, 'vault') };
}
const run = (m) => PF.check({ repo: m.repo, slug: 's', vaultRoot: m.vault });
const failing = (r) => r.rows.filter((x) => x.status === 'FAIL').map((x) => x.text);
const done = (m) => fs.rmSync(m.d, { recursive: true, force: true });

test('known positive: everything in place PASSes, with the row count as denominator', () => {
  const m = mk();
  try { const r = run(m); assert.strictEqual(r.status, 'PASS', JSON.stringify(r.rows)); assert.strictEqual(r.rows.length, 9); } finally { done(m); }
});

test('known negatives: each missing flag is a FAIL at its own row', () => {
  const cases = [
    [{ report: REPORT('sitemap: false\n') }, /report: `unlisted: true` missing/],
    [{ report: REPORT('unlisted: true\n') }, /report: `sitemap: false` missing/],
    [{ report: REPORT('unlisted: false\nsitemap: false\n') }, /found unlisted: false/],
    [{ det: DET('sitemap: false\n') }, /detection file \(site\): `unlisted: true` missing/],
    [{ vdet: DET('unlisted: true\n') }, /detection file \(vault\): `sitemap: false` missing/],
    [{ catalog: 'entries:\n  - report_url: /reports/s/\n' }, /LIVE entry/],
    [{ catalog: 'entries:\n  - report_url: /reports/other/\n' }, /no parked \(commented\) entry/]
  ];
  cases.forEach(([o, re]) => {
    const m = mk(o);
    try { const r = run(m); assert.strictEqual(r.status, 'FAIL'); assert.ok(failing(r).some((t) => re.test(t)), re + ' in ' + JSON.stringify(failing(r))); } finally { done(m); }
  });
});

test('sitemap: false from a _config.yml defaults scope counts; the commented example in the real config does not', () => {
  const scope = 'defaults:\n  - scope:\n      path: "reports/s"\n    values:\n      sitemap: false\n';
  let m = mk({ report: REPORT('unlisted: true\n'), config: scope, commitConfig: true });
  try { assert.strictEqual(run(m).status, 'PASS', JSON.stringify(run(m).rows)); } finally { done(m); }
  m = mk({ report: REPORT('unlisted: true\n'), config: '  #   - scope:\n  #       path: "reports/s"\n  #     values:\n  #       sitemap: false\n', commitConfig: true });
  try { assert.strictEqual(run(m).status, 'FAIL'); } finally { done(m); }
  m = mk({ report: REPORT('unlisted: true\n'), config: scope.replace('reports/s', 'reports/other'), commitConfig: true });
  try { assert.strictEqual(run(m).status, 'FAIL', 'a scope for another path is not this report'); } finally { done(m); }
});

test('B2 (review r1): a _config.yml sitemap exclusion that exists only in the working tree FAILs and names _config.yml; committed it PASSes; staged but uncommitted still FAILs (the driver commits explicit paths and omits _config.yml)', () => {
  const scope = 'defaults:\n  - scope:\n      path: "reports/s"\n    values:\n      sitemap: false\n';
  let m = mk({ report: REPORT('unlisted: true\n'), config: scope });             // on disk, never committed
  try {
    const r = run(m);
    assert.strictEqual(r.status, 'FAIL', JSON.stringify(r.rows));
    assert.ok(failing(r).some((t) => /_config\.yml/.test(t) && /working-tree/.test(t) && /not committed/.test(t)), JSON.stringify(failing(r)));
    // staged is not committed: `git commit -- <paths>` leaves a staged _config.yml out
    spawnSync('git', ['add', '_config.yml'], { cwd: m.repo });
    assert.strictEqual(run(m).status, 'FAIL', 'staged only');
    spawnSync('git', ['commit', '-q', '--no-verify', '-m', 'config'], { cwd: m.repo });
    assert.strictEqual(run(m).status, 'PASS', 'control: the same file once committed: ' + JSON.stringify(run(m).rows));
  } finally { done(m); }
  m = mk({ report: REPORT('unlisted: true\n'), config: scope, commitConfig: true });
  try { assert.strictEqual(run(m).status, 'PASS', 'committed from the start'); } finally { done(m); }
  // a report that carries its own sitemap: false in front matter needs no _config.yml at all
  m = mk();
  try { assert.strictEqual(run(m).status, 'PASS'); } finally { done(m); }
});

test('no vault: the vault copy of the detection file is NOT CHECKED, never a pass; a report with no detection_page needs no detection file', () => {
  const m = mk({ noVault: true });
  try {
    const r = run(m);
    assert.strictEqual(r.status, 'NOT CHECKED');
    assert.ok(r.rows.some((x) => x.status === 'NOT CHECKED' && /detection file \(vault\)/.test(x.text)));
  } finally { done(m); }
  const m2 = mk({ report: '---\ntitle: T\n' + FLAGS + '---\nbody\n', noVault: true });
  try { const r = run(m2); assert.strictEqual(r.status, 'PASS', JSON.stringify(r.rows)); assert.match(r.rows.map((x) => x.text).join('\n'), /0 detection files checked/); } finally { done(m2); }
});

test('a detection page named by the report but missing on the site or in the vault FAILs', () => {
  let m = mk(); fs.rmSync(path.join(m.repo, 'hunting-detections', 's-detections.md'));
  try { assert.ok(failing(run(m)).some((t) => /does not exist/.test(t))); } finally { done(m); }
  m = mk(); fs.rmSync(path.join(m.vault, 'hunting-detections', 's-detections.md'));
  try { assert.ok(failing(run(m)).some((t) => /detection file \(vault\)/.test(t))); } finally { done(m); }
});

test('a report that does not exist FAILs', () => {
  const m = mk(); fs.rmSync(path.join(m.repo, 'reports'), { recursive: true });
  try { assert.strictEqual(run(m).status, 'FAIL'); } finally { done(m); }
});

test('UTA activity log: a cited UTA whose log names the slug PASSes (counted once for two mentions), one that does not FAILs, no UTA cited reports 0 checked, no vault is NOT CHECKED', () => {
  let m = mk();
  try {
    const r = PF.checkUtaLog({ repo: m.repo, slug: 's', vaultRoot: m.vault, slugs: ['s'] });
    assert.strictEqual(r.status, 'PASS'); assert.strictEqual(r.rows.length, 1);
  } finally { done(m); }
  m = mk({ uta: '# UTA\nnothing about it\n' });
  try { const r = PF.checkUtaLog({ repo: m.repo, slug: 's', vaultRoot: m.vault, slugs: ['s'] }); assert.strictEqual(r.status, 'FAIL'); } finally { done(m); }
  m = mk({ uta: '# UTA\n| 2026-12-01 | vault-slug-name | n |\n' });
  try { assert.strictEqual(PF.checkUtaLog({ repo: m.repo, slug: 's', vaultRoot: m.vault, slugs: ['s', 'vault-slug-name'] }).status, 'PASS', 'the vault folder name may be the one the row uses'); } finally { done(m); }
  m = mk({ report: '---\ntitle: T\n---\nno actor here\n' });
  try { const r = PF.checkUtaLog({ repo: m.repo, slug: 's', vaultRoot: m.vault }); assert.strictEqual(r.status, 'PASS'); assert.match(r.rows[0].text, /0 UTA designation/); } finally { done(m); }
  m = mk({ noVault: true });
  try { assert.strictEqual(PF.checkUtaLog({ repo: m.repo, slug: 's', vaultRoot: m.vault }).status, 'NOT CHECKED'); } finally { done(m); }
});

// T-1401.4: the 094 shape: the `#  - ` lines start at column 0, so uncommenting gives a list item outside `entries:`
test('T-1401.4: a parked block that does not uncomment to valid YAML FAILs; the same block indented like the list PASSes', () => {
  const OLDER = '  - title: "Older"\n    report_url: /reports/older/\n';
  const block = (ind) => 'entries:\n  # ===== PENDING GO-LIVE (uncomment at launch) =====\n' + ind + '#  - title: "T"\n' + ind + '#    report_url: /reports/s/\n  # ==========\n' + OLDER;
  const bad = mk({ catalog: block('') }), good = mk({ catalog: block('  ') });
  try {
    const r = run(bad);
    assert.strictEqual(r.status, 'FAIL', JSON.stringify(r.rows));
    assert.ok(failing(r).some((t) => /does not uncomment to valid YAML/.test(t)), JSON.stringify(failing(r)));
    assert.strictEqual(run(good).status, 'PASS', JSON.stringify(run(good).rows));
  } finally { done(bad); done(good); }
});

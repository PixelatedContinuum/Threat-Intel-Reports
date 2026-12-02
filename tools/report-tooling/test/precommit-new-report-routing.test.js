'use strict';

/* T-0838 P2, card S8-16(4): the pre-commit hook routes `check-tabs.js --require` to a NEWLY ADDED
   reports/<slug>/index.md and `check-catalog-kind.js` when _data/catalog.yml is staged. The hook was
   reading tabs through check-report.js without --require, so an untagged new report passed it and
   failed only inside new-report-gates.sh; check-catalog-kind.js was in neither the hook nor CI.

   Run as a process: the real hook over a scratch git repo with a COPY of tools/report-tooling.
   Controls: a tagged new report passes the same row; an EDIT (not an addition) of an untagged report
   gets no row (a report published before the tabbed layout declares none); a catalog with a wrong kind
   is blocked while the same catalog with the right kind passes. Existing rules stay: a FAIL blocks. */

const test = require('node:test');
const assert = require('node:assert');
const PS = require('./lib/precommit-scratch.js');

const FM = '---\ntitle: A\npermalink: /reports/a/\n---\n';
const TAGGED = FM + '## 1. Executive Summary\n{: .hl-tier-1}\n{: .hl-tab-overview}\n\nText.\n\n' +
  '## 2. Indicators of Compromise\n{: .hl-tier-2}\n{: .hl-tab-indicators}\n\nText.\n';
const UNTAGGED = FM + '## 1. Executive Summary\n{: .hl-tier-1}\n\nText.\n';

function rowOf(out, label) { return out.split('\n').find((l) => l.indexOf(label) !== -1) || ''; }

function scratch(files, stage, commitFirst) {
  const root = PS.mkRoot('hl-pc-route-');
  PS.copyTools(root);
  PS.git(root, ['init', '-q']);
  PS.git(root, ['config', 'user.email', 't@example.invalid']);
  PS.git(root, ['config', 'user.name', 't']);
  Object.keys(files).forEach((rel) => PS.write(root, rel, files[rel]));
  if (commitFirst) {
    PS.git(root, ['add'].concat(commitFirst));
    PS.git(root, ['commit', '-q', '--no-verify', '-m', 'base']);
  }
  PS.git(root, ['add'].concat(stage));
  return root;
}

test('a newly added untagged report is routed to check-tabs --require and FAILs the commit', () => {
  const root = scratch({ 'reports/a/index.md': UNTAGGED }, ['reports/a/index.md']);
  try {
    const r = PS.hook(root);
    const row = rowOf(r.stdout, 'new report tabs: reports/a/index.md');
    assert.match(row, /^\s*FAIL\s/, r.stdout);
    assert.match(r.stdout, /no tab tags declared/, r.stdout);
    assert.match(r.stdout, /COMMIT BLOCKED/, r.stdout);
    assert.strictEqual(r.status, 1);
  } finally { PS.rmRoot(root); }
});

test('control: a newly added tagged report passes the same row', () => {
  const root = scratch({ 'reports/a/index.md': TAGGED }, ['reports/a/index.md']);
  try {
    const r = PS.hook(root);
    assert.match(rowOf(r.stdout, 'new report tabs: reports/a/index.md'), /^\s*PASS\s/, r.stdout);
  } finally { PS.rmRoot(root); }
});

test('an EDIT of an already committed untagged report gets no tabs row (not "new")', () => {
  const root = scratch({ 'reports/a/index.md': UNTAGGED }, ['reports/a/index.md'], ['reports/a/index.md']);
  try {
    PS.write(root, 'reports/a/index.md', UNTAGGED + 'More text.\n');
    PS.git(root, ['add', 'reports/a/index.md']);
    const r = PS.hook(root);
    assert.strictEqual(rowOf(r.stdout, 'new report tabs'), '', r.stdout);
    assert.doesNotMatch(r.stdout, /no tab tags declared/, r.stdout);
  } finally { PS.rmRoot(root); }
});

test('a staged RENAME into reports/<slug>/index.md is a new report: routed to check-tabs --require (review r1 finding A1)', () => {
  const BIGU = UNTAGGED + 'a long enough line so rename detection pairs these files\n'.repeat(12);
  const root = scratch({ 'drafts/a.md': BIGU }, [], ['drafts/a.md']);
  try {
    PS.write(root, 'reports/a/index.md', BIGU);
    PS.git(root, ['rm', '-q', '--cached', 'drafts/a.md']);
    PS.git(root, ['add', 'reports/a/index.md']);
    // control: git reports this staged change as a rename
    assert.match(PS.git(root, ['diff', '--cached', '--name-status']).stdout, /^R\d+\s+drafts\/a\.md\s+reports\/a\/index\.md/m);
    const r = PS.hook(root);
    assert.match(rowOf(r.stdout, 'new report tabs: reports/a/index.md'), /^\s*FAIL\s/, r.stdout);
    assert.strictEqual(r.status, 1);
  } finally { PS.rmRoot(root); }
});

const CATALOG = (kind) => 'entries:\n  - title: "A"\n    date: 2026-12-01\n    severity: high\n    tags: [Open Dir]\n' +
  '    report_url: /reports/a/\n' + (kind ? '    kind: ' + kind + '\n' : '');
const THREAT_REPORT = FM + '**Campaign Identifier:** X<br>\n**Threat Level:** HIGH\n\n## 1. Executive Summary\n{: .hl-tier-1}\n\nText.\n';

test('a staged catalog is routed to check-catalog-kind.js: an unknown kind is blocked, the same catalog without it passes (control)', () => {
  const bad = scratch({ 'reports/a/index.md': THREAT_REPORT, '_data/catalog.yml': CATALOG('advisory') },
    ['_data/catalog.yml'], ['reports/a/index.md']);
  try {
    const r = PS.hook(bad);
    assert.match(rowOf(r.stdout, 'catalog kind'), /^\s*FAIL\s/, r.stdout);
    assert.match(r.stdout, /kind "advisory" is not one of/, r.stdout);
    assert.match(r.stdout, /COMMIT BLOCKED/, r.stdout);
    assert.strictEqual(r.status, 1);
  } finally { PS.rmRoot(bad); }
  const good = scratch({ 'reports/a/index.md': THREAT_REPORT, '_data/catalog.yml': CATALOG(null) },
    ['_data/catalog.yml'], ['reports/a/index.md']);
  try {
    const r = PS.hook(good);
    assert.match(rowOf(r.stdout, 'catalog kind'), /^\s*PASS\s/, r.stdout);
  } finally { PS.rmRoot(good); }
});

test('control: a staged README alone routes neither the tabs row nor the catalog kind row', () => {
  const root = scratch({ 'README.md': 'x\n' }, ['README.md']);
  try {
    const r = PS.hook(root);
    assert.strictEqual(rowOf(r.stdout, 'new report tabs'), '', r.stdout);
    assert.strictEqual(rowOf(r.stdout, 'catalog kind'), '', r.stdout);
    assert.strictEqual(r.status, 0);
  } finally { PS.rmRoot(root); }
});

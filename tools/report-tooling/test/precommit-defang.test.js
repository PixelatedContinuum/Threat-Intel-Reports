'use strict';

/* T-0901 P1, card R2-01 (T-0842): the pre-commit hook runs the SOURCE defang lint on every report folder that has a
   staged, on-disk reports/<slug>/**.md (the index and any sub-page). check-defang.js in source mode ran on no enforced
   path: CI only ran it in --site mode over rendered pages, which the render has already defanged.

   Run as a process: the real hook over a scratch git repo with a COPY of tools/report-tooling (copyTools copies the
   whole directory, so data/iana-tlds.txt and defang-allow/ travel with it).
   Cases: (a) a raw URL in a staged index.md FAILs row `report defang: reports/a` and blocks the commit; (b) control:
   the same line defanged passes the same row; (c) a staged sub-page with the raw line FAILs for the folder; (d) a staged
   non-report file gets no defang row. The reports use the TAGGED shape so only the defang row is under test. */

const test = require('node:test');
const assert = require('node:assert');
const PS = require('./lib/precommit-scratch.js');

const FM = '---\ntitle: A\npermalink: /reports/a/\n---\n';
const TAGGED = FM + '## 1. Executive Summary\n{: .hl-tier-1}\n{: .hl-tab-overview}\n\nText.\n\n' +
  '## 2. Indicators of Compromise\n{: .hl-tier-2}\n{: .hl-tab-indicators}\n\nText.\n';
const RAW = TAGGED + '\nPayload at http://198.51.100.17/x\n';
const DEFANGED = TAGGED + '\nPayload at hxxp://198[.]51[.]100[.]17/x\n';
const LABEL = 'report defang: reports/a';

function rowOf(out, label) { return out.split('\n').find((l) => l.indexOf(label) !== -1) || ''; }

function scratch(files, stage) {
  const root = PS.mkRoot('hl-pc-defang-');
  PS.copyTools(root);
  PS.git(root, ['init', '-q']);
  PS.git(root, ['config', 'user.email', 't@example.invalid']);
  PS.git(root, ['config', 'user.name', 't']);
  Object.keys(files).forEach((rel) => PS.write(root, rel, files[rel]));
  PS.git(root, ['add'].concat(stage));
  return root;
}

test('(a) a staged report index with a raw URL FAILs the defang row and blocks the commit', () => {
  const root = scratch({ 'reports/a/index.md': RAW }, ['reports/a/index.md']);
  try {
    const r = PS.hook(root);
    assert.match(rowOf(r.stdout, LABEL), /^\s*FAIL\s/, r.stdout);
    assert.match(r.stdout, /COMMIT BLOCKED/, r.stdout);
    assert.strictEqual(r.status, 1);
  } finally { PS.rmRoot(root); }
});

test('(b) control: the same report with the URL defanged passes the defang row', () => {
  const root = scratch({ 'reports/a/index.md': DEFANGED }, ['reports/a/index.md']);
  try {
    const r = PS.hook(root);
    assert.match(rowOf(r.stdout, LABEL), /^\s*PASS\s/, r.stdout);
  } finally { PS.rmRoot(root); }
});

test('(c) a staged sub-page (not index.md) with the raw line FAILs for the folder', () => {
  const root = scratch({ 'reports/a/index.md': DEFANGED, 'reports/a/notes.md': RAW }, ['reports/a/notes.md']);
  try {
    const r = PS.hook(root);
    assert.match(rowOf(r.stdout, LABEL), /^\s*FAIL\s/, r.stdout);
    assert.strictEqual(r.status, 1);
  } finally { PS.rmRoot(root); }
});

test('(d) a staged non-report file gets no defang row', () => {
  const root = scratch({ 'README.md': 'see http://198.51.100.17/x\n' }, ['README.md']);
  try {
    const r = PS.hook(root);
    assert.strictEqual(rowOf(r.stdout, 'report defang'), '', r.stdout);
    assert.strictEqual(r.status, 0);
  } finally { PS.rmRoot(root); }
});

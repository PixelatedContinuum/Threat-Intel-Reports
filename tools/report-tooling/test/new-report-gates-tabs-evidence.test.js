'use strict';

/* check-tabs.js prints its verdict as the LAST line of its output (R2-04, batch F2). The
   script quoted the FIRST line as the PASS and FAIL rows' evidence, so after R2-04 those rows
   carried the "tab sequence" line instead of the verdict. The NOT CHECKED row beside them
   already read the last line. Contract under test: the check-tabs row's evidence is the last
   non-empty line of check-tabs.txt, whatever the verdict. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const H = require('./lib/new-report-gates-harness.js');

test('the check-tabs row quotes the verdict line (the last line), not the first', async function () {
  const root = H.mkRoot('hl-nrg-tabs-');
  const hang = await H.hangListener();
  try {
    H.makeReport(root);
    // A real tagged report, so check-tabs prints its tab-sequence line and then a PASS verdict.
    fs.copyFileSync(path.join(__dirname, '..', '..', '..', 'reports', '109.230.231.37-Executive-Overview', 'index.md'),
      path.join(root, 'report', 'index.md'));
    const bin = H.makeBin(root);
    const run = await H.runGates(root, bin, hang.port);
    assert.strictEqual(run.r.error, undefined, 'the script did not run: ' + run.r.stderr);

    const lines = fs.readFileSync(path.join(run.out, 'check-tabs.txt'), 'utf8')
      .split('\n').filter(function (l) { return l.trim() !== ''; });
    assert.ok(lines.length >= 2, 'check-tabs printed fewer than two lines, so first and last cannot differ: ' + lines.join(' | '));
    const verdict = lines[lines.length - 1].slice(0, 200);

    const row = run.r.stdout.split('\n').filter(function (l) { return /\bcheck-tabs\b/.test(l); });
    assert.strictEqual(row.length, 1, 'expected one check-tabs row: ' + run.r.stdout);
    assert.ok(row[0].indexOf(verdict) !== -1,
      'check-tabs row does not quote the verdict line.\n  row: ' + row[0] + '\n  verdict: ' + verdict);
  } finally {
    H.killPids(H.gateServerPids(hang.port));
    hang.close();
    H.rmRoot(root);
  }
});

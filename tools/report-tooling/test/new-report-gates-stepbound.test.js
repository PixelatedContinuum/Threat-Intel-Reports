'use strict';

/* The script's header promises "Every browser step is bounded: HL_GATE_STEP_TIMEOUT seconds
   (default 1200), after which the step is stopped and reported NOT CHECKED". run_step kept
   that promise only when the `timeout` binary was on PATH: without it the else arm ran the
   step unbounded and silent, and the rc-124/137 mapping could never fire (R1-08) -- a
   contract stated in the header and voided by a stripped environment with no notice.

   This drives the real script with a PATH farm that has no timeout(1) (the harness builds
   it) and a local https stand-in for the live site, so the gate server becomes ready and the
   text gates reach run_step. Without the binary the step must be refused as NOT CHECKED,
   naming the missing tool, rather than run unbounded. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const H = require('./lib/new-report-gates-harness.js');

test('a step is NOT CHECKED, never unbounded, when timeout(1) is missing from PATH', async function () {
  const root = H.mkRoot('hl-nrg-stepbound-');
  const stub = await H.stubLiveServer(root);
  try {
    H.makeReport(root);
    const bin = H.makeBin(root);
    const run = await H.runGates(root, bin, stub.port);
    assert.strictEqual(run.r.error, undefined, 'the script did not run: ' + run.r.stderr);

    // Control: the server became ready and the completeness gate ran through run_step.
    assert.match(run.r.stdout, /completeness/, run.r.stdout);

    // The contract: without timeout(1) the step is refused with the reason, not run
    // unbounded (before the fix this file held check-report-text's own output instead).
    const step = fs.readFileSync(path.join(run.out, 'completeness.txt'), 'utf8');
    assert.match(step, /NOT CHECKED\s+timeout\(1\) is not on PATH/, step);
    assert.match(run.r.stdout, /NOT CHECKED\s+completeness\s+.*timeout\(1\) is not on PATH/,
      run.r.stdout);
  } finally {
    H.killPids(H.gateServerPids(stub.port));
    stub.close();
    H.rmRoot(root);
  }
});

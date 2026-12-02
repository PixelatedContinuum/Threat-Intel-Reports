'use strict';

/* The script's own header contract, line 66-67: "It starts one local server ... Both are
   stopped on exit, on error and on Ctrl-C or kill." The not-ready branch broke it: when the
   gate server did not become ready inside the script's bounded wait, the branch blanked
   SERVER_PID without killing the process it had started, so a gate-server hung on its
   pre-listen live fetch (a connection that never answers) survived the script as an orphan.

   This drives the real script to that branch: the live fetch is pointed at a local
   never-answering listener, so gate-server hangs before it ever listens, the script's wait
   loop expires, and the script exits with the server gates NOT CHECKED. The contract under
   test: after the script exits, no gate-server process from this run remains. */

const test = require('node:test');
const assert = require('node:assert');
const H = require('./lib/new-report-gates-harness.js');

test('a gate-server hung pre-listen is killed when the script gives up on it', async function () {
  const root = H.mkRoot('hl-nrg-notready-');
  const hang = await H.hangListener();
  let pids = [];
  try {
    H.makeReport(root);
    const bin = H.makeBin(root);
    const run = await H.runGates(root, bin, hang.port);
    assert.strictEqual(run.r.error, undefined, 'the script did not run: ' + run.r.stderr);

    // The not-ready path was reached: the server gates are NOT CHECKED, so exit is 2.
    assert.match(run.r.stdout, /NOT CHECKED\s+completeness/, run.r.stdout);

    pids = H.gateServerPids(hang.port);
    assert.strictEqual(pids.length, 0,
      'orphaned gate-server process(es) remain after the script exited: ' + pids.join(' '));
  } finally {
    H.killPids(H.gateServerPids(hang.port).concat(pids));
    hang.close();
    H.rmRoot(root);
  }
});

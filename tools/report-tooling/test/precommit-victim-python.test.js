'use strict';

/* The victim-naming gate was spawned through PATH (`python3`) while the bundle gate 50 lines
   below it is pinned to /usr/bin/python3 by a comment citing the project's standing rule (a
   broken or absent mise shim and a broken tool look identical from a spawned context). The
   failure is honest but fail-open: with no python3 on the hook's PATH, victim naming reports
   NOT CHECKED "could not run the gate" and the commit is allowed (R1-03).

   This runs the real hook over a scratch repo with a PATH that has node and git but no
   python3: the victim gate must still run, on the pinned system interpreter. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const PS = require('./lib/precommit-scratch.js');

/* The gate itself lives in the workflow repo on the publishing workstation, not in this repo; where it
   is absent (CI) the hook can only say so, and this test has nothing to measure. */
const VICTIM_GATE = '/home/jharrison/ai-workflows/.claude/scripts/check_victim_naming.py';

test('the victim gate runs on the pinned system python when PATH has no python3',
  { skip: fs.existsSync(VICTIM_GATE) ? false : 'the victim gate ' + VICTIM_GATE + ' is not on this machine' }, function () {
  const root = PS.mkRoot('hl-pc-vpy-');
  const bin = path.join(root, 'bin');
  fs.mkdirSync(bin, { recursive: true });
  fs.symlinkSync(process.execPath, path.join(bin, 'node'));
  fs.symlinkSync('/usr/bin/git', path.join(bin, 'git'));
  try {
    PS.copyTools(root);
    PS.write(root, 'reports/a/index.md', '---\ntitle: A\npermalink: /reports/a/\n---\nbody\n');
    PS.git(root, ['init', '-q']);
    PS.git(root, ['add', 'reports/a/index.md']);
    // The environment is REPLACED: the hook must find node (via its own execPath) and git on
    // this PATH, and must not find python3 anywhere.
    const r = PS.hook(root, { env: { PATH: bin, HOME: process.env.HOME } });

    // Control: the staged report routed to the victim gate and its line printed.
    assert.match(r.stdout, /victim naming: a/, r.stdout);

    // The defect: bare `python3` resolved through a PATH that has none, so the gate
    // reported itself NOT CHECKED and the commit went through ungated.
    assert.doesNotMatch(r.stdout, /could not run the gate: spawnSync python3 ENOENT/, r.stdout);
  } finally {
    PS.rmRoot(root);
  }
});

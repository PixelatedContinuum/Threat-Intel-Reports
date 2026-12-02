'use strict';

/* generate-attack-catalog.py's failure mode when pySigma's PRIVATE data API
   changes (T-0842 R4-09).

   The import of sigma.data.mitre_attack is guarded: a missing pySigma prints
   the documented NOT CHECKED line and exits 2. But the call to the
   underscore-private _load_mitre_attack_data() was not guarded, so a pySigma
   refactor that renames it would escape as an AttributeError traceback (node
   reads it as exit 1: "could not run" undocumented), not the header's
   promised exit 2. The cases below run a scratch copy of the script against a
   stub `sigma` package on PYTHONPATH, so no real pySigma install and no real
   data/attack-techniques.tsv is touched. */

var test = require('node:test');
var assert = require('node:assert');
var fs = require('node:fs');
var os = require('node:os');
var path = require('node:path');
var cp = require('node:child_process');

var SCRIPT = path.join(__dirname, '..', 'generate-attack-catalog.py');

/* Writes a stub `sigma` package. `withData` true exports a working
   _load_mitre_attack_data; false exports nothing. */
function stubSigma(dir, withData) {
  fs.mkdirSync(path.join(dir, 'sigma', 'data'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'sigma', '__init__.py'), '');
  fs.writeFileSync(path.join(dir, 'sigma', 'data', '__init__.py'), '');
  fs.writeFileSync(path.join(dir, 'sigma', 'data', 'mitre_attack.py'),
    withData ?
      'def _load_mitre_attack_data():\n' +
      '    return {"mitre_attack_version": "19.2",\n' +
      '            "mitre_attack_techniques": {"T1059": "Command and Scripting Interpreter"},\n' +
      '            "mitre_attack_techniques_tactics_mapping": {"T1059": ["execution"]}}\n' :
      '# a refactored pySigma: the private loader no longer exists under this name\n');
}

function runScript(pyPath, stubDir) {
  // A scratch COPY of the script: it writes data/attack-techniques.tsv
  // beside itself, and the success-path control must never touch the real
  // committed catalog.
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'attack-cat-'));
  fs.mkdirSync(path.join(dir, 'tools', 'report-tooling'), { recursive: true });
  fs.cpSync(SCRIPT, path.join(dir, 'tools', 'report-tooling', 'generate-attack-catalog.py'));
  var r = cp.spawnSync(pyPath,
    [path.join(dir, 'tools', 'report-tooling', 'generate-attack-catalog.py')], {
      encoding: 'utf8', timeout: 60000,
      env: Object.assign({}, process.env, { PYTHONPATH: stubDir })
    });
  fs.rmSync(dir, { recursive: true, force: true });
  return r;
}

test('R4-09: pySigma losing its private data API is NOT CHECKED exit 2, not a traceback', function () {
  var stub = fs.mkdtempSync(path.join(os.tmpdir(), 'sigma-stub-'));
  stubSigma(stub, false);
  var r = runScript('/usr/bin/python3', stub);
  assert.equal(r.status, 2,
    'a pySigma that no longer exposes the loader must be NOT CHECKED. ' +
    'stdout:\n' + r.stdout + '\nstderr:\n' + r.stderr);
  assert.match(r.stdout, /NOT CHECKED/);
  assert.match(r.stdout, /mitre|pySigma/i);
  assert.equal(r.stderr.trim(), '', 'no raw traceback may escape');
  fs.rmSync(stub, { recursive: true, force: true });
});

test('R4-09 control: a pySigma whose loader works still writes the catalog and exits 0', function () {
  var stub = fs.mkdtempSync(path.join(os.tmpdir(), 'sigma-stub-'));
  stubSigma(stub, true);
  var r = runScript('/usr/bin/python3', stub);
  assert.equal(r.status, 0,
    'the working-loader path must be untouched. stdout:\n' + r.stdout +
    '\nstderr:\n' + r.stderr);
  assert.match(r.stdout, /PASS/);
  fs.rmSync(stub, { recursive: true, force: true });
});

'use strict';

/* check-detection-attack.js's key-derivation and directory handling
   (T-0842 R4-08).

   A detection page whose rules carry no ATT&CK IDs is legitimately
   coverage-free: generate-detection-attack.js returns early for it, so it
   lands in the checker's missingKey list. The old remedy text ("Either the
   generator skipped them or the Liquid key rule in _layouts/post.html no
   longer matches") is false for that case - the page simply has no coverage,
   and the honest remedies are to add coverage or record the exception.
   Separately, the readdir of hunting-detections/ sat outside the try, so a
   missing directory escaped as a raw stack trace (node exit 1) that CI's gate
   loop reads as FAILED content rather than the infrastructure problem it is. */

var test = require('node:test');
var assert = require('node:assert');
var fs = require('node:fs');
var os = require('node:os');
var path = require('node:path');
var cp = require('node:child_process');

var TOOLING = path.join(__dirname, '..');
var ASSETS = path.join(__dirname, '..', '..', '..', 'assets', 'js');
var FENCE = String.fromCharCode(96).repeat(3);

function detFile(coverage) {
  var out = ['## YARA Rules', '', '#### Real Rule', '**Tier:** Detection'];
  if (coverage) out.push('**ATT&CK Coverage:** ' + coverage);
  out.push(FENCE, 'rule Real_Rule { condition: true }', FENCE);
  return out.join('\n') + '\n';
}

/* A scratch site with one detection page, its generated manifest, and the
   regenerated detection_attack.yml, so the only thing the checker can object
   to is the property under test. */
function makeSite(dir, coverage) {
  fs.cpSync(TOOLING, path.join(dir, 'tools', 'report-tooling'), {
    recursive: true,
    filter: function (s) { return s.indexOf('node_modules') === -1; }
  });
  fs.cpSync(path.join(TOOLING, 'node_modules', 'js-yaml'),
            path.join(dir, 'tools', 'report-tooling', 'node_modules', 'js-yaml'),
            { recursive: true });
  fs.mkdirSync(path.join(dir, 'assets', 'js'), { recursive: true });
  ['attack-coverage.js', 'hl-hash.js'].forEach(function (f) {
    fs.cpSync(path.join(ASSETS, f), path.join(dir, 'assets', 'js', f));
  });
  fs.mkdirSync(path.join(dir, 'hunting-detections'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'hunting-detections', 'fixture-detections.md'),
    detFile(coverage));
  fs.mkdirSync(path.join(dir, '_data'), { recursive: true });
  fs.cpSync(path.join(ASSETS, '..', '..', '_data', 'attack_shapes.json'), path.join(dir, '_data', 'attack_shapes.json'));

  function node(script) {
    return cp.spawnSync(process.execPath,
      [path.join(dir, 'tools', 'report-tooling', script)], { encoding: 'utf8' });
  }
  var m = node('generate-detection-manifests.js');
  assert.equal(m.status, 0, 'manifest generation failed:\n' + m.stdout + m.stderr);
  var a = node('generate-detection-attack.js');
  assert.equal(a.status, 0, 'attack table generation failed:\n' + a.stdout + a.stderr);
}

function runChecker(dir) {
  return cp.spawnSync(process.execPath,
    [path.join(dir, 'tools', 'report-tooling', 'check-detection-attack.js')],
    { cwd: dir, encoding: 'utf8', timeout: 60000 });
}

test('R4-08: a coverage-free page is named for what it is, not accused of a key bug', function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'det-attack-'));
  makeSite(dir, null);
  var r = runChecker(dir);
  assert.equal(r.status, 1, 'a coverage-free page must still FAIL. stdout:\n' +
    r.stdout + '\nstderr:\n' + r.stderr);
  assert.match(r.stdout, /no ATT&CK coverage/i,
    'the message must state the real condition: no coverage');
  assert.match(r.stdout, /add coverage|record the exception/i,
    'the remedy must be the honest one, not a key-derivation bug hunt');
  assert.doesNotMatch(r.stdout, /Liquid key rule/,
    'the layout-mismatch remedy is false for a coverage-free page');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('R4-08 control: a page WITH coverage still passes, so the split is not a blanket change', function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'det-attack-'));
  makeSite(dir, 'T1059');
  var r = runChecker(dir);
  assert.equal(r.status, 0, 'a covered page must PASS. stdout:\n' +
    r.stdout + '\nstderr:\n' + r.stderr);
  assert.match(r.stdout, /PASS/);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('R4-08: a missing hunting-detections/ is NOT CHECKED with a verdict line, not a stack trace', function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'det-attack-'));
  makeSite(dir, 'T1059');
  fs.rmSync(path.join(dir, 'hunting-detections'), { recursive: true, force: true });
  var r = runChecker(dir);
  assert.equal(r.status, 2,
    'an unreadable corpus directory is an infrastructure problem: exit 2. stdout:\n' +
    r.stdout + '\nstderr:\n' + r.stderr);
  assert.match(r.stdout, /NOT CHECKED/);
  assert.equal(r.stderr.trim(), '', 'no raw stack trace may escape');
  fs.rmSync(dir, { recursive: true, force: true });
});

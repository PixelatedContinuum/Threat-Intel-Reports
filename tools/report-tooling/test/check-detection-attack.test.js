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
function makeSiteWithSource(dir, src) {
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
  fs.writeFileSync(path.join(dir, 'hunting-detections', 'fixture-detections.md'), src);
  fs.mkdirSync(path.join(dir, '_data'), { recursive: true });
  fs.cpSync(path.join(ASSETS, '..', '..', '_data', 'attack_shapes.json'), path.join(dir, '_data', 'attack_shapes.json'));

  var m = runScript(dir, 'generate-detection-manifests.js');
  assert.equal(m.status, 0, 'manifest generation failed:\n' + m.stdout + m.stderr);
  var a = runScript(dir, 'generate-detection-attack.js');
  assert.equal(a.status, 0, 'attack table generation failed:\n' + a.stdout + a.stderr);
}

function makeSite(dir, coverage) {
  makeSiteWithSource(dir, detFile(coverage));
}

function runScript(dir, script) {
  return cp.spawnSync(process.execPath,
    [path.join(dir, 'tools', 'report-tooling', script)],
    { cwd: dir, encoding: 'utf8', timeout: 60000 });
}

function runChecker(dir) {
  return runScript(dir, 'check-detection-attack.js');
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

/* T-1402.2.1: a detection page that has no rules (a withheld-rules preview,
   whose manifest entry the generator emits as a bare key -> null) needs no
   ATT&CK table. It must PASS with a note counting it. An absent key is still
   the key-derivation defect and must FAIL. A page that HAS rule blocks while
   its manifest entry is empty must not pass silently: the manifest gate's
   regenerate-and-diff catches it (lib/check-detection-manifest.js:94, the
   stale-manifest problem, fed by generate-detection-manifests.js's tier-line
   reconcile at :125 when the generator consumes no rule). */

test('T-1402.2.1 (a): a page declared empty in the manifest passes with a note counting it', function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'det-attack-'));
  try {
    makeSiteWithSource(dir, '# No rules\n\nThis page prints no rule block.\n');
    var manifest = fs.readFileSync(path.join(dir, '_data', 'detection_manifests.yml'), 'utf8');
    assert.match(manifest, /^fixture-detections:\s*$/m,
      'the generator must emit the bare key (null) for a rule-free page:\n' + manifest);
    var r = runChecker(dir);
    assert.equal(r.status, 0, 'a declared-empty page must PASS. stdout:\n' +
      r.stdout + '\nstderr:\n' + r.stderr);
    assert.match(r.stdout, /PASS/);
    assert.match(r.stdout, /note\s+1 detection page\(s\) declared empty/,
      'the note line must count declared-empty pages');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('T-1402.2.1 (b) control: a page whose key is ABSENT from the manifest still FAILS', function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'det-attack-'));
  try {
    makeSiteWithSource(dir, detFile('T1059'));
    var manifestPath = path.join(dir, '_data', 'detection_manifests.yml');
    fs.writeFileSync(manifestPath, '# no entries\n');
    var a = runScript(dir, 'generate-detection-attack.js');
    assert.equal(a.status, 0, 'attack generation failed:\n' + a.stdout + a.stderr);
    var r = runChecker(dir);
    assert.equal(r.status, 1, 'an absent manifest key must still FAIL. stdout:\n' +
      r.stdout + '\nstderr:\n' + r.stderr);
    assert.match(r.stdout, /no entry|derive a data key/i);
    assert.match(r.stdout, /fixture-detections/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('T-1402.2.1 (c): a page WITH rule blocks and an empty manifest entry fails in one of the two gates', function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'det-attack-'));
  try {
    makeSiteWithSource(dir, detFile('T1059'));
    var manifestPath = path.join(dir, '_data', 'detection_manifests.yml');
    fs.writeFileSync(manifestPath, 'fixture-detections:\n');
    var a = runScript(dir, 'generate-detection-attack.js');
    assert.equal(a.status, 0, 'attack generation failed:\n' + a.stdout + a.stderr);

    var attack = runChecker(dir);
    var manifest = runScript(dir, 'check-detection-manifest.js');
    assert.ok(attack.status === 1 || manifest.status === 1,
      'neither gate may pass a page with rule blocks and an empty manifest entry; ' +
      'attack=' + attack.status + ' manifest=' + manifest.status + '\n' +
      attack.stdout + '\n' + manifest.stdout);
    assert.equal(manifest.status, 1,
      'check-detection-manifest.js must FAIL the stale empty manifest. stdout:\n' +
      manifest.stdout + '\nstderr:\n' + manifest.stderr);
    assert.match(manifest.stdout, /stale/i);
    assert.equal(attack.status, 0,
      'the attack gate accepts the declared-empty entry; the manifest gate catches the rules');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

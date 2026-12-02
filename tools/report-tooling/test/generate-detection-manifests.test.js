'use strict';

/* The manifest GENERATOR's own behaviour. The staleness gate beside it
   (check-detection-manifest.test.js) covers the diff; this suite covers the
   two properties of run() itself that the diff cannot see:

     1. WRITE ONLY ON PASS (T-0842 R4-01). A run that will end FAIL or NOT
        CHECKED must not touch _data/detection_manifests.yml. The old order
        serialised, WROTE, and only then computed the status, so a corpus with
        one dropped Tier line exited 1 having already replaced the good
        manifest with the shrunk one. The checker catches the run, but only
        after the disk file was damaged; an operator who reverts the source
        edit instead of regenerating keeps a clobbered manifest.
     2. ONE DEFINITION OF A TIER LINE (T-0842 R4-06). `declared` used to be a
        regex count over the RAW source, `consumed` a count over the parser's
        meta events, and a **Tier:** line inside a documentation fence counted
        on one side only, FAILing a healthy file with "a rule was dropped".
        Both sides now come from the parser's own scan, which knows what a
        fence is. A Tier line OUTSIDE any heading must still FAIL: that is a
        rule that lost its heading, the real drop this invariant exists to
        catch, and the last case pins it.

   The generator resolves its corpus from its own location, so each case runs
   against a throwaway tree holding only the files it needs. */

var test = require('node:test');
var assert = require('node:assert');
var fs = require('node:fs');
var os = require('node:os');
var path = require('node:path');
var cp = require('node:child_process');

var TOOLING = path.join(__dirname, '..');
var GEN = path.join(TOOLING, 'generate-detection-manifests.js');
var PARSER = path.join(TOOLING, 'lib', 'parse-detections.js');
var HLHASH = path.join(TOOLING, '..', '..', 'assets', 'js', 'hl-hash.js');

var FENCE = String.fromCharCode(96).repeat(3);
var SENTINEL = '# sentinel manifest - a failing run must not clobber this\n';

/* A minimal detection file. `tiers` lists the **Tier:** lines to place under
   the heading; `docTier` adds a fenced FORMAT EXAMPLE carrying its own
   **Tier:** line; `danglingTier` adds a Tier line with no heading at all. */
function detection(tiers, opts) {
  opts = opts || {};
  var out = ['## YARA Rules', ''];
  if (opts.docTier) {
    out = out.concat(['The expected entry format is:', '', FENCE,
      '#### Example Rule', '**Tier:** Detection',
      'rule Example_Rule { strings: a condition: a }', FENCE, '']);
  }
  if (opts.danglingTier) out = out.concat(['**Tier:** Detection', '']);
  out = out.concat(['#### Real Rule']);
  (tiers || ['Detection']).forEach(function (t) { out.push('**Tier:** ' + t); });
  if (opts.fence !== false) {
    out = out.concat([FENCE, 'rule Real_Rule { condition: true }', FENCE]);
  }
  return out.join('\n') + '\n';
}

/* Builds a throwaway tree with one fixture file and a sentinel manifest,
   runs the generator CLI in it, and returns { status, stdout, manifest }:
   the process exit status, its output, and the manifest's bytes after the
   run. */
function runFixture(src, args) {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'det-manifest-'));
  fs.mkdirSync(path.join(dir, 'tools', 'report-tooling', 'lib'), { recursive: true });
  fs.cpSync(GEN, path.join(dir, 'tools', 'report-tooling', 'generate-detection-manifests.js'));
  fs.cpSync(PARSER, path.join(dir, 'tools', 'report-tooling', 'lib', 'parse-detections.js'));
  // parse-detections.js resolves the shipped hash module from the repo root,
  // three levels up from lib/, not from tools/.
  fs.mkdirSync(path.join(dir, 'assets', 'js'), { recursive: true });
  fs.cpSync(HLHASH, path.join(dir, 'assets', 'js', 'hl-hash.js'));
  fs.mkdirSync(path.join(dir, 'hunting-detections'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'hunting-detections', 'fixture-detections.md'), src);
  fs.mkdirSync(path.join(dir, '_data'), { recursive: true });
  fs.writeFileSync(path.join(dir, '_data', 'detection_manifests.yml'), SENTINEL);

  var r = cp.spawnSync(process.execPath,
    [path.join(dir, 'tools', 'report-tooling', 'generate-detection-manifests.js')]
      .concat(args || []), { encoding: 'utf8', timeout: 60000 });
  var manifest = fs.readFileSync(path.join(dir, '_data', 'detection_manifests.yml'), 'utf8');
  fs.rmSync(dir, { recursive: true, force: true });
  return { status: r.status, stdout: r.stdout + r.stderr, manifest: manifest };
}

test('R4-01: a FAIL run exits 1 and leaves the committed manifest byte-unchanged', function () {
  // Unrecognised tier: the run is FAIL, so the shrunk regeneration must never
  // reach the disk. Before the fix the write happened before the verdict.
  var r = runFixture(detection(['Cut']));
  assert.equal(r.status, 1, 'the CLI must FAIL. stdout:\n' + r.stdout);
  assert.match(r.stdout, /FAIL/);
  assert.equal(r.manifest, SENTINEL,
    'a FAIL run overwrote _data/detection_manifests.yml before it knew its own verdict');
});

test('R4-01: a PASS run still writes the manifest (the fix must not stop writing)', function () {
  var r = runFixture(detection(['Detection']));
  assert.equal(r.status, 0, 'the CLI must PASS. stdout:\n' + r.stdout);
  assert.match(r.stdout, /PASS/);
  assert.notEqual(r.manifest, SENTINEL, 'a PASS run must regenerate the manifest');
  assert.match(r.manifest, /fixture-detections:/);
  assert.match(r.stdout, /written to/);
});

test('R4-06: a **Tier:** line inside a documentation fence no longer fails the file', function () {
  // Both halves of the Tier-line invariant must share one definition of "a
  // Tier line". A fenced FORMAT EXAMPLE is not a declaration the parser
  // consumes, so counting it as "declared" accused a healthy file of dropping
  // a rule that was never dropped.
  var r = runFixture(detection(['Detection'], { docTier: true }), ['--dry-run']);
  assert.equal(r.status, 0, 'the CLI must PASS. stdout:\n' + r.stdout);
  assert.match(r.stdout, /PASS\s+1 files, 1 rules/);
  assert.doesNotMatch(r.stdout, /Tier lines/);
});

test('R4-06 control: a **Tier:** line with no heading still fails, the teeth are kept', function () {
  // A Tier line outside any heading is a rule that lost its heading: the real
  // drop the reconcile exists to catch. Narrowing "declared" to the parser's
  // own scan must not stop this case from failing.
  var r = runFixture(detection(['Detection'], { danglingTier: true }), ['--dry-run']);
  assert.equal(r.status, 1, 'a dangling Tier line must FAIL. stdout:\n' + r.stdout);
  assert.match(r.stdout, /accounted for 1 Tier lines but the file declares 2/);
});

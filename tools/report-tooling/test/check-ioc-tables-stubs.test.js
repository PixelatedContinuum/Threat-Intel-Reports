'use strict';

/* The stub half of check-ioc-tables.js (T-0842 R4-03).

   The checker's header claims "This generator writes TWO things, so both are
   checked", but the dry run it relies on reported only stubs MISSING from
   disk, never stubs whose bytes drifted from what the generator would write.
   A hand edit, or a partial run that wrote the yml and failed before the
   stub, left a stale front-matter page passing every check while the yml was
   current. The case below builds a real generated site, hand-edits one stub's
   title line, and requires the checker to FAIL naming the stub. */

var test = require('node:test');
var assert = require('node:assert');
var fs = require('node:fs');
var os = require('node:os');
var path = require('node:path');
var cp = require('node:child_process');

var TOOLING = path.join(__dirname, '..');
var ASSETS = path.join(__dirname, '..', '..', '..', 'assets', 'js');

/* Builds a one-feed scratch site with a REAL generated table and stub, and
   returns the stub page's path. */
function makeSite(dir) {
  fs.cpSync(TOOLING, path.join(dir, 'tools', 'report-tooling'), {
    recursive: true,
    filter: function (s) { return s.indexOf('node_modules') === -1; }
  });
  // The checker's no-loss half loads js-yaml; copy just that dependency rather
  // than the whole node_modules tree.
  fs.cpSync(path.join(TOOLING, 'node_modules', 'js-yaml'),
            path.join(dir, 'tools', 'report-tooling', 'node_modules', 'js-yaml'),
            { recursive: true });
  fs.mkdirSync(path.join(dir, 'assets', 'js'), { recursive: true });
  ['ioc-classify.js', 'hl-hash.js'].forEach(function (f) {
    fs.cpSync(path.join(ASSETS, f), path.join(dir, 'assets', 'js', f));
  });
  fs.mkdirSync(path.join(dir, '_data'), { recursive: true });
  fs.writeFileSync(path.join(dir, '_data', 'catalog.yml'),
    ['entries:', '  - title: "Live Campaign"', '    date: 2026-07-28',
     '    ioc_url: /ioc-feeds/live-iocs.json'].join('\n') + '\n');
  fs.mkdirSync(path.join(dir, 'ioc-feeds'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'ioc-feeds', 'live-iocs.json'),
    JSON.stringify({ network_indicators: { ipv4: ['185.49.126.140'] } }) + '\n');
  var gen = cp.spawnSync(process.execPath,
    [path.join(dir, 'tools', 'report-tooling', 'generate-ioc-tables.js')],
    { encoding: 'utf8', timeout: 60000 });
  assert.equal(gen.status, 0, 'fixture generation failed:\n' + gen.stdout + gen.stderr);
  return path.join(dir, 'ioc-feeds', 'live', 'index.md');
}

function runChecker(dir) {
  // --against pins the no-loss previous side to the scratch copy; a scratch
  // tree has no git history for the default `git show HEAD:` to read.
  return cp.spawnSync(process.execPath,
    [path.join(dir, 'tools', 'report-tooling', 'check-ioc-tables.js'),
     '--against', path.join(dir, '_data', 'ioc_tables.yml')],
    { cwd: dir, encoding: 'utf8', timeout: 120000 });
}

test('R4-03: a stub whose bytes drifted from the regenerated body FAILs and is named', function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ioc-stubs-'));
  var stub = makeSite(dir);

  // Control: the intact generated site passes.
  var good = runChecker(dir);
  assert.equal(good.status, 0, 'the intact site must PASS. stdout:\n' +
    good.stdout + '\nstderr:\n' + good.stderr);

  // A hand edit to the stub's front matter: the yml stays current, so only a
  // CONTENT comparison can catch it.
  var text = fs.readFileSync(stub, 'utf8');
  assert.match(text, /Live Campaign/, 'fixture stub does not carry the catalog title');
  fs.writeFileSync(stub, text.replace('Live Campaign', 'Hand-edited title'), 'utf8');

  var bad = runChecker(dir);
  assert.equal(bad.status, 1,
    'a stale stub must FAIL the checker. stdout:\n' + bad.stdout + '\nstderr:\n' + bad.stderr);
  assert.match(bad.stdout, /stale stub/i);
  assert.match(bad.stdout, /live/);

  fs.rmSync(dir, { recursive: true, force: true });
});

test('R4-03 control: a missing stub page still FAILs as before', function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ioc-stubs-'));
  var stub = makeSite(dir);
  fs.rmSync(path.dirname(stub), { recursive: true, force: true });
  var bad = runChecker(dir);
  assert.equal(bad.status, 1, 'a missing stub must still FAIL. stdout:\n' + bad.stdout);
  assert.match(bad.stdout, /missing stub/i);
  fs.rmSync(dir, { recursive: true, force: true });
});

'use strict';

/* The generate-ioc-index.js CLI driver's exit codes (T-0842 R4-05).

   The in-process build() is covered by generate-ioc-index.test.js; this suite
   covers the require.main block, which used to write OUT and exit 0 whatever
   the state: a half-completed go-live (catalog uncommented, report still
   unlisted, or the reverse) left a conflicted index on disk with a 0 exit,
   so a manual run looked clean. The family's own convention is "Exit codes
   match the other gates": 0 PASS, 1 FAIL, 2 NOT CHECKED. */

var test = require('node:test');
var assert = require('node:assert');
var fs = require('node:fs');
var os = require('node:os');
var path = require('node:path');
var cp = require('node:child_process');

var TOOLING = path.join(__dirname, '..');
var ASSETS = path.join(__dirname, '..', '..', '..', 'assets', 'js');

function makeSite(dir, opts) {
  opts = opts || {};
  fs.cpSync(TOOLING, path.join(dir, 'tools', 'report-tooling'), {
    recursive: true,
    filter: function (s) { return s.indexOf('node_modules') === -1; }
  });
  fs.mkdirSync(path.join(dir, 'assets', 'js'), { recursive: true });
  ['ioc-classify.js', 'hl-hash.js'].forEach(function (f) {
    fs.cpSync(path.join(ASSETS, f), path.join(dir, 'assets', 'js', f));
  });
  fs.mkdirSync(path.join(dir, '_data'), { recursive: true });
  // A commented catalog entry is the EMBARGO signal; the held report's front
  // matter decides whether it agrees (unlisted: true agrees, absence of it is
  // the half-completed go-live).
  fs.writeFileSync(path.join(dir, '_data', 'catalog.yml'), [
    'entries:',
    '  #  - title: "Held"',
    '  #    ioc_url: /ioc-feeds/held-iocs.json'
  ].concat(
    opts.conflict ? [] : ['  - title: "Live One"',
                          '    date: 2026-07-28',
                          '    severity: high',
                          '    ioc_url: /ioc-feeds/live-one-iocs.json']
  ).join('\n') + '\n');
  fs.mkdirSync(path.join(dir, 'ioc-feeds'), { recursive: true });
  if (!opts.noFeeds) {
    fs.writeFileSync(path.join(dir, 'ioc-feeds', 'held-iocs.json'),
      JSON.stringify({ network_indicators: { domains: ['held.test'] } }) + '\n');
    if (!opts.conflict) {
      fs.writeFileSync(path.join(dir, 'ioc-feeds', 'live-one-iocs.json'),
        JSON.stringify({ network_indicators: { domains: ['live.test'] } }) + '\n');
    }
  }
  fs.mkdirSync(path.join(dir, 'reports', 'held'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'reports', 'held', 'index.md'),
    opts.conflict ? '---\ntitle: Held\n---\n' : '---\ntitle: Held\nunlisted: true\n---\n');
}

function runCLI(dir) {
  return cp.spawnSync(process.execPath,
    [path.join(dir, 'tools', 'report-tooling', 'generate-ioc-index.js')],
    { cwd: dir, encoding: 'utf8', timeout: 60000 });
}

test('R4-05: a publication-signal conflict exits 1, not a clean 0', function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ioc-index-cli-'));
  makeSite(dir, { conflict: true });
  var r = runCLI(dir);
  assert.equal(r.status, 1,
    'a conflicted go-live must FAIL the CLI. stdout:\n' + r.stdout +
    '\nstderr:\n' + r.stderr);
  assert.match(r.stdout, /CONFLICT/);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('R4-05: no feeds found is NOT CHECKED, exit 2, and nothing written', function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ioc-index-cli-'));
  makeSite(dir, { noFeeds: true, conflict: true });
  var r = runCLI(dir);
  assert.equal(r.status, 2,
    'an empty corpus must be NOT CHECKED. stdout:\n' + r.stdout + '\nstderr:\n' + r.stderr);
  assert.match(r.stdout, /NOT CHECKED/);
  assert.ok(!fs.existsSync(path.join(dir, 'assets', 'data', 'ioc-index.json')),
    'a run that built nothing must not write an index');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('R4-05 control: a clean corpus (embargoed feed properly unlisted) still exits 0 and writes the index', function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ioc-index-cli-'));
  makeSite(dir, { conflict: false });
  var r = runCLI(dir);
  assert.equal(r.status, 0, 'the clean corpus must PASS. stdout:\n' + r.stdout +
    '\nstderr:\n' + r.stderr);
  assert.match(r.stdout, /EMBARGOED \(correctly excluded\)/);
  assert.ok(fs.existsSync(path.join(dir, 'assets', 'data', 'ioc-index.json')),
    'a clean run must still write the index');
  fs.rmSync(dir, { recursive: true, force: true });
});

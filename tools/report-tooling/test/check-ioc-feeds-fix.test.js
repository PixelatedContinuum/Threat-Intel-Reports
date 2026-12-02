'use strict';

/* R1-10: with one unparseable feed in the corpus, `check-ioc-feeds.js --fix` had already
   MIGRATED and rewritten every readable feed when it hit the unreadable exit -- a partial
   rewrite on disk, exit 2, and no FIXED line, no moved/REMOVED list: the account of what
   changed was silenced exactly on the path where a partial rewrite had happened, which is
   the path where the operator needs the record most (T-0851 P2 relied on --fix output to
   account for every removal).

   In FIX mode the FIXED summary must print before the unreadable NOT CHECKED exit, which
   stays exit 2 and still names the corrupted feed. The non-FIX path is unchanged. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const PS = require('./lib/precommit-scratch.js');

const MARKED = JSON.stringify({
  metadata: { campaign: 'Demo', reference: 'https://the-hunters-ledger.com/reports/demo/' },
  network_indicators: {
    domains: [
      { value: 'evilsoul.cc', context: 'C2 panel', confidence: 'HIGH' },
      { value: 'api.telegram.org', context: 'exfiltration channel', confidence: 'HIGH' }
    ],
    ips: ['185.49.126.140']
  },
  file_hashes: { sha256: ['a'.repeat(64)] }
}, null, 2) + '\n';

function setup() {
  const root = PS.mkRoot('hl-feedfix-');
  PS.copyTools(root);
  PS.write(root, 'ioc-feeds/bad.json', '{oops\n');
  PS.write(root, 'ioc-feeds/marked.json', MARKED);
  return root;
}

function fixRun(root) {
  return spawnSync(process.execPath,
    [path.join(root, 'tools', 'report-tooling', 'check-ioc-feeds.js'), '--fix'],
    { cwd: root, encoding: 'utf8' });
}

test('--fix with one unparseable feed still reports what it moved before the NOT CHECKED exit', function () {
  const root = setup();
  try {
    const r = fixRun(root);

    // The honest coverage verdict is unchanged: exit 2, the corrupted feed named.
    assert.strictEqual(r.status, 2, 'exit 2 expected: ' + r.stdout + r.stderr);
    assert.match(r.stdout, /NOT CHECKED\s+1 feed\(s\) could not be parsed/, r.stdout);
    assert.match(r.stdout, /bad\.json/, r.stdout);

    // The account of the partial rewrite, previously silenced by the early exit.
    assert.match(r.stdout, /FIXED\s+1 relocated to hunt_only_never_block/, r.stdout);
    assert.match(r.stdout, /marked\.json/, r.stdout);
    assert.match(r.stdout, /moved\s+api\.telegram\.org/, r.stdout);

    // The rewrite really happened, and the account matches it.
    const feed = JSON.parse(fs.readFileSync(path.join(root, 'ioc-feeds', 'marked.json'), 'utf8'));
    assert.ok(feed.hunt_only_never_block, 'the bucket exists in the rewritten feed');
    assert.match(JSON.stringify(feed.hunt_only_never_block), /api\.telegram\.org/);
  } finally {
    PS.rmRoot(root);
  }
});

test('control: without --fix the unreadable exit prints no FIXED account (nothing was rewritten)', function () {
  const root = setup();
  try {
    const r = spawnSync(process.execPath,
      [path.join(root, 'tools', 'report-tooling', 'check-ioc-feeds.js')],
      { cwd: root, encoding: 'utf8' });
    assert.strictEqual(r.status, 2, r.stdout + r.stderr);
    assert.match(r.stdout, /NOT CHECKED\s+1 feed\(s\) could not be parsed/, r.stdout);
    assert.doesNotMatch(r.stdout, /FIXED/, r.stdout);
    // and the readable feed was left untouched
    assert.strictEqual(fs.readFileSync(path.join(root, 'ioc-feeds', 'marked.json'), 'utf8'), MARKED);
  } finally {
    PS.rmRoot(root);
  }
});

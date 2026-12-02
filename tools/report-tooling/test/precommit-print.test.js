'use strict';

/* The hook printed a check's captured text only when its status was not PASS, so the
   warn-by-design gates had their whole output swallowed at their only automatic commit-time
   caller: check-ioc-feeds-attack.js WARNs (a revoked ATT&CK ID in a feed) and passes, and
   check-ioc-feeds.js prints its allowlist count on every run, but the committer saw only
   `PASS  feed ATT&CK IDs` / `PASS  feed blocklist safety` and none of the caveats (R1-02).

   A PASS that carries a WARN, note or allowlist line must print its whole captured text. */

const test = require('node:test');
const assert = require('node:assert');
const PS = require('./lib/precommit-scratch.js');

const REVOKED_ID = 'T1089';   // retired by ATT&CK v19.2, absent from data/attack-techniques.tsv

test('a PASS carrying a WARN (feed-attack) and a note (feed-hygiene) prints them at commit time', function () {
  const root = PS.mkRoot('hl-pc-print-');
  try {
    PS.copyTools(root);
    PS.write(root, 'ioc-feeds/b-iocs.json',
      JSON.stringify({ metadata: { campaign: 'B' }, mitre_attack: [REVOKED_ID] }, null, 2) + '\n');
    PS.git(root, ['init', '-q']);
    PS.git(root, ['add', 'ioc-feeds/b-iocs.json']);
    const r = PS.hook(root);

    // Controls: the two gates ran, routed on the staged feed, and both passed.
    assert.match(r.stdout, /PASS\s+feed ATT&CK IDs/, r.stdout);
    assert.match(r.stdout, /PASS\s+feed blocklist safety/, r.stdout);

    // The warn-by-design output, previously swallowed with the whole PASS text.
    assert.match(r.stdout, /WARN  1 bare technique ID\(s\) unknown/, r.stdout);
    assert.match(r.stdout, new RegExp(REVOKED_ID + '  b-iocs\\.json'), r.stdout);
    assert.match(r.stdout, /allowlist  \d+ approved non-identifying value\(s\) in force/, r.stdout);
  } finally {
    PS.rmRoot(root);
  }
});

'use strict';

/* T-0842 R3-10: the CLI's zero-floor remedy is split by which count is zero.
   The floor lives in the CLI on purpose (the helper's tests check a vocabulary
   against an empty catalog), so this exercises the CLI itself. It gained
   --root <repo>, exactly as check-companions.js has, so the floor can be planted
   on a fixture repo without touching the real _data/. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const GATE = path.join(__dirname, '..', 'check-tags.js');
const VOCAB = 'tags:\n  - tag: C2\n    color: blue\n';

function root(catalog) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-tags-cli-'));
  fs.mkdirSync(path.join(d, '_data'), { recursive: true });
  fs.writeFileSync(path.join(d, '_data', 'catalog.yml'), catalog);
  fs.writeFileSync(path.join(d, '_data', 'tags.yml'), VOCAB);
  return d;
}
function run(d) { return spawnSync(process.execPath, [GATE, '--root', d], { encoding: 'utf8' }); }
function withRoot(catalog, fn) {
  const d = root(catalog);
  try { fn(d); } finally { fs.rmSync(d, { recursive: true, force: true }); }
}

test('control: a fixture catalog with one known tag passes through the CLI', () => {
  withRoot('entries:\n  - title: A\n    date: 2026-01-01\n    tags: [C2]\n', (d) => {
    const r = run(d);
    assert.strictEqual(r.status, 0, r.stdout);
    assert.match(r.stdout, /^PASS/);
  });
});

test('a catalog that read 0 entries keeps the restore-the-catalog remedy', () => {
  withRoot('entries: []\n', (d) => {
    const r = run(d);
    assert.strictEqual(r.status, 2, r.stdout);
    assert.match(r.stdout, /NOT CHECKED  the catalog gave 0 entries and 0 tags/);
    assert.match(r.stdout, /Restore _data\/catalog\.yml/);
  });
});

/* The card: with entries > 0 and tags 0 the catalog is present and parsed; the
   state is "no entry carries any tag", whose remedy is in the entries, not a
   restore of catalog.yml. */
test('entries that carry no tag at all name the entries, not the catalog (R3-10)', () => {
  withRoot('entries:\n  - title: A\n    date: 2026-01-01\n', (d) => {
    const r = run(d);
    assert.strictEqual(r.status, 2, r.stdout);
    assert.match(r.stdout, /NOT CHECKED  the catalog gave 1 entries and 0 tags/);
    assert.match(r.stdout, /check the entries' tag fields/);
    assert.doesNotMatch(r.stdout, /Restore _data\/catalog\.yml/);
  });
});

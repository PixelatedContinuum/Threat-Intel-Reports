'use strict';

/* T-0957 P3 (D2, C2): the go-live request is NOT READY without an approving Stage 6.8 adversarial-pass record. Same harness as
   publish-golive.test.js (the real publish.sh and lib/golive-request.js, every other tool a stub). The record is rewritten in the
   throwaway vault after mkGolive. Approving grammar = exits.toml unit.publish item U7 (`final_ok`). */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const H = require('./lib/publish-harness.js');

const read = (p) => fs.readFileSync(p, 'utf8');
const req = (h) => read(path.join(h.out, 'go-live-request.md'));
const REC = (h) => path.join(h.vault, 'research', H.SLUG, 'stage6.8-adversarial-pass.md');
const RUN = { STUB_WRITE_generate: 'bundles/demo-campaign.json' };
const LOG_A = 'tasks/runs/T-0900/review/final-r1.run.log', LOG_B = 'tasks/runs/T-0900/review/final-r2.run.log';

function go(record, mutate) {
  const h = H.mkGolive();
  if (mutate) mutate(h);
  if (record === null) fs.rmSync(REC(h), { force: true });
  else if (record !== undefined) fs.writeFileSync(REC(h), record);
  const r = h.golive([], RUN);
  return { h, r, t: req(h), gj: JSON.parse(read(path.join(h.out, 'golive.json'))) };
}
function notReady(x) {
  assert.match(x.t, /^Status: NOT READY/m, x.r.stdout + x.r.stderr);
  assert.doesNotMatch(x.t, /^Repo:/m, 'no Repo line');
  assert.strictEqual(x.gj.ready, false);
  assert.notStrictEqual(x.r.status, 0);
  assert.match(x.t, /Stage 6\.8/);
  assert.match(x.t, /stage6\.8-adversarial-pass\.md/);
  assert.match(x.t, /re-run the driver/);
}

test('(a) no Stage 6.8 record: NOT READY, naming Stage 6.8 and what to run; the reason is also on stderr/stdout', () => {
  const x = go(null);
  try {
    notReady(x);
    assert.match(x.t, /no stage6\.8-adversarial-pass\*\.md record exists/);
    assert.match(x.t, /references\/stage6\.8-adversarial-pass\.md/);
    assert.match(x.t, /previewed before Stage 6\.8 existed/);
    assert.match(x.r.stdout + x.r.stderr, /Stage 6\.8/);
  } finally { x.h.cleanup(); }
});

test('(b) a record with no Verdict line: NOT READY', () => {
  const x = go('# pass\nReviewed: x\nfindings: none\n');
  try { notReady(x); assert.match(x.t, /no `Verdict:` line/); } finally { x.h.cleanup(); }
});

test('(c) the LAST Verdict line is "changes requested" after an earlier PASS: NOT READY', () => {
  const x = go('# pass\nVerdict: PASS\n\nround 2\nVerdict: changes requested\n');
  try { notReady(x); assert.match(x.t, /last Verdict line that does not approve \("changes requested"\)/); } finally { x.h.cleanup(); }
});

test('(d) Verdict: PASS (and approved, resolved, ready, any case): as today, READY with the Repo lines', () => {
  ['Verdict: PASS', 'Verdict: **Approved**', 'verdict: resolved', 'Verdict: READY to publish', '## Final verdict\n\nPASS after round 2'].forEach((v) => {
    const x = go('# pass\nVerdict: changes requested\n' + v + '\n');
    try {
      assert.match(x.t, /^Status: READY FOR HIS GO/m, v + '\n' + x.r.stdout + x.r.stderr);
      assert.strictEqual(x.r.status, 0);
      assert.strictEqual(x.t.split('\n').filter((l) => /^Repo:/.test(l)).length, 2);
      assert.strictEqual(x.gj.ready, true);
    } finally { x.h.cleanup(); }
  });
});

test('(d2) a word that merely starts like an approval does not approve (PASSWORD, READYING, UNRESOLVED)', () => {
  ['Verdict: PASSWORD', 'Verdict: READYING', 'Verdict: UNRESOLVED'].forEach((v) => {
    const x = go('# pass\n' + v + '\n');
    try { notReady(x); } finally { x.h.cleanup(); }
  });
});

test('(e) SETTLED BY LEAD after two different run logs approves; the same log twice, one log, or a bare "(demo)" does not', () => {
  let x = go('# pass\nVerdict: SETTLED BY LEAD after ' + LOG_A + ' and ' + LOG_B + '\n');
  try { assert.match(x.t, /^Status: READY FOR HIS GO/m, x.r.stdout + x.r.stderr); assert.strictEqual(x.r.status, 0); } finally { x.h.cleanup(); }
  x = go('# pass\nVerdict: SETTLED BY LEAD after review_0123456789abcdef and review_fedcba9876543210\n');
  try { assert.match(x.t, /^Status: READY FOR HIS GO/m, 'the older review_<16 hex> pair'); } finally { x.h.cleanup(); }
  [ 'Verdict: SETTLED BY LEAD after ' + LOG_A + ' and ' + LOG_A,
    'Verdict: SETTLED BY LEAD after ' + LOG_A + ' and ' + LOG_A + 'x',
    'Verdict: SETTLED BY LEAD after review_0123456789abcdef and review_0123456789abcdef',
    'Verdict: SETTLED BY LEAD after ' + LOG_A,
    'Verdict: SETTLED BY LEAD (demo)' ].forEach((v) => {
    x = go('# pass\n' + v + '\n');
    try { notReady(x); } finally { x.h.cleanup(); }
  });
});

test('the newest record decides: an approving -r1 does not rescue a rejecting -r2', () => {
  const x = go(null, (h) => {
    const d = path.dirname(REC(h));
    fs.writeFileSync(path.join(d, 'stage6.8-adversarial-pass-r1.md'), '# r1\nVerdict: PASS\n');
    fs.writeFileSync(path.join(d, 'stage6.8-adversarial-pass-r2.md'), '# r2\nVerdict: changes requested\n');
  });
  try { notReady(x); assert.match(x.t, /2 records/); } finally { x.h.cleanup(); }
});

/* The newest is chosen as U7 chooses it (mtime, then name), never by name alone: `-pass.md` sorts after `-pass-r2.md`, so by name
   an older approving round 1 named without a suffix would hide a newer rejecting round 2. */
test('newest by mtime: an older approving stage6.8-adversarial-pass.md does not hide a newer rejecting -r2', () => {
  const y = go(undefined, (h) => {
    const d = path.dirname(REC(h));
    fs.writeFileSync(REC(h), '# round 1\nVerdict: PASS\n');
    const old = new Date(Date.now() - 3600 * 1000); fs.utimesSync(REC(h), old, old);
    fs.writeFileSync(path.join(d, 'stage6.8-adversarial-pass-r2.md'), '# round 2\nVerdict: changes requested\n');
  });
  try {
    assert.match(y.t, /^Status: NOT READY/m, y.r.stdout + y.r.stderr);
    assert.match(y.t, /stage6\.8-adversarial-pass-r2\.md/);
  } finally { y.h.cleanup(); }
});

test('newest by mtime: a newer approving -r2 settles an older rejecting stage6.8-adversarial-pass.md', () => {
  const y = go(undefined, (h) => {
    const d = path.dirname(REC(h));
    fs.writeFileSync(REC(h), '# round 1\nVerdict: changes requested\n');
    const old = new Date(Date.now() - 3600 * 1000); fs.utimesSync(REC(h), old, old);
    fs.writeFileSync(path.join(d, 'stage6.8-adversarial-pass-r2.md'), '# round 2\nVerdict: PASS\n');
  });
  try {
    assert.match(y.t, /^Status: READY FOR HIS GO/m, y.r.stdout + y.r.stderr);
  } finally { y.h.cleanup(); }
});

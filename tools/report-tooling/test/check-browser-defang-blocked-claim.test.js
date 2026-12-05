'use strict';

/* T-0913 A7: check-browser-defang.js used to say third-party https is "blocked and counted" while its tally (T.blocked) and a local
   `blocked` were never incremented or printed: a guarantee stated in the docstring and enforced nowhere. The gate blocks and does not
   count (a count would need the browser; npm test starts none), so the claim and the dead counters must be gone. A claim of counting must be
   backed by a counter that is incremented. */
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const SRC = fs.readFileSync(path.join(__dirname, '..', 'check-browser-defang.js'), 'utf8');

test('the docstring does not claim blocked third-party requests are counted', () => {
  assert.doesNotMatch(SRC, /blocked and counted/);
});

test('no tally field or local named blocked is declared without being incremented', () => {
  const declared = /\bblocked\s*:\s*0\b|\bvar blocked\s*=\s*0\b/.test(SRC);
  const incremented = /\bblocked\s*(\+\+|\+=)|\+\+\s*[\w.]*blocked\b/.test(SRC);
  assert.ok(!declared || incremented, 'blocked is declared but never incremented');
});

test('control: the check sees an incremented counter (the same pattern on a planted source)', () => {
  const planted = 'var T = { blocked: 0 }; T.blocked++;';
  assert.ok(/\bblocked\s*:\s*0\b/.test(planted) && /\bblocked\s*(\+\+|\+=)|\+\+\s*[\w.]*blocked\b/.test(planted));
});

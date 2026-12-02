'use strict';

/* R5-07 (T-0842): the detection-sweep problem lists print at most ten lines
   and must label the remainder as a count, never present ten as if it were
   all. Requiring verify-corpus.js is only safe once its entry point is
   guarded (require.main === module); on the unguarded parent code a require
   would start a live site sweep, so this test checks the guard before it
   requires anything. */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const SRC = path.join(__dirname, '..', 'verify-corpus.js');

function capture(fn) {
  const lines = [];
  const orig = console.log;
  console.log = function (s) { lines.push(String(s)); };
  try { fn(); } finally { console.log = orig; }
  return lines;
}

test('problem lists print ten lines, then label the remainder as a count', () => {
  assert.match(fs.readFileSync(SRC, 'utf8'), /require\.main === module/,
    'verify-corpus.js must not run its live sweep when required as a module');
  const VC = require('../verify-corpus.js');

  const eleven = Array.from({ length: 11 }, (_, i) => 'problem ' + (i + 1));
  const lines = capture(() => VC.printProblems(eleven));
  assert.equal(lines.length, 11, 'ten problem lines plus one remainder line');
  lines.slice(0, 10).forEach(function (l, i) { assert.equal(l, '  problem ' + (i + 1)); });
  assert.match(lines[10], /10 shown, 1 more/, 'the suppressed count must be printed');

  const three = ['a', 'b', 'c'];
  const short = capture(() => VC.printProblems(three));
  assert.equal(short.length, 3);
  short.forEach(function (l, i) { assert.equal(l, '  ' + three[i]); });

  const none = capture(() => VC.printProblems([]));
  assert.equal(none.length, 0);
});

'use strict';
/* T-0842 R3-05: the known-positive control for the glossary gate.

   A shipped glossary.js that silently marks nothing — or a body the selector
   read wrongly — used to come back PASS with marks 0, indistinguishable from a
   body that genuinely carries no term. This file loads lib/check-glossary.js
   against a stub glossary module that marks nothing, which is the failure mode
   the control exists to catch. The stub is planted in require.cache BEFORE the
   lib is required, because the lib binds its glossary module at load time. */

const { test } = require('node:test');
const assert = require('node:assert');
const path = require('node:path');
const Module = require('node:module');

const ROOT = path.join(__dirname, '..', '..', '..');
const GLOSS_PATH = require.resolve(path.join(ROOT, 'assets', 'js', 'glossary.js'));
const stub = new Module(GLOSS_PATH, null);
stub.filename = GLOSS_PATH;
stub.loaded = true;
/* The broken matcher: accepts the terms, marks nothing. */
stub.exports = { markTerms: function () { /* marks nothing */ } };
require.cache[GLOSS_PATH] = stub;

const CG = require('../lib/check-glossary.js');
const { JSDOM } = require('jsdom');

test('a matcher that marks nothing, including the term planted in this run, is NOT CHECKED, never PASS', () => {
  const dom = new JSDOM('<body><h2>A</h2><p>Credentials came from LSASS memory.</p></body>');
  const doc = dom.window.document;
  const r = CG.glossaryProblems(doc.body, doc, [{ term: 'LSASS', case_sensitive: true, short: 'x' }]);
  assert.strictEqual(r.status, 'NOT CHECKED');
  assert.match(r.reason, /planted in this run/);
  assert.match(r.reason, /assets\/js\/glossary\.js/, 'the fix site is named, not the report');
  assert.strictEqual(r.problems.length, 0);
});

test('the control miss still removes its scratch section before returning', () => {
  const dom = new JSDOM('<body><h2>A</h2><p>Nothing of interest here.</p></body>');
  const doc = dom.window.document;
  const before = doc.body.children.length;
  const r = CG.glossaryProblems(doc.body, doc, [{ term: 'LSASS', case_sensitive: true, short: 'x' }]);
  assert.strictEqual(r.status, 'NOT CHECKED');
  assert.strictEqual(doc.body.children.length, before, 'no scratch nodes remain in the body');
});

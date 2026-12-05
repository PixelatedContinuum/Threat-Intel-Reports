'use strict';

/* T-0899 (T-0842 notes-F7b): check-browser-defang.js and check-browser-downloads.js map an error that escapes their own
   handling through ONE shared function, lib/gate-ledger.js uncaught(), keeping T-0678's rule: an error lib/cdp.js tags
   notChecked is the instrument failing (NOT CHECKED, exit 2, or FAIL if a check had already FAILed); an untagged error is
   the gate crashing and stays FAIL (exit 1; the HL_STUB_CDP_HARD controls in browser-gate-outage.test.js and
   check-browser-defang.test.js). Each gate's real source runs under cdp-fixtures/cdp-outage-stub.js. The shared line
   ("<gate> stopped before finishing") is what shows the gate uses the shared mapping. Controls: a real FAIL (a check
   that fails, a page that never loads) still reads FAIL (exit 1). */
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const cp = require('node:child_process');
const L = require('../lib/gate-ledger.js');

const TOOL = path.join(__dirname, '..');
const STUB = path.join(TOOL, 'cdp-fixtures', 'cdp-outage-stub.js');
const PAGE = '<!doctype html><html><head><title>t</title></head><body><main><p>x</p></main></body></html>';

function runGate(gate, env, args) {
  const e = {};
  Object.keys(process.env).forEach((k) => { if (!/^HL_/.test(k)) e[k] = process.env[k]; });
  Object.keys(env).forEach((k) => { e[k] = env[k]; });
  return cp.spawnSync(process.execPath, ['--require', STUB, path.join(TOOL, gate)].concat(args || []),
    { encoding: 'utf8', env: e, timeout: 120000 });
}
function site() {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-untagged-'));
  fs.writeFileSync(path.join(d, 'index.html'), PAGE);
  return d;
}

test('uncaught(): untagged is FAIL with its stack (1); tagged with no failed check is NOT CHECKED (2); tagged after a FAIL keeps FAIL (1)', () => {
  const plain = L.uncaught('the x gate', new Error('boom'), 0);
  assert.strictEqual(plain.code, 1);
  assert.match(plain.line, /^FAIL  the x gate crashed: Error: boom\n/);
  const tagged = Object.assign(new Error('browser gone'), { notChecked: true });
  const t0 = L.uncaught('the x gate', tagged, 0);
  assert.strictEqual(t0.code, 2);
  assert.strictEqual(t0.line, 'NOT CHECKED  the x gate stopped before finishing: browser gone');
  const t3 = L.uncaught('the x gate', tagged, 3);
  assert.strictEqual(t3.code, 1);
  assert.match(t3.line, /^FAIL  3 check\(s\) FAILed before the x gate stopped on an instrument failure/);
});

test('downloads: a tagged instrument error goes through the shared mapping (NOT CHECKED, exit 2)', () => {
  const r = runGate('check-browser-downloads.js', { HL_STUB_FETCH_HTML: PAGE, HL_STUB_CDP_FAIL_ON: 'Browser.setDownloadBehavior' });
  assert.strictEqual(r.status, 2, r.stdout + r.stderr);
  assert.match(r.stdout, /^NOT CHECKED  the downloads gate stopped before finishing: /m);
  assert.doesNotMatch(r.stdout, /^FAIL/m);
});

test('defang: a tagged instrument error goes through the shared mapping (NOT CHECKED, exit 2)', () => {
  const d = site();
  const r = runGate('check-browser-defang.js', { HL_STUB_CDP_FAIL_ON: 'Page.addScriptToEvaluateOnNewDocument' }, ['--site', d, '--widths', '1280']);
  assert.strictEqual(r.status, 2, r.stdout + r.stderr);
  assert.match(r.stdout, /^NOT CHECKED  the defang gate stopped before finishing: /m);
});

test('downloads control: a real failed check still reads FAIL (exit 1)', () => {
  const r = runGate('check-browser-downloads.js', { HL_STUB_FETCH_HTML: PAGE, HL_STUB_CDP_FAIL_ON: 'NoSuchMethod', HL_STUB_PICKER_SHOWN: '3' });
  assert.strictEqual(r.status, 1, r.stdout + r.stderr);
  assert.match(r.stdout, /^   FAIL  the filter narrows the picker to the expected subset/m);
  assert.match(r.stdout, /^FAIL /m);
});

test('defang control: a page that never loads is a real finding and still reads FAIL (exit 1)', () => {
  const d = site();
  const r = runGate('check-browser-defang.js', { HL_STUB_CDP_FAIL_ON: 'NoSuchMethod' }, ['--site', d, '--widths', '1280']);
  assert.strictEqual(r.status, 1, r.stdout + r.stderr);
  assert.match(r.stdout, /LOAD-FAILED/);
  assert.match(r.stdout, /^FAIL /m);
});

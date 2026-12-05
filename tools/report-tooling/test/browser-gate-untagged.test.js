'use strict';

/* T-0899 (T-0842 notes-F7b): an UNTAGGED error that escapes check-browser-defang.js or check-browser-downloads.js is the
   gate's instrument failing, not a defect of the site, and reads NOT CHECKED (exit 2) as it already did in home, sweep
   and hero. The mapping is one function, lib/gate-ledger.js uncaught(). Each gate's real source runs under
   cdp-fixtures/cdp-outage-stub.js; HL_STUB_CDP_HARD=1 makes the injected failure a plain Error with no notChecked mark.
   The control per gate: a real FAIL (a check that fails, a page that never loads) still reads FAIL (exit 1). */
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

test('uncaught(): no failed check is NOT CHECKED (2) and names the error; a prior FAIL keeps FAIL (1); a tagged error carries no stack', () => {
  const plain = L.uncaught('the x gate', new Error('boom'), 0);
  assert.strictEqual(plain.code, 2);
  assert.match(plain.line, /^NOT CHECKED  the x gate stopped before finishing: boom\n.*Error: boom/s);
  const failed = L.uncaught('the x gate', new Error('boom'), 3);
  assert.strictEqual(failed.code, 1);
  assert.match(failed.line, /^FAIL  3 check\(s\) FAILed before/);
  const tagged = Object.assign(new Error('browser gone'), { notChecked: true });
  assert.ok(L.uncaught('the x gate', tagged, 0).line.indexOf('\n') === -1);
});

test('downloads: an untagged instrument error is NOT CHECKED (exit 2), not "FAIL gate crashed"', () => {
  const r = runGate('check-browser-downloads.js', { HL_STUB_FETCH_HTML: PAGE, HL_STUB_CDP_FAIL_ON: 'Browser.setDownloadBehavior', HL_STUB_CDP_HARD: '1' });
  assert.strictEqual(r.status, 2, r.stdout + r.stderr);
  assert.match(r.stdout, /^NOT CHECKED  the downloads gate stopped before finishing: .*lost before Browser\.setDownloadBehavior/m);
  assert.doesNotMatch(r.stdout, /^FAIL/m);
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

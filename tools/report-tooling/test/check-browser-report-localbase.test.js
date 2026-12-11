'use strict';

/* T-1106: check-browser-report judges a local build. HL_SITE_BASE=http://127.0.0.1:PORT is read over http (it was https only, so a local base read
   "could not fetch /reports/.../" and NOT CHECKED, and the markup of an unpushed report could not be gated). Another plain-http host is still refused,
   with its reason. The browser is pointed at a path that does not exist, so the run stops right after the fetch with the browser reason: what is
   asserted is which of the two reasons the gate reaches, never a page verdict. */

const { test } = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const path = require('node:path');
const cp = require('node:child_process');

const GATE = path.join(__dirname, '..', 'check-browser-report.js');
const PAGE = '<!doctype html><html><head><title>t</title></head><body><main class="hl-report-page"><h2 id="a">A</h2></main></body></html>';

function run(env) {
  const e = {};
  Object.keys(process.env).forEach((k) => { if (!/^HL_/.test(k)) e[k] = process.env[k]; });
  Object.assign(e, env);
  return new Promise((resolve) => {
    cp.execFile(process.execPath, [GATE, 'a-local-report'], { encoding: 'utf8', env: e, timeout: 60000 }, (err, stdout, stderr) => resolve({ status: err ? err.code : 0, stdout, stderr }));
  });
}

test('T-1106: an http://127.0.0.1 base is fetched (the gate reaches the browser step), not refused as unreachable', async () => {
  let hits = 0;
  const srv = http.createServer((req, res) => { hits++; res.writeHead(200, { 'content-type': 'text/html' }); res.end(PAGE); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    const r = await run({ HL_SITE_BASE: 'http://127.0.0.1:' + srv.address().port, HL_CHROME: '/nonexistent/browser-for-t1106' });
    assert.strictEqual(r.status, 2, r.stdout + r.stderr);
    assert.ok(hits >= 1, 'the local server was asked for the report page');
    assert.doesNotMatch(r.stdout, /could not fetch/, r.stdout);
    assert.match(r.stdout, /NOT CHECKED .*HL_CHROME/, 'it stopped at the browser, after the fetch: ' + r.stdout);
  } finally { srv.close(); }
});

test('T-1106: a plain-http base on another host is refused with its reason, and nothing is fetched', async () => {
  const r = await run({ HL_SITE_BASE: 'http://example.invalid', HL_CHROME: '/nonexistent/browser-for-t1106' });
  assert.strictEqual(r.status, 2, r.stdout + r.stderr);
  assert.match(r.stdout, /could not fetch .*plain http on a host that is not this machine/, r.stdout);
});

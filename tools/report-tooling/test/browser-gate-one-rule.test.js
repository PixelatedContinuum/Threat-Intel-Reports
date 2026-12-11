'use strict';

/* T-1073: ONE verdict rule for an error that escapes any of the seven browser gates (hero, home, sweep, defang, downloads,
   report, wire): T-0678's rule through lib/gate-ledger.js uncaught(). An UNTAGGED error is the gate crashing: FAIL, exit 1,
   "FAIL  the <gate> gate crashed: <stack>". An error lib/cdp.js tags notChecked is the instrument failing: NOT CHECKED,
   exit 2, "NOT CHECKED  the <gate> gate stopped before finishing: <message>". Each gate's real source runs under
   cdp-fixtures/cdp-outage-stub.js at the first browser command it issues after it has a page (HL_STUB_CDP_FAIL_ON);
   HL_STUB_CDP_HARD=1 drops the tag. No real browser. Before T-1073 hero, home and sweep read NOT CHECKED for the untagged
   error, and report and wire printed their own "FAIL  gate crashed" line (not the shared one). */
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const cp = require('node:child_process');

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
function tmp(files) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-onerule-'));
  Object.keys(files).forEach((rel) => {
    fs.mkdirSync(path.dirname(path.join(d, rel)), { recursive: true });
    fs.writeFileSync(path.join(d, rel), files[rel]);
  });
  return d;
}
const HERO_PAGE = '<button id="hl-detect-tab"></button><button id="hl-ioc-tab"></button>';
const heroSite = tmp({ 'reports/a/index.html': HERO_PAGE });
const homeSite = tmp({ 'index.html': PAGE });
const wireSite = tmp({ 'wire/index.html': PAGE });
const defangSite = tmp({ 'index.html': PAGE });

/* gate file, short name, env, args, the first browser command it issues after open */
const GATES = [
  ['check-browser-hero.js', 'hero', { HL_SITE_DIR: heroSite, HL_STUB_CDP_FAIL_ON: 'Emulation.setDeviceMetricsOverride' }, ['--widths', '375']],
  ['check-browser-home.js', 'home', { HL_SITE_DIR: homeSite, HL_STUB_CDP_FAIL_ON: 'Emulation.setDeviceMetricsOverride' }, []],
  ['check-browser-sweep.js', 'sweep', { HL_SITE_DIR: homeSite, HL_STUB_CDP_FAIL_ON: 'Emulation.setDeviceMetricsOverride' }, []],
  ['check-browser-defang.js', 'defang', { HL_STUB_CDP_FAIL_ON: 'Page.addScriptToEvaluateOnNewDocument' }, ['--site', defangSite, '--widths', '1280']],
  ['check-browser-downloads.js', 'downloads', { HL_STUB_FETCH_HTML: PAGE, HL_STUB_CDP_FAIL_ON: 'Browser.setDownloadBehavior' }, []],
  ['check-browser-report.js', 'report', { HL_STUB_FETCH_HTML: PAGE, HL_STUB_CDP_FAIL_ON: 'Runtime.evaluate' }, ['xworm']],
  ['check-browser-wire.js', 'wire', { HL_SITE_DIR: wireSite, HL_STUB_FETCH_HTML: PAGE, HL_STUB_CDP_FAIL_ON: 'Network.setBlockedURLs' }, []],
];

GATES.forEach((g) => {
  const [file, name, env, args] = g;

  test('T-1073 ' + name + ': an untagged error is the gate crashing: FAIL (exit 1) through uncaught()', () => {
    const r = runGate(file, Object.assign({}, env, { HL_STUB_CDP_HARD: '1' }), args);
    assert.strictEqual(r.status, 1, name + ': exit 1, not ' + r.status + '\n' + r.stdout + r.stderr);
    assert.match(r.stdout, new RegExp('^FAIL  the ' + name + ' gate crashed: ', 'm'), r.stdout);
    assert.doesNotMatch(r.stdout, /^NOT CHECKED/m, r.stdout);
  });

  test('T-1073 ' + name + ': a tagged outage is NOT CHECKED (exit 2) through uncaught()', () => {
    const r = runGate(file, env, args);
    assert.strictEqual(r.status, 2, name + ': exit 2, not ' + r.status + '\n' + r.stdout + r.stderr);
    assert.match(r.stdout, new RegExp('^NOT CHECKED  the ' + name + ' gate stopped before finishing: ', 'm'), r.stdout);
    assert.doesNotMatch(r.stdout, /^FAIL/m, r.stdout);
  });
});

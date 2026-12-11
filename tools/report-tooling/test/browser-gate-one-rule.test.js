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

/* T-1073 round 1 (A1): the count of already-recorded FAILs that uncaught() receives must come from the ledger the run actually used.
   check-browser-wire.js LIVE mode (no HL_SITE_DIR, the default) records into runLive's own ledger, not the BUILT-mode one. A first
   browser command that succeeds and returns nothing makes "every row on the live page loaded" FAIL (a recorded finding); the next
   one is a tagged outage (HL_STUB_CDP_FAIL_AFTER=1): the run is FAIL (exit 1), because a real finding outranks the outage. */
const LIVE_PAGE = '<html><head><link rel="stylesheet" href="/assets/css/main.css"><script src="/assets/js/main.min.js"></script></head><body>' +
  '<div class="hl-filter" data-listing-filter><input class="hl-filter__search"><div class="hl-filter__chips"><button class="hl-chip-btn" data-tag="">All</button></div>' +
  '<div class="hl-filter__count" data-filter-count></div><div class="hl-filter__empty" data-filter-empty hidden><button data-filter-reset>Clear</button></div></div>' +
  '<div class="hl-d-kpis"><a class="hl-d-kpi" href="/wire/headlines/"><span class="hl-d-kpi__n">1</span></a></div><a class="hl-wire__more" href="/wire/headlines/">See all 1</a>' +
  '<div class="hl-wire" data-filter-grid data-filter-item=".hl-wire__item"><div class="hl-wire__day" data-filter-group>Tuesday 18 August 2026</div>' +
  '<div class="hl-wire__row" data-kind="research"><a class="hl-wire__item" data-title="one" href="/x"></a></div></div></body></html>';

test('T-1073 wire LIVE mode: a tagged outage after a recorded FAIL is FAIL (exit 1), counted from the live ledger', () => {
  const r = runGate('check-browser-wire.js', { HL_STUB_FETCH_HTML: LIVE_PAGE, HL_STUB_CDP_FAIL_ON: 'Runtime.evaluate', HL_STUB_CDP_FAIL_AFTER: '1' });
  assert.match(r.stdout, /FAIL  every row on the live page loaded/, 'a FAIL was recorded first (the seam works)\n' + r.stdout + r.stderr);
  assert.strictEqual(r.status, 1, r.stdout + r.stderr);
  assert.match(r.stdout, /^FAIL  \d+ check\(s\) FAILed before the wire gate stopped on an instrument failure/m, r.stdout);
});

test('T-1073 wire LIVE mode control: with nothing recorded, the same tagged outage is NOT CHECKED (exit 2)', () => {
  const r = runGate('check-browser-wire.js', { HL_STUB_FETCH_HTML: LIVE_PAGE, HL_STUB_CDP_FAIL_ON: 'Runtime.evaluate' });
  assert.strictEqual(r.status, 2, r.stdout + r.stderr);
  assert.match(r.stdout, /^NOT CHECKED  the wire gate stopped before finishing/m, r.stdout);
});

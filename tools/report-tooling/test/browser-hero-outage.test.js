'use strict';
/* T-0842 R7-04: a browser outage during the hero gate's page loop is NOT CHECKED, never a FAIL that blames the
   site's panels for the gate's own instrument dying.

   The fault: check-browser-hero.js's per-page catch (around line 166) discarded cdp's notChecked tag and pushed
   the outage into tally.errors, which the first row's pass condition includes — so a browser that died after at
   least one successful opening made every later page an error and the run read FAIL (exit 1): the site's panels
   reported broken by the gate's own outage. The sibling gates (home line 183, sweep line 246) map an uncaught
   error to NOT CHECKED; hero's per-page catch must rethrow tagged errors to the same place.

   cdp-fixtures/hero-outage-stub.js is loaded with `node --require`: the gate source runs unchanged with a CDP
   connection and a local server that are the only false things in the run. The first page opens three sound
   panels; the second page's navigate rejects with the notChecked-tagged error cdp.js raises when the browser
   is gone. The control (HL_HERO_HARD=1) drops the tag at the same point and must still FAIL: the fix changes
   the outage's verdict, not every error's. */
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const cp = require('node:child_process');

const HERO = path.join(__dirname, '..', 'check-browser-hero.js');
const STUB = path.join(__dirname, '..', 'cdp-fixtures', 'hero-outage-stub.js');

function fakeSite() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-hero-out-'));
  const put = (rel, body) => { fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true }); fs.writeFileSync(path.join(root, rel), body); };
  put('reports/a/index.html', '<button id="hl-detect-tab"></button><button id="hl-ioc-tab"></button><button id="hl-stix-tab"></button>');
  put('reports/b/index.html', '<button id="hl-detect-tab"></button>');
  return root;
}
function runHero(env) {
  const root = fakeSite();
  try {
    return cp.spawnSync(process.execPath, ['--require', STUB, HERO, '--site', root, '--widths', '375'],
      { encoding: 'utf8', env: Object.assign({}, process.env, env) });
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
}

test('R7-04: a browser outage on the second page is NOT CHECKED (exit 2), never a FAIL that blames the panels', () => {
  const r = runHero({});
  assert.equal(r.status, 2, 'exit 2, not 1: ' + r.stdout + r.stderr);
  assert.match(r.stdout, /^NOT CHECKED/m);
  assert.match(r.stdout, /the browser closed its debugging connection/);
  assert.doesNotMatch(r.stdout, /FAIL/, 'the site is not blamed for the gate losing its browser: ' + r.stdout);
  assert.doesNotMatch(r.stdout, /LOAD-FAILED/);
});

test('R7-04 control: an untagged error at the same point is still FAIL (exit 1), so the rethrow is not a blanket give-up', () => {
  const r = runHero({ HL_HERO_HARD: '1' });
  assert.equal(r.status, 1, 'a real error is still the gate\'s to report as FAIL: ' + r.stdout + r.stderr);
  assert.match(r.stdout, /FAIL/);
});

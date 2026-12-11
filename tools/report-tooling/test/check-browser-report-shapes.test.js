'use strict';

/* T-1082 r1 F4: check-browser-report.js reads _data/attack_shapes.json for the tactic names. Its header promises exit 2 NOT CHECKED
   for a gate input it cannot read; a missing or invalid file used to throw at load (exit 1). The gate is copied beside symlinks to
   its siblings, so only the data file differs. No browser is launched: with a good file the run stops at the next NOT CHECKED
   (no slug, no catalog), a different reason, which is the control. */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const TOOLING = path.join(__dirname, '..');
const SITE = path.join(TOOLING, '..', '..');

function build(dataText) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-cbr-'));
  const tooling = path.join(root, 'tools', 'report-tooling');
  fs.mkdirSync(tooling, { recursive: true });
  fs.copyFileSync(path.join(TOOLING, 'check-browser-report.js'), path.join(tooling, 'check-browser-report.js'));
  for (const n of fs.readdirSync(TOOLING)) {
    if (n === 'check-browser-report.js') continue;
    fs.symlinkSync(path.join(TOOLING, n), path.join(tooling, n));
  }
  fs.mkdirSync(path.join(root, '_data'), { recursive: true });
  if (dataText !== null) fs.writeFileSync(path.join(root, '_data', 'attack_shapes.json'), dataText, 'utf8');
  return { root, gate: path.join(tooling, 'check-browser-report.js') };
}
const run = (t) => spawnSync(process.execPath, [t.gate], { encoding: 'utf8', timeout: 60000, env: Object.assign({}, process.env, { NODE_PATH: path.join(TOOLING, 'node_modules') }) });

test('F4: a missing attack_shapes.json is NOT CHECKED exit 2 naming the file, not an uncaught exit 1', () => {
  const t = build(null);
  try {
    const r = run(t);
    assert.equal(r.status, 2, 'stdout: ' + r.stdout.slice(0, 200) + ' stderr: ' + r.stderr.slice(0, 200));
    assert.match(r.stdout, /^NOT CHECKED/m);
    assert.match(r.stdout, /attack_shapes\.json/);
  } finally { fs.rmSync(t.root, { recursive: true, force: true }); }
});

test('F4: an invalid or empty attack_shapes.json is NOT CHECKED exit 2 too', () => {
  for (const bad of ['{ not json', '{"tactics": [], "aliases": {}}', '{"tactics": ["Impact"]}']) {
    const t = build(bad);
    try {
      const r = run(t);
      assert.equal(r.status, 2, bad + ' -> stdout: ' + r.stdout.slice(0, 200));
      assert.match(r.stdout, /attack_shapes\.json/, bad);
    } finally { fs.rmSync(t.root, { recursive: true, force: true }); }
  }
});

test('F4 control: the shipped file passes this read and the run stops at a different NOT CHECKED (no slug, no catalog)', () => {
  const t = build(fs.readFileSync(path.join(SITE, '_data', 'attack_shapes.json'), 'utf8'));
  try {
    const r = run(t);
    assert.equal(r.status, 2);
    assert.doesNotMatch(r.stdout, /attack_shapes\.json/);
    assert.match(r.stdout, /no report slug given/);
  } finally { fs.rmSync(t.root, { recursive: true, force: true }); }
});

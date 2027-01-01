'use strict';

/* The post-build link gate (check-links.js), run as a process over a small built site made
   in a temp directory. Each planted defect has a clean twin (the control). T-0603, M1. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const CL = require('../lib/check-links.js');

const GATE = path.join(__dirname, '..', 'check-links.js');

function site(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-links-'));
  Object.keys(files).forEach((rel) => {
    const p = path.join(dir, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, files[rel]);
  });
  return dir;
}
function gate(dir, extra) {
  return spawnSync(process.execPath, [GATE, '--site', dir].concat(extra || []), { encoding: 'utf8' });
}
const page = (body) => '<html><body>' + body + '</body></html>';
const GOOD = {
  'index.html': page('<a href="/reports/a/">a</a> <a href="/ioc-feeds/a.json">feed</a> <a href="/reports/a/#top">t</a>'),
  'reports/a/index.html': page('<h1 id="top">A</h1><a href="#top">up</a> <a href="https://example.org/x/">ext</a>'),
  'ioc-feeds/a.json': '{}'
};

test('a clean site passes and prints its denominators', () => {
  const d = site(GOOD);
  try {
    const r = gate(d);
    assert.strictEqual(r.status, 0, r.stdout);
    assert.match(r.stdout, /^PASS .*\(2 pages, \d+ internal links/);
    assert.match(r.stdout, /control 11\/11 rows held/);
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

test('planted: a trailing slash on a file fails and is named; the corrected twin passes', () => {
  const bad = Object.assign({}, GOOD, { 'index.html': page('<a href="/ioc-feeds/a.json/">feed</a><a href="/reports/a/">a</a>') });
  const d = site(bad);
  try {
    const r = gate(d);
    assert.strictEqual(r.status, 1, r.stdout);
    assert.match(r.stdout, /slash on a file\s+1 of/);
    assert.match(r.stdout, /FAIL slash-on-file\s+\/ioc-feeds\/a\.json\//);
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

test('planted: a link to a page that does not exist fails', () => {
  const d = site(Object.assign({}, GOOD, { 'index.html': page('<a href="/reports/a/">a</a><a href="/hunting-detections/none/">x</a>') }));
  try {
    const r = gate(d);
    assert.strictEqual(r.status, 1, r.stdout);
    assert.match(r.stdout, /dead links\s+1 of/);
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

test('planted: a #fragment with no id fails, and --anchors warn reports it without failing', () => {
  const d = site(Object.assign({}, GOOD, { 'index.html': page('<a href="/reports/a/#nope">x</a><a href="/reports/a/">a</a>') }));
  try {
    assert.strictEqual(gate(d).status, 1);
    const w = gate(d, ['--anchors', 'warn']);
    assert.strictEqual(w.status, 0, w.stdout);
    assert.match(w.stdout, /dead #anchors\s+1 of/);
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

test('a site with no pages, a missing directory, and a bad flag are NOT CHECKED, exit 2', () => {
  const d = site({ 'a.json': '{}' });
  try {
    assert.strictEqual(gate(d).status, 2);
    assert.strictEqual(gate(path.join(d, 'nope')).status, 2);
    assert.strictEqual(gate(d, ['--anchors', 'x']).status, 2);
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

test('a site whose pages hold no internal link is NOT CHECKED, not PASS', () => {
  const d = site({ 'index.html': page('<a href="https://example.org/">x</a>') });
  try {
    const r = gate(d);
    assert.strictEqual(r.status, 2, r.stdout);
    assert.match(r.stdout, /0 internal links/);
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

test('planted: a meta-refresh stub page is reported by name, and its links are still judged (R3-08)', () => {
  /* The stubs Set was collected and never read. A stub page is now reported so
     the human sees why a page that never paints failed; its links stay judged,
     because a redirect stub's one link IS the redirect, and skipping it would
     silently stop checking redirect targets. */
  const d = site(Object.assign({}, GOOD, {
    'redirects/x/index.html': page('<meta http-equiv="refresh" content="0; url=/reports/a/"><a href="/nope/">dead</a>')
  }));
  try {
    const r = gate(d);
    assert.strictEqual(r.status, 1, r.stdout);
    assert.match(r.stdout, /dead links\s+1 of/, 'the dead link on the stub still fails');
    assert.match(r.stdout, /refresh stubs\s+1 meta-refresh stub page/);
    assert.match(r.stdout, /note stub  redirects\/x\/index\.html/);
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

test('the resolver follows the host: /x.json/ is a 404, /x.json serves, /x serves x.html', () => {
  const files = { 'x.json': 1, 'about.html': 1, 'r/index.html': 1 };
  const fsx = { isFile: (r) => !!files[r], isDir: (r) => r === 'r' };
  assert.strictEqual(CL.resolve('/x.json/', fsx, 'index.html'), null);
  assert.strictEqual(CL.resolve('/x.json', fsx, 'index.html'), 'x.json');
  assert.strictEqual(CL.resolve('/about', fsx, 'index.html'), 'about.html');
  assert.strictEqual(CL.resolve('/r', fsx, 'index.html'), 'r/index.html');
  assert.strictEqual(CL.resolve('../r/', fsx, 'q/index.html'), 'r/index.html');
  assert.strictEqual(CL.control().bad.length, 0);
});

/* T-0899.1 P3 (T-0913 C1): --root <repo> only sets the default built site to <repo>/_site. */
const cli = (...a) => spawnSync(process.execPath, [GATE].concat(a), { encoding: 'utf8' });
const underSite = (files) => Object.fromEntries(Object.entries(files).map(([k, v]) => ['_site/' + k, v]));

test('--root reads <root>/_site', () => {
  const root = site(underSite(GOOD));
  try {
    const r = cli('--root', root);
    assert.strictEqual(r.status, 0, r.stdout);
    assert.ok(r.stdout.startsWith('PASS  ' + path.join(root, '_site') + '  (2 pages'), r.stdout);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('an explicit --site beats --root, in either order', () => {
  const root = site(underSite({ 'index.html': page('<a href="/nope/">x</a>') }));
  const good = site(GOOD);
  try {
    assert.strictEqual(cli('--root', root).status, 1, 'control: the root alone has a dead link');
    for (const a of [['--root', root, '--site', good], ['--site', good, '--root', root]]) {
      const r = cli(...a);
      assert.strictEqual(r.status, 0, r.stdout);
      assert.ok(r.stdout.startsWith('PASS  ' + good + '  '), r.stdout);
    }
  } finally { fs.rmSync(root, { recursive: true, force: true }); fs.rmSync(good, { recursive: true, force: true }); }
});

test('--root with no value (last argument, or followed by another flag) is NOT CHECKED, exit 2', () => {
  const good = site(GOOD);
  try {
    for (const a of [['--site', good, '--root'], ['--root', '--site', good]]) {
      const r = cli(...a);
      assert.strictEqual(r.status, 2, r.stdout);
      assert.match(r.stdout, /^NOT CHECKED  .*--root/);
    }
  } finally { fs.rmSync(good, { recursive: true, force: true }); }
});

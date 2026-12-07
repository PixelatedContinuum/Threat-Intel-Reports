'use strict';

/* T-0500.1.7.4 b3: tests for check-browser-wire.js in BUILT mode (HL_SITE_DIR / an http:// HL_SITE_BASE),
   the Wire's hub and three pages (T-1160), and the pieces it uses: lib/wire-harness.js readPages() / expectedCount() and
   lib/page-server.js startDir().

   Most of these do not drive a browser. What they can prove is the part that decides what the gate
   examined: the facts it reads from the static markup, the server that hands the page to the browser, and
   that a gate which could not run says NOT CHECKED (exit 2) rather than passing. The one test that does
   launch a browser is opt-in like cdp-isolation-live.test.js (HL_CDP_LIVE_TESTS=1) and says NOT CHECKED
   when skipped; the full damaged-copy control for a real build is
   tasks/runs/T-0500.1.7.4/build/scripts/wire-gate-control.sh. */

var test = require('node:test');
var assert = require('node:assert');
var fs = require('node:fs');
var os = require('node:os');
var path = require('node:path');
var http = require('node:http');
var childProcess = require('node:child_process');
var JSDOM = require('jsdom').JSDOM;
var WH = require('../lib/wire-harness.js');
var PS = require('../lib/page-server.js');
var CDP = require('../lib/cdp.js');

var GATE = path.join(__dirname, '..', 'check-browser-wire.js');

function row(cls, attrs, title) {
  return '<div class="' + cls + '" ' + attrs + '><a class="hl-wire__item" href="https://pub.example/' + title + '">' + title + '</a></div>';
}

function nav(cur) {
  /* T-1169: the count strip the hub and the three pages share (_includes/wire-kpis.html), the current page's tile marked. */
  var t = function (href, label, n, key) {
    return '<a class="hl-d-kpi" href="' + href + '"' + (cur === key ? ' aria-current="page"' : '') + '><span class="hl-d-kpi__n">' + n + '</span><span class="hl-d-kpi__cap">' + label + '</span></a>';
  };
  return '<div class="hl-d-kpis hl-d-kpis--wire">' + t('/wire/headlines/', 'Headlines', 4, 'headlines') +
    t('/wire/nkevs/', 'nKEVs', 2, 'vulns') + t('/wire/cves/', 'Significant new CVEs', 1, 'cves') + '</div>';
}

/* The Wire in the shape the templates emit since T-1160, small enough to count by hand: Headlines 4 rows over 2 days (3 news, 1 research;
   2 tagged ransomware), nKEVs 2 (1 Priority), CVEs 1 (the picks strip: 1 pick). The hub shows 2 of the headlines, the full strips. */
function wirePages(opts) {
  opts = opts || {};
  var headlines =
    '<div class="hl-wire__day" data-filter-group>Monday 2 November 2026</div>' +
    row('hl-wire__row', 'id="h-a" data-title="alpha ransomware gang" data-tags="ransomware|malware" data-kind="news" data-day="2026-11-02"', 'a') +
    row('hl-wire__row', 'id="h-b" data-title="beta" data-tags="malware" data-kind="research" data-day="2026-11-02"', 'b') +
    '<div class="hl-wire__day" data-filter-group>Sunday 1 November 2026</div>' +
    row('hl-wire__row', 'id="h-c" data-title="gamma" data-tags="ransomware" data-kind="news" data-day="' + (opts.badDay || '2026-11-01') + '"', 'c') +
    row('hl-wire__row', 'id="h-d" data-title="delta" data-tags="" data-kind="news" data-day="2026-11-01"', 'd');
  var headlinesPage = '<html><body><div class="hl-wtabs hl-wtabs--pages">' + nav('headlines') +
    '<section id="headlines" class="hl-wtabs__sec"><div data-listing-filter>' +
    '<button class="hl-chip-btn is-on" data-tag="">All</button>' +
    '<button class="hl-chip-btn hl-chip-btn--topic" data-tag="ransomware">ransomware <span class="hl-chip-btn__n">2</span></button>' +
    '<button class="hl-chip-btn" data-kind="">All</button><button class="hl-chip-btn" data-kind="news">News <span class="hl-chip-btn__n">3</span></button></div>' +
    '<div class="hl-filter__count" data-filter-count></div>' +
    '<div class="hl-wire" data-filter-grid data-filter-item=".hl-wire__row">' + headlines + '</div></section></div></body></html>';
  var vulnsPage = '<html><body><div class="hl-wtabs hl-wtabs--pages">' + nav('vulns') +
    '<section id="' + (opts.vulnsId || 'vulns') + '" class="hl-wtabs__sec">' +
    '<nav class="hl-pstrip" id="vulns-priority"><span class="hl-pstrip__label">Top <span class="hl-pstrip__n">1</span> by priority</span><ul class="hl-pstrip__list"><li><a class="hl-pstrip__a" href="#cve-cve-2026-1">x</a></li></ul></nav>' +
    '<div data-listing-filter></div><div class="hl-filter__count" data-filter-count></div>' +
    '<div class="hl-wire" data-filter-grid data-filter-item=".hl-vuln">' +
    '<div class="hl-wire__day" data-filter-group>Monday 2 November 2026 &middot; 2 added</div>' +
    row('hl-vuln', 'id="cve-cve-2026-1" data-title="cve-2026-1 v p" data-list="cisa" data-sev="critical" data-sig="np" data-day="2026-11-02"', 'x') +
    row('hl-vuln', 'id="cve-cve-2026-2" data-title="cve-2026-2 v p" data-list="vconly" data-sev="high" data-day="2026-11-02"', 'y') +
    '</div></section></div></body></html>';
  var cvesPage = '<html><body><div class="hl-wtabs hl-wtabs--pages">' + nav('cves') +
    '<section id="cves" class="hl-wtabs__sec">' +
    '<nav class="hl-pstrip hl-pstrip--cves" id="cves-priority-picks"><span class="hl-pstrip__label">Top <span class="hl-pstrip__n">1</span> picks</span><ul class="hl-pstrip__list"><li><a class="hl-pstrip__a" href="#cves-cve-2026-3">z</a></li>' +
    '<li><button type="button" class="hl-pstrip__a hl-pstrip__all" data-pstrip-chip="pick" hidden>All 1 picks</button></li></ul></nav>' +
    '<div data-listing-filter></div><div class="hl-filter__count" data-filter-count></div>' +
    '<div class="hl-wire" data-filter-grid data-filter-item=".hl-vuln">' +
    '<div class="hl-wire__day" data-filter-group>Monday 2 November 2026 &middot; 1 published</div>' +
    row('hl-vuln', 'id="cves-cve-2026-3" data-title="cve-2026-3 v p" data-sig="msf|pick" data-sev="critical" data-day="2026-11-02"', 'z') +
    '</div></section></div></body></html>';
  var card = function (href, n, cap) { return '<a class="hl-d-kpi" href="' + href + '"><span class="hl-d-kpi__n">' + n + '</span><span class="hl-d-kpi__cap">' + cap + '</span></a>'; };
  var hubPage = '<html><body><div class="hl-d-kpis hl-d-kpis--wire">' + card('/wire/headlines/', 3, 'Headlines') + card('/wire/nkevs/', 2, 'nKEVs') + card('/wire/cves/', 1, 'Significant new CVEs') + '</div>' +
    '<div class="hl-wire__callout">The Wire is my running feed. Headlines are the day\'s reporting. nKEVs are newly known exploited CVEs. CVEs are significant new flaws not yet on a KEV list. ' + (opts.noEnd ? '' : 'Each page explains how its items are picked and scored.') + '</div>' +
    '<div class="hl-wire">' + row('hl-wire__row', 'data-kind="research" data-day="2026-11-02"', 'b') + row('hl-wire__row', 'data-kind="news" data-day="2026-11-02"', 'a') + '</div>' +
    '<p><a class="hl-wire__more" href="/wire/headlines/">See all 3 headlines &rarr;</a></p>' +
    '<nav class="hl-pstrip" id="hub-nkev-priority"><span class="hl-pstrip__label"><span class="hl-pstrip__n">1</span> by priority</span><ul class="hl-pstrip__list"><li><a class="hl-pstrip__a" href="/wire/nkevs/#cve-cve-2026-1">x</a></li></ul></nav>' +
    '<p><a class="hl-wire__more" href="/wire/nkevs/">See all 2 nKEVs &rarr;</a></p>' +
    '<nav class="hl-pstrip hl-pstrip--cves" id="hub-cve-picks"><span class="hl-pstrip__label"><span class="hl-pstrip__n">1</span> priority picks</span><ul class="hl-pstrip__list"><li><a class="hl-pstrip__a" href="/wire/cves/#cves-cve-2026-3">z</a></li></ul></nav>' +
    '<p><a class="hl-wire__more" href="/wire/cves/">See all 1 CVEs &rarr;</a></p></body></html>';
  return { hub: hubPage, headlines: headlinesPage, vulns: vulnsPage, cves: cvesPage };
}

function writeSite(pages, only) {
  var d = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-gate-site-'));
  var dirs = { hub: 'wire', headlines: 'wire/headlines', vulns: 'wire/nkevs', cves: 'wire/cves' };
  Object.keys(dirs).forEach(function (k) {
    if (only && only.indexOf(k) < 0) return;
    fs.mkdirSync(path.join(d, dirs[k]), { recursive: true });
    fs.writeFileSync(path.join(d, dirs[k], 'index.html'), pages[k]);
  });
  return d;
}

test('readPages reads the nav, rows, days, chips, strips and the hub of the hub-and-three-pages Wire', function () {
  var f = WH.readPages(JSDOM, wirePages());
  assert.deepEqual(f.problems, []);
  ['headlines', 'vulns', 'cves'].forEach(function (k) {
    assert.deepEqual(f.nav[k].map(function (t) { return t.key + ':' + t.label + ':' + t.count + ':' + t.current; }),
      ['headlines:Headlines:4:' + (k === 'headlines'), 'vulns:nKEVs:2:' + (k === 'vulns'), 'cves:Significant new CVEs:1:' + (k === 'cves')]);
  });
  assert.equal(f.sections.headlines.rows.length, 4);
  assert.equal(f.sections.vulns.rows.length, 2);
  assert.equal(f.sections.cves.rows.length, 1);
  assert.equal(f.sections.headlines.itemSel, '.hl-wire__row');
  assert.deepEqual(f.sections.headlines.days, ['2026-11-01', '2026-11-02']);
  assert.equal(f.sections.headlines.dayCounts['2026-11-02'], 2);
  var chip = f.sections.headlines.chips.filter(function (c) { return c.value === 'ransomware'; })[0];
  assert.equal(chip.axis, 'tag');
  assert.equal(chip.printed, 2);
  assert.equal(f.sections.vulns.rows[0].id, 'cve-cve-2026-1');
  assert.equal(f.sections.headlines.rows[0].href, 'https://pub.example/a');
  assert.deepEqual([f.strips.vulns.n, f.strips.vulns.links.length, f.strips.vulns.all], [1, 1, null]);
  assert.deepEqual([f.strips.cves.n, f.strips.cves.links.length, f.strips.cves.all], [1, 1, 1]);
  assert.deepEqual(f.hub.cards.map(function (c) { return c.key + ':' + c.n; }), ['headlines:3', 'vulns:2', 'cves:1']);
  assert.deepEqual(f.hub.rows.map(function (r) { return r.kind; }), ['research', 'news']);
  assert.deepEqual(f.hub.more.map(function (m) { return m.key + ':' + m.n; }), ['headlines:3', 'vulns:2', 'cves:1']);
  assert.deepEqual([f.hub.nkev.links.length, f.hub.cve.links.length], [1, 1]);
  assert.equal(f.hub.present, true);
});

test('pageKeyOf names the page a link points at, under a site base too, and nothing for a row anchor of another path', function () {
  assert.equal(WH.pageKeyOf('/wire/'), 'hub');
  assert.equal(WH.pageKeyOf('/wire/nkevs/#cve-cve-2026-1'), 'vulns');
  assert.equal(WH.pageKeyOf('/base/wire/cves/'), 'cves');
  assert.equal(WH.pageKeyOf('/base/wire/'), null, 'a hub under a base is not the hub the gate drives');
  assert.equal(WH.pageKeyOf('/reports/'), null);
});

test('expectedCount follows the filter\'s own rule: chips OR within an axis, axes AND, search is a substring of title|tags', function () {
  var rows = WH.readPages(JSDOM, wirePages()).sections.headlines.rows;
  assert.equal(WH.expectedCount(rows, {}, ''), 4);
  assert.equal(WH.expectedCount(rows, { tag: ['ransomware'] }, ''), 2);
  assert.equal(WH.expectedCount(rows, { kind: ['news'] }, ''), 3);
  assert.equal(WH.expectedCount(rows, { tag: ['ransomware'], kind: ['news'] }, ''), 2);
  assert.equal(WH.expectedCount(rows, { tag: ['ransomware', 'malware'] }, ''), 3, 'chips in one axis OR together');
  assert.equal(WH.expectedCount(rows, {}, 'RANSOMWARE'), 2, 'a search term matches title or tags, any case');
  assert.equal(WH.expectedCount(rows, {}, 'zzz'), 0, 'a term that matches nothing leaves nothing: a zero is a result, not an error');
});

test('readPages names a page whose section is missing, and a row whose data-day disagrees with its heading', function () {
  var f = WH.readPages(JSDOM, wirePages({ vulnsId: 'vulns-x' }));
  assert.ok(f.problems.some(function (p) { return /\/wire\/nkevs\/ has no #vulns/.test(p); }), f.problems.join('; '));
  assert.equal(f.sections.vulns.present, false);
  assert.equal(f.sections.vulns.rows.length, 0, 'a missing section reads as zero rows; the gate FAILs it through the structure and the "every page section holds rows" checks (their denominators are the 3 pages), never through a zero-denominator FAIL');
  var g = WH.readPages(JSDOM, wirePages({ badDay: '2026-10-30' }));
  assert.equal(g.sections.headlines.disagreements.length, 1);
  assert.match(g.sections.headlines.disagreements[0], /2026-11-01 heading carries data-day="2026-10-30"/);
});

test('readPages reads a page that is not there as an empty page, never a throw (the gate decides: a fetch failure is NOT CHECKED, a missing section is a FAIL row)', function () {
  var f = WH.readPages(JSDOM, { hub: '', headlines: '', vulns: '', cves: '' });
  assert.equal(f.hub.present, false);
  assert.equal(f.sections.vulns.present, false);
  assert.equal(f.problems.length, 3);
});

test('T-0638 readPages takes a Priority group heading as no day: no problem, no disagreement, rows still read, and a wrong day under a real heading still disagrees', function () {
  var pages = wirePages();
  pages.vulns = pages.vulns.replace(
    '<div class="hl-wire__day" data-filter-group>Monday 2 November 2026 &middot; 2 added</div>',
    '<div class="hl-wire__day hl-wire__day--np" data-filter-group>Priority &middot; <span data-container-count>1</span> row, highest score first</div>' +
    row('hl-vuln', 'id="cve-cve-2026-9" data-title="cve-2026-9 v p" data-list="cisa" data-sev="critical" data-sig="np" data-day="2026-10-20"', 'p') +
    '<div class="hl-wire__day" data-filter-group>Monday 2 November 2026 &middot; 2 added</div>');
  var f = WH.readPages(JSDOM, pages);
  assert.deepEqual(f.problems, []);
  assert.equal(f.sections.vulns.rows.length, 3);
  assert.deepEqual(f.sections.vulns.disagreements, []);
  pages.vulns = pages.vulns.replace('data-list="cisa" data-sev="critical" data-sig="np" data-day="2026-11-02"', 'data-list="cisa" data-sev="critical" data-sig="np" data-day="2026-10-01"');
  var g = WH.readPages(JSDOM, pages);
  assert.equal(g.sections.vulns.disagreements.length, 1, 'a row under a real day heading is still held to it');
});

function get(origin, p) {
  return new Promise(function (resolve, reject) {
    http.get(origin + p, function (res) {
      var b = '';
      res.on('data', function (d) { b += d; });
      res.on('end', function () { resolve({ status: res.statusCode, type: res.headers['content-type'], body: b }); });
    }).on('error', reject);
  });
}

test('startDir serves a built directory as built: index.html for a directory, the right type, a 404 recorded for a miss', async function () {
  var d = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-startdir-'));
  fs.mkdirSync(path.join(d, 'wire'));
  fs.writeFileSync(path.join(d, 'wire', 'index.html'), '<html>wire</html>');
  fs.writeFileSync(path.join(d, 'x.css'), 'a{}');
  var srv = await PS.startDir(d);
  try {
    var a = await get(srv.origin, '/wire/?q=1');
    assert.equal(a.status, 200);
    assert.equal(a.body, '<html>wire</html>');
    assert.match(a.type, /text\/html/);
    assert.match((await get(srv.origin, '/x.css')).type, /text\/css/);
    var m = await get(srv.origin, '/nope.js');
    assert.equal(m.status, 404);
    assert.deepEqual(srv.misses, ['/nope.js']);
  } finally { srv.close(); }
});

test('startDir never serves outside the directory, however the path is written', async function () {
  var parent = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-startdir-out-'));
  fs.writeFileSync(path.join(parent, 'secret.txt'), 'SECRET');
  var d = path.join(parent, 'site');
  fs.mkdirSync(d);
  fs.writeFileSync(path.join(d, 'ok.txt'), 'ok');
  var srv = await PS.startDir(d);
  try {
    assert.equal((await get(srv.origin, '/ok.txt')).body, 'ok');
    for (var p of ['/../secret.txt', '/%2e%2e/secret.txt', '/..%2fsecret.txt', '/%2e%2e%2fsecret.txt']) {
      var r = await get(srv.origin, p);
      assert.notEqual(r.body, 'SECRET', p + ' reached a file outside the site directory');
    }
  } finally { srv.close(); }
});

test('startDir rejects a path that is not a directory', async function () {
  await assert.rejects(PS.startDir('/definitely/not/a/dir'), /is not a directory/);
});

function runGate(env, args, timeoutMs) {
  var e = {};
  Object.keys(process.env).forEach(function (k) { if (!/^HL_/.test(k)) e[k] = process.env[k]; });
  Object.keys(env).forEach(function (k) { e[k] = env[k]; });
  return childProcess.spawnSync(process.execPath, [GATE].concat(args || []), { env: e, encoding: 'utf8', timeout: timeoutMs || 120000 });
}

test('GATE: an HL_SITE_DIR that is not a directory is NOT CHECKED (exit 2), never a pass', function () {
  var r = runGate({ HL_SITE_DIR: '/definitely/not/a/dir' });
  assert.equal(r.status, 2, r.stdout + r.stderr);
  assert.match(r.stdout, /^NOT CHECKED/m);
  assert.match(r.stdout, /not a directory/);
});

test('GATE: an unreachable http:// HL_SITE_BASE is NOT CHECKED (exit 2) with the reason named', function () {
  var r = runGate({ HL_SITE_BASE: 'http://127.0.0.1:1' });
  assert.equal(r.status, 2, r.stdout + r.stderr);
  assert.match(r.stdout, /^NOT CHECKED\s+could not fetch http:\/\/127\.0\.0\.1:1\/wire\//m);
});

test('GATE: with no browser the BUILT mode is NOT CHECKED (exit 2), not a pass and not a fail', function () {
  var d = writeSite(wirePages());
  var r = runGate({ HL_SITE_DIR: d, HL_CHROME: '/definitely/not/a/browser' });
  assert.equal(r.status, 2, r.stdout + r.stderr);
  assert.match(r.stdout, /^NOT CHECKED/m);
  assert.match(r.stdout, /HL_CHROME points at/);
});

test('T-1160 GATE: a page of the four that cannot be loaded is NOT CHECKED (exit 2) naming it, never a pass over the pages that did load', function () {
  ['headlines', 'vulns', 'cves'].forEach(function (missing) {
    var keep = ['hub', 'headlines', 'vulns', 'cves'].filter(function (k) { return k !== missing; });
    var r = runGate({ HL_SITE_DIR: writeSite(wirePages(), keep), HL_CHROME: '/definitely/not/a/browser' });
    var want = { headlines: '/wire/headlines/', vulns: '/wire/nkevs/', cves: '/wire/cves/' }[missing];
    assert.equal(r.status, 2, missing + ': ' + r.stdout + r.stderr);
    assert.match(r.stdout, new RegExp('^NOT CHECKED\\s+could not fetch http://127\\.0\\.0\\.1:\\d+' + want.replace(/\//g, '\\/') + ' \\(.*HTTP 404'), missing + ': ' + r.stdout);
  });
  // control: with every page present the same run gets as far as the browser lookup, so the exit 2 above was the missing page, not the missing browser
  var ok = runGate({ HL_SITE_DIR: writeSite(wirePages()), HL_CHROME: '/definitely/not/a/browser' });
  assert.match(ok.stdout, /HL_CHROME points at/, 'control: all four pages present reaches the browser step');
});

var LIVE = process.env.HL_CDP_LIVE_TESTS === '1';
var SKIP = LIVE ? false : 'NOT CHECKED: set HL_CDP_LIVE_TESTS=1 to launch the real browser';

test('GATE (real browser): the four pages with no scripts and no stylesheet cannot pass, and say why (exit 1)', { skip: SKIP, timeout: 420000 }, function (t) {
  var found = CDP.findBrowser();
  if (!found.path) { t.skip('NOT CHECKED: ' + found.error); return; }
  // A bare page set fails nearly every row, and each failed wait costs a second or more: about 150 s on this machine.
  var r = runGate({ HL_SITE_DIR: writeSite(wirePages()) }, [], 400000);
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.match(r.stdout, /^FAIL\s+\/wire\/ in a real browser, BUILT mode/m);
  assert.match(r.stdout, /FAIL\s+the filter modules started/);
  assert.doesNotMatch(r.stdout, /^PASS\s+\/wire\//m);
  assert.match(r.stdout, /\[n=\d+ /, 'every check prints its denominator');
});

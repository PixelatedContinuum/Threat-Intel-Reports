'use strict';

/* T-0548: the Wire search records and the index build. A fixture wire page and a fixture _site stand in for the Jekyll build, so the tests run without Ruby;
   the live corpus is measured by `node build-search-index.js --site <_site>` and `node check-defang.js --site <_site> --records <file>`. */

var test = require('node:test');
var assert = require('node:assert');
var fs = require('node:fs');
var os = require('node:os');
var path = require('node:path');
var cp = require('node:child_process');
var JSDOM = require('jsdom').JSDOM;
var R = require('../lib/wire-search-records.js');
var S = require('../lib/defang-site.js');

var ROOT = path.join(__dirname, '..', '..', '..');
var ALLOW = path.join(ROOT, '_data', 'defang_allow.yml');

function esc(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }

/* the shape wire/index.md renders, reduced to what the builder reads */
function wirePage() {
  var h = '<!DOCTYPE html><html lang="en"><body><main>';
  h += '<section id="headlines">';
  h += '<div class="hl-wire__row" id="h-202611011957-bleepingcomputer-fbi-links" data-title="x" data-labels="nation-state|crypto" data-kind="news" data-day="2026-11-01"><a class="hl-wire__item" href="https://example.org/a"><span class="hl-wire__src">BleepingComputer</span><span class="hl-wire__title">' + esc('FBI links "heist" to <DPRK> hackers') + '</span></a></div>';
  h += '<div class="hl-wire__row" id="h-202610291400-palo-alto-networks-php" data-kind="research" data-labels="" data-day="2026-10-29"><a class="hl-wire__item" href="https://example.org/b"><span class="hl-wire__src">Palo Alto Networks</span><span class="hl-wire__title">Threat Brief: PHP flaws</span></a></div>';
  h += '<div class="hl-wire__row" data-kind="vuln" data-labels="" data-day="2026-11-01"><a class="hl-wire__item" href="#cve-cve-2026-0001"><span class="hl-wire__src">VulnCheck</span><span class="hl-wire__title">Vuln digest</span></a></div>';
  h += '</section><section id="vulns">';
  h += '<div class="hl-vuln" id="cve-cve-2026-0001" data-day="2026-11-01"><a class="hl-vuln__cve" href="https://nvd.nist.gov/x">CVE-2026-0001</a><span class="hl-vuln__vp"><b>Acme</b> Gadget</span></div>';
  h += '<div class="hl-vuln" id="cve-cve-2026-0002" data-day="2026-11-01"><a class="hl-vuln__cve" href="https://nvd.nist.gov/x">CVE-2026-0002</a><span class="hl-vuln__vp"><span class="hl-vuln__none">vendor not given</span></span></div>';
  h += '</section><section id="cves">';
  h += '<div class="hl-vuln hl-vuln--cve" id="cves-cve-2026-0003" data-day="2026-10-29"><a class="hl-vuln__cve" href="https://nvd.nist.gov/x">CVE-2026-0003</a><span class="hl-vuln__vp"><b>IBM</b> Langflow OSS</span></div>';
  h += '</section></main></body></html>';
  return h;
}
var NKEV = JSON.stringify({ generated_at: 'x', rows: {
  'cve-2026-0001': { added: '2026-11-01', title: 't', desc: 'Remote code execution; payload fetched from http://198.51.100.17/p.exe and evil-host.example.xyz, mail op@evil-host.example.xyz. She said "run it" & <b>left</b>.',
    cwe: ['CWE-78'], affected: ['Acme Gadget: 1.0 up to 1.2 (see 198.51.100.9)'], fixed: '1.3', reports: [{ url: 'https://vendor.example.com/r', host: 'vendor.example.com' }], aliases: ['GHSA-aaaa-bbbb-cccc'],
    kev_product: '', msf: ['modules/exploits/linux/gadget_rce.rb'], edb: [51234], et_sids: ['2050001'], nuclei: 'http/cves/2026/CVE-2026-0001.yaml', cisa_sigma: [], snort3_sids: ['300001'] },
  'cve-2026-0002': { added: '2026-11-01', title: '', desc: '', cwe: [], affected: [], fixed: '' },
} });
var CVES = JSON.stringify({ generated_at: 'x', rows: {
  'cve-2026-0003': { published: '2026-10-29', title: 'Langflow OSS is affected by multiple vulnerabilities', desc: '', cwe: ['CWE-287'], affected: ['IBM Langflow OSS: 1.0.0 up to and including 1.12.8'], fixed: '', aliases: ['EUVD-2026-113155'], kev_product: 'IBM Langflow' },
} });

function build(over) {
  over = over || {};
  var dom = new JSDOM(over.page || wirePage());
  return R.buildRecords({ document: dom.window.document, nkevDetails: 'nkev' in over ? over.nkev : NKEV, cveDetails: 'cve' in over ? over.cve : CVES });
}

test('one record per nKEV, CVE and non-digest headline row; the vuln digest item is left out', function () {
  var b = build();
  assert.deepStrictEqual(b.source, { nkev: 2, cves: 1, headlines: 2, vulnDigest: 1 });
  assert.deepStrictEqual(b.counts, { nkev: 2, cves: 1, headlines: 2 });
  assert.strictEqual(b.records.length, 5);
  assert.deepStrictEqual(b.problems, []);
});

test('each record url is the row anchor on the page that really has it', function () {
  var b = build();
  var urls = b.records.map(function (r) { return r.url; }).sort();
  /* T-1160: the three pages own their rows; the hub carries no row id. */
  assert.deepStrictEqual(urls, ['/wire/cves/#cves-cve-2026-0003', '/wire/headlines/#h-202610291400-palo-alto-networks-php',
    '/wire/headlines/#h-202611011957-bleepingcomputer-fbi-links', '/wire/nkevs/#cve-cve-2026-0001', '/wire/nkevs/#cve-cve-2026-0002']);
  var doc = new JSDOM(wirePage()).window.document;
  b.records.forEach(function (r) { assert.ok(doc.getElementById(r.url.split('#')[1]), r.url + ' is an id on its page'); });
});

test('section filter and meta: the three names, a title and a date', function () {
  var b = build();
  var by = {};
  b.records.forEach(function (r) { (by[r.filters.section[0]] = by[r.filters.section[0]] || []).push(r); assert.strictEqual(r.language, 'en'); assert.strictEqual(r.meta.section, r.filters.section[0]); assert.ok(r.meta.title); });
  assert.deepStrictEqual(Object.keys(by).sort(), ['Wire: CVEs', 'Wire: Headlines', 'Wire: nKEV']);
  var k1 = b.records.filter(function (r) { return r.url.endsWith('cve-cve-2026-0001'); })[0];
  assert.strictEqual(k1.meta.title, 'CVE-2026-0001 Acme Gadget');
  assert.strictEqual(k1.meta.date, '2026-11-01');
  var c = b.records.filter(function (r) { return r.url.endsWith('cves-cve-2026-0003'); })[0];
  assert.match(c.meta.title, /^CVE-2026-0003 IBM Langflow OSS/);
  assert.strictEqual(c.meta.date, '2026-10-29');
});

test('text fields the Details pane shows are present; a link contributes its text, never its address', function () {
  var k = build().records.filter(function (r) { return r.url.endsWith('cve-cve-2026-0001'); })[0];
  ['Remote code execution', 'CWE-78', 'Acme Gadget: 1.0 up to 1.2', 'Fixed in 1.3', 'GHSA-aaaa-bbbb-cccc', 'Metasploit gadget_rce.rb', 'EDB-51234', 'ET Open SID 2050001', 'Nuclei CVE-2026-0001[.]yaml', 'Snort 3 SID 300001'].forEach(function (t) {
    assert.ok(k.content.indexOf(t) > -1, 'content holds: ' + t);
  });
  assert.ok(k.content.indexOf('vendor[.]example[.]com') > -1, 'the cited report contributes its host name, defanged');
  assert.ok(!/https:\/\/vendor/.test(k.content), 'not its address');
  var c = build().records.filter(function (r) { return r.url.endsWith('cves-cve-2026-0003'); })[0];
  assert.ok(c.content.indexOf('Langflow OSS is affected by multiple vulnerabilities') > -1, 'a CVE with no desc is searchable by its title');
  assert.ok(c.content.indexOf('IBM Langflow') > -1);
});

test('defang applied: a URL-, IP-, domain- and e-mail-shaped value is indexed defanged, nothing raw', function () {
  var b = build();
  var all = b.records.map(function (r) { return r.meta.title + '\n' + r.content; }).join('\n');
  assert.ok(/hxxp:\/\/198\[\.\]51\[\.\]100\[\.\]17\/p\[\.\]exe/.test(all), 'the URL is hxxp with a bracketed host');
  assert.ok(all.indexOf('198[.]51[.]100[.]9') > -1);
  assert.ok(!/https?:\/\//i.test(all), 'no raw scheme');
  assert.ok(!/\b198\.51\.100\.\d+/.test(all), 'no raw IPv4');
  assert.ok(!/evil-host\.example\.xyz/.test(all) && !/op@evil/.test(all), 'no raw domain or e-mail');
});

test('escaping: quote, angle bracket and ampersand arrive as the characters, and the records survive a JSON round trip', function () {
  var b = build();
  var h = b.records.filter(function (r) { return r.url.indexOf('#h-202611011957') > -1; })[0];
  assert.strictEqual(h.meta.title, 'FBI links "heist" to <DPRK> hackers');
  assert.ok(!/&quot;|&lt;|&gt;|&amp;/.test(h.content), 'no HTML entity left in the text');
  var k = b.records.filter(function (r) { return r.url.endsWith('cve-cve-2026-0001'); })[0];
  assert.ok(k.content.indexOf('"run it" & <b>left</b>') > -1);
  assert.deepStrictEqual(JSON.parse(JSON.stringify(b.records)), b.records);
});

test('a row with no Details entry still gets a record from its own CVE, vendor and product, and is counted', function () {
  var b = build({ nkev: JSON.stringify({ rows: {} }) });
  assert.strictEqual(b.counts.nkev, 2);
  assert.strictEqual(b.noDetails.nkev, 2);
  var k = b.records.filter(function (r) { return r.url.endsWith('cve-cve-2026-0001'); })[0];
  assert.ok(k.content.indexOf('CVE-2026-0001 Acme Gadget') > -1);
});

test('a duplicate id and a row with no id are problems, never silently dropped', function () {
  var dup = wirePage().replace('id="h-202610291400-palo-alto-networks-php"', 'id="h-202611011957-bleepingcomputer-fbi-links"');
  var b = build({ page: dup });
  assert.ok(b.problems.some(function (p) { return /duplicate id/.test(p); }));
  var none = wirePage().replace(' id="h-202610291400-palo-alto-networks-php"', '');
  assert.ok(build({ page: none }).problems.some(function (p) { return /no id/.test(p); }));
});

test('the gate scans the record input: a raw record fails, the built records pass, an empty file is an error', function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wsr-'));
  var good = path.join(dir, 'good.json'), bad = path.join(dir, 'bad.json'), empty = path.join(dir, 'empty.json');
  var b = build();
  fs.writeFileSync(good, JSON.stringify({ records: b.records }));
  var rawRec = JSON.parse(JSON.stringify(b.records[0]));
  rawRec.content += '\nbeacon http://198.51.100.17/p and evil-host.example.xyz';
  fs.writeFileSync(bad, JSON.stringify({ records: [rawRec] }));
  fs.writeFileSync(empty, JSON.stringify({ records: [] }));
  var g = S.scanRecords(good, ALLOW);
  assert.strictEqual(g.findings.length, 0);
  assert.strictEqual(g.stats.records, 5);
  assert.ok(g.stats.matchedDefanged > 0, 'the defanged forms were seen');
  var f = S.scanRecords(bad, ALLOW);
  assert.ok(f.findings.length >= 2, 'raw URL and domain flagged');
  assert.ok(f.findings.every(function (x) { return /^RECORD-/.test(x.kind); }));
  assert.strictEqual(S.scanRecords(empty, ALLOW).stats.records, 0);
  assert.throws(function () { S.scanRecords(path.join(dir, 'nope.json'), ALLOW); });
});

test('build-search-index.js on a fixture site: pages and Wire records indexed, a query finds the CVE row, the records file is gated clean', { timeout: 120000 }, function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wsi-'));
  var site = path.join(dir, '_site');
  fs.mkdirSync(path.join(site, 'wire'), { recursive: true });
  /* T-1160: the built site has one page per section; the fixture page holds all three, so it
     is written to each path and the builder scopes its queries by section id. */
  ['headlines', 'nkevs', 'cves'].forEach(function (d) { fs.mkdirSync(path.join(site, 'wire', d), { recursive: true }); fs.writeFileSync(path.join(site, 'wire', d, 'index.html'), wirePage()); });
  fs.mkdirSync(path.join(site, 'reports', 'one'), { recursive: true });
  fs.writeFileSync(path.join(site, 'wire', 'details-nkev.json'), NKEV);
  fs.writeFileSync(path.join(site, 'wire', 'details-cves.json'), CVES);
  fs.writeFileSync(path.join(site, 'reports', 'one', 'index.html'), '<!DOCTYPE html><html lang="en"><head><title>Langflow campaign</title></head><body data-pagefind-body><h1>Langflow campaign</h1><p>A report about Langflow.</p></body></html>');
  // an unlisted page: no data-pagefind-body, so it must stay out of the index (the guarantee the layout gives; addDirectory must keep it)
  fs.mkdirSync(path.join(site, 'reports', 'secret'), { recursive: true });
  fs.writeFileSync(path.join(site, 'reports', 'secret', 'index.html'), '<!DOCTYPE html><html lang="en"><head><title>Embargoed Langflow</title></head><body><h1>Embargoed Langflow</h1><p>langflow langflow</p></body></html>');
  var rec = path.join(dir, 'records.json');
  var r = cp.spawnSync(process.execPath, [path.join(__dirname, '..', 'build-search-index.js'), '--site', site, '--records-out', rec], { encoding: 'utf8' });
  assert.strictEqual(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /Indexed 1 pages/, 'only the page with data-pagefind-body is a page: ' + r.stdout);
  assert.match(r.stdout, /Wire: nKEV 2 of 2 rows, Wire: CVEs 1 of 1 rows, Wire: Headlines 2 of 2 rows \(1 vuln digest/);
  assert.ok(fs.existsSync(path.join(site, 'pagefind', 'pagefind.js')));
  var J = JSON.parse(fs.readFileSync(rec, 'utf8'));
  assert.strictEqual(J.records.length, 5);
  assert.strictEqual(S.scanRecords(rec, ALLOW).findings.length, 0);
  // a query through the bundle's own Node entry: the Wire CVE row is among the results for "langflow"
  return require('../lib/pagefind-query.js').search(path.join(site, 'pagefind'), 'langflow').then(function (res) {
    var urls = res.map(function (x) { return x.url; });
  assert.ok(urls.some(function (u) { return u.indexOf('/wire/cves/#cves-cve-2026-0003') === 0; }), 'results: ' + urls.join(', '));
  assert.ok(urls.some(function (u) { return u.indexOf('/reports/one') === 0; }), 'the report page is still indexed');
  assert.ok(!urls.some(function (u) { return u.indexOf('/reports/secret') === 0; }), 'a page without data-pagefind-body stays out: ' + urls.join(', '));
  });
});

test('--wire-bundle writes the Wire records to a second bundle and leaves the first one pages only', { timeout: 120000 }, function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wsb-'));
  var site = path.join(dir, '_site');
  fs.mkdirSync(path.join(site, 'wire'), { recursive: true });
  ['headlines', 'nkevs', 'cves'].forEach(function (d) { fs.mkdirSync(path.join(site, 'wire', d), { recursive: true }); fs.writeFileSync(path.join(site, 'wire', d, 'index.html'), wirePage()); });
  fs.mkdirSync(path.join(site, 'reports', 'one'), { recursive: true });
  fs.writeFileSync(path.join(site, 'wire', 'details-nkev.json'), NKEV);
  fs.writeFileSync(path.join(site, 'wire', 'details-cves.json'), CVES);
  fs.writeFileSync(path.join(site, 'reports', 'one', 'index.html'), '<!DOCTYPE html><html lang="en"><head><title>One</title></head><body data-pagefind-body><h1>One</h1><p>a report</p></body></html>');
  var r = cp.spawnSync(process.execPath, [path.join(__dirname, '..', 'build-search-index.js'), '--site', site, '--records-out', path.join(dir, 'r.json'), '--wire-bundle', 'pagefind-wire'], { encoding: 'utf8' });
  assert.strictEqual(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /Indexed 1 pages/);
  var e1 = JSON.parse(fs.readFileSync(path.join(site, 'pagefind', 'pagefind-entry.json'), 'utf8')).languages.en.page_count;
  var e2 = JSON.parse(fs.readFileSync(path.join(site, 'pagefind-wire', 'pagefind-entry.json'), 'utf8')).languages.en.page_count;
  assert.strictEqual(e1, 1);
  assert.strictEqual(e2, 5);
});

/* T-0548 part rank: the second bundle is only useful if the workflow builds it, the search page merges it at a weight below 1, and nothing prunes or scans it as a page */
test('the workflow builds the Wire bundle, the search page merges the same name at indexWeight below 1', function () {
  var wf = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'pages.yml'), 'utf8');
  var m = wf.match(/build-search-index\.js [^\n]*--wire-bundle (\S+)/);
  assert.ok(m, 'pages.yml runs build-search-index.js with --wire-bundle');
  var name = m[1];
  assert.ok(wf.indexOf('test -f _site/' + name + '/pagefind.js') >= 0, 'the sanity step checks the Wire bundle exists');
  var page = fs.readFileSync(path.join(ROOT, 'search', 'index.md'), 'utf8');
  var mi = page.match(/mergeIndex:\s*\[\{\s*bundlePath:\s*base \+ '\/([^\/']+)\/',\s*indexWeight:\s*([0-9.]+)\s*\}\]/);
  assert.ok(mi, 'search/index.md passes mergeIndex with bundlePath and indexWeight');
  assert.strictEqual(mi[1], name);
  assert.ok(parseFloat(mi[2]) > 0 && parseFloat(mi[2]) < 1);
  /* T-1160: the details renderer loads on the three row pages, at the cache-bust version they ship. */
  ['headlines', 'nkevs', 'cves'].forEach(function (d) {
    var page = fs.readFileSync(path.join(ROOT, 'wire', d + '.md'), 'utf8');
    assert.match(page, /wire-details\.js' \| relative_url \}\}\?v=11"/, d);
  });
});

test('the defang page scan leaves the Wire bundle directory out like /pagefind/', function () {
  assert.strictEqual(S.excluded('pagefind-wire/pagefind.js'), 'asset directory');
  assert.strictEqual(S.excluded('pagefind/pagefind.js'), 'asset directory');
  assert.strictEqual(S.excluded('wire/index.html'), null);
});

/* T-0548 fix1: the records hold what the Details pane shows, tab by tab (assets/js/wire-details.js) */
function rec(b, tail) { return b.records.filter(function (r) { return r.url.endsWith(tail); })[0]; }
function withNkev(entry) { return build({ nkev: JSON.stringify({ rows: { 'cve-2026-0001': entry } }) }); }
function withCves(entry) { return build({ cve: JSON.stringify({ rows: { 'cve-2026-0003': entry } }) }); }

test('nKEV with an empty desc and a title indexes no title line (the pane shows its no-description message there, not the title)', function () {
  var k = rec(withNkev({ added: '2026-11-01', title: 'Zebra widget title', desc: '' }), 'cve-cve-2026-0001');
  assert.ok(k.content.indexOf('Zebra widget title') < 0, 'the title is not shown on the nKEV tab');
  assert.ok(k.content.indexOf('widget') < 0);
});

test('CVE with an empty desc indexes the title', function () {
  var c = rec(withCves({ published: '2026-10-29', title: 'Zebra widget title', desc: '' }), 'cves-cve-2026-0003');
  assert.ok(c.content.indexOf('Zebra widget title') > -1);
});

test('a row with no Details entry indexes the pane no-entry message', function () {
  var k = rec(build({ nkev: JSON.stringify({ rows: {} }) }), 'cve-cve-2026-0001');
  assert.ok(k.content.indexOf('No details in our data for this CVE.') > -1);
});

test('why listed (CVEs tab): the chips claims are indexed in words, only when the pane would show them; the nKEV tab has no such section', function () {
  var e = { published: '2026-10-29', title: 't', desc: 'd', signals: ['crit_noauth_kev_product', 'msf', 'edb', 'epss90'], cvss: '9.8', cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', kev_product: 'Acme Gadget', kev_product_n: 3, epss_pct: 0.95,
    msf: ['modules/exploits/a/b.rb'], edb: [1234] };
  var c = rec(withCves(e), 'cves-cve-2026-0003').content;
  ['reachable over the network with no privileges and no user action', 'Acme Gadget: CISA has listed earlier CVEs', 'A Metasploit module for this CVE', 'An Exploit-DB entry for this CVE', 'top 10% for likelihood of exploitation'].forEach(function (t) {
    assert.ok(c.indexOf(t) > -1, 'content holds: ' + t);
  });
  var off = rec(withCves({ published: '2026-10-29', desc: 'd', signals: [], kev_product: 'Acme Gadget' }), 'cves-cve-2026-0003').content;
  assert.ok(off.indexOf('CISA has listed') < 0 && off.indexOf('A Metasploit module') < 0, 'no signal, no claim');
  assert.ok(off.indexOf('Acme Gadget') < 0, 'kev_product alone is not shown by the pane');
  var n = rec(withNkev(e), 'cve-cve-2026-0001').content;
  assert.ok(n.indexOf('CISA has listed') < 0 && n.indexOf('top 10%') < 0);
});

test('exploitation (nKEV tab): KEV and CISA wording and the cited hosts', function () {
  var n = rec(withNkev({ added: '2026-11-01', cisa_added: '2026-11-01', disclosed: '2026-10-30', gap: 2, desc: 'd', reports: [{ url: 'https://vendor.example.com/r', host: 'vendor.example.com' }] }), 'cve-cve-2026-0001').content;
  ['Added to VulnCheck KEV on ', 'On CISA KEV since ', 'NVD published it days before the KEV add.', 'vendor[.]example[.]com'].forEach(function (t) {
    assert.ok(n.indexOf(t) > -1, 'content holds: ' + t);
  });
  assert.ok(rec(withNkev({ added: '2026-11-01', desc: 'd' }), 'cve-cve-2026-0001').content.indexOf('Not on CISA KEV.') > -1);
});

test('severity: band word, who scored it, the vector in words and the SSVC labels; the score digits stay out', function () {
  var n = rec(withNkev({ added: '2026-11-01', desc: 'd', cvss: '7.5', severity: 'high', cvss_version: '3.1', scored_by: 'ADP', cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', ssvc_expl: 'poc', ssvc_auto: 'yes', ssvc_impact: 'partial' }), 'cve-cve-2026-0001').content;
  ['CVSS v3.1 base score, High, scored by CISA\'s ADP.', 'attack vector Network', 'privileges required None', 'confidentiality High', 'Exploitation: poc. Automatable: yes. Technical impact: partial.'].forEach(function (t) {
    assert.ok(n.indexOf(t) > -1, 'content holds: ' + t);
  });
  assert.ok(n.indexOf('7.5') < 0 && n.indexOf('CVSS:3.1/') < 0, 'no score digits, no raw vector');
  var cn = rec(withCves({ published: '2026-10-29', desc: 'd', cvss: '5.0', severity: 'medium', cvss_version: '3.1', scored_by: 'cve.now' }), 'cves-cve-2026-0003').content;
  assert.ok(cn.indexOf('Medium, from cve[.]now, because our NVD data holds no score for it.') > -1);
});

test('what to do, fixed versions and likelihood: the pane wording; EPSS values stay out; a fixed value that fails the version shape is not indexed', function () {
  var n = rec(withNkev({ added: '2026-11-01', desc: 'd', fixed: '1.3, 1.4', kev_due: '2026-11-20', epss: '0.5', epss_pct: 0.9, epss_date: '2026-11-01' }), 'cve-cve-2026-0001').content;
  ['Fixed in 1.3, 1.4', "CISA's due date for US federal agencies."].forEach(function (t) { assert.ok(n.indexOf(t) > -1, t); });
  assert.ok(n.indexOf('0.5') < 0 && n.indexOf('percentile') < 0 && n.indexOf('EPSS') < 0);
  var bad = rec(withNkev({ added: '2026-11-01', desc: 'd', fixed: 'see advisory' }), 'cve-cve-2026-0001').content;
  assert.ok(bad.indexOf('Fixed in') < 0 && bad.indexOf('advisory') < 0);
});

test('the pane drops an invalid rule or exploit value, so the record does too, and no URL is ever indexed', function () {
  var n = rec(withNkev({ added: '2026-11-01', desc: 'd', msf: ['not/a/module.txt'], edb: ['abc'], et_sids: ['x1'], nuclei: 'http://evil.example/t.sh', aliases: ['https://evil.example/a', 'GHSA-aaaa-bbbb-cccc'] }), 'cve-cve-2026-0001').content;
  assert.ok(n.indexOf('module.txt') < 0 && n.indexOf('EDB-abc') < 0 && n.indexOf('SID x1') < 0 && n.indexOf('Nuclei t.sh') < 0 && n.indexOf('evil') < 0);
  assert.ok(n.indexOf('GHSA-aaaa-bbbb-cccc') > -1);
  assert.ok(!/https?:\/\//.test(n));
});

test('F2 C: a CISA-only nKEV row indexes "Not in VulnCheck KEV." and never "Added to VulnCheck KEV."; the mutated builder does (control)', function () {
  var only = { added: '2026-11-16', cisa_added: '2026-11-16', event_src: 'cisa', cisa_only: true, reports: [], reports_more: 0, desc: 'd', disclosed: '2026-11-10', gap: 6 };
  var c = rec(withNkev(only), 'cve-cve-2026-0001').content;
  assert.ok(c.indexOf('Not in VulnCheck KEV.') > -1 && c.indexOf('On CISA KEV since ') > -1, c);
  assert.ok(c.indexOf('Added to VulnCheck KEV on ') < 0 && c.indexOf('days before the KEV add') < 0, c);
  // F3: late CISA-only row (published 3 days after its CISA day, event_src first_seen)
  var late = Object.assign({}, only, { added: '2026-11-14', cisa_added: '2026-11-14', event: '2026-11-17', event_src: 'first_seen', first_seen: '2026-11-17' });
  var lc = rec(withNkev(late), 'cve-cve-2026-0001').content;
  assert.ok(lc.indexOf('Not in VulnCheck KEV.') > -1 && lc.indexOf('Added to VulnCheck KEV on ') < 0, lc);
  // control: without the key (old data) or with it false, the same row is a VulnCheck row
  var v = rec(withNkev(Object.assign({}, only, { cisa_only: false })), 'cve-cve-2026-0001').content;
  assert.ok(v.indexOf('Added to VulnCheck KEV on ') > -1 && v.indexOf('Not in VulnCheck KEV.') < 0, v);
  // mutation: the derivation off, in the module's own source
  var Module = require('module'), file = require.resolve('../lib/wire-search-records.js');
  var src = fs.readFileSync(file, 'utf8');
  assert.ok(src.includes("var cisaOnly = d.cisa_only === true;"), 'mutation anchor');
  var m = new Module(file, module); m.filename = file; m.paths = Module._nodeModulePaths(path.dirname(file));
  m._compile(src.replace("var cisaOnly = d.cisa_only === true;", "var cisaOnly = false;"), file);
  var dom = new JSDOM(wirePage());
  var mb = m.exports.buildRecords({ document: dom.window.document, nkevDetails: JSON.stringify({ rows: { 'cve-2026-0001': late } }), cveDetails: CVES });
  var mcnt = mb.records.filter(function (r) { return r.url.endsWith('cve-cve-2026-0001'); })[0].content;
  assert.ok(mcnt.indexOf('Added to VulnCheck KEV on ') > -1 && mcnt.indexOf('Not in VulnCheck KEV.') < 0, 'the mutated builder claims the VulnCheck addition');
});

/* T-0668: an nKEV record is dated by the row's event, falling back to added */
test('T-0668 date: an nKEV record takes the event day; added when event is missing or not a day; the data-day attribute last (control: an event-moved row)', function () {
  var base = { added: '2026-11-04', desc: 'd' };
  var moved = rec(withNkev(Object.assign({}, base, { event: '2026-11-17', event_src: 'cisa', cisa_added: '2026-11-17' })), 'cve-cve-2026-0001');
  assert.strictEqual(moved.meta.date, '2026-11-17', 'event differs from added: the event day');
  assert.strictEqual(rec(withNkev(base), 'cve-cve-2026-0001').meta.date, '2026-11-04', 'no event key: added');
  ['', null, 'soon', '2026-11', 20261117].forEach(function (bad) {
    assert.strictEqual(rec(withNkev(Object.assign({}, base, { event: bad })), 'cve-cve-2026-0001').meta.date, '2026-11-04', 'event ' + JSON.stringify(bad) + ': added');
  });
  assert.strictEqual(rec(withNkev({ desc: 'd', event: 'x' }), 'cve-cve-2026-0001').meta.date, '2026-11-01', 'neither: the row data-day');
  // the CVEs tab is still dated by published, event ignored
  assert.strictEqual(rec(withCves({ published: '2026-10-29', event: '2026-11-17', desc: 'd' }), 'cves-cve-2026-0003').meta.date, '2026-10-29');
});

/* T-0668: the record's text follows the pane's section order */
test('T-0668 order: nKEV record text runs exploitation, fix, detection, exploits, severity, CVE record, links', function () {
  var c = rec(withNkev({ added: '2026-11-01', cisa_added: '2026-11-02', desc: 'Zdesc', cwe: ['CWE-78'], affected: ['Acme Gadget: 1.0'], fixed: '1.3', kev_due: '2026-11-20',
    reports: [{ url: 'https://vendor.example.com/r', host: 'vendor.example.com' }], et_sids: ['2050001'], msf: ['modules/exploits/linux/gadget_rce.rb'],
    cvss: '9.8', severity: 'critical', cvss_version: '3.1', scored_by: 'NVD', cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', ssvc_expl: 'poc', aliases: ['GHSA-aaaa-bbbb-cccc'] }), 'cve-cve-2026-0001').content;
  var marks = ['Added to VulnCheck KEV on ', 'On CISA KEV since ', "VulnCheck's cited reports", 'Acme Gadget: 1.0', 'Fixed in 1.3', "CISA's due date", 'ET Open SID 2050001', 'Metasploit gadget_rce.rb', 'CVSS v3.1', 'From the vector', 'Exploitation: poc', 'Zdesc', 'CWE-78', 'GHSA-aaaa-bbbb-cccc'];
  var at = marks.map(function (m) { return c.indexOf(m); });
  at.forEach(function (p, i) { assert.ok(p > -1, 'present: ' + marks[i]); if (i) assert.ok(p > at[i - 1], marks[i] + ' follows ' + marks[i - 1]); });
});

test('T-0668 order: CVEs record text runs why listed, fix, detection, exploits, severity, CVE record, links', function () {
  var c = rec(withCves({ published: '2026-10-29', signals: ['msf', 'epss90'], msf: ['modules/exploits/linux/x_rce.rb'], epss_pct: 0.95, affected: ['Acme: 1.0'], fixed: '2.0', et_sids: ['2050002'],
    cvss: '8.1', severity: 'high', cvss_version: '3.1', scored_by: 'CNA', desc: 'Zdesc', cwe: ['CWE-287'], aliases: ['GHSA-aaaa-bbbb-cccc'] }), 'cves-cve-2026-0003').content;
  var marks = ['A Metasploit module for this CVE', "FIRST's EPSS puts", 'Acme: 1.0', 'Fixed in 2.0', 'ET Open SID 2050002', 'Metasploit x_rce.rb', 'CVSS v3.1', 'Zdesc', 'CWE-287', 'GHSA-aaaa-bbbb-cccc'];
  var at = marks.map(function (m) { return c.indexOf(m); });
  at.forEach(function (p, i) { assert.ok(p > -1, 'present: ' + marks[i]); if (i) assert.ok(p > at[i - 1], marks[i] + ' follows ' + marks[i - 1]); });
});

/* T-0668 F1: the nKEV exploitation text runs in the Details panel's order, with the panel's days (the cross-check against the rendered panel is in wire-details-dom.test.js). */
test('T-0668 F1 order: a row with citation 2026-10-20, CISA 2026-11-01, VulnCheck 2026-11-04 and a cited report reads in the Details panel order (control: the fixed old order differs)', function () {
  var row = { added: '2026-11-04', cisa_added: '2026-11-01', evidence: '2026-10-20', desc: 'd', reports: [{ url: 'https://vendor.example.com/r', host: 'vendor.example.com' }] };
  var c = rec(withNkev(row), 'cve-cve-2026-0001').content;
  var want = ['Earliest citation date: 2026-10-20.', 'On CISA KEV since 2026-11-01.', 'Added to VulnCheck KEV on 2026-11-04.', "VulnCheck's cited reports: vendor[.]example[.]com"];
  var at = want.map(function (m) { return c.indexOf(m); });
  at.forEach(function (p, i) { assert.ok(p > -1, 'present: ' + want[i]); if (i) assert.ok(p > at[i - 1], want[i] + ' follows ' + want[i - 1]); });
  // control: the order the builder had before (VulnCheck, CISA, hosts, citation) is not the output
  assert.ok(c.indexOf('Added to VulnCheck KEV on') > c.indexOf('Earliest citation date'), 'citation first');
  // same-day tie: VulnCheck, then CISA; flags after the not-on-CISA line and before the reports
  var tie = rec(withNkev({ added: '2026-11-04', cisa_added: '2026-11-04', canary: true, ransomware: true, desc: 'd', reports: [{ url: 'https://vendor.example.com/r', host: 'vendor.example.com' }] }), 'cve-cve-2026-0001').content;
  var t = ['Added to VulnCheck KEV on 2026-11-04.', 'On CISA KEV since 2026-11-04.', "canary network", 'known ransomware', "VulnCheck's cited reports"].map(function (m) { return tie.indexOf(m); });
  t.forEach(function (p, i) { assert.ok(p > -1, 'tie present ' + i); if (i) assert.ok(p > t[i - 1], 'tie order ' + i); });
  // a CISA-only row is not described as added to VulnCheck
  var only = rec(withNkev({ added: '2026-11-16', cisa_added: '2026-11-16', cisa_only: true, desc: 'd' }), 'cve-cve-2026-0001').content;
  assert.ok(only.indexOf('Added to VulnCheck') < 0 && only.indexOf('Not in VulnCheck KEV.') > -1, only);
});

test('readEntry waits for an entry file the Pagefind backend is still writing, and gives up with the parse error when it never completes (T-1159)', async function () {
  var B = require('../build-search-index.js');
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wre-'));
  var f = path.join(dir, 'pagefind-entry.json');
  fs.writeFileSync(f, '');                                     // what CI read: an empty file
  setTimeout(function () { fs.writeFileSync(f, JSON.stringify({ languages: { en: { page_count: 3 } } })); }, 120);
  var got = await B.readEntry(dir, 20, 25);
  assert.strictEqual(got.entry.languages.en.page_count, 3);
  assert.ok(got.tries > 1, 'it read more than once: ' + got.tries);
  fs.writeFileSync(f, '{"languages":');                        // truncated and never finished
  await assert.rejects(B.readEntry(dir, 3, 5), /JSON.*after 3 reads/);
});

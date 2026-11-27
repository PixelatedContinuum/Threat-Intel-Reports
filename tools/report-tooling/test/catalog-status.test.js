'use strict';

/* Tests for the disclosure-embargo rule.

   This is the one module here that protects someone other than the reader.
   Three of the 57 feeds belong to campaigns under active embargo: their catalog
   entries are commented out and their reports carry `unlisted: true`, which is
   how this site publishes a campaign preview-style, live at its URL for the
   disclosure loop and absent from every listing. Indexing those indicators into
   a public search box would make embargoed victim infrastructure discoverable.

   The catalog indents commented blocks, so a naive startsWith('#') on the raw
   line misses them. That is the specific bug these tests exist to prevent. */

var test = require('node:test');
var assert = require('node:assert');
var fs = require('node:fs');
var path = require('node:path');
var CS = require('../lib/catalog-status.js');

var CATALOG = [
  'entries:',
  '  # ===== PENDING GO-LIVE, some campaign =====',
  '  # HELD: waits on disclosure replies.',
  '  #  - title: "Held Campaign"',
  '  #    date: 2026-08-18',
  '  #    ioc_url: /ioc-feeds/held-campaign-iocs.json',
  '  #    report_url: /reports/held-campaign/',
  '  - title: "Live Campaign"',
  '    date: 2026-07-28',
  '    severity: high',
  '    report_url: /reports/live-campaign/',
  '    detection_url: /hunting-detections/live-campaign-detections',
  '    ioc_url: /ioc-feeds/live-campaign-iocs.json'
].join('\n');

test('a live entry is published', function () {
  assert.equal(CS.parse(CATALOG).status['live-campaign-iocs.json'], 'published');
});

test('an INDENTED commented entry is embargoed, not missed', function () {
  assert.equal(CS.parse(CATALOG).status['held-campaign-iocs.json'], 'embargoed');
});

test('published entries carry their metadata', function () {
  var m = CS.parse(CATALOG).meta['live-campaign-iocs.json'];
  assert.equal(m.title, 'Live Campaign');
  assert.equal(m.date, '2026-07-28');
  assert.equal(m.severity, 'high');
  assert.equal(m.report_url, '/reports/live-campaign/');
  assert.equal(m.detection_url, '/hunting-detections/live-campaign-detections');
});

test('an embargoed entry carries no metadata, so it cannot leak by accident', function () {
  assert.equal(CS.parse(CATALOG).meta['held-campaign-iocs.json'], undefined);
});

test('statusOf reports the three states and nothing else', function () {
  var s = CS.parse(CATALOG);
  assert.equal(CS.statusOf(s, 'live-campaign-iocs.json'), 'published');
  assert.equal(CS.statusOf(s, 'held-campaign-iocs.json'), 'embargoed');
  assert.equal(CS.statusOf(s, 'nope.json'), 'unknown');
});

// ---- the second signal ----------------------------------------------------

var AGREED = { 'held-campaign': true };   // both signals say held

test('both signals agreeing on published stays published', function () {
  var r = CS.resolve(CATALOG, AGREED);
  assert.equal(r.status['live-campaign-iocs.json'], 'published');
  assert.deepEqual(r.conflicts, []);
});

test('both signals agreeing on held stays embargoed', function () {
  var r = CS.resolve(CATALOG, AGREED);
  assert.equal(r.status['held-campaign-iocs.json'], 'embargoed');
  assert.deepEqual(r.conflicts, []);
});

test('catalog live but report still unlisted is a CONFLICT, and fails safe', function () {
  // A half-completed go-live: the catalog was uncommented, the front matter was not.
  var r = CS.resolve(CATALOG, { 'held-campaign': true, 'live-campaign': true });
  assert.equal(r.status['live-campaign-iocs.json'], 'embargoed', 'must withhold, not leak');
  assert.equal(r.conflicts.length, 1);
  assert.equal(r.conflicts[0].slug, 'live-campaign');
  assert.equal(r.conflicts[0].catalog, 'published');
  assert.equal(r.conflicts[0].front_matter, 'unlisted');
  assert.equal(r.meta['live-campaign-iocs.json'], undefined, 'metadata withheld too');
});

test('catalog commented but report listed is also a CONFLICT', function () {
  var r = CS.resolve(CATALOG, {});
  // held-campaign is commented in the catalog but NOT unlisted in front matter.
  var c = r.conflicts.filter(function (x) { return x.slug === 'held-campaign'; });
  assert.equal(c.length, 1, 'the reverse drift is caught too');
  assert.equal(c[0].catalog, 'embargoed');
  assert.equal(c[0].front_matter, 'published');
});

// ---- against the real corpus ----------------------------------------------

function realUnlisted() {
  var dir = path.join(__dirname, '..', '..', '..', 'reports');
  var map = {};
  fs.readdirSync(dir, { withFileTypes: true }).forEach(function (e) {
    if (!e.isDirectory()) return;
    var f = path.join(dir, e.name, 'index.md');
    if (!fs.existsSync(f)) return;
    if (/^unlisted:\s*true\s*$/m.test(fs.readFileSync(f, 'utf8').slice(0, 4000))) {
      map[e.name] = true;
    }
  });
  return map;
}

test('the real catalog and the real front matter AGREE on every campaign', function () {
  var real = fs.readFileSync(
    path.join(__dirname, '..', '..', '..', '_data', 'catalog.yml'), 'utf8');
  var r = CS.resolve(real, realUnlisted());
  assert.deepEqual(r.conflicts, [],
    'a conflict here is a half-completed go-live and must be resolved by hand');
});

test('the real corpus has 40+ published', function () {
  var real = fs.readFileSync(
    path.join(__dirname, '..', '..', '..', '_data', 'catalog.yml'), 'utf8');
  var r = CS.resolve(real, realUnlisted());
  var counts = { published: 0, embargoed: 0 };
  Object.keys(r.status).forEach(function (k) { counts[r.status[k]]++; });
  assert.ok(counts.published > 40, 'expected 40+ published, got ' + counts.published);
  // This test used to floor counts.embargoed at 1, naming the campaigns held on
  // 2026-08-21. The last of them was withdrawn from the site on T-0528 and no campaign
  // is held as of 2026-11-01, so the floor was dropped with the campaign that satisfied
  // it rather than kept as a check with no subject. A half-completed go-live is still
  // caught: the test above this one fails on any catalog/front-matter conflict, and
  // check-embargo-artifacts.js FAILS on a held campaign's IOC feed sitting in the repo.
});

// ---- an entry with no ioc_url (T-0721 P4c, P4b PROPOSAL 4) ------------------
//
// A vulnerability research report ships no IOC feed, so its catalog entry has a report_url and a detection_url and no
// ioc_url. The two-signal check used to skip it (`if (!cur || !cur.ioc_url) ...`), so a parked entry and a missing
// `unlisted: true` could disagree with nothing reporting it. Known positive: that disagreement is a conflict, in both
// directions. Known negative: the same entries with both signals agreeing, and every entry that HAS a feed, behave as before.

var FEEDLESS = [
  'entries:',
  '  #  - title: "Parked advisory"',
  '  #    date: 2026-12-10',
  '  #    severity: critical',
  '  #    report_url: /reports/parked-advisory/',
  '  #    detection_url: /hunting-detections/parked-advisory-detections',
  '  - title: "Live advisory"',
  '    date: 2026-12-11',
  '    severity: high',
  '    kind: vulnerability-research',
  '    report_url: /reports/live-advisory/',
  '    detection_url: /hunting-detections/live-advisory-detections',
  '  - title: "Threat campaign"',
  '    date: 2026-07-28',
  '    severity: high',
  '    report_url: /reports/threat-campaign/',
  '    ioc_url: /ioc-feeds/threat-campaign-iocs.json'
].join('\n');

test('a parked entry with no ioc_url is embargoed, keyed by its report slug, and a live one is published', function () {
  var p = CS.parse(FEEDLESS);
  assert.equal(p.reportStatus['parked-advisory'], 'embargoed');
  assert.equal(p.reportStatus['live-advisory'], 'published');
  assert.equal(CS.statusOfReport(p, 'parked-advisory'), 'embargoed');
  assert.equal(CS.statusOfReport(p, 'nope'), 'unknown', 'a report the catalog never mentions is unknown, not embargoed');
});

test('a feedless parked entry carries no metadata, a live one carries its own', function () {
  var p = CS.parse(FEEDLESS);
  assert.equal(p.reportMeta['parked-advisory'], undefined);
  assert.equal(p.reportMeta['live-advisory'].severity, 'high');
  assert.equal(p.reportMeta['live-advisory'].detection_url, '/hunting-detections/live-advisory-detections');
});

test('an entry that HAS a feed is still keyed by feed only, and is not counted twice', function () {
  var p = CS.parse(FEEDLESS);
  assert.equal(p.status['threat-campaign-iocs.json'], 'published');
  assert.equal(p.reportStatus['threat-campaign'], undefined);
  assert.deepEqual(Object.keys(p.status), ['threat-campaign-iocs.json']);
});

test('feedless: both signals agreeing is no conflict', function () {
  var r = CS.resolve(FEEDLESS, { 'parked-advisory': true });
  assert.deepEqual(r.conflicts, []);
  assert.equal(r.reportStatus['parked-advisory'], 'embargoed');
  assert.equal(r.reportStatus['live-advisory'], 'published');
});

test('feedless: parked in the catalog but not unlisted in front matter is a CONFLICT that fails safe', function () {
  var r = CS.resolve(FEEDLESS, {});
  assert.equal(r.conflicts.length, 1);
  assert.equal(r.conflicts[0].slug, 'parked-advisory');
  assert.equal(r.conflicts[0].feed, null);
  assert.equal(r.conflicts[0].kind, 'report');
  assert.equal(r.conflicts[0].catalog, 'embargoed');
  assert.equal(r.conflicts[0].front_matter, 'published');
  assert.equal(r.reportStatus['parked-advisory'], 'embargoed', 'withhold, never leak');
});

test('feedless: live in the catalog but still unlisted in front matter is a CONFLICT, and its metadata is withheld', function () {
  var r = CS.resolve(FEEDLESS, { 'parked-advisory': true, 'live-advisory': true });
  assert.equal(r.conflicts.length, 1);
  assert.equal(r.conflicts[0].slug, 'live-advisory');
  assert.equal(r.conflicts[0].catalog, 'published');
  assert.equal(r.conflicts[0].front_matter, 'unlisted');
  assert.equal(r.reportStatus['live-advisory'], 'embargoed');
  assert.equal(r.reportMeta['live-advisory'], undefined);
});

test('control: the feed-bearing fixture resolves exactly as before, with no new keys and no new conflicts', function () {
  var r = CS.resolve(CATALOG, AGREED);
  assert.deepEqual(r.conflicts, []);
  assert.deepEqual(r.reportStatus, {});
  assert.deepEqual(r.unkeyed, []);
  assert.equal(r.status['live-campaign-iocs.json'], 'published');
  assert.equal(r.status['held-campaign-iocs.json'], 'embargoed');
});

test('an entry with neither ioc_url nor report_url has no key and is counted, not skipped', function () {
  var p = CS.parse(['entries:', '  - title: "No keys"', '    date: 2026-01-01'].join('\n'));
  assert.equal(p.unkeyed.length, 1);
  assert.equal(p.unkeyed[0].title, 'No keys');
  assert.deepEqual(p.reportStatus, {});
});

test('the real catalog: feedless entries are keyed and none conflicts with the real front matter', function () {
  var real = fs.readFileSync(path.join(__dirname, '..', '..', '..', '_data', 'catalog.yml'), 'utf8');
  var r = CS.resolve(real, realUnlisted());
  assert.deepEqual(r.conflicts, []);
  assert.equal(r.unkeyed.length, 0, 'every real entry has an ioc_url or a report_url');
});

/* T-0902 (T-0842 card R3-04): a `#`-commented field line inside a LIVE entry is absent, as a YAML
   reader sees it, and is named in `miscommented`. Before the fix field() read it through the `#?`
   meant for parked blocks, so commenting out a live entry's ioc_url kept the feed published. */
var LIVE_COMMENTED_FEED = [
  'entries:',
  '  - title: "Withheld Feed"',
  '    date: 2026-07-28',
  '    report_url: /reports/withheld-feed/',
  '    #  ioc_url: /ioc-feeds/withheld-feed-iocs.json'
].join('\n');

test('a commented ioc_url inside a live entry is absent: no feed key, the feed reads unknown', function () {
  var p = CS.parse(LIVE_COMMENTED_FEED);
  assert.equal(p.status['withheld-feed-iocs.json'], undefined);
  assert.equal(CS.statusOf(p, 'withheld-feed-iocs.json'), 'unknown');
  // The entry is then a feedless live entry, keyed by its report slug.
  assert.equal(p.reportStatus['withheld-feed'], 'published');
});

test('a commented field inside a live entry is named in miscommented, never skipped silently', function () {
  var p = CS.parse(LIVE_COMMENTED_FEED);
  assert.deepEqual(p.miscommented, [{ title: 'Withheld Feed', field: 'ioc_url' }]);
});

test('control: a parked entry still reads its commented fields, and nothing is miscommented', function () {
  var p = CS.parse(CATALOG);
  assert.equal(p.status['held-campaign-iocs.json'], 'embargoed');
  assert.deepEqual(p.miscommented, []);
});

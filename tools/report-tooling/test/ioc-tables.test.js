'use strict';

/* The per-feed viewer manifest.

   The embargo cases below are the ones that matter. Three campaigns are live at
   their URL and absent from every listing, which is preview publishing working as
   designed. A rendered page for one of them would be a new public surface for
   content still under disclosure embargo, so the generator must refuse, and must
   refuse for the same reason the search index refuses: BOTH publication signals,
   and a disagreement fails rather than being resolved. */

var test = require('node:test');
var assert = require('node:assert');
var T = require('../lib/ioc-tables.js');

var FEED = {
  network_indicators: [{ value: '185.49.126.140', context: 'C2 server' }, 'evil.test'],
  file_hashes: { sha256: ['a'.repeat(64)] }
};

function feeds(over) {
  return Object.assign({ 'live-iocs.json': FEED, 'held-iocs.json': FEED }, over || {});
}
var STATUS = { 'live-iocs.json': 'published', 'held-iocs.json': 'embargoed' };
var META = { 'live-iocs.json': { title: 'Live Campaign', date: '2026-08-03',
                                 severity: 'high', ioc_url: '/ioc-feeds/live-iocs.json',
                                 report_url: '/reports/live/' } };

test('a published feed gets a table', function () {
  var r = T.build(feeds(), STATUS, META);
  assert.deepEqual(Object.keys(r.tables), ['live']);
  assert.equal(r.tables.live.title, 'Live Campaign');
  assert.equal(r.tables.live.total, 3);
});

test('AN EMBARGOED FEED GETS NO PAGE, AND IS COUNTED', function () {
  var r = T.build(feeds(), STATUS, META);
  assert.equal(r.tables.held, undefined);
  assert.equal(r.skipped.embargoed, 1);
});

test('AN UNKNOWN FEED GETS NO PAGE EITHER, since undefined is not published', function () {
  var r = T.build({ 'mystery-iocs.json': FEED }, {}, {});
  assert.deepEqual(Object.keys(r.tables), []);
  assert.equal(r.skipped.unknown, 1);
});

test('two feeds deriving one page slug is a failure, not a silent overwrite', function () {
  var r = T.build({ 'agent-exe.json': FEED, 'agent-exe-iocs.json': FEED },
                  { 'agent-exe.json': 'published', 'agent-exe-iocs.json': 'published' }, {});
  assert.equal(r.problems.length, 1);
  assert.match(r.problems[0], /same page slug/);
});

test('a feed yielding no typed rows gets no page, and is counted as empty', function () {
  var r = T.build({ 'prose-iocs.json': { notes: ['nothing indicator-shaped here at all'] } },
                  { 'prose-iocs.json': 'published' }, {});
  assert.deepEqual(Object.keys(r.tables), []);
  assert.equal(r.skipped.empty, 1);
});

test('the not-typed count travels with the rows', function () {
  var r = T.build({ 'x-iocs.json': { n: ['185.49.126.140'], Commands: ['curl', 'wget'] } },
                  { 'x-iocs.json': 'published' }, {});
  assert.ok(r.tables.x.untyped >= 2, 'untyped was ' + r.tables.x.untyped);
});

test('per-type counts are emitted, so the filter can label itself', function () {
  var r = T.build(feeds(), STATUS, META);
  assert.deepEqual(r.tables.live.counts, { ipv4: 1, domain: 1, sha256: 1 });
});

test('T-0842 R4-04: the suppressed count is threaded onto build() for the generator to print', function () {
  var r = T.build({ 'x-iocs.json': { n: ['8.8.8.8', '185.49.126.140'] } },
                  { 'x-iocs.json': 'published' }, {});
  assert.equal(r.tables.x.rows.length, 1);
  assert.equal(r.suppressed, 1, 'expected the benign value counted at build level');
});

test('the URL slug drops -iocs and the extension', function () {
  assert.equal(T.slugOf('cloudsync-91-197-98-188-iocs.json'), 'cloudsync-91-197-98-188');
  assert.equal(T.slugOf('AdvancedRouterScanner.json'), 'AdvancedRouterScanner');
  assert.equal(T.slugOf('my-iocs-collection.json'), 'my-iocs-collection');
});

test('THE MANIFEST KEY MATCHES THE SITE CONVENTION, .json suffix and all', function () {
  // The listing's Liquid does `remove: '-iocs.json'` and generate-ioc-index.js
  // keys its reports the same way, so 27 of the 57 feeds keep a `.json` suffix
  // in their key. That looks wrong and is not: changing it would desynchronise
  // every card's data-slug from the search index that narrows those cards.
  assert.equal(T.keyOf('cloudsync-91-197-98-188-iocs.json'), 'cloudsync-91-197-98-188');
  assert.equal(T.keyOf('AdvancedRouterScanner.json'), 'AdvancedRouterScanner.json');
});

test('key and URL slug are ALLOWED to differ, and the manifest reconciles them', function () {
  var r = T.build({ 'AdvancedRouterScanner.json': FEED },
                  { 'AdvancedRouterScanner.json': 'published' }, {});
  var k = 'AdvancedRouterScanner.json';
  assert.ok(r.tables[k], 'keyed by the site convention');
  assert.equal(r.tables[k].slug, 'AdvancedRouterScanner');
  // The URL is CARRIED, so no Liquid rule has to derive it and none can drift.
  assert.equal(r.tables[k].page_url, '/ioc-feeds/AdvancedRouterScanner/');
});

test('a directory is never named after the key, which would collide with the feed file',
  function () {
    var r = T.build({ 'AdvancedRouterScanner.json': FEED },
                    { 'AdvancedRouterScanner.json': 'published' }, {});
    assert.ok(r.tables['AdvancedRouterScanner.json'].page_url.indexOf('.json/') === -1);
  });

test('the stub carries the manifest key and the carried URL', function () {
  var s = T.stub('live', { title: 'Live Campaign', page_url: '/ioc-feeds/live/' });
  assert.match(s, /ioc_slug: "live"/);
  assert.match(s, /permalink: \/ioc-feeds\/live\//);
  assert.match(s, /layout: ioc-table/);
});

test('a title carrying a quote or a colon survives into the stub', function () {
  var s = T.stub('x', { title: 'CloudSync: An "Assembler\'s" Toolkit' });
  assert.ok(s.indexOf('\\"Assembler') > -1, 'quote not escaped: ' + s);
});

test('YAML round-trips through js-yaml, quotes and colons included', function () {
  var yaml = require('js-yaml');
  var r = T.build({ 'x-iocs.json': { n: [{ value: '185.49.126.140',
                                           context: 'C2: the "main" one' }] } },
                  { 'x-iocs.json': 'published' },
                  { 'x-iocs.json': { title: 'A: B "C"' } });
  var doc = yaml.load(T.toYaml(r.tables));
  assert.equal(doc.x.title, 'A: B "C"');
  assert.equal(doc.x.rows[0].context, 'C2: the "main" one');
  assert.equal(doc.x.rows[0].value, '185.49.126.140');
});

test('a backslash in a path survives YAML, which is why paths are typed at all', function () {
  var yaml = require('js-yaml');
  var win = 'C:' + String.fromCharCode(92) + 'Windows' + String.fromCharCode(92) + 'x.exe';
  var r = T.build({ 'x-iocs.json': { h: [win] } }, { 'x-iocs.json': 'published' }, {});
  var doc = yaml.load(T.toYaml(r.tables));
  assert.equal(doc.x.rows[0].value, win);
  assert.equal(doc.x.rows[0].type, 'path');
});

test('T-0842 R4-10: a feed value carrying a raw control character still yields LOADABLE YAML', function () {
  // One C0 character in one feed value used to make the whole generated file
  // unloadable, and the no-loss gate then reported a comparison error that
  // pointed at the comparison rather than at the feed. esc() escapes C0
  // characters (except tab, newline and CR, already handled) with YAML
  // \xNN escapes, so the value round-trips instead of breaking the file.
  var yaml = require('js-yaml');
  var r = T.build({ 'x-iocs.json': { a: [{ value: '185.49.126.140',
                                           context: 'C2\x02server' }] } },
                  { 'x-iocs.json': 'published' }, {});
  var doc = yaml.load(T.toYaml(r.tables));
  assert.equal(doc.x.rows[0].context, 'C2\x02server',
    'the control character must round-trip, not break the file');
});

test('T-0842 R4-10 control: a tab still loads and is not escaped away', function () {
  // A literal tab inside a double-quoted scalar is legal YAML (verified
  // against js-yaml), so the fix must not touch it.
  var yaml = require('js-yaml');
  var r = T.build({ 'x-iocs.json': { a: [{ value: '185.49.126.140',
                                           context: 'C2\tserver' }] } },
                  { 'x-iocs.json': 'published' }, {});
  var doc = yaml.load(T.toYaml(r.tables));
  assert.equal(doc.x.rows[0].context, 'C2\tserver');
});

test('output is stable across runs, so a regeneration diffs cleanly', function () {
  assert.equal(T.toYaml(T.build(feeds(), STATUS, META).tables),
               T.toYaml(T.build(feeds(), STATUS, META).tables));
});

/* --- the never-block bucket carried into the manifest, 2026-09-13 ---------- */

test('never_block_rows and never_block_total are carried onto the table, separate from rows', function () {
  var feed = { network_indicators: ['evil.test'],
               hunt_only_never_block: [{ value: 'api.telegram.org', category: 'messaging platform' }] };
  var r = T.build({ 'x-iocs.json': feed }, { 'x-iocs.json': 'published' }, {});
  assert.deepEqual(r.tables.x.rows.map(function (row) { return row.value; }), ['evil.test']);
  assert.equal(r.tables.x.never_block_total, 1);
  assert.equal(r.tables.x.never_block_rows[0].value, 'api.telegram.org');
});

test('the per-type counts (the filter chips) do not include never-block values', function () {
  var feed = { network_indicators: ['evil.test'],
               hunt_only_never_block: [{ value: 'api.telegram.org', category: 'messaging platform' }] };
  var r = T.build({ 'x-iocs.json': feed }, { 'x-iocs.json': 'published' }, {});
  assert.deepEqual(r.tables.x.counts, { domain: 1 },
    'a never-block domain must not inflate the domain chip count');
});

test('a feed with never-block rows but zero ordinary rows still gets a page, not "empty"', function () {
  var feed = { hunt_only_never_block: [{ value: 'api.telegram.org', category: 'messaging platform' }] };
  var r = T.build({ 'x-iocs.json': feed }, { 'x-iocs.json': 'published' }, {});
  assert.ok(r.tables.x, 'expected a table entry even with zero ordinary rows');
  assert.equal(r.tables.x.total, 0);
  assert.equal(r.tables.x.never_block_total, 1);
  assert.equal(r.skipped.empty, 0);
});

test('a feed with neither ordinary nor never-block rows is still counted as empty', function () {
  var r = T.build({ 'prose-iocs.json': { notes: ['nothing indicator-shaped here at all'] } },
                  { 'prose-iocs.json': 'published' }, {});
  assert.deepEqual(Object.keys(r.tables), []);
  assert.equal(r.skipped.empty, 1);
});

test('never_block_rows round-trips through YAML, including the explicit no-reason string', function () {
  var yaml = require('js-yaml');
  var feed = { hunt_only_never_block: [
    { value: 'api.telegram.org', context: 'Shared platform, do not block' },
    { value: '23.106.161.1', category: 'author-marked never-block' }
  ] };
  var r = T.build({ 'x-iocs.json': feed }, { 'x-iocs.json': 'published' }, {});
  var doc = yaml.load(T.toYaml(r.tables));
  assert.equal(doc.x.never_block_total, 2);
  var byValue = {};
  doc.x.never_block_rows.forEach(function (row) { byValue[row.value] = row.context; });
  assert.equal(byValue['api.telegram.org'], 'Shared platform, do not block');
  assert.equal(byValue['23.106.161.1'], 'No reason recorded in the feed',
    'a genuinely reasonless entry must render the explicit string, never null or empty');
});

/* --- per-feed has_* flags and per-row analyst fields, 2026-10-09 ----------- */

var TAGGED = {
  network_indicators: { ips: [
    { value: '203.0.113.20', confidence: 'DEFINITE', action: 'BLOCK', false_positive_risk: 'low' },
    { value: '203.0.113.21', confidence: 'LOW' }
  ] }
};

test('has_confidence, has_action and has_fp_risk are true when at least one row carries the field', function () {
  var r = T.build({ 'x-iocs.json': TAGGED }, { 'x-iocs.json': 'published' }, {});
  assert.strictEqual(r.tables.x.has_confidence, true);
  assert.strictEqual(r.tables.x.has_action, true);
  assert.strictEqual(r.tables.x.has_fp_risk, true);
});

test('a flag is true for ONE row carrying the field, and false when no row does', function () {
  var r = T.build({ 'x-iocs.json': { a: [{ value: '203.0.113.22', action: 'HUNT' }, '203.0.113.23'] } },
                  { 'x-iocs.json': 'published' }, {});
  assert.strictEqual(r.tables.x.has_action, true);
  assert.strictEqual(r.tables.x.has_confidence, false);
  assert.strictEqual(r.tables.x.has_fp_risk, false);
});

test('a feed with none of the fields has all three flags false and nulls on every row', function () {
  var r = T.build(feeds(), STATUS, META);
  var t = r.tables.live;
  assert.strictEqual(t.has_confidence, false);
  assert.strictEqual(t.has_action, false);
  assert.strictEqual(t.has_fp_risk, false);
  t.rows.forEach(function (row) {
    assert.strictEqual(row.confidence, null);
    assert.strictEqual(row.action, null);
    assert.strictEqual(row.fp_risk, null);
  });
});

test('never-block rows cannot switch a column on', function () {
  var feed = { network_indicators: ['evil.test'],
               hunt_only_never_block: [{ value: 'api.telegram.org', context: 'Shared',
                                         confidence: 'HIGH', action: 'BLOCK',
                                         false_positive_risk: 'high' }] };
  var r = T.build({ 'x-iocs.json': feed }, { 'x-iocs.json': 'published' }, {});
  assert.strictEqual(r.tables.x.has_confidence, false);
  assert.strictEqual(r.tables.x.has_action, false);
  assert.strictEqual(r.tables.x.has_fp_risk, false);
});

test('the flags and the row fields round-trip through YAML, nulls as nulls', function () {
  var yaml = require('js-yaml');
  var r = T.build({ 'x-iocs.json': TAGGED }, { 'x-iocs.json': 'published' }, {});
  var doc = yaml.load(T.toYaml(r.tables));
  assert.strictEqual(doc.x.has_confidence, true);
  assert.strictEqual(doc.x.has_action, true);
  assert.strictEqual(doc.x.has_fp_risk, true);
  var byValue = {};
  doc.x.rows.forEach(function (row) { byValue[row.value] = row; });
  assert.equal(byValue['203.0.113.20'].confidence, 'DEFINITE');
  assert.equal(byValue['203.0.113.20'].action, 'BLOCK');
  assert.equal(byValue['203.0.113.20'].fp_risk, 'low');
  assert.equal(byValue['203.0.113.21'].confidence, 'LOW');
  assert.strictEqual(byValue['203.0.113.21'].action, null);
  assert.strictEqual(byValue['203.0.113.21'].fp_risk, null);
});

test('a flag-free feed round-trips with false flags and null fields', function () {
  var yaml = require('js-yaml');
  var doc = yaml.load(T.toYaml(T.build(feeds(), STATUS, META).tables));
  assert.strictEqual(doc.live.has_confidence, false);
  assert.strictEqual(doc.live.has_action, false);
  assert.strictEqual(doc.live.has_fp_risk, false);
  doc.live.rows.forEach(function (row) {
    assert.strictEqual(row.confidence, null);
    assert.strictEqual(row.action, null);
    assert.strictEqual(row.fp_risk, null);
  });
});

test('an action or fp_risk carrying a quote, a colon or a backslash survives YAML', function () {
  var yaml = require('js-yaml');
  var win = 'C:' + String.fromCharCode(92) + 'x.exe';
  var r = T.build({ 'x-iocs.json': { a: [{ value: '203.0.113.24',
    action: 'BLOCK: the "main" one', false_positive_risk: 'LOW, see ' + win }] } },
    { 'x-iocs.json': 'published' }, {});
  var doc = yaml.load(T.toYaml(r.tables));
  // A multi-word action keeps the feed's case (D8); single words are upper-cased.
  assert.equal(doc.x.rows[0].action, 'BLOCK: the "main" one');
  // A multi-word fp_risk is kept as authored (only a one-word rating is lower-cased).
  assert.equal(doc.x.rows[0].fp_risk, 'LOW, see ' + win);
});

test('T-0913 A4: DEL and C1 control characters in a feed value round-trip through js-yaml', function () {
  var yaml = require('js-yaml');
  var ctx = 'a\x7fb\x85c\x80d\x9fe';
  var r = T.build({ 'x-iocs.json': { a: [{ value: '185.49.126.140', context: ctx }] } },
                  { 'x-iocs.json': 'published' }, {});
  var out = T.toYaml(r.tables);
  // js-yaml tolerates these raw, but they are not legal printable YAML characters and a stricter
  // loader (the Ruby one Jekyll uses) refuses them, so the emitted text must carry none.
  assert.equal(/[\x7f-\x9f]/.test(out), false, 'no raw DEL or C1 byte in the emitted YAML');
  var doc = yaml.load(out);
  assert.equal(doc.x.rows[0].context, ctx, 'and the value still round-trips');
});

test('T-0913 A4 control: printable non-ASCII (0xa0 and above) is left as it was', function () {
  var yaml = require('js-yaml');
  var ctx = 'café   中';
  var r = T.build({ 'x-iocs.json': { a: [{ value: '185.49.126.140', context: ctx }] } },
                  { 'x-iocs.json': 'published' }, {});
  assert.ok(T.toYaml(r.tables).indexOf(ctx) !== -1, 'emitted literally');
  assert.equal(yaml.load(T.toYaml(r.tables)).x.rows[0].context, ctx);
});

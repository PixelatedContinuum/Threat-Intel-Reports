'use strict';

/* Design v4 check 5, "IOC tables lose nothing": the no-loss comparison and its
   controls.

   The unit cases pin each reason class, because each one is a way a row can leave
   the table without being a loss, and a gate that cannot tell them apart either
   fails every regeneration or excuses every deletion. The corpus case and the CLI
   case are the controls: a copy of the REAL committed table with one filename row
   and one bare BLOCK address row deleted must FAIL, naming both, while the same
   table compared with itself must PASS.

   The denominator in the corpus case is counted from the file, not written here,
   so a shrinking table cannot make the control quietly unfalsifiable. */

var test = require('node:test');
var assert = require('node:assert');
var fs = require('node:fs');
var os = require('node:os');
var path = require('node:path');
var cp = require('node:child_process');

var NL = require('../lib/ioc-table-noloss.js');

var ROOT = path.join(__dirname, '..', '..', '..');
var TABLE = path.join(ROOT, '_data', 'ioc_tables.yml');
var CHECKER = path.join(__dirname, '..', 'check-ioc-tables.js');

/* Minimal generated-shape YAML: one entry per feed key, `rows` and
   `never_block_rows` in the six-line row shape the generator writes. */
function table(feeds) {
  var lines = ['# test fixture'];
  Object.keys(feeds).forEach(function (key) {
    var f = feeds[key];
    lines.push(JSON.stringify(key) + ':');
    lines.push('  slug: ' + JSON.stringify(f.slug || key));
    lines.push('  feed_url: "/ioc-feeds/' + (f.file || key) + '"');
    lines.push('  rows:');
    (f.rows || []).forEach(function (r) {
      lines.push('    - type: ' + JSON.stringify(r[0]));
      lines.push('      value: ' + JSON.stringify(r[1]));
      lines.push('      context: null');
      lines.push('      confidence: null');
      /* r[2] is the action, when the case is about one (D2). */
      lines.push('      action: ' + (r[2] ? JSON.stringify(r[2]) : 'null'));
      lines.push('      fp_risk: null');
    });
    lines.push('  never_block_rows:');
    (f.nb || []).forEach(function (r) {
      lines.push('    - type: ' + JSON.stringify(r[0]));
      lines.push('      value: ' + JSON.stringify(r[1]));
      lines.push('      context: "do not block"');
    });
  });
  return lines.join('\n') + '\n';
}

function compare(before, after, feeds, feedState) {
  var map = feeds || {};
  var opts = {
    readFeed: function (file) { return map[file] || null; }
  };
  if (feedState) opts.feedState = feedState;
  return NL.compare(table(before), table(after), opts);
}

function keys(rows) {
  return rows.map(function (r) { return r.feed + ' ' + r.type + ' ' + r.value; });
}

var FEED = 'x-iocs.json';
var BASE = {};
BASE[FEED] = { rows: [['ipv4', '198.51.100.7'], ['domain', 'c2.example.test'],
                       ['filename', 'dump2.sh']] };

test('an unchanged table removes nothing', function () {
  var r = compare(BASE, BASE);
  assert.equal(r.removed.length, 0);
  assert.equal(r.unexplained, 0);
  assert.equal(r.before_rows, 3);
  assert.equal(r.after_rows, 3);
});

test('a deleted row with no reason the feed gives is UNEXPLAINED, and names the row', function () {
  var after = JSON.parse(JSON.stringify(BASE));
  after[FEED].rows = after[FEED].rows.filter(function (r) { return r[1] !== 'dump2.sh'; });
  var r = compare(BASE, after);
  assert.equal(r.unexplained, 1, JSON.stringify(r.removed));
  assert.equal(r.removed[0].reason, 'unexplained');
  assert.equal(r.removed[0].value, 'dump2.sh');
  assert.equal(r.removed[0].feed, 'x-iocs.json');
});

test('the same value under another type is a retype, not a loss', function () {
  var after = JSON.parse(JSON.stringify(BASE));
  after[FEED].rows = [['ipv4', '198.51.100.7'], ['domain', 'c2.example.test'],
                      ['filename', 'dump2.sh']].map(function (r) {
    return r[1] === 'c2.example.test' ? ['filename', 'c2.example.test'] : r;
  });
  var r = compare(BASE, after);
  assert.equal(r.unexplained, 0, JSON.stringify(r.removed));
  assert.equal(r.removed[0].reason, 'same-value-other-type');
  assert.match(r.removed[0].detail, /now filename/);
});

test('the same value in another case is allowed and says so', function () {
  var after = JSON.parse(JSON.stringify(BASE));
  after[FEED].rows = [['ipv4', '198.51.100.7'], ['domain', 'C2.Example.Test'],
                      ['filename', 'dump2.sh']];
  var r = compare(BASE, after);
  assert.equal(r.unexplained, 0, JSON.stringify(r.removed));
  assert.equal(r.removed[0].reason, 'same-value-other-case');
});

test('a value the feed lists in non_indicators is allowed', function () {
  var after = JSON.parse(JSON.stringify(BASE));
  after[FEED].rows = after[FEED].rows.filter(function (r) { return r[1] !== '198.51.100.7'; });
  var feeds = {};
  feeds[FEED] = { non_indicators: [{ value: '198.51.100.7', note: 'shared resolver' }] };
  var r = compare(BASE, after, feeds);
  assert.equal(r.unexplained, 0, JSON.stringify(r.removed));
  assert.equal(r.removed[0].reason, 'non-indicators');
});

test('a value the feed lists in explicitly_excluded is allowed', function () {
  var after = JSON.parse(JSON.stringify(BASE));
  after[FEED].rows = after[FEED].rows.filter(function (r) { return r[1] !== '198.51.100.7'; });
  var feeds = {};
  feeds[FEED] = { explicitly_excluded: ['198.51.100.7'] };
  var r = compare(BASE, after, feeds);
  assert.equal(r.unexplained, 0, JSON.stringify(r.removed));
  assert.equal(r.removed[0].reason, 'explicitly-excluded');
});

test('the site report URL the feed records in metadata.reference is allowed', function () {
  var before = {};
  before[FEED] = { rows: [['url', 'https://the-hunters-ledger.com/reports/x/']] };
  var after = {};
  after[FEED] = { rows: [['ipv4', '198.51.100.7']] };
  var feeds = {};
  feeds[FEED] = { metadata: { reference: ['/reports/x/',
                                          'https://the-hunters-ledger.com/reports/x/'] } };
  var r = compare(before, after, feeds);
  assert.equal(r.unexplained, 0, JSON.stringify(r.removed));
  assert.equal(r.removed[0].reason, 'metadata-reference');
});

test('a whole feed withdrawn from the table is reported, not failed', function () {
  var after = { 'y-iocs.json': { rows: [['ipv4', '203.0.113.9']] } };
  var r = compare(BASE, after);
  assert.equal(r.unexplained, 0);
  assert.equal(r.withdrawals.length, 1);
  assert.equal(r.withdrawals[0].rows, 3);
  assert.equal(r.removed[0].reason, 'feed-withdrawn');
});

test('a value moved to never_block_rows is still in the table, so not a removal', function () {
  var after = {};
  after[FEED] = { rows: [['ipv4', '198.51.100.7'], ['filename', 'dump2.sh']],
                  nb: [['domain', 'c2.example.test']] };
  var r = compare(BASE, after);
  assert.equal(r.removed.length, 0, JSON.stringify(r.removed));
});

test('a duplicated row satisfied only once is still reported once', function () {
  var before = {};
  before[FEED] = { rows: [['filename', 'twice.exe'], ['filename', 'twice.exe']] };
  var after = {};
  after[FEED] = { rows: [['filename', 'twice.exe']] };
  var r = compare(before, after);
  assert.equal(r.unexplained, 1, JSON.stringify(r.removed));
});

test('a missing feed file makes the exemption unknown, never automatically safe', function () {
  var after = JSON.parse(JSON.stringify(BASE));
  after[FEED].rows = [];
  var r = compare(BASE, after, {});        // readFeed returns null for every file
  assert.equal(r.unexplained, 3, JSON.stringify(r.removed));
  assert.match(r.removed[0].detail, /no readable feed file/);
});

/* --- fix round 3 (2026-10-29): the lead's D2-D6 ---------------------------- */

test('D2: a retype that keeps the action is still a retype', function () {
  var before = {}; before[FEED] = { rows: [['ipv4', '198.51.100.7', 'BLOCK'],
                                          ['filename', 'dump2.sh']] };
  var after = {}; after[FEED] = { rows: [['pattern', '198.51.100.7', 'BLOCK'],
                                         ['filename', 'dump2.sh']] };
  var r = compare(before, after);
  assert.equal(r.unexplained, 0, JSON.stringify(r.removed));
  assert.equal(r.removed[0].reason, 'same-value-other-type');
});

test('D2: a retype that drops the action is UNEXPLAINED, and says "action lost"', function () {
  var before = {}; before[FEED] = { rows: [['ipv4', '198.51.100.7', 'BLOCK']] };
  var after = {}; after[FEED] = { rows: [['pattern', '198.51.100.7', null]] };
  var r = compare(before, after);
  assert.equal(r.unexplained, 1, JSON.stringify(r.removed));
  assert.equal(r.removed[0].reason, 'unexplained');
  assert.match(r.removed[0].detail, /^action lost/);
});

test('D2: the action comparison ignores case, because D8 stopped upper-casing multi-word actions', function () {
  var before = {}; before[FEED] = { rows: [['ipv4', '198.51.100.7', 'BLOCK AT PERIMETER']] };
  var after = {}; after[FEED] = { rows: [['pattern', '198.51.100.7', 'Block at perimeter']] };
  var r = compare(before, after);
  assert.equal(r.unexplained, 0, JSON.stringify(r.removed));
});

test('D2: a case change that drops the action is UNEXPLAINED too', function () {
  var before = {}; before[FEED] = { rows: [['domain', 'C2.Example.Test', 'BLOCK']] };
  var after = {}; after[FEED] = { rows: [['domain', 'c2.example.test', null]] };
  var r = compare(before, after);
  assert.equal(r.unexplained, 1, JSON.stringify(r.removed));
  assert.match(r.removed[0].detail, /action lost/);
});

test('D6: a URL path case change is a different value, not a normalisation', function () {
  var before = {}; before[FEED] = { rows: [['url', 'https://79.137.192.3/BellaMain/']] };
  var after = {}; after[FEED] = { rows: [['url', 'https://79.137.192.3/bellamain/']] };
  var r = compare(before, after);
  assert.equal(r.unexplained, 1, JSON.stringify(r.removed));
});

test('D6: a filename, a path and a pattern compare case-sensitively', function () {
  [['filename', 'BellaMain.zip', 'bellamain.zip'],
   ['path', '/opt/App/run.sh', '/opt/app/run.sh'],
   ['pattern', 'Server: ACME', 'server: acme']].forEach(function (c) {
    var before = {}; before[FEED] = { rows: [[c[0], c[1]]] };
    var after = {}; after[FEED] = { rows: [[c[0], c[2]]] };
    var r = compare(before, after);
    assert.equal(r.unexplained, 1, c[0] + ': ' + JSON.stringify(r.removed));
  });
});

test('D6: a hash or a domain in another case is the same value', function () {
  var before = {}, after = {};
  before[FEED] = { rows: [['sha256', 'a'.repeat(64)], ['domain', 'C2.Example.Test']] };
  after[FEED] = { rows: [['sha256', 'A'.repeat(64)], ['domain', 'c2.example.test']] };
  var r = compare(before, after);
  assert.equal(r.unexplained, 0, JSON.stringify(r.removed));
  assert.equal(r.removed.filter(function (x) {
    return x.reason === 'same-value-other-case';
  }).length, 2);
});

test('D3: a feed block that disappears while its JSON is published is UNEXPLAINED', function () {
  var after = { 'y-iocs.json': { rows: [['ipv4', '203.0.113.9']] } };
  var r = compare(BASE, after, {}, function () {
    return { exists: true, status: 'published' };
  });
  assert.equal(r.unexplained, 3, JSON.stringify(r.removed));
  assert.equal(r.removed[0].reason, 'feed-dropped-while-published');
  assert.equal(r.removed[0].rows, 3);
  assert.match(r.removed[0].detail, /published/);
});

test('D3: an unknown status is not an excuse either', function () {
  var after = { 'y-iocs.json': { rows: [['ipv4', '203.0.113.9']] } };
  var r = compare(BASE, after, {}, function () {
    return { exists: true, status: 'unknown' };
  });
  assert.equal(r.unexplained, 3, JSON.stringify(r.removed));
});

test('D3: an embargoed feed may lose its block, and is reported as withdrawn', function () {
  var after = { 'y-iocs.json': { rows: [['ipv4', '203.0.113.9']] } };
  var r = compare(BASE, after, {}, function () {
    return { exists: true, status: 'embargoed' };
  });
  assert.equal(r.unexplained, 0, JSON.stringify(r.removed));
  assert.equal(r.removed[0].reason, 'feed-withdrawn');
  assert.match(r.removed[0].detail, /embargoed/);
});

test('D4: a previous side with no rows is NOT CHECKED, never a clean zero', function () {
  assert.throws(function () {
    NL.compare('{}\n', table(BASE));
  }, /previous table has no rows/);
  assert.throws(function () {
    NL.compare('x: 1\n', table(BASE));
  }, /previous table has no rows/);
});

test('D4: a new side with no rows FAILS even when every feed would be excused', function () {
  var r = NL.compare(table(BASE), '{}\n', {});
  assert.equal(r.after_rows, 0);
  assert.equal(r.fatal.length, 1, JSON.stringify(r.fatal));
  assert.match(r.fatal[0], /0 rows/);
});

test('D5: a free-text reason is not an exempt indicator value', function () {
  /* The round-2 hole: `reason: "masscan"` exempted a row whose whole value was
     "masscan". A reason describes a value; it is not one. */
  var before = {}; before[FEED] = { rows: [['filename', 'masscan']] };
  var after = {}; after[FEED] = { rows: [['ipv4', '203.0.113.9']] };
  var feeds = {}; feeds[FEED] = { non_indicators: [{ value: '1.2.3.4', reason: 'masscan',
                                                     note: 'masscan' }] };
  var r = compare(before, after, feeds);
  assert.equal(r.unexplained, 1, JSON.stringify(r.removed));
  assert.equal(r.removed[0].value, 'masscan');
});

test('D5: the VALUES a group item carries are still exemptions', function () {
  var before = {}; before[FEED] = {
    rows: [['ipv4', '198.51.100.7'], ['url', 'https://the-hunters-ledger.com/reports/x/']]
  };
  var after = {}; after[FEED] = { rows: [['ipv4', '203.0.113.9']] };
  var feeds = {}; feeds[FEED] = {
    non_indicators: [{ values: ['198.51.100.7'], reason: 'scanner traffic' }],
    metadata: { reference: [{ url: 'https://the-hunters-ledger.com/reports/x/',
                              note: 'our own report' }] }
  };
  var r = compare(before, after, feeds);
  assert.equal(r.unexplained, 0, JSON.stringify(r.removed));
  assert.deepEqual(r.removed.map(function (x) { return x.reason; }).sort(),
    ['metadata-reference', 'non-indicators']);
});

/* --- the corpus controls ------------------------------------------------- */

var current = fs.readFileSync(TABLE, 'utf8');

/* Removes exactly one six-line row block, matched by type and value. */
function dropRow(text, type, value) {
  var needle = '    - type: "' + type + '"\n      value: "' + value + '"\n';
  var at = text.indexOf(needle);
  assert.notEqual(at, -1, 'the control row is not in the table: ' + type + ' ' + value);
  var end = text.indexOf('\n    - type:', at + needle.length);
  if (end === -1) end = text.indexOf('\n  never_block_total:', at + needle.length);
  assert.notEqual(end, -1, 'could not find the end of the row block');
  return text.slice(0, at) + text.slice(end + 1);
}

function readFeed(file) {
  return JSON.parse(fs.readFileSync(path.join(ROOT, 'ioc-feeds', file), 'utf8'));
}

test('CONTROL: the real table with a filename row and a bare BLOCK address row deleted FAILS, naming both', function () {
  var before = NL.parse(current);
  var beforeRows = Object.keys(before).reduce(function (n, k) {
    return n + before[k].rows.length + before[k].never_block_rows.length;
  }, 0);
  assert.ok(beforeRows > 3000, 'denominator collapsed: ' + beforeRows + ' rows in the real table');

  var text = dropRow(current, 'filename', 'dump2.sh');
  text = dropRow(text, 'ipv4', '79.137.192.3');
  var r = NL.compare(current, text, { readFeed: readFeed });
  assert.equal(r.unexplained, 2, JSON.stringify(r.removed, null, 1));
  assert.deepEqual(keys(r.removed).sort(), [
    'bellamain-turkish-phaas-79-137-192-3-20260516 ipv4 79.137.192.3',
    'opendirectory-38-180-16-98-brazil-public-sector-toolkit-20261015 filename dump2.sh'
  ]);
  /* The bare address the control deletes must be a BLOCK row in the real table,
     otherwise the control named a row nobody would have blocked. */
  var feed = readFeed('bellamain-turkish-phaas-79-137-192-3-20260516-iocs.json');
  var blocks = JSON.stringify(feed).match(/"79\.137\.192\.3"[^}]*"BLOCK"/);
  assert.ok(blocks, 'the control address is no longer a BLOCK entry in its feed');
});

test('CONTROL: the same real table compared with itself PASSES', function () {
  var r = NL.compare(current, current, { readFeed: readFeed });
  assert.equal(r.removed.length, 0);
  assert.equal(r.before_feeds, r.after_feeds);
  assert.ok(r.before_rows > 3000, 'denominator collapsed');
});

test('CONTROL (end to end): the CLI exits 1 on the deleted copy and 0 on the intact one', function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ioc-noloss-'));
  var intact = path.join(dir, 'intact.yml');
  var control = path.join(dir, 'control.yml');
  fs.writeFileSync(intact, current, 'utf8');
  var text = dropRow(current, 'filename', 'dump2.sh');
  text = dropRow(text, 'ipv4', '79.137.192.3');
  fs.writeFileSync(control, text, 'utf8');

  function run(args) {
    return cp.spawnSync(process.execPath, [CHECKER].concat(args), {
      cwd: ROOT, encoding: 'utf8', timeout: 120000
    });
  }

  var bad = run(['--against', intact, '--after', control]);
  assert.equal(bad.status, 1, 'the CLI must FAIL on a copy that lost two rows. stdout:\n' +
    bad.stdout + '\nstderr:\n' + bad.stderr);
  assert.match(bad.stdout, /dump2\.sh/);
  assert.match(bad.stdout, /79\.137\.192\.3/);
  assert.match(bad.stdout, /UNEXPLAINED/);

  var good = run(['--against', intact, '--after', intact]);
  assert.equal(good.status, 0, 'the CLI must PASS when nothing was removed. stdout:\n' +
    good.stdout + '\nstderr:\n' + good.stderr);
  assert.match(good.stdout, /removed 0 rows/);

  fs.rmSync(dir, { recursive: true, force: true });
});

test('T-0851: a decided withdrawal declared by type and count (no values) excuses at most that many rows', function () {
  var before = {};
  before[FEED] = { rows: [['ipv4', '198.51.100.7'], ['ipv4', '198.51.100.7:8080'],
                          ['ipv4', '198.51.100.9'], ['email', 'someone@example.org'],
                          ['domain', 'c2.example.test']] };
  var after = {};
  after[FEED] = { rows: [['domain', 'c2.example.test']] };
  var feeds = {};
  feeds[FEED] = { metadata: { withdrawn_rows: [
    { type: 'ipv4', rows: 2, from_rows: 5, to_rows: 1, decision: 'T-0851 D2' },
    { type: 'email', rows: 1, from_rows: 5, to_rows: 1, decision: 'T-0851 D2' }] } };
  var r = compare(before, after, feeds);
  // two ipv4 rows and the email row excused; the third ipv4 row exceeds the declared count
  assert.equal(r.counts['withdrawn-by-decision'], 3, JSON.stringify(r.removed));
  assert.equal(r.unexplained, 1);
  assert.match(r.removed.filter(function (x) { return x.reason === 'withdrawn-by-decision'; })[0].detail,
               /T-0851 D2/);
  // a declaration without a decision excuses nothing
  feeds[FEED].metadata.withdrawn_rows = [{ type: 'email', rows: 1, from_rows: 5, to_rows: 1, decision: ' ' }];
  r = compare(before, after, feeds);
  assert.equal(r.unexplained, 4);
});

test('T-0851 r2: a withdrawal is bound to its transition; from the corrected baseline an unrelated removal is UNEXPLAINED', function () {
  var corrected = {};
  corrected[FEED] = { rows: [['ipv4', '198.51.100.20', 'BLOCK'], ['domain', 'c2.example.test']] };
  var later = {};
  later[FEED] = { rows: [['domain', 'c2.example.test']] };
  var feeds = {};
  feeds[FEED] = { metadata: { withdrawn_rows: [
    { type: 'ipv4', rows: 8, from_rows: 11, to_rows: 2, decision: 'T-0851 D2' }] } };
  var r = compare(corrected, later, feeds);
  assert.equal(r.unexplained, 1, JSON.stringify(r.removed));
  assert.equal(r.counts['withdrawn-by-decision'], undefined);
  // a declaration with no transition counts excuses nothing either
  feeds[FEED].metadata.withdrawn_rows = [{ type: 'ipv4', rows: 8, decision: 'T-0851 D2' }];
  r = compare(corrected, later, feeds);
  assert.equal(r.unexplained, 1);
});

/* T-1189: a blocklist-safety removal (a victim-side value that must not stay in a
   feed, nor be re-listed in an exclusion) is explained by a reviewed-removal entry
   that never names the value. Fixtures use documentation addresses only. */
var V1 = '192.0.2.41';
var V2 = '192.0.2.42';

function removalFixture() {
  var before = {};
  before[FEED] = { rows: [['ipv4', V1], ['ipv4', V2], ['ipv4', '198.51.100.7'],
                          ['domain', 'c2.example.test']] };
  var after = {};
  after[FEED] = { rows: [['ipv4', '198.51.100.7'], ['domain', 'c2.example.test']] };
  return { before: before, after: after };
}

function entry(over) {
  var e = { feed: FEED, type: 'ipv4', from: 3, to: 1, task: 'T-9001',
            reason: 'victim-side addresses withdrawn under blocklist safety' };
  Object.keys(over || {}).forEach(function (k) { e[k] = over[k]; });
  return e;
}

function compareReviewed(before, after, list, unreadable) {
  return NL.compare(table(before), table(after), {
    // a readable feed with no exemptions, unless the test needs an unreadable one
    readFeed: function () { return unreadable ? null : {}; },
    reviewedRemovals: list
  });
}

test('T-1189 review r1: an entry does not excuse rows of a feed that cannot be read', function () {
  var f = removalFixture();
  var r = compareReviewed(f.before, f.after, [entry()], true);
  assert.equal(r.unexplained, 2, JSON.stringify(r.removed));
  assert.equal(r.counts['reviewed-removal'], undefined);
  assert.match(r.removed[0].detail, /no readable feed file/);
});

test('T-1189 review r1: an entry whose reason text names a removed value is refused', function () {
  var f = removalFixture();
  var r = compareReviewed(f.before, f.after, [entry({ reason: 'victim VPS ' + V1 + ' withdrawn' })]);
  assert.equal(r.unexplained, 2, JSON.stringify(r.removed));
  assert.equal(r.counts['reviewed-removal'], undefined);
  assert.equal(r.reviewed_unmatched.length, 1);
});

test('T-1189: a matching reviewed-removal entry explains the removed rows and withholds the values', function () {
  var f = removalFixture();
  var r = compareReviewed(f.before, f.after, [entry()]);
  assert.equal(r.unexplained, 0, JSON.stringify(r.removed));
  assert.equal(r.counts['reviewed-removal'], 2);
  var text = JSON.stringify(r) + r.removed.map(function (x) {
    return [x.feed, x.type, x.value, x.reason, x.detail].join(' ');
  }).join('\n');
  assert.ok(text.indexOf(V1) === -1 && text.indexOf(V2) === -1,
    'a removed value leaked into the comparison result');
  assert.match(r.removed[0].value, /^<withheld: reviewed removal T-9001>$/);
  assert.equal(r.reviewed_unmatched.length, 0);
});

test('T-1189 CONTROL: a stale entry (from no longer matches) explains nothing; the removal stays UNEXPLAINED', function () {
  var f = removalFixture();
  // the committed state: the previous table now holds `to` rows of the pair
  var committedBefore = f.after;
  var later = {};
  later[FEED] = { rows: [['domain', 'c2.example.test']] };
  var r = compareReviewed(committedBefore, later, [entry()]);
  assert.equal(r.unexplained, 1, JSON.stringify(r.removed));
  assert.equal(r.counts['reviewed-removal'], undefined);
  assert.equal(r.removed[0].reason, 'unexplained');
  assert.equal(r.reviewed_unmatched.length, 1);
});

test('T-1189: a count mismatch (removed 1 where from - to is 2) stays UNEXPLAINED', function () {
  var f = removalFixture();
  var after = {};
  after[FEED] = { rows: [['ipv4', V2], ['ipv4', '198.51.100.7'], ['domain', 'c2.example.test']] };
  var r = compareReviewed(f.before, after, [entry()]);
  assert.equal(r.unexplained, 1, JSON.stringify(r.removed));
  assert.equal(r.counts['reviewed-removal'], undefined);
  // an entry for another type or feed does not excuse the pair either
  r = compareReviewed(f.before, f.after, [entry({ type: 'domain' }), entry({ feed: 'other.json' })]);
  assert.equal(r.unexplained, 2);
  assert.equal(r.reviewed_unmatched.length, 2);
});

test('T-1189: a malformed reviewed-removals list is rejected, never a pass', function () {
  var f = removalFixture();
  [ { not: 'an array' },
    [entry({ from: '3' })],
    [entry({ to: 3 })],
    [entry({ to: -1 })],
    [entry({ task: 'later' })],
    [entry({ reason: ' ' })],
    [entry({ feed: '' })],
    [entry({ extra: 1 })],
    [entry(), entry()],
    ['x']
  ].forEach(function (bad) {
    assert.throws(function () { compareReviewed(f.before, f.after, bad); },
      /reviewed-removals/, JSON.stringify(bad));
  });
});

test('T-1189 (end to end): the CLI withholds the value, FAILs on a stale entry, and exits 2 on a malformed file', function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ioc-reviewed-'));
  var f = removalFixture();
  // a reviewed removal never excuses rows of an unreadable feed (review r1), so the
  // fixture rows point at a real, readable feed file; it lists no 192.0.2.x value
  var REAL = 'sliver-open-directory-iocs.json';
  assert.ok(fs.existsSync(path.join(ROOT, 'ioc-feeds', REAL)), 'fixture feed ' + REAL + ' missing');
  f.before[FEED].file = REAL;
  f.after[FEED].file = REAL;
  var beforeP = path.join(dir, 'before.yml');
  var afterP = path.join(dir, 'after.yml');
  var entriesP = path.join(dir, 'entries.json');
  fs.writeFileSync(beforeP, table(f.before), 'utf8');
  fs.writeFileSync(afterP, table(f.after), 'utf8');

  function run(list, raw) {
    fs.writeFileSync(entriesP, raw !== undefined ? raw : JSON.stringify(list), 'utf8');
    return cp.spawnSync(process.execPath, [CHECKER, '--against', beforeP, '--after', afterP,
      '--reviewed-removals', entriesP], { cwd: ROOT, encoding: 'utf8', timeout: 120000 });
  }

  // the fixture table is not the real feed table, so only the no-loss half can speak:
  // the real run's staleness half is independent of --after, hence the explicit stale
  // and malformed controls below rather than a bare exit-0 claim.
  var none = run([]);
  assert.match(none.stdout, /UNEXPLAINED/, none.stdout);
  assert.ok(none.stdout.indexOf(V1) !== -1, 'control: without an entry the value is printed');

  var ok = run([entry()]);
  assert.ok(ok.stdout.indexOf(V1) === -1 && ok.stdout.indexOf(V2) === -1,
    'the CLI printed a withheld value:\n' + ok.stdout);
  assert.match(ok.stdout, /<withheld: reviewed removal T-9001>/);
  assert.match(ok.stdout, /reviewed removal \(ioc-table-reviewed-removals\.json\), value withheld 2/);
  assert.doesNotMatch(ok.stdout, /UNEXPLAINED/);
  assert.equal(ok.status, 0, ok.stdout);

  var stale = run([entry({ from: 9, to: 7 })]);
  assert.match(stale.stdout, /UNEXPLAINED/);
  assert.equal(stale.status, 1);
  assert.match(stale.stdout, /ioc-table-reviewed-removals\.json/);

  var bad = run(null, '{ not json');
  assert.equal(bad.status, 2, bad.stdout + bad.stderr);
  assert.match(bad.stdout, /^NOT CHECKED/m);

  fs.rmSync(dir, { recursive: true, force: true });
});

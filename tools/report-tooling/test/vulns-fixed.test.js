'use strict';

/* The "Vulnerabilities fixed" section of /impact/ (_data/vulns_fixed.yml) is hand-written and stays apart from the
   takedown total (_data/impact.yml actions_reported). An entry goes in only when the fix is released and public, so
   each one must link a report that exists and is not a preview, and every id it lists must be in that report. */

var test = require('node:test');
var assert = require('node:assert');
var fs = require('node:fs');
var path = require('node:path');
var yaml = require('js-yaml');

var ROOT = path.join(__dirname, '..', '..', '..');
function read(p) { return fs.readFileSync(path.join(ROOT, p), 'utf8'); }
function problems(e, report) {
  var out = [];
  ['vendor', 'product', 'fixed_in', 'title', 'description', 'severity', 'report_url'].forEach(function (k) { if (typeof e[k] !== 'string' || !e[k].trim()) out.push(k + ' is required'); });
  if (!/^\d{4}-\d{2}$/.test(String(e.date))) out.push('date must be YYYY-MM');
  if (!Array.isArray(e.ids) || !e.ids.length) out.push('ids is empty');
  (e.ids || []).forEach(function (id) { if (!/^(CVE-\d{4}-\d{4,}|GHSA(-[a-z0-9]{4}){3})$/.test(id)) out.push(id + ' is not a CVE or GHSA id'); else if (report.indexOf(id) < 0) out.push(id + ' is not in the linked report'); });
  if (/[–—]/.test(e.title + e.description)) out.push('no em or en dashes in public text');
  if (/^unlisted:\s*true/m.test(report)) out.push('the linked report is a preview');
  return out;
}
var entries = yaml.load(read('_data/vulns_fixed.yml')).entries;
function reportOf(e) { return read('reports/' + String(e.report_url).replace(/^\/reports\/|\/$/g, '') + '/index.md'); }

test('every fixed-vulnerability entry is complete, public and matches its report', function () {
  assert.ok(entries.length > 0);
  entries.forEach(function (e) { assert.deepEqual(problems(e, reportOf(e)), [], e.title); });
});

test('no id is counted twice', function () {
  var ids = entries.reduce(function (a, e) { return a.concat(e.ids); }, []);
  assert.strictEqual(new Set(ids).size, ids.length);
});

test('the section is on /impact/ and outside the takedown counts and filter', function () {
  var page = read('impact/index.md'), at = page.indexOf('id="vulnerabilities-fixed"');
  assert.ok(at > page.indexOf('data-filter-grid'), 'the section follows the filtered grid');
  assert.ok(page.slice(at).indexOf('actions_reported') < 0 && page.slice(at).indexOf('data-filter-grid') < 0);
});

test('a preview link and an unknown id are caught (control)', function () {
  var e = Object.assign({}, entries[0], { ids: ['CVE-2026-1'] });
  assert.ok(problems(e, 'unlisted: true\n').length >= 2);
});

/* The headline row (_data/vuln_reports.yml) is generated from the private submission tracker: totals only. */
test('the headline vulnerability totals add up and name nobody', function () {
  var raw = read('_data/vuln_reports.yml'), v = yaml.load(raw);
  assert.deepEqual(Object.keys(v).sort(), ['accepted', 'cves_credited', 'duplicates', 'not_vulnerability', 'open', 'submitted']);
  Object.keys(v).forEach(function (k) { assert.ok(Number.isInteger(v[k]) && v[k] >= 0, k); });
  assert.strictEqual(v.accepted + v.duplicates + v.not_vulnerability + v.open, v.submitted);
  var fixed = entries.reduce(function (n, e) { return n + e.ids.length; }, 0);
  assert.ok(v.cves_credited <= v.accepted && fixed <= v.accepted, 'fixed and credited are part of accepted');
});

test('the headline row sits after the takedown tiles and uses the generated totals', function () {
  var page = read('impact/index.md'), at = page.indexOf('data-vuln-kpis');
  assert.ok(at > page.indexOf('site.data.impact.actions_reported') && at < page.indexOf('data-listing-filter'));
  ['submitted', 'accepted', 'duplicates', 'cves_credited', 'open', 'not_vulnerability'].forEach(function (k) { assert.ok(page.indexOf('{{ vr.' + k + ' }}') > 0, k); });
});

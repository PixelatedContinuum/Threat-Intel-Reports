#!/usr/bin/env node
'use strict';

/* CLI for the catalog `kind` gate (lib/check-catalog-kind.js). Reads _data/catalog.yml and each listed entry's report under reports/<slug>/index.md
   (or --reports DIR for a vault folder), prints one verdict, exits 0 PASS, 1 FAIL, 2 NOT CHECKED. A parked (commented-out) entry is not in the
   parsed catalog, so it is not looked at until it is uncommented: run this at go-live, after the uncomment. */

var path = require('node:path');
var fs = require('node:fs');

var ROOT = path.join(__dirname, '..', '..');
var argv = process.argv.slice(2);
var ri = argv.indexOf('--reports');
var REPORTS = ri !== -1 ? path.resolve(argv[ri + 1]) : path.join(ROOT, 'reports');
var ci = argv.indexOf('--catalog');
var CATALOG = ci !== -1 ? path.resolve(argv[ci + 1]) : path.join(ROOT, '_data', 'catalog.yml');

var yaml, CK;
try { yaml = require('js-yaml'); CK = require('./lib/check-catalog-kind.js'); }
catch (e) {
  console.log('NOT CHECKED  ' + e.message + '. Run `npm ci` in tools/report-tooling, then re-run this gate.');
  process.exit(2);
}

var doc;
try { doc = yaml.load(fs.readFileSync(CATALOG, 'utf8')); }
catch (e) { console.log('NOT CHECKED  could not read ' + CATALOG + ': ' + e.message); process.exit(2); }

var r = CK.check(doc && doc.entries, function (slug) {
  try { return fs.readFileSync(path.join(REPORTS, slug, 'index.md'), 'utf8'); } catch (e) { return null; }
});

if (r.status === 'NOT CHECKED' && r.reason) { console.log('NOT CHECKED  ' + r.reason); process.exit(2); }
console.log(r.status.padEnd(12) + ' catalog kind: ' + r.looked + ' of ' + r.entries + ' report entries read, ' + r.vuln + ' vulnerability research');
r.problems.forEach(function (p) { console.log('  FAIL  ' + p); });
r.notChecked.forEach(function (n) { console.log('  NOT CHECKED  ' + n); });
process.exit(r.status === 'PASS' ? 0 : r.status === 'FAIL' ? 1 : 2);

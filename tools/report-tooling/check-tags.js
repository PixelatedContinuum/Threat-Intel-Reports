#!/usr/bin/env node
'use strict';

/* CLI for the catalog tag gate. Reads _data/catalog.yml and _data/tags.yml,
   prints one verdict, exits 0 PASS, 1 FAIL, 2 NOT CHECKED.

   Missing dependencies are NOT CHECKED with the remedy named, never a pass. A
   fresh clone has no node_modules, and a gate that silently passed in that state
   would be worse than one that plainly did not run. */

var path = require('node:path');
var fs = require('node:fs');

/* --root <repo>, as check-companions.js takes it, so the zero-floor paths can be
   exercised against a fixture repo; without it the repo this file lives in. */
var args = process.argv.slice(2);
var ri = args.indexOf('--root');
var ROOT = path.resolve(ri === -1 ? path.join(__dirname, '..', '..') : args[ri + 1]);
var CATALOG = path.join(ROOT, '_data', 'catalog.yml');
var TAGS = path.join(ROOT, '_data', 'tags.yml');

var yaml, CT;
try {
  yaml = require('js-yaml');
  CT = require('./lib/check-tags.js');
} catch (e) {
  console.log('NOT CHECKED  ' + e.message +
    '. Run `npm ci` in tools/report-tooling, then re-run this gate.');
  process.exit(2);
}

function load(p) {
  try { return yaml.load(fs.readFileSync(p, 'utf8')); }
  catch (e) { return null; }
}

var r = CT.check(load(CATALOG), load(TAGS));

if (r.status === 'NOT CHECKED') {
  console.log('NOT CHECKED  ' + r.reason);
  process.exit(2);
}

/* Floor, in the CLI and not the helper (the helper's tests rely on checking a vocabulary against
   an empty catalog). A run that read 0 entries or 0 tags measured nothing: NOT CHECKED. The
   remedy is split by which count is zero (T-0842 R3-10): entries === 0 means the catalog itself
   was not read, while entries > 0 with tags === 0 means the catalog parsed and simply no entry
   carries a tag, whose fix is in the entries, not in restoring catalog.yml. */
if (r.status === 'PASS' && r.counts && (r.counts.entries === 0 || r.counts.tags === 0)) {
  var remedy;
  if (r.counts.entries === 0) {
    remedy = 'no catalog entry was read, so no catalog tag was verified. ' +
      'Restore _data/catalog.yml and re-run.';
  } else {
    remedy = r.counts.entries + ' entries carry no tag at all (tags, detection_tags, ioc_tags, ' +
      'stix_tags), so no catalog tag was verified. If that is not intended, check the ' +
      'entries\' tag fields; the catalog itself parsed.';
  }
  console.log('NOT CHECKED  the catalog gave ' + r.counts.entries + ' entries and ' + r.counts.tags +
    ' tags to check, so ' + remedy);
  process.exit(2);
}

var head = r.status + '  ' + CATALOG + ' against ' + TAGS;
if (r.counts) {
  head += '  (' + r.counts.entries + ' entries, ' + r.counts.tags + ' tags, ' +
    r.counts.unknown + ' unknown)';
}
console.log(head);

r.problems.forEach(function (p) { console.log('   FAIL  ' + p); });
r.warnings.forEach(function (w) { console.log('   WARN  ' + w); });

process.exit(r.status === 'PASS' ? 0 : 1);

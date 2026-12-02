#!/usr/bin/env node
'use strict';

/* CLI for the preview's authoring preconditions (lib/preview-files.js), run by publish.sh preview.

     node check-preview-files.js files    <slug> [--repo DIR] [--vault-root DIR]
     node check-preview-files.js uta-log  <slug> [--repo DIR] [--vault-root DIR] [--vault-slug NAME]

   `files`: the report, its detection file (both copies) carry `unlisted: true` and `sitemap: false`,
   and the catalog entry is parked as a commented block. `uta-log`: every UTA the report cites names
   this publication in its activity log. One line per check, then one verdict line.
   Exit 0 PASS, 1 FAIL, 2 NOT CHECKED. */

var path = require('node:path');
var PF = require('./lib/preview-files.js');

function arg(name, dflt) {
  var i = process.argv.indexOf(name);
  return i === -1 ? dflt : process.argv[i + 1];
}

var mode = process.argv[2];
var slug = process.argv[3];
if ((mode !== 'files' && mode !== 'uta-log') || !slug || slug.charAt(0) === '-') {
  console.log('NOT CHECKED  usage: node check-preview-files.js files|uta-log <slug> [--repo DIR] [--vault-root DIR] [--vault-slug NAME]');
  process.exit(2);
}
var repo = path.resolve(arg('--repo', path.join(__dirname, '..', '..')));
var vaultRoot = arg('--vault-root', path.join(repo, '..', '..', 'threat-intel-vault'));
var r = mode === 'files'
  ? PF.check({ repo: repo, slug: slug, vaultRoot: vaultRoot })
  : PF.checkUtaLog({ repo: repo, slug: slug, vaultRoot: vaultRoot, slugs: [slug, arg('--vault-slug', slug)] });
r.rows.forEach(function (row) { console.log(row.status.padEnd(12) + row.text); });
var n = r.rows.length;
console.log(r.status + '  ' + mode + ': ' + n + ' check(s), ' +
  r.rows.filter(function (x) { return x.status === 'FAIL'; }).length + ' FAIL, ' +
  r.rows.filter(function (x) { return x.status === 'NOT CHECKED'; }).length + ' NOT CHECKED, for ' + slug);
process.exit(r.status === 'PASS' ? 0 : r.status === 'FAIL' ? 1 : 2);

#!/usr/bin/env node
'use strict';

/* Gates stix/hunters-ledger-stix-bundles.zip against the bundles beside it (T-1197): every zip member must be
   byte-identical to stix/<member>, and the member set must equal the stix/*.json set (manifest.json excluded
   by name). check-stix-manifest.js runs the same comparison, so the pre-commit path that already runs that
   check (lib/staged-gate.js, 'stix-manifest') gates the zip too; this file is the stand-alone form.

   Usage: node check-stix-zip.js [--stix-dir <dir>]
   Exit codes: 0 PASS, 1 FAIL, 2 NOT CHECKED (zip absent or unreadable). */

var path = require('node:path');
var Z = require('./lib/stix-zip.js');

function main(argv) {
  var i = argv.indexOf('--stix-dir');
  var dir = i !== -1 ? path.resolve(argv[i + 1] || '') : path.join(__dirname, '..', '..', 'stix');
  var r = Z.compare(dir, Z.ZIP_NAME);
  if (r.status === 'NOT CHECKED') { console.log('NOT CHECKED  ' + r.reason); return 2; }
  console.log(r.status + '  ' + path.join(dir, Z.ZIP_NAME));
  r.problems.forEach(function (p) { console.log('   FAIL  ' + p); });
  console.log('   note  ' + r.members + ' zip members, ' + r.bundles + ' stix/*.json bundles (manifest.json excluded), ' +
    r.stale.length + ' differing, ' + r.missing.length + ' missing from the zip, ' + r.extra.length + ' extra in the zip');
  return r.status === 'PASS' ? 0 : 1;
}

if (require.main === module) process.exit(main(process.argv.slice(2)));
module.exports = { main: main };

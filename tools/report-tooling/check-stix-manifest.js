#!/usr/bin/env node
'use strict';

/* Gates stix/manifest.json by regenerate-and-diff: a bundle re-written without
   the manifest following it would hand a poller a stale hash, which is the one
   thing the manifest exists to prevent.

   It also runs the zip gate (T-1197): every member of the all-bundles zip must be byte-identical to its
   stix/<slug>.json and the member set must equal the stix/*.json set, because the manifest only records the
   zip's hash and so cannot see a zip that disagrees with the bundles (T-1059: 9 of 48 members stale).
   This is the check the pre-commit path runs when a bundle, the zip, the manifest or the catalog is staged.

   Exit codes: 0 PASS, 1 FAIL, 2 NOT CHECKED. */

var fs = require('node:fs');
var GEN;
try { GEN = require('./generate-stix-manifest.js'); }
catch (e) { console.log('NOT CHECKED  ' + e.message + '. Run `npm ci` in tools/report-tooling.'); process.exit(2); }

var Z = require('./lib/stix-zip.js');
var gen = GEN.run({ dryRun: true });
if (gen.status === 'NOT CHECKED') { console.log('NOT CHECKED  ' + gen.reason); process.exit(2); }
var problems = gen.problems.slice();
if (gen.status !== 'FAIL') {
  var cur = null;
  try { cur = fs.readFileSync(GEN.MANIFEST, 'utf8'); } catch (e) { cur = null; }
  if (cur === null) { console.log('NOT CHECKED  stix/manifest.json is absent. Run `node generate-stix-manifest.js`.'); process.exit(2); }
  if (cur !== gen.text) problems.push('stix/manifest.json is stale against the bundles, the zip or the catalog. Run `node generate-stix-manifest.js`.');
}
var zr = Z.compare(require('node:path').dirname(GEN.MANIFEST), Z.ZIP_NAME);
if (zr.status === 'FAIL') zr.problems.forEach(function (p) { problems.push(p + '. Run `node generate-stix-manifest.js` (it rebuilds the zip).'); });
if (problems.length) {
  console.log('FAIL  ' + GEN.MANIFEST);
  problems.forEach(function (p) { console.log('   FAIL  ' + p); });
  process.exit(1);
}
if (zr.status === 'NOT CHECKED') { console.log('NOT CHECKED  the zip gate: ' + zr.reason); process.exit(2); }
console.log('PASS  ' + GEN.MANIFEST);
console.log('   note  ' + gen.count + ' bundles; zip gate: ' + zr.members + ' members byte-identical to ' + zr.bundles + ' stix/*.json bundles');
process.exit(0);

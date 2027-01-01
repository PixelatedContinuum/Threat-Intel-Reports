#!/usr/bin/env node
'use strict';

/* CLI for the proof-media source lint (T-0721 P4e; clips and players counted apart from P4f). Usage:
     node check-media.js <report index.md | folder> [--root <repo>] [--assets DIR]... [--silent-if-none]
   --root <repo>: the repo whose assets/ folder is always looked in (default: the checkout this script is in). It does not make a missing file a failure.
   --assets DIR: a folder laid out as the site lays its assets (DIR/assets/images/<slug>/file); repeatable. The --root
   repo's assets/ folder is always looked in too. With no --assets, a file not found there is counted as not read (NOT CHECKED, exit 2), not a
   failure: nothing said where the files are. With --assets, a file found nowhere FAILS. A report whose checks all ran is PASS (exit 0); a check
   that applies and was not performed (no ffprobe, no files to read) is NOT CHECKED (exit 2), never PASS.
   --silent-if-none: a report with no media at all (no include, no screenshot figure of this kind) prints nothing and exits 0, so new-report-gates.sh
   adds a row for a report that has media and leaves the output of one that has none exactly as it was.
   Prints one verdict line and the denominators; exit 0 PASS, 1 FAIL, 2 NOT CHECKED (the report could not be read, or a check that applies was not performed). */

var fs = require('node:fs');
var path = require('node:path');
var CM = require('./lib/check-media.js');

var args = process.argv.slice(2), file = null, dirs = [], silent = false, root = path.join(__dirname, '..', '..');
for (var i = 0; i < args.length; i++) {
  if (args[i] === '--root') {
    root = args[++i];
    if (!root || root.startsWith('--')) { console.log('NOT CHECKED  --root takes a repo folder'); process.exit(2); }
  } else if (args[i] === '--assets') dirs.push(args[++i]); else if (args[i] === '--silent-if-none') silent = true; else if (!file) file = args[i];
}
if (!file) { console.log('NOT CHECKED  usage: node check-media.js <report index.md | folder> [--root <repo>] [--assets DIR]...'); process.exit(2); }
if (fs.existsSync(file) && fs.statSync(file).isDirectory()) file = path.join(file, 'index.md');
var md;
try { md = fs.readFileSync(file, 'utf8'); } catch (e) { console.log('NOT CHECKED  cannot read ' + file + ': ' + e.message); process.exit(2); }

var r = CM.check(md, { assetDirs: dirs, fallbackDirs: [root] });
var c = r.counts;
if (silent && r.status === 'PASS' && c.media === 0) process.exit(0);
if (r.status === 'NOT CHECKED') r.notes.unshift('NOT CHECKED, not PASS: ' + c.notRead.length + ' check(s) that apply were not performed (listed below)');
console.log(r.status + '  media in ' + file + ' (' + r.kind + '): ' + c.videos + ' video figure(s) (' + c.clips + ' inline clip, ' + c.players + ' full player), ' + c.pairs + ' before/after pair(s), ' + c.screenshots + ' screenshot figure(s); ' + c.files + ' file(s) read, ' + Math.round(c.bytes / 1024) + ' KB' +
  (r.problems.length ? '; ' + r.problems.length + ' problem(s)' : '') + (r.warnings.length ? '; ' + r.warnings.length + ' warning(s)' : ''));
r.problems.forEach(function (p) { console.log('   FAIL  ' + p); });
r.warnings.forEach(function (w) { console.log('   WARN  ' + w); });
r.notes.forEach(function (n) { console.log('   note  ' + n); });
process.exit(r.status === 'PASS' ? 0 : r.status === 'FAIL' ? 1 : 2);

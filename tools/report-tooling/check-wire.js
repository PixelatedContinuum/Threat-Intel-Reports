#!/usr/bin/env node
'use strict';

/* CLI for the wire gate. Reads the two data files and the page sources, prints
   one verdict per check, then ends with exactly one machine line:

     WIRE-VERDICT page=<PASS|FAIL|NOT_CHECKED> data=<PASS|FAIL|NOT_CHECKED> stale=<PASS|FAIL|NOT_CHECKED>

   `page` is the page, its templates, the two feeds, the Details files and
   custom.scss, plus an out-of-range VEDAS value in wire.yml (the Vulnerabilities
   tab draws it: the build must fail and wire.yml must be kept); `data` is every
   other check on the values in wire.yml; `stale` is the age check alone. The exit code is the worst of the three: 0 PASS, 1 FAIL,
   2 NOT CHECKED (a FAIL outranks a NOT CHECKED). A workflow reads the line, not
   the prose above it (T-0603 A5, S32).

   Missing dependencies are NOT CHECKED with the remedy named, never a pass. A
   fresh clone has no node_modules, and a gate that silently passed in that state
   would be worse than one that plainly did not run. */

var path = require('node:path');
var fs = require('node:fs');
var cp = require('node:child_process');

var ROOT = path.join(__dirname, '..', '..');
var WIRE = path.join(ROOT, '_data', 'wire.yml');
var SOURCES = path.join(ROOT, '_data', 'wire-sources.yml');
/* T-1160: /wire/ is the hub; the rows, filters and explanations live on the three pages
   under it. The page gate reads all four, and the template corpus it checks is the four
   plus every wire-* include they name (lib/check-wire.js wireCorpus). */
var PAGES = ['wire/index.md', 'wire/headlines.md', 'wire/nkevs.md', 'wire/cves.md']
  .map(function (f) { return { name: f, path: path.join(ROOT, f) }; });
var INCLUDES = path.join(ROOT, '_includes');
var SCSS = path.join(ROOT, 'assets', 'css', 'custom.scss');
var FEED = path.join(ROOT, 'wire', 'cves.xml');
var VULNS_FEED = path.join(ROOT, 'wire', 'vulns.xml');
// T-0532 part S: the Details file page pair, the row include they share, the renderer.
var DETAILS_NKEV = path.join(ROOT, 'wire', 'details-nkev.json');
var DETAILS_CVES = path.join(ROOT, 'wire', 'details-cves.json');
var DETAILS_ROW_INCLUDE = path.join(ROOT, '_includes', 'wire-details-row.html');
var DETAILS_JS = path.join(ROOT, 'assets', 'js', 'wire-details.js');
/* T-0651: the Wire agent feed (wire/agent/*.json) and its three feed includes, held to
   the same jsonify rule. T-0842 (card R8-01): the JSON half is derived from the
   directory rather than a hardcoded six, so a seventh file the exporter writes is
   checked instead of silently sitting outside the gate; an unreadable wire/agent/ is
   a NOT CHECKED row in the details loop below, never a pass. */
var AGENT_DIR = path.join(ROOT, 'wire', 'agent');
var agentJson = null;
try {
  agentJson = fs.readdirSync(AGENT_DIR).filter(function (n) { return /\.json$/.test(n); }).sort();
} catch (e) {
  agentJson = null; // absent or unreadable: nothing about the agent feed was verified
}
var AGENT_FILES = (agentJson || []).map(function (f) { return ['wire/agent/' + f, path.join(AGENT_DIR, f)]; })
  .concat([['_includes/wire-agent-row.html', path.join(ROOT, '_includes', 'wire-agent-row.html')], ['_includes/wire-agent-brief.html', path.join(ROOT, '_includes', 'wire-agent-brief.html')], ['_includes/wire-agent-select.html', path.join(ROOT, '_includes', 'wire-agent-select.html')]]);

var yaml, CW;
try {
  yaml = require('js-yaml');
  CW = require('./lib/check-wire.js');
} catch (e) {
  console.log('NOT CHECKED  ' + e.message +
    '. Run `npm ci` in tools/report-tooling, then re-run this gate.');
  console.log('WIRE-VERDICT page=NOT_CHECKED data=NOT_CHECKED stale=NOT_CHECKED');
  process.exit(2);
}

// Worst class wins: FAIL, then NOT CHECKED, then PASS.
function worst(list) {
  if (list.indexOf('FAIL') >= 0) return 'FAIL';
  if (list.indexOf('NOT CHECKED') >= 0) return 'NOT CHECKED';
  return 'PASS';
}
function tag(v) { return v.replace(' ', '_'); }
function finish(page, data, stale) {
  console.log('WIRE-VERDICT page=' + tag(page) + ' data=' + tag(data) + ' stale=' + tag(stale));
  var w = worst([page, data, stale]);
  process.exit(w === 'PASS' ? 0 : (w === 'FAIL' ? 1 : 2));
}

/* A crash in a check is a gate defect, not a verdict about the page: say so on the machine line
   too, so a reader of the last line never sees a stack trace and a stale exit code 1. */
process.on('uncaughtException', function (e) {
  console.log('NOT CHECKED  the gate itself threw: ' + (e && e.stack ? e.stack.split('\n')[0] : e));
  console.log('WIRE-VERDICT page=NOT_CHECKED data=NOT_CHECKED stale=NOT_CHECKED');
  process.exit(2);
});

function load(p) {
  try { return yaml.load(fs.readFileSync(p, 'utf8')); }
  catch (e) { return null; }
}
function readOr(p) {
  try { return fs.readFileSync(p, 'utf8'); } catch (e) { return null; }
}

/* What origin holds, which is the only thing that can say whether an old local
   wire.yml means a stopped generator or just a checkout nobody pulled.

   The authoritative copy is `wire.yml` at the tip of origin/wire-data: the
   generator force-pushes one orphan commit there every 15 minutes, and the Pages
   workflow (.github/workflows/pages.yml) copies it into _data/ at build time.
   origin/main:_data/wire.yml is the pre-cutover location and is read as a
   fallback so this gate keeps working during the transition and on a clone
   that predates it. Returns null on any failure, and null means unknown,
   never healthy.

   Set WIRE_GATE_NO_FETCH=1 to read the refs already in the clone without going
   to the network, which is what a CI job on a fresh clone wants (the workflow
   fetches wire-data itself, then runs this). */
function remoteWire() {
  if (!process.env.WIRE_GATE_NO_FETCH) {
    try {
      cp.execFileSync('git', ['fetch', 'origin', '--quiet',
        '+refs/heads/main:refs/remotes/origin/main',
        '+refs/heads/wire-data:refs/remotes/origin/wire-data'],
        { cwd: ROOT, stdio: 'ignore', timeout: 30000 });
    } catch (e) {
      // wire-data may not exist yet; fall back to fetching main alone before giving up.
      try {
        cp.execFileSync('git', ['fetch', 'origin', 'main', '--quiet'],
          { cwd: ROOT, stdio: 'ignore', timeout: 30000 });
      } catch (e2) {
        return null; // offline, no remote, or an auth prompt: origin is unknown
      }
    }
  }
  var refs = ['origin/wire-data:wire.yml', 'origin/main:_data/wire.yml'];
  for (var i = 0; i < refs.length; i++) {
    try {
      var out = cp.execFileSync('git', ['show', refs[i]],
        { cwd: ROOT, encoding: 'utf8', timeout: 30000, maxBuffer: 32 * 1024 * 1024,
          stdio: ['ignore', 'pipe', 'ignore'] });   // a missing ref is expected, not news
      var m = /^generated_at:[ \t]*(\S+)/m.exec(out);
      if (m) return { generated_at: m[1], ref: refs[i] };
    } catch (e) {
      // ref absent in this clone; try the next
    }
  }
  return null;
}

var doc = load(WIRE);
var srcDoc = load(SOURCES);
var sources = srcDoc && srcDoc.sources ? srcDoc.sources : null;

if (!srcDoc) {
  console.log('note: could not read ' + SOURCES +
    ', so unclassified sources cannot be reported');
}

var r = CW.check(doc, sources, Date.now(), remoteWire());

/* A data NOT CHECKED no longer ends the run: the page, feeds, CSS and Details files do not need
   wire.yml, and skipping them hid a broken page behind a missing file (T-0603 wire-3). */
if (r.status === 'NOT CHECKED') {
  console.log('NOT CHECKED  ' + r.reason);
} else {
  var head = r.status + '  ' + WIRE;
  if (r.counts) {
    head += '  (' + r.counts.total + ' items: ' + r.counts.research +
      ' research, ' + r.counts.news + ' news, ' + r.counts.vuln + ' vuln digest; ' +
      r.counts.vulns + ' nKEV rows, ' + r.counts.cves + ' CVEs rows)';
  }
  console.log(head);

  r.problems.forEach(function (p) { console.log('   FAIL  ' + p); });
  if (r.warnings.length) {
    console.log('   WARN  unclassified source(s), add to _data/wire-sources.yml: ' +
      r.warnings.join(', '));
  }
  // Never FAIL lines: a Vulnerabilities-tab fault must not take the headlines down with it.
  (r.vulnWarnings || []).forEach(function (w) { console.log('   WARN  vulns: ' + w); });
  (r.cveWarnings || []).forEach(function (w) { console.log('   WARN  cves: ' + w); });
}

/* The data is only half of it. The page decides how each row's day is derived,
   and the day filter is only correct while that derivation happens once. */
var pageSources = PAGES.map(function (pg) {
  return { name: pg.name, src: readOr(pg.path) };
});
var missingPages = pageSources.filter(function (pg) { return pg.src === null; });
var includes = {};
// Every wire-* include on disk: the page gate follows the chain the page actually names, and a
// name it needs that is not here is NOT CHECKED there (review F4).
var incNames = [];
try { incNames = fs.readdirSync(INCLUDES).filter(function (n) { return /^wire-.*\.html$/.test(n); }); } catch (e) { incNames = []; }
incNames.forEach(function (n) {
  try { includes[n] = fs.readFileSync(path.join(INCLUDES, n), 'utf8'); } catch (e) { /* left absent: the page gate says NOT CHECKED */ }
});
/* T-0842 (card R8-01): the agent HTML pages are page roots too: the include walk in
   checkPage starts from each wire/agent/*.html and wire/agent/detail/*.html, so the
   four includes only they name meet the same escape walk and pins the row templates
   meet. A page that could not be read is a NOT CHECKED problem line, never a silent
   pass, and an unreadable wire/agent/ says so once for the whole surface. */
var agentPages = agentJson === null
  ? [{ name: 'wire/agent/', src: null }]
  : fs.readdirSync(AGENT_DIR).filter(function (n) { return /\.html$/.test(n); }).sort()
      .map(function (n) { return { name: 'wire/agent/' + n, src: readOr(path.join(AGENT_DIR, n)) }; });
try {
  agentPages = agentPages.concat(fs.readdirSync(path.join(AGENT_DIR, 'detail')).sort().map(function (n) {
    return { name: 'wire/agent/detail/' + n, src: readOr(path.join(AGENT_DIR, 'detail', n)) };
  }));
} catch (e) {
  agentPages.push({ name: 'wire/agent/detail/', src: null }); // unreadable: NOT CHECKED row, never a pass
}
var p = missingPages.length
  ? { status: 'NOT CHECKED', reason: missingPages.map(function (pg) { return pg.name; }).join(', ') +
      ' cannot be read, so the Wire page surface was not verified (one of its page files is missing).',
      problems: [] }
  : CW.checkPage(pageSources.map(function (pg) { return pg.src; }), includes, agentPages);
var pageCorpus = missingPages.length ? null : CW.wireCorpus(pageSources.map(function (pg) { return pg.src; }).join('\n'), includes);
console.log(p.status + '  ' + PAGES.map(function (pg) { return pg.name; }).join(', ') +
  (p.status === 'PASS' ? '  (day derived once, cache-bust present, the split-out templates checked)' : ''));
if (p.reason) console.log('   ' + p.reason);
p.problems.forEach(function (x) { console.log('   FAIL  ' + x); });

/* The tab CSS: the no-:has fallback is a property of the whole rule block. */
var scssSrc = null;
try { scssSrc = fs.readFileSync(SCSS, 'utf8'); } catch (e) { scssSrc = null; }
var feedSrc = null;
try { feedSrc = fs.readFileSync(FEED, 'utf8'); } catch (e) { feedSrc = null; }
var fd = CW.checkCvesFeed(feedSrc);
console.log(fd.status + '  ' + FEED + (fd.status === 'PASS' ? '  (every output escaped, sources and the cve.now score note present)' : ''));
if (fd.reason) console.log('   ' + fd.reason);
fd.problems.forEach(function (x) { console.log('   FAIL  ' + x); });
var vf = null;
try { vf = fs.readFileSync(VULNS_FEED, 'utf8'); } catch (e) { vf = null; }
var fvn = CW.checkVulnsFeed(vf);
console.log(fvn.status + '  ' + VULNS_FEED + (fvn.status === 'PASS' ? '  (every output escaped for XML)' : ''));
if (fvn.reason) console.log('   ' + fvn.reason);
fvn.problems.forEach(function (x) { console.log('   FAIL  ' + x); });
var tc = CW.checkTabCss(scssSrc);
console.log(tc.status + '  ' + SCSS + (tc.status === 'PASS' ? '  (every tab-hiding rule is a :has() rule)' : ''));
if (tc.reason) console.log('   ' + tc.reason);
tc.problems.forEach(function (x) { console.log('   FAIL  ' + x); });

/* The Details surface (T-0532 part S): the two JSON pages and the row include they
   share are held to jsonify for every value; the renderer to no markup sink; the
   page to the toggles, the wrapper and the versioned data-details URLs. */
var detailsChecks = [
  ['wire/details-nkev.json', CW.checkDetailsJsonPage(readOr(DETAILS_NKEV)), '(every value emitted through jsonify)'],
  ['wire/details-cves.json', CW.checkDetailsJsonPage(readOr(DETAILS_CVES)), '(every value emitted through jsonify)'],
  ['_includes/wire-details-row.html', CW.checkDetailsJsonPage(readOr(DETAILS_ROW_INCLUDE)), '(every value emitted through jsonify)'],
  ['assets/js/wire-details.js', CW.checkDetailsScript(readOr(DETAILS_JS)), '(text nodes and validated hrefs only)'],
  ['page: Details structure', CW.checkDetailsPage(pageCorpus), '(nKEV and CVEs toggles first in the row, none on headlines, the wrapper filter item, versioned data-details)']
].concat(agentJson === null ? [['wire/agent/ (the directory)', { status: 'NOT CHECKED',
      reason: 'wire/agent/ is absent or unreadable, so no agent JSON page was verified.', problems: [] }]] : [])
  .concat(AGENT_FILES.map(function (a) { return [a[0], CW.checkDetailsJsonPage(readOr(a[1])), '(every value emitted through jsonify)']; }));
var pageStatuses = [p.status, tc.status, fd.status, fvn.status, r.valuePage];
detailsChecks.forEach(function (c) {
  console.log(c[1].status + '  ' + c[0] + (c[1].status === 'PASS' ? '  ' + c[2] : ''));
  if (c[1].reason) console.log('   ' + c[1].reason);
  c[1].problems.forEach(function (x) { console.log('   FAIL  ' + x); });
  pageStatuses.push(c[1].status);
});

finish(worst(pageStatuses), r.data, r.stale);

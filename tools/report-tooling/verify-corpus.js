'use strict';

/* Sweeps every published report through the real gate.

   This exists because a term added to _data/glossary.yml applies to all
   published reports the moment it is committed, with no per-report review. The
   per-report gate covers new reports; only a sweep covers a glossary edit.

   Reports PASS, FAIL, or NOT CHECKED per report and never folds the third into
   the first. A run that checked nothing says so and exits 2. */

var path = require('node:path');
var fs = require('node:fs');

var CR = require('./check-report.js');
var SD = require('./lib/sweep-detections.js');
var JSDOM = require('jsdom').JSDOM;

var BASE = (process.env.HL_SITE_BASE || 'https://the-hunters-ledger.com').replace(/\/+$/, '');
var ROOT = path.join(__dirname, '..', '..');
var REPORTS_DIR = path.join(ROOT, 'reports');
var CATALOG = path.join(ROOT, '_data', 'catalog.yml');

/* The corpus is every report DIRECTORY, not every catalog entry.

   Those two sets differ, and the difference is load-bearing. A report published
   preview-style is live at its URL but deliberately commented out of
   _data/catalog.yml so it stays off the listing pages. Defining the corpus from
   the catalog would silently skip exactly those reports, and they carry the
   glossary and the strip like any other, so a mark landing inside a rule body
   on one of them is just as visible to whoever holds the link.

   Silently narrowing coverage while printing a clean summary is the failure this
   whole tool exists to catch, so the unlisted ones are swept and named. */
function reportSlugs() {
  return fs.readdirSync(REPORTS_DIR, { withFileTypes: true })
    .filter(function (e) {
      return e.isDirectory() && fs.existsSync(path.join(REPORTS_DIR, e.name, 'index.md'));
    })
    .map(function (e) { return e.name; })
    .sort();
}

/* A report's URL is its front-matter permalink, not its folder name. The 18
   reports migrated in T-0603 kept their old nested addresses (the Arsenal-237
   sub-reports sit at /reports/arsenal-237-new-files/<name>/ and
   /reports/arsenal-237/<name>/), so a URL built from the folder 404s and the
   sweep reports a live page as NOT CHECKED. Fall back to the folder only when
   the front matter carries no permalink. */
function reportPath(folder) {
  var src = fs.readFileSync(path.join(REPORTS_DIR, folder, 'index.md'), 'utf8');
  var fm = /^---\r?\n([\s\S]*?)\r?\n---/.exec(src);
  var m = fm && /^permalink:\s*["']?([^"'\s]+)["']?\s*$/m.exec(fm[1]);
  return m ? m[1] : '/reports/' + folder + '/';
}

// Uncommented entries only, so a preview report reads as unlisted rather than listed.
function listedPaths() {
  var src = fs.readFileSync(CATALOG, 'utf8');
  var out = {};
  var re = /^[^#\n]*?\breport_url:\s*(\S+)\s*$/gm;
  var m;
  while ((m = re.exec(src))) out[m[1].replace(/^["']|["']$/g, '')] = true;
  return out;
}

function pad(s, n) { return String(s).padEnd(n); }

/* A problem list prints at most ten lines, and the suppressed remainder is a
   printed count, never a silence: an unlabelled cap reads as complete output. */
function printProblems(problems) {
  (problems || []).slice(0, 10).forEach(function (p) { console.log('  ' + p); });
  if (problems && problems.length > 10) {
    console.log('  10 shown, ' + (problems.length - 10) + ' more problem(s) not printed');
  }
}

if (require.main === module) (async function () {
  var slugs, listed;
  try {
    slugs = reportSlugs();
  } catch (e) {
    console.log('NOT CHECKED  could not enumerate ' + REPORTS_DIR + ': ' + e.message);
    process.exit(2);
  }
  try {
    listed = listedPaths();
  } catch (e) {
    // A missing catalog costs the listed/unlisted split, not the sweep itself.
    listed = null;
    console.log('note: could not read ' + CATALOG + ' (' + e.message +
      '), so the listed/unlisted split is unavailable');
  }

  if (!slugs.length) {
    console.log('NOT CHECKED  no report directories found under ' + REPORTS_DIR +
      ', so this run verified nothing');
    process.exit(2);
  }

  var paths = slugs.map(reportPath);
  var urls = paths.map(function (p) { return BASE + p; });
  var unlisted = listed
    ? paths.filter(function (p) { return !listed[p]; })
    : [];

  console.log('Sweeping ' + urls.length + ' reports at ' + BASE);
  if (listed) {
    console.log(Object.keys(listed).length + ' listed in the catalog, ' +
      unlisted.length + ' live but unlisted' +
      (unlisted.length ? ': ' + unlisted.join(', ') : ''));
  }
  console.log('');

  var counts = { PASS: 0, FAIL: 0, 'NOT CHECKED': 0 };
  var glossCounts = { PASS: 0, FAIL: 0, 'NOT CHECKED': 0 };
  var figCounts = { PASS: 0, FAIL: 0, 'NOT CHECKED': 0 };
  var figEntries = 0, figChips = 0, figSilent = 0;
  var tierCounts = { PASS: 0, FAIL: 0, 'NOT CHECKED': 0 };
  var tierMarked = 0, tierSilent = 0;
  /* The tab marking is a column of its own (build-contract.md "Checks"). It is
     read from the same fetched page as every other verdict here, so it says
     what the LIVE corpus carries rather than what the markdown on disk asks
     for: a report whose source is tagged but whose deploy is stale shows as
     untagged, which is the truth about the page a reader gets. */
  var tabCounts = { PASS: 0, FAIL: 0, 'NOT CHECKED': 0 };
  var tabbedReports = 0, tabSections = 0;
  var techniques = 0, unmapped = 0, marks = 0, tables = 0;
  var attention = [];

  for (var i = 0; i < urls.length; i++) {
    var r = await CR.checkUrl(urls[i]);
    counts[r.status] = (counts[r.status] || 0) + 1;

    var g = r.glossary || { status: 'NOT CHECKED', reason: 'no glossary verdict recorded' };
    glossCounts[g.status] = (glossCounts[g.status] || 0) + 1;

    var fnv = r.figureNav || { status: 'NOT CHECKED', reason: 'no figure-nav verdict recorded' };
    figCounts[fnv.status] = (figCounts[fnv.status] || 0) + 1;
    figEntries += fnv.entries || 0;
    figChips += fnv.chips || 0;
    if (fnv.status === 'PASS' && !fnv.entries) figSilent++;

    var tv = r.tiers || { status: 'NOT CHECKED', reason: 'no tier verdict recorded' };
    tierCounts[tv.status] = (tierCounts[tv.status] || 0) + 1;
    tierMarked += tv.marked || 0;
    if (tv.status === 'PASS' && !tv.marked) tierSilent++;

    var tb = r.tabs || { status: 'NOT CHECKED', reason: 'no tab verdict recorded',
                         tagged: 0, unmarked: 0, byTab: {} };
    tabCounts[tb.status] = (tabCounts[tb.status] || 0) + 1;
    var tabsUsed = Object.keys(tb.byTab || {}).filter(function (t) { return tb.byTab[t] > 0; }).length;
    if (tb.tagged) { tabbedReports++; tabSections += tb.tagged; }

    techniques += r.techniques || 0;
    unmapped += r.unmapped || 0;
    tables += r.tables || 0;
    marks += g.marks || 0;

    var slug = urls[i].replace(BASE, '');
    /* `untagged` is a fact with the same standing as a count: it says the page
       carries no tab markup, not that the column could not be read. A read that
       failed says so in words instead. */
    var tabCell = tb.status === 'NOT CHECKED' ? 'tabs NOT CHECKED'
      : tb.status === 'FAIL' ? 'tabs FAIL ' + (tb.problems || []).length + ' problem(s)'
      : tb.tagged ? 'tabs ' + tb.tagged + 's/' + tabsUsed + 't' : 'untagged';
    var tail = r.status === 'NOT CHECKED' ? r.reason
      : (r.tables || 0) + 't ' + (r.techniques || 0) + 'tech ' + (g.marks || 0) + 'gloss ' + tabCell +
        (g.status === 'PASS' ? '' : '  glossary ' + g.status);
    console.log(pad(r.status, 12) + pad(slug, 62) + tail);

    if (r.status !== 'PASS') attention.push(slug + ': ' + ((r.problems || []).join('; ') || r.reason));
    if (g.status === 'NOT CHECKED') attention.push(slug + ': glossary NOT CHECKED, ' + g.reason);
    if (fnv.status === 'NOT CHECKED') attention.push(slug + ': figure-nav NOT CHECKED, ' + fnv.reason);
    if (fnv.status === 'FAIL') attention.push(slug + ': figure-nav FAIL, ' + (fnv.problems || []).join('; '));
    if (tv.status === 'NOT CHECKED') attention.push(slug + ': tiers NOT CHECKED, ' + tv.reason);
    if (tv.status === 'FAIL') attention.push(slug + ': tiers FAIL, ' + (tv.problems || []).join('; '));
    if (tb.status === 'NOT CHECKED') attention.push(slug + ': tabs NOT CHECKED, ' + tb.reason);
    if (tb.status === 'FAIL') attention.push(slug + ': tabs FAIL, ' + (tb.problems || []).join('; '));
  }

  // Source side: is the manifest consistent with the markdown it came from?
  var det = SD.sweepSource();
  console.log('');
  console.log('== detection manifest (source) ==');
  console.log(det.status.padEnd(12) + det.files + ' files, ' + det.rules +
    ' rules, ' + det.xref + ' cross-referenced');
  if (det.reason) console.log('  reason: ' + det.reason);
  printProblems(det.problems);

  // Page side: does it still describe what kramdown actually rendered?
  var live = await SD.sweepRendered(BASE, JSDOM);
  console.log('');
  console.log('== detection manifest (rendered pages) ==');
  console.log(live.status.padEnd(12) + live.pages + ' pages, ' + live.bound +
    ' rules bound, ' + live.xref + ' cross-referenced, ' + live.mismatched + ' mismatched');
  if (live.reason) console.log('  reason: ' + live.reason);
  printProblems(live.problems);

  console.log('\n== corpus ==');
  console.log('reports checked      ' + urls.length +
    (listed ? ' (' + (urls.length - unlisted.length) + ' listed, ' +
      unlisted.length + ' live but unlisted)' : ''));
  console.log('PASS / FAIL / NOT CHECKED   ' + counts.PASS + ' / ' + counts.FAIL +
    ' / ' + counts['NOT CHECKED']);
  console.log('glossary P/F/NC      ' + glossCounts.PASS + ' / ' + glossCounts.FAIL +
    ' / ' + glossCounts['NOT CHECKED']);
  console.log('mapping tables       ' + tables);
  console.log('techniques           ' + techniques);
  console.log('unmapped techniques  ' + unmapped);
  console.log('glossary marks       ' + marks);
  console.log('figure-nav P/F/NC    ' + figCounts.PASS + ' / ' + figCounts.FAIL +
    ' / ' + figCounts['NOT CHECKED']);
  console.log('figure-nav declared  ' + figEntries + ' figures, ' + figChips + ' chips');
  // Printed as a COUNT, never as silence. "chips everywhere" and "chips nowhere
  // and nothing complained" must not look identical in this summary.
  console.log('reports declaring 0  ' + figSilent);
  console.log('tiers P/F/NC         ' + tierCounts.PASS + ' / ' + tierCounts.FAIL +
    ' / ' + tierCounts['NOT CHECKED']);
  console.log('sections marked      ' + tierMarked);
  // A count, never a silence, for the same reason as the figure-nav line above.
  console.log('reports unmarked     ' + tierSilent);
  console.log('tabs P/F/NC          ' + tabCounts.PASS + ' / ' + tabCounts.FAIL +
    ' / ' + tabCounts['NOT CHECKED']);
  console.log('tabbed reports       ' + tabbedReports + ' of ' + urls.length +
    ', ' + tabSections + ' tagged sections');

  if (attention.length) {
    console.log('\n== needs attention ==');
    attention.forEach(function (a) { console.log('  ' + a); });
  }

  // FAIL outranks NOT CHECKED, because a real defect is more urgent than an
  // unverified report, but neither can ever exit 0.
  if (counts.FAIL || figCounts.FAIL || tierCounts.FAIL || tabCounts.FAIL ||
      det.status === 'FAIL' || live.status === 'FAIL') process.exit(1);
  if (counts['NOT CHECKED'] || glossCounts['NOT CHECKED'] || figCounts['NOT CHECKED'] ||
      tierCounts['NOT CHECKED'] || tabCounts['NOT CHECKED'] ||
      det.status === 'NOT CHECKED' || live.status === 'NOT CHECKED') process.exit(2);
  process.exit(0);
})();

module.exports = { printProblems: printProblems };

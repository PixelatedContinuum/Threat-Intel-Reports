#!/usr/bin/env node
'use strict';

/* Drives a published report in a real browser.

   Three claim-matrix rows sat at NO GATE with the same sentence in different
   clothes: nothing proves the glossary tooltip renders, that a figure-nav chip
   click scrolls and opens the teardown it points at, or that the register switch
   hides a section and its TOC entry. All three are BUILT BY JAVASCRIPT AT
   RUNTIME: a fetched report contains no `.hl-viewswitch` and no `.hl-fignav` at
   all, only the tier markers and figures they are built from: so every check
   that reads fetched HTML is looking at the inputs and calling them the output.

   jsdom cannot close the gap either: it has no layout, so every rect is zero,
   which is exactly what defeated the glossary's edge-flip measurement.

   Exit 0 PASS, 1 FAIL, 2 NOT CHECKED. A missing browser, an unreachable site or
   a report that carries none of the machinery is NOT CHECKED with the reason
   named, never a pass.

   Run: node check-browser-report.js [slug] [--shots <dir>] [--md <report.md>]
        `--md` must be followed by a path: with none it is a usage error (exit 2),
        never a silent fallback to the site or vault copy (fix round 2, D4).
   Env: HL_CHROME, HL_SITE_BASE */

var path = require('node:path');
var fs = require('node:fs');
var https = require('node:https');

var ROOT = path.join(__dirname, '..', '..');
var BASE = (process.env.HL_SITE_BASE || 'https://the-hunters-ledger.com').replace(/\/+$/, '');

var args = process.argv.slice(2);
var shotsDir = null;
var si = args.indexOf('--shots');
if (si > -1) { shotsDir = args[si + 1]; args.splice(si, 2); }
var mdArg = null;
var mi = args.indexOf('--md');
if (mi > -1) {
  mdArg = args[mi + 1];
  /* `--md` as the last argument used to leave mdArg undefined, the truthiness
     test at readAuthored fell through, and the gate compared against whichever
     copy happened to resolve instead of the file the caller named (review 2,
     A11). A named file that is not named is a usage error. */
  if (!mdArg || /^--/.test(mdArg)) {
    console.log('usage: node check-browser-report.js [slug] [--shots <dir>] [--md <report.md>]');
    console.log('NOT CHECKED  --md was given with no path after it, so the file the caller ' +
      'meant to compare against is unknown; nothing was compared.');
    process.exit(2);
  }
  args.splice(mi, 2);
}
var slug = args[0] || null;

function notChecked(reason) {
  console.log('NOT CHECKED  ' + reason);
  process.exit(2);
}

var CDP, SERVER, TRIAGE, yaml, KS, CTABS, BOXFIT, GLOSS, CHRONO_FIXTURE;
try {
  CDP = require('./lib/cdp.js');
  SERVER = require('./lib/page-server.js');
  TRIAGE = require('./lib/console-triage.js');
  yaml = require('js-yaml');
  KS = require('./lib/kramdown-slug.js');
  CTABS = require('./check-tabs.js');
  BOXFIT = require('./lib/box-fit.js');
  GLOSS = require('./lib/gloss-target.js');
  CHRONO_FIXTURE = require('./lib/chronology-fixture.js');
} catch (e) {
  notChecked(e.message + '. Run `npm ci` in tools/report-tooling, then re-run.');
}

/* T-1082 r1 F4: the tactic names come from _data/attack_shapes.json. A missing or invalid file is NOT CHECKED (exit 2), as the header
   promises for every gate input, never an uncaught exit 1 at load. */
var ATTACK_SHAPES, ATTACK_TACTICS;
try {
  ATTACK_SHAPES = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', '_data', 'attack_shapes.json'), 'utf8'));
  if (!ATTACK_SHAPES || !Array.isArray(ATTACK_SHAPES.tactics) || !ATTACK_SHAPES.tactics.length ||
      !ATTACK_SHAPES.aliases || typeof ATTACK_SHAPES.aliases !== 'object') {
    throw new Error('it has no tactics list or aliases object');
  }
  ATTACK_TACTICS = ATTACK_SHAPES.tactics.concat(Object.keys(ATTACK_SHAPES.aliases));
} catch (e) {
  notChecked('_data/attack_shapes.json could not be read (' + String((e && e.message) || e).split('\n')[0] + '), so the ATT&CK tactic names the strip row measures against are unknown; nothing was measured.');
}

/* T-1106: https for the live site; http only for 127.0.0.1 / localhost, so a local build of unpushed markup can be judged (any other http base is refused with its reason). */
function fetchText(url) {
  return new Promise(function (resolve, reject) {
    var problem = SERVER.baseProblem(BASE);
    if (problem) return reject(new Error(problem));
    SERVER.transportFor(BASE).get(url, { headers: { 'user-agent': 'hl-browser-check' } }, function (res) {
      if (res.statusCode !== 200) {
        res.resume();
        return reject(new Error(url + ' returned HTTP ' + res.statusCode));
      }
      var b = '';
      res.setEncoding('utf8');
      res.on('data', function (d) { b += d; });
      res.on('end', function () { resolve(b); });
    }).on('error', reject);
  });
}

/* Pick a report that actually exercises ALL of the machinery, not merely the
   first in the catalog.

   A report with no tier markers lets every register-switch check pass by finding
   nothing to hide, and a report that declares no figure_nav turns three chip
   checks into NOT CHECKED. Measured 2026-12-01: 21 of the 66 reports declare
   figure_nav and all 66 carry tier markers, so one with both is easy to find
   and is the only kind that verifies anything. Scoring prefers both, then
   depth. */
function pickSlug() {
  if (slug) return slug;
  var cat;
  try {
    cat = yaml.load(fs.readFileSync(path.join(ROOT, '_data', 'catalog.yml'), 'utf8'));
  } catch (e) { return null; }
  /* Array first, explicitly. Every Array has an `entries` METHOD, so the
     familiar `(cat && cat.entries) || cat` yields a function for a bare array
     and silently selects nothing. See lib/download-targets.js for the full note.
     _data/catalog.yml is a mapping with an `entries:` key, which is why this
     shape has worked. */
  var entries = Array.isArray(cat) ? cat
    : (cat && Array.isArray(cat.entries) ? cat.entries : []);
  var best = null, bestScore = -1;
  entries.forEach(function (e) {
    if (!e || !e.report_url) return;
    var s = String(e.report_url).replace(/^\/reports\//, '').replace(/\/$/, '');
    var md = path.join(ROOT, 'reports', s, 'index.md');
    if (!fs.existsSync(md)) return;
    var text = fs.readFileSync(md, 'utf8');
    var tiers = (text.match(/hl-tier-/g) || []).length;
    if (!tiers) return;
    // Carrying figure_nav is worth more than any amount of extra depth.
    var score = tiers + (/^figure_nav:/m.test(text) ? 10000 : 0);
    if (score > bestScore) { bestScore = score; best = s; }
  });
  return best;
}

/* ---------- the authored report (fix rounds 1 and 2) ----------

   The tabbed page cannot be its own expectation. At 8a44adf the gate took the
   expected section list and order from the page's own `--rv-order` blocks, so a
   section deleted from the source (round-1 mutant 1) and two sections swapped in
   the source (mutant 2) both PASSed 51/51: the page agreed with itself. The
   authored markdown is the record of what the report says, so the expected
   sections, their order, every h2/h3 id, every heading's text and every h3's
   parent section are read from it.

   RESOLUTION ORDER (fix round 2, D3): `--md <path>` when given, then THE VAULT
   COPY `threat-intel-vault/reports/<slug>/index.md`, then this checkout's site
   copy `reports/<slug>/index.md`. The vault copy is the authored record the site
   copy is built from, so it wins: the round-2 review (A8) showed that a markdown
   copy which had already lost a section compared clean against the page built
   from it. The site copy is used only when no vault copy exists (a slug
   with no vault copy, such as `zerotrace-74-0-42-25-20260316`), and the authored line says `expectation from the site
   copy; no vault copy` so that is visible rather than assumed.

   When BOTH copies exist their bodies must agree line for line, front matter and
   the `{: .hl-tab-…}` lines stripped from each (the vault copy carries tags the
   site copy may not yet): a copy-stage loss is invisible to a page built from the
   same copy, so the gate FAILs naming the first differing line.

   Every row that depends on the authored report is NOT CHECKED when no markdown
   resolves, never satisfied from the page's own sections (fix round 2, D2). */

var TAB_IAL_LINE = /^\s*\{:\s*\.hl-tab-[a-z]+\s*\}\s*$/;

function reportPaths(s) {
  return {
    site: path.join(ROOT, 'reports', s, 'index.md'),
    vault: path.join(ROOT, '..', '..', 'threat-intel-vault', 'reports', s, 'index.md')
  };
}

function splitFrontMatter(md) {
  var text = String(md);
  var m = text.match(/^---\r?\n[\s\S]*?\r?\n---[ \t]*(?:\r?\n|$)/);
  if (!m) return { body: text, offset: 0 };
  return { body: text.slice(m[0].length), offset: (m[0].match(/\n/g) || []).length };
}

/* The body as numbered lines, with the two things that legitimately differ
   between the site copy and the vault copy removed: the front matter and the
   `{: .hl-tab-…}` line under each heading. Trailing whitespace is not content;
   everything else is compared byte for byte. */
function bodyLines(md) {
  var fm = splitFrontMatter(md);
  var out = [];
  String(fm.body).split(/\r?\n/).forEach(function (line, i) {
    if (TAB_IAL_LINE.test(line)) return;
    out.push({ line: fm.offset + i + 1, text: line.replace(/\s+$/, '') });
  });
  return out;
}

function firstBodyDifference(siteLines, vaultLines) {
  var n = Math.max(siteLines.length, vaultLines.length);
  for (var i = 0; i < n; i++) {
    var s = siteLines[i] ? siteLines[i].text : undefined;
    var v = vaultLines[i] ? vaultLines[i].text : undefined;
    if (s === v) continue;
    return {
      bodyLine: i + 1,
      siteLine: siteLines[i] ? siteLines[i].line : null,
      vaultLine: vaultLines[i] ? vaultLines[i].line : null,
      site: s,
      vault: v
    };
  }
  return null;
}

/* Both sides of a heading-text comparison go through the same normaliser:
   kramdown renders inline constructs to text and converts straight quotes to
   typographic ones, so "the Bank's Own Proxy" in the markdown and "the Bank’s
   Own Proxy" on the page are the same heading. Formatting is what this drops;
   the words, digits and punctuation have to survive it unchanged. */
var TYPOGRAPHIC = {
  '\u2018': "'", '\u2019': "'", '\u201a': "'", '\u201b': "'",
  '\u201c': '"', '\u201d': '"', '\u201e': '"', '\u201f': '"',
  '\u2013': '-', '\u2014': '-', '\u2026': '...', '\u00a0': ' '
};

function normaliseHeadingText(s) {
  var t = String(s == null ? '' : s);
  t = t.replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1');   // image -> its alt text
  t = t.replace(/\[([^\]]*)\]\([^)]*\)/g, '$1');     // link -> its label
  t = t.replace(/\[([^\]]*)\]\[[^\]]*\]/g, '$1');    // reference link -> label
  t = t.replace(/\[\^[^\]]*\]/g, '');                // footnote marker
  t = t.replace(/`([^`]*)`/g, '$1');                 // inline code -> its text
  t = t.replace(/<[^>]+>/g, '');                     // inline html
  t = t.replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/__([^_]+)__/g, '$1')
    .replace(/\*([^*]+)\*/g, '$1');
  t = t.replace(/(^|[\s(])_([^_]+)_(?=[\s).,;:!?]|$)/g, '$1$2');
  t = t.replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'");
  t = t.replace(/[\u2018\u2019\u201a\u201b\u201c\u201d\u201e\u201f\u2013\u2014\u2026\u00a0]/g,
    function (c) { return TYPOGRAPHIC[c]; });
  return t.replace(/\s+/g, ' ').trim();
}

function readAuthored(s) {
  var where = reportPaths(s);
  var chosen = null, source = null, note = '';
  if (mdArg) {
    if (!fs.existsSync(mdArg)) return { path: mdArg, source: 'md', error: 'the --md file does not exist' };
    chosen = mdArg; source = 'md';
    note = 'expectation from --md ' + mdArg;
  } else if (fs.existsSync(where.vault)) {
    chosen = where.vault; source = 'vault';
    note = 'expectation from the vault copy ' + where.vault;
  } else if (fs.existsSync(where.site)) {
    chosen = where.site; source = 'site';
    note = 'expectation from the site copy; no vault copy';
  } else {
    return {
      path: null, source: null,
      error: 'no report markdown found (--md, the vault copy or reports/' + s + '/index.md)'
    };
  }

  var md;
  try { md = fs.readFileSync(chosen, 'utf8'); }
  catch (e) { return { path: chosen, source: source, error: 'could not be read: ' + e.message }; }

  /* The site copy against the vault copy, when both are present. An explicit
     --md is a deliberate choice of a different file (the probes point it at a
     doctored copy on purpose), so it never enters this comparison. */
  var compare = null;
  if (source === 'vault' && fs.existsSync(where.site)) {
    var siteMd = null, siteError = null;
    try { siteMd = fs.readFileSync(where.site, 'utf8'); }
    catch (e) { siteError = e.message; }
    compare = siteError
      ? { readable: false, error: siteError, sitePath: where.site, vaultPath: where.vault, diff: null }
      : {
        readable: true, sitePath: where.site, vaultPath: where.vault,
        diff: firstBodyDifference(bodyLines(siteMd), bodyLines(md))
      };
    if (compare.diff) {
      note += '; the site copy DIFFERS at body line ' + compare.diff.bodyLine;
    } else if (compare.readable) {
      note += '; the site copy matches it';
    }
  }

  var all = KS.headings(md);
  var h2 = all.filter(function (h) { return h.level === 2; });
  var ids = all.filter(function (h) { return h.level === 2 || h.level === 3; });
  var scan = CTABS.scanMarkdown(md);
  var tabs = null;
  var anyTab = scan.headings.some(function (h) { return !!h.tab; });
  if (anyTab && scan.headings.length === h2.length) {
    tabs = {};
    scan.headings.forEach(function (h, i) { if (h.tab) tabs[h2[i].slug] = h.tab; });
  }
  /* Which section each h3 sits in, taken in document order: the authored h3
     belongs to the nearest preceding h2 (D8). */
  var parents = {};
  var currentH2 = null;
  all.forEach(function (h) {
    if (h.level === 2) { currentH2 = h.slug; return; }
    if (h.level === 3 && currentH2) parents[h.slug] = currentH2;
  });
  var text = {};
  ids.forEach(function (h) { text[h.slug] = h.text; });
  return {
    path: chosen,
    source: source,
    note: note,
    sitePath: where.site,
    vaultPath: where.vault,
    compare: compare,
    h2: h2.map(function (h) { return h.slug; }),
    ids: ids.map(function (h) { return h.slug; }),
    text: text,
    parents: parents,
    tabs: tabs,
    sections: scan.headings.map(function (h, i) {
      return { text: h.text, tab: h.tab || null, id: h2[i] ? h2[i].slug : null };
    })
  };
}

function firstAuthoredIdForTab(authored, token) {
  if (!authored || !authored.tabs) return null;
  for (var i = 0; i < authored.h2.length; i++) {
    if (authored.tabs[authored.h2[i]] === token) return authored.h2[i];
  }
  return null;
}

function countOf(list, value) {
  return list.filter(function (x) { return x === value; }).length;
}

/* The first place two ordered lists disagree, named, so a swapped or moved
   section reports the two ids rather than a bare count. */
function firstOrderDifference(expected, actual) {
  var n = Math.max(expected.length, actual.length);
  for (var i = 0; i < n; i++) {
    if (expected[i] !== actual[i]) {
      return 'first difference at position ' + (i + 1) + ': the report has "' +
        (expected[i] === undefined ? '(nothing)' : expected[i]) + '", the page has "' +
        (actual[i] === undefined ? '(nothing)' : actual[i]) + '"';
    }
  }
  return null;
}

var results = [];
/* A row whose name starts "NOT CHECKED" could not measure what it names. It is printed as NOT CHECKED (never "FAIL NOT
   CHECKED"), counted apart from FAIL, and on its own it ends the run at exit 2 (T-0500.1.9, dry-run finding F6). */
function check(name, pass, detail) {
  var na = !pass && /^NOT APPLICABLE/.test(name);
  var nc = !pass && !na && /^NOT CHECKED/.test(name);
  results.push({ name: name, pass: pass, notChecked: nc, notApplicable: na });
  console.log('   ' + (pass ? 'PASS  ' : na ? 'NOT APPLICABLE  ' : nc ? 'NOT CHECKED  ' : 'FAIL  ') + (na ? name.replace(/^NOT APPLICABLE:?\s*/, '') : nc ? name.replace(/^NOT CHECKED:?\s*/, '') : name));
  if (detail) console.log('         ' + detail);
}
/* The end of the run, pure so a test can drive each exit: a FAIL beats a NOT CHECKED, a NOT CHECKED beats a PASS.
   T-0721 P4d: a row named "NOT APPLICABLE ..." is a row that has no meaning for this kind of report (a vulnerability research report has no
   Attack chain tab). It is a fourth state: it is not a PASS (it is not counted in `pass`), not a FAIL and not a NOT CHECKED (nothing was left
   unmeasured that should have been measured), and it never moves the exit code. It stays in `total`, so the denominator is every row printed. */
function summarise(rows) {
  var failed = rows.filter(function (r) { return !r.pass; });
  var na = failed.filter(function (r) { return /^NOT APPLICABLE/.test(r.name); }).length;
  var nc = failed.filter(function (r) { return /^NOT CHECKED/.test(r.name); }).length;
  var fail = failed.length - nc - na;
  return { total: rows.length, pass: rows.length - failed.length, fail: fail, notChecked: nc, notApplicable: na,
    label: fail ? 'FAIL' : (nc ? 'NOT CHECKED' : 'PASS'), exit: fail ? 1 : (nc ? 2 : 0) };
}

/* ---------- tabbed reports (design-v4 check 5.4, section 4a) ----------

   A tabbed page retires the register switch (E3), so the five register
   assertions above are replaced here rather than added to: on a tabbed page the
   switch does not exist, and the checks that would find it absent would fail a
   page that is working exactly as designed. The layout emits the tab class from
   kramdown onto each h2, so the FETCHED html says which kind of page this is
   before any browser sees it. An untabbed page takes the old branch untouched:
   that is the control, and its verdict lines are diffed before/after a change
   to this file.

   Every assertion below reads the built DOM through lib/cdp.js. The tab bar,
   panels and views are built by hl-report-tabs.js at runtime, so a check that
   read the fetched HTML would be reading the inputs and calling them output.

   THE REPORT IS THE EXPECTATION, NOT THE PAGE (fix rounds 1 and 2). The expected
   section list, its order, every h2/h3 id, every heading's text, every h3's
   parent section and every section's tab come from the authored markdown
   (`--md`, else the vault copy, else the site copy), never from the page's own
   `--rv-order` or its DOM: at 8a44adf a section deleted from the source and two
   sections swapped in the source both PASSed, because the gate compared the page
   with itself. When no markdown resolves, every row that depends on it (sections,
   ids, order, print, deep links, tab assignment, heading text, h3 parents) is
   NOT CHECKED with that reason; none of them is satisfied from the page. The
   deep-link sampler reads each panel's first `h2` without an `[id]` filter and
   FAILs when that heading has no id, rather than skipping to the next heading
   that has one.

   NOTHING LOST, NOTHING HIDDEN, NOTHING MOVED (fix round 2, D5 to D8). The page
   may not lose a section from view (one-page mode must paint every authored h2
   and every block up to the next h2: no display:none, no visibility
   hidden/collapse, no zero opacity on it or an ancestor, no zero-sized box, not
   moved outside the document), may not move a section into another tab (the
   `hl-tab-` line under each h2 says which panel its heading must be in), may not
   rename a heading while keeping its id (authored text against page text), and
   may not move an h3 into another section (authored parent against page parent).
   Closed `<details>` bodies are exempt from the render check, as in
   check-report-text.js: the reader opens the teardown. */

var TAB_TOKENS = ['overview', 'victims', 'chain', 'timeline', 'attribution', 'indicators', 'confidence'];
/* T-0721 P4c: a vulnerability research report has its own six tokens (hl-report-tabs.js VULN_TOKENS, check-tabs.js). The two vocabularies do not mix;
   the kind is the one whose vulnerability-only token a page carries. `orderedTokens` puts a set of present tokens in its kind's fixed order, and
   `ALL_TAB_TOKENS` is every token either kind has, for reading what a page built or a report tagged. */
var VULN_TAB_TOKENS = ['overview', 'defend', 'findings', 'method', 'disclosure', 'confidence'];
var ALL_TAB_TOKENS = TAB_TOKENS.concat(['findings', 'defend', 'method', 'disclosure']);
function orderedTokens(present) {
  var vuln = ['findings', 'defend', 'method', 'disclosure'].some(function (t) { return present.indexOf(t) !== -1; });
  return (vuln ? VULN_TAB_TOKENS : TAB_TOKENS).filter(function (t) { return present.indexOf(t) !== -1; });
}
/* T-0500.1.9: a report builds only the tabs that hold a section, so the rows below loop over the tabs THE PAGE BUILT
   (read once in tabbedChecks), not over the seven the pilot has. Whether those are the right tabs is its own two rows:
   "every tab the page builds holds a section" and "the page builds the tabs the report tags". */
var LIVE_TOKENS = null;
function liveTokens() { return LIVE_TOKENS || TAB_TOKENS; }
function firstTab() { return liveTokens()[0]; }
/* a second tab for the rows that must start from a different tab than the one they select: Attack chain when the report has it */
function otherTab() { var l = liveTokens(); return l.indexOf('chain') >= 0 && l[0] !== 'chain' ? 'chain' : (l[1] || l[0]); }
/* Where the Sections-menu row starts, and what it must see before and after. With two or more tabs it starts on another tab.
   With one tab there is none, so it starts in one-page mode, where no tab is selected: the click must then select the tab. */
/* T-0500.1.11 (b1fix): a step may only use a tab the page BUILT. hasTab asks the built set (liveTokens); clickToggle clicks a view's
   toggle only if it is in the page and returns whether it did, so a missing control is a reported row and never a thrown error that
   ends the whole gate (inkognito tags no timeline section and the fixture step clicked #hl-rv-toggle-timeline: "click target not present"). */
function hasTab(token) { return liveTokens().indexOf(token) >= 0; }
async function clickToggle(page, token) {
  if (!(await page.evaluate('!!document.getElementById("hl-rv-toggle-' + token + '")'))) return false;
  await page.click('#hl-rv-toggle-' + token);
  return true;
}
function menuStartHash(first, other) { return first === other ? '#one-page' : '#tab-' + other; }
function menuSelectVerdict(beforeId, afterId, first, other) {
  var expectedBefore = first === other ? null : 'tabbtn-' + other;
  return afterId === 'tabbtn-' + first && (beforeId || null) === expectedBefore;
}
function rowTabs() { var a = firstTab(), b = otherTab(); return a === b ? [a] : [a, b]; }
/* T-0721 P4d: the two kinds of report have two tab vocabularies (hl-report-tabs.js THREAT_TOKENS and VULN_TOKENS), and several rows read the tab that holds
   one KIND of content, not a fixed tab id: the chronology (the Date / Observation table and its timeline figure) and the detection guidance (the rule-count
   sentence and its figure). A threat report keeps them in `timeline` and `indicators`; a vulnerability research report keeps them in `disclosure` and `defend`
   (the page script's CHRON and IND, hl-report-tabs.js). The kind is read the way the page reads it: one vulnerability-only token in the tabs the page built
   makes it that kind. A row with no meaning for a kind (the Attack chain rows on a report with no Attack chain tab by definition) reports NOT APPLICABLE
   with its reason, never PASS. `emptyFrom` and `emptyTo` are the tab whose sections the "no tab without a section" control moves and the tab it moves them to. */
var VULN_ONLY_TOKENS = ['findings', 'defend', 'method', 'disclosure'];
var KIND_TABS = {
  threat: { kind: 'threat', vuln: false, label: 'a threat report', ind: 'indicators', chron: 'timeline', chronName: 'Timeline', emptyFrom: 'timeline', emptyTo: 'chain' },
  vuln: { kind: 'vuln', vuln: true, label: 'a vulnerability research report', ind: 'defend', chron: 'disclosure', chronName: 'Disclosure', emptyFrom: 'disclosure', emptyTo: 'method' }
};
function kindOfTokens(list) { return VULN_ONLY_TOKENS.some(function (t) { return list.indexOf(t) !== -1; }) ? 'vuln' : 'threat'; }
function kindTabs() { return KIND_TABS[kindOfTokens(liveTokens())]; }
function isVulnKind() { return kindTabs().vuln; }
function indTab() { return kindTabs().ind; }
function chronTab() { return kindTabs().chron; }
/* One NOT APPLICABLE row: the name as the threat row has it, and why this kind has no such row. */
function notApplicableRow(name, reason) { check('NOT APPLICABLE: ' + name, false, reason); }
/* T-0721 P7b: three rows measure a feature a report may legitimately not have, and each read NOT CHECKED when the page showed none, so a
   report that never had the feature could not pass the publish driver. NOT APPLICABLE is decided here from the report's SOURCE (or, for the
   teardown id, from every teardown on the page), never from the row failing to find its subject on the page being judged:

     figure-nav chips   the source front matter declares no `figure_nav` key (check-figure-nav.js and the layout read the same key; a key
                        that is present, even empty, is a declaration).
     glossary marks     a mark is not authored: assets/js/glossary.js creates one at runtime wherever a term of _data/glossary.yml (a term or
                        one of its aliases, with the term's case rule) occurs in prose. The source therefore carries no mark only when NO
                        surface of any term occurs anywhere in its body. That scan is wider than the page's own exclusions on purpose (it
                        counts a surface inside code, a heading or a link), so a source that holds a surface the page excluded stays NOT
                        CHECKED, never NOT APPLICABLE. It uses the page module's own buildMatchers, so the two cannot drift.
     id in a teardown   no `details` element of the report (open or closed, source or generated) holds an element with an id, or has one.

   The other side of each is unchanged and tested (test/p7b-not-applicable.test.js): a declared figure_nav with no chip row, a source that
   holds a term surface with no mark on the page, a teardown that holds an id but could not be exercised, and a source that could not be
   read, all stay NOT CHECKED with their own reason. */
function frontMatterOf(md) {
  var m = String(md).match(/^---\r?\n[\s\S]*?\r?\n---[ \t]*(?:\r?\n|$)/);
  return m ? m[0] : '';
}
var GLOSSARY_MODULE = null, GLOSSARY_MODULE_WHY = null;
try { GLOSSARY_MODULE = require(path.join(ROOT, 'assets', 'js', 'glossary.js')); } catch (e) { GLOSSARY_MODULE_WHY = String((e && e.message) || e).split('\n')[0]; }
if (GLOSSARY_MODULE && typeof GLOSSARY_MODULE.buildMatchers !== 'function') { GLOSSARY_MODULE = null; GLOSSARY_MODULE_WHY = 'assets/js/glossary.js exports no buildMatchers'; }
/* What the source declares. `terms` is the parsed _data/glossary.yml (or null when it could not be read: then the glossary answer is
   unknown and the row stays NOT CHECKED). Returns { figureNav, glossary: { terms, surfaces, hits: [..] } | null, why }. */
function sourceDeclarations(md, terms, glossaryModule) {
  var fm = frontMatterOf(md);
  var out = { figureNav: /^figure_nav:/m.test(fm), glossary: null, why: null };
  var G = glossaryModule === undefined ? GLOSSARY_MODULE : glossaryModule;
  if (!G) { out.why = 'the glossary module did not load' + (GLOSSARY_MODULE_WHY ? ': ' + GLOSSARY_MODULE_WHY : ''); return out; }
  if (!Array.isArray(terms) || !terms.length) { out.why = 'the glossary term file is empty or unreadable'; return out; }
  var body = String(md).slice(fm.length);
  var matchers = G.buildMatchers(terms), hits = [];
  matchers.forEach(function (m) { if (m.re.test(body) && hits.indexOf(m.entry.term) === -1) hits.push(m.entry.term); });
  out.glossary = { terms: terms.length, surfaces: matchers.length, hits: hits };
  return out;
}
function loadGlossaryTerms() {
  try { return yaml.load(fs.readFileSync(path.join(ROOT, '_data', 'glossary.yml'), 'utf8')); } catch (e) { return null; }
}
/* The markdown the page was built from, resolved the way readAuthored resolves it, or null. */
function resolveSourceMd(s) {
  if (mdArg) return fs.existsSync(mdArg) ? mdArg : null;
  var w = reportPaths(s);
  if (fs.existsSync(w.vault)) return w.vault;
  if (fs.existsSync(w.site)) return w.site;
  return null;
}
function readSourceDeclarations(s) {
  var p = resolveSourceMd(s);
  if (!p) return { path: null, why: 'no report markdown resolved (--md, the vault copy or reports/' + s + '/index.md)' };
  var md;
  try { md = fs.readFileSync(p, 'utf8'); } catch (e) { return { path: p, why: 'the report markdown could not be read: ' + e.message }; }
  var d = sourceDeclarations(md, loadGlossaryTerms());
  d.path = p;
  return d;
}
/* Each returns { na: bool, reason }: na true is a NOT APPLICABLE row, false a NOT CHECKED row, both with the reason printed. */
function figureNavRowVerdict(decl, figures) {
  if (!decl || typeof decl.figureNav !== 'boolean') return { na: false, reason: figures + ' figures present but no chip row was built, and the report source could not be read to tell whether it declares figure_nav' + (decl && decl.why ? ' (' + decl.why + ')' : '') };
  if (!decl.figureNav) return { na: true, reason: 'the front matter of ' + decl.path + ' declares no figure_nav, and only a report that declares it gets a chip row (' + figures + ' figures on the page)' };
  /* T-0721 P7c: the source DECLARES figure_nav and the page built no chip row: a page defect, a FAIL (fail: true), not "could not run". */
  return { na: false, fail: true, reason: figures + ' figures present but no chip row was built; the source declares figure_nav (' + decl.path + '), so a chip row was expected' };
}
function glossaryRowVerdict(decl) {
  if (!decl || !decl.glossary) return { na: false, reason: 'no .hl-gloss elements were created, so the tooltip could not be exercised; whether the source carries a glossary term could not be read (' + ((decl && decl.why) || 'no source') + ')' };
  var g = decl.glossary;
  if (!g.hits.length) return { na: true, reason: 'a mark is created at runtime from _data/glossary.yml, and no term or alias of its ' + g.terms + ' terms (' + g.surfaces + ' surfaces) occurs anywhere in ' + decl.path + ', so there is no mark to create and no tooltip to exercise' };
  return { na: false, reason: 'no .hl-gloss elements were created, so the tooltip could not be exercised, but the source holds ' + g.hits.length + ' glossary term(s) (' + g.hits.slice(0, 5).join(', ') + (g.hits.length > 5 ? ', ...' : '') + '), so a mark was expected unless the page excluded every one' };
}
/* In the page: how many `details` the report has and how many of them hold or are an id. */
var TEARDOWN_IDS_EXPR = '(function(){var ds=[].slice.call(document.querySelectorAll(".hl-rv-source details,.hl-post-content details")),seen=[],n=0,w=0,c=0;' +
  'ds.forEach(function(d){if(seen.indexOf(d)>=0)return;seen.push(d);n++;if(d.id||d.querySelector("[id]")){w++;if(!d.open)c++;}});' +
  'return {details:n,withId:w,closedWithId:c};})()';
/* The closed teardown the reveal check navigates to: the first closed <details> (source teardowns first) that holds an id, as a descendant
   OR as its own id (T-0721 P7c: hl-imodes-card, hl-capaxes-card are cards with their own id; TEARDOWN_IDS_EXPR counts them, so the pick
   must too). Returns {id, token, cls, source, own} or null. */
var TEARDOWN_PICK_EXPR = '(function(){var lists=[".hl-rv-source details:not([open])",".hl-post-content details:not([open])"];' +
  'for(var l=0;l<lists.length;l++){var ds=document.querySelectorAll(lists[l]);' +
  'for(var i=0;i<ds.length;i++){var own=!!ds[i].id;var e=own?ds[i]:ds[i].querySelector("[id]");if(!e)continue;' +
  'var p=e.closest(".hl-rv-panel");' +
  'return {id:e.id,token:p?p.id.replace(/^tab-/,""):null,cls:String(ds[i].className||""),source:l===0,own:own};}}' +
  'return null;})()';
/* Every closed <details> that carries its OWN id, in either list, once (T-0721 P7c): the reveal check navigates to each, not only to the first pick. */
var TEARDOWN_OWN_IDS_EXPR = '(function(){var ds=[].slice.call(document.querySelectorAll(".hl-rv-source details:not([open]),.hl-post-content details:not([open])")),out=[];' +
  'ds.forEach(function(d){if(!d.id)return;var p=d.closest(".hl-rv-panel");out.push({id:d.id,token:p?p.id.replace(/^tab-/,""):null,cls:String(d.className||"")});});' +
  'return out;})()';
function teardownIdRowVerdict(t) {
  if (!t || typeof t.details !== 'number') return { na: false, reason: 'the report\'s teardowns could not be counted, so the reveal path was not exercised' };
  if (t.withId === 0) return { na: true, reason: t.details ? 'none of the report\'s ' + t.details + ' <details> element(s) (its teardowns and any the page generated) holds an element id, so there is no id to link to inside one' : 'the report has no teardown at all' };
  return { na: false, reason: t.withId + ' of ' + t.details + ' <details> element(s) hold an id (' + t.closedWithId + ' closed), but none could be exercised as a closed teardown with an id, so the reveal path was not exercised' };
}
/* failName: the row's name when the verdict is a FAIL (a plain name, so check() prints FAIL and the exit code moves). */
function verdictRow(name, v, failName) { if (v.na) notApplicableRow(name, v.reason); else if (v.fail) check(failName || name, false, v.reason); else check('NOT CHECKED: ' + name, false, v.reason); }
function noThreatTabReason(what) { return 'a vulnerability research report has no ' + what + ' by definition (its tabs are overview, defend, findings, method, disclosure and confidence), so there is nothing for this row to measure'; }
/* What each dashboard view reads, mirrored from hl-report-tabs.js on purpose and read from the report's own SOURCE tables
   (never from the view), so a page whose view dropped a table it should have read cannot excuse itself. J5 (Joseph, 2026-10-30):
   a table or sentence shape is a SHOULD; a report without it gets the "view unavailable" notice, and that is not a failure. */
var SHAPE_SPECS = {
  victims: [/Organisation|Organization|Victim/i, /Grade/i],
  chain: [/^Stage$/i, /What.*did/i],
  timeline: [/^Date|^Time|^When/i, /Observation|Event/i],
  attribution: [/Hypothesis/i, /stands|Assessment/i],
  indicators: [/^Indicator/i, /Action/i],
  confidence: [/Claim|Judgment/i, /Confidence/i, /change/i]
};
/* T-0500.1.11 (legacy table shapes): the shapes a report written before the tabbed layout uses for the same four views. A view reads its
   SHAPE_SPECS table first and, when the report has none, the first table of its SHAPE_ALT; mirrored from hl-report-tabs.js on purpose. */
var SHAPE_ALT = {
  chain: [/^Stage$|^Phase$/i, /What.*(does|happens)/i],
  attribution: [/Hypothesis/i, /Verdict|Consistency|Likelihood|Ruling|Why/i],
  confidence: [/Claim|Judgment|Finding/i, /Confidence/i]
};
var SHAPE_NEED = {
  overview: 'a victim grade, procedure, risk, detection, indicator or dated chronology source to count',
  victims: 'an Organisation / Grade table',
  chain: 'a Stage / What the operator did table',
  timeline: 'a Date / Observation chronology table',
  attribution: 'a Hypothesis / Where it stands table',
  indicators: 'an Indicator / Action table',
  confidence: 'a Claim / Confidence / What would change it table'
};
var SHAPES = null;
/* T-0637: a report with front matter `figures: inline` puts its figures in the text and builds no generated view band. Set in tabbedChecks from the page class; every row
   that asserts the dashboard has an inline branch, and a page without the class takes the old branch untouched. */
var INLINE = false;
/* 4a's four mobile sizes plus the desktop one 5.4 names. Order matters only for
   the log; 812x375 is a landscape phone and gets the tablet layout. */
var TAB_VIEWPORTS = [
  [1280, 900, 'desktop'],
  [768, 1024, 'tablet'],
  [812, 375, 'landscape phone'],
  [390, 844, 'phone'],
  [360, 800, 'small phone']
];

function isTabbedHtml(html) {
  var tags = String(html).match(/<h2[^>]*>/g) || [];
  return tags.some(function (t) { return /class="[^"]*\bhl-tab-[a-z]/.test(t); });
}

async function setViewport(page, width, height) {
  /* The same emulation Playwright's `newContext({viewport, hasTouch})` uses for
     a resized desktop viewport: metrics override, touch on, mobile layout off.
     `mobile: true` would change how the viewport meta is applied and would not
     be the thing part 1 was verified against. */
  await page.send('Emulation.setDeviceMetricsOverride', {
    width: width, height: height, deviceScaleFactor: 1, mobile: false
  });
  await page.send('Emulation.setTouchEmulationEnabled', {
    enabled: width < 1024, maxTouchPoints: 5
  });
  await CDP.sleep(150);
}

async function gotoAndWait(page, url) {
  await page.send('Page.navigate', { url: url });
  var ready = await page.waitFor('.hl-rv-ready', 8000);
  await CDP.sleep(150);
  return ready;
}

/* One expression for the page-level horizontal-scroll gate.

   `documentElement.scrollWidth` alone is not enough here: the theme sets
   `html { overflow-x: clip }`, which keeps scrollWidth equal to the viewport
   while a too-wide element is silently cut off. A clipped 900 px box is a worse
   defect than a scrollbar, so two facts are read:

   - canScroll: after scrolling right, did the document actually move?
   - escaped: how many painted elements extend past the viewport WITHOUT a
     horizontal scroll/clip ancestor between them and <body>. Elements inside a
     declared scroll box (`.hl-rv-source-table`, `.hl-rv-table-wrap`) are
     contained by design and are not counted; html's own clip is deliberately
     not treated as containment, or it would hide every overflow it causes.

   Both must be clean. */
var OVERFLOW_EXPR = '(function(){' +
  'var de=document.documentElement,client=de.clientWidth;' +
  'window.scrollTo(9999,window.scrollY);var sx=Math.round(window.scrollX);window.scrollTo(0,window.scrollY);' +
  'var escaped=[],all=document.body.querySelectorAll("*");' +
  'for(var i=0;i<all.length;i++){var e=all[i],r=e.getBoundingClientRect();' +
  'if(r.width<=0&&r.height<=0)continue;' +
  'if(r.right<=client+1&&r.left>=-1)continue;' +
  'var a=e.parentElement,clipped=false;' +
  'while(a&&a!==document.body){var c=getComputedStyle(a);' +
  'if(/auto|scroll|hidden|clip/.test(c.overflowX)){clipped=true;break}a=a.parentElement}' +
  'if(!clipped)escaped.push({tag:e.tagName,cls:String(e.className||"").slice(0,40),' +
  'left:Math.round(r.left),right:Math.round(r.right)});}' +
  'return {client:client,scrollW:de.scrollWidth,scrollX:sx,escaped:escaped.length,' +
  'first:escaped.slice(0,4)};})()';

/* Every authored section, rendered, in one-page mode (fix round 2, D5).

   The round-2 probes hid one section four ways and all four PASSed 53/53: the
   body under a `display:none` heading (x1), the block under `visibility:hidden`
   (x2), the block at `opacity:0` (x3), and the block moved to `left:-10000px`
   (x4). Each read only asked whether the heading had a box, so a section whose
   text the reader cannot see was counted as shown.

   So each `.hl-rv-source` block is measured as a whole -- its h2 and every
   sibling up to the next h2, which is exactly what the tab script put in one
   wrapper -- and every one of those elements must be painted:

   - display is not `none` on it or any ancestor (display does not inherit, so
     the walk is what catches a hidden wrapper);
   - its own computed `visibility` is neither `hidden` nor `collapse`
     (visibility DOES inherit, so the computed value already reflects the
     ancestors, and an explicit `visibility:visible` below a hidden ancestor is
     correctly not a defect);
   - the product of `opacity` up the chain is above 0 (opacity does not inherit);
   - it has a non-zero box, and it is not entirely outside the document's
     horizontal extent (a block parked at left:-10000px has right <= 0).

   Closed `<details>` bodies are exempt by construction: only the top-level
   blocks of a section are measured, and a closed teardown's own `<summary>` and
   box are rendered while its body is the reader's to open (check-report-text.js
   exempts the same nodes). Blocks are listed rather than sampled, because a
   gate that prints four of thirty-two failures is how the round-2 review found
   the overflow row hiding rows. */
var SECTION_RENDER_EXPR = '(function(){' +
  'var client=document.documentElement.clientWidth;' +
  'function why(el){' +
  'var out=[];' +
  'for(var a=el;a;a=a.parentElement){var cs=getComputedStyle(a);' +
  'var who=(a===el?"itself":a.tagName.toLowerCase()+(a.id?"#"+a.id:""));' +
  'if(cs.display==="none")out.push("display:none on "+who);}' +
  'var own=getComputedStyle(el);' +
  'if(own.visibility==="hidden"||own.visibility==="collapse")out.push("visibility:"+own.visibility);' +
  'var op=1;for(var b=el;b;b=b.parentElement){var c2=getComputedStyle(b);' +
  'op*=parseFloat(c2.opacity);if(!(op>0)){out.push("opacity "+c2.opacity+" on "+(b===el?"itself":b.tagName.toLowerCase()+(b.id?"#"+b.id:"")));break;}}' +
  'var r=el.getBoundingClientRect();' +
  'if(r.width<=0&&r.height<=0)out.push("no box (0x0)");' +
  'else if(r.right<=0||r.left>=client)out.push("outside the document horizontally ("+Math.round(r.left)+".."+Math.round(r.right)+" of 0.."+client+")");' +
  'return out;}' +
  'var out={client:client,sections:{},count:0};' +
  '[].slice.call(document.querySelectorAll(".hl-rv-source")).forEach(function(block){' +
  'var h=block.querySelector("h2");if(!h||!h.id)return;' +
  'var kids=[].slice.call(block.children),bad=[];' +
  'var inl=!!document.querySelector(".hl-figs-inline");' +
  'kids.forEach(function(el){if(el.matches("figure.hl-fig"))return;if(inl&&el.matches(".hl-rv-minibar-anchor,.hl-tbar-filters,.hl-facts-block")){out.generated=(out.generated||0)+1;return;}var rs=why(el);if(!rs.length)return;' +
  'bad.push((el===h?"heading":el.tagName.toLowerCase()+(el.className?"."+String(el.className).split(" ")[0]:""))+" ("+rs.join(", ")+")");});' +
  'out.count++;out.sections[h.id]={blocks:kids.length,bad:bad};});' +
  'return out;})()';


/* 44 px targets in chrome, measured the same way part 1 measured 1,562 of them:
   every rendered control inside a [data-rv-chrome] region plus the tab bar,
   with every dashboard fold opened first so a control cannot hide inside a
   closed <details>. getClientRects() is the visibility test, not computed
   display: a control in a hidden panel reports its own display as inline and
   would otherwise count as visible. */
function targetsExpr(token) {
  return '(function(){var t=' + JSON.stringify(token) + ';' +
    'var panel=document.getElementById("tab-"+t);' +
    'if(!panel)return null;' +
    'panel.querySelectorAll(".hl-rv-view details").forEach(function(d){d.open=true;});' +
    'var controls=[].slice.call(panel.querySelectorAll("[data-rv-chrome] :is(a,button,input,select,summary),[data-rv-chrome]:is(a,button,input,select,summary)"))' +
    '.concat([].slice.call(document.querySelectorAll(".hl-rv-bar :is(a,button)")));' +
    'var seen=new Set(),visible=[];' +
    'controls.forEach(function(e){if(seen.has(e))return;seen.add(e);' +
    'if(!e.getClientRects().length)return;' +
    'if(getComputedStyle(e).visibility==="hidden")return;visible.push(e);});' +
    'var small=visible.map(function(e){var r=e.getBoundingClientRect();' +
    'return {tag:e.tagName,cls:String(e.className||"").slice(0,40),' +
    'text:(e.textContent||"").trim().slice(0,40),w:Math.round(r.width),h:Math.round(r.height)};})' +
    '.filter(function(e){return e.w<43.99||e.h<43.99;});' +
    'return {count:visible.length,small:small.slice(0,8),smallCount:small.length};})()';
}

/* Design v6 (T-0500.1.7): nothing in chrome is set below 13 px. Joseph has complained about small
   text, and a mono micro-label is the easiest thing to let shrink, so the floor is measured on every
   tab, not assumed from the stylesheet. Every text node under the generated regions is read at its
   computed size: the tab bar, the header, the sponsor strip, the panel heads and every [data-rv-chrome]
   node in the tab (permalinks, table tools, the whole data view). Text drawn by CSS content (the
   SECTION nn label, DATA VIEW, the tab dots) is not a text node, so every element in those regions is
   also asked for its ::before and ::after. T-0556 w6a: the cover's hex texture (.c3-cover__tex, aria-hidden, script-filled decoration at 11 and 12 px) is the one
   named exclusion, by class, never by aria-hidden alone; every other text in the header stays measured (test/v6-gates.test.js plants a 11 px label beside a texture). The report's own prose is not measured here: it is the
   author's text and is set larger. getClientRects() decides visibility, as in the 44 px count. */
var CHROME_FLOOR_PX = 12.99;
function chromeTextExpr(token) {
  return '(function(t){var panel=document.getElementById("tab-"+t);if(!panel)return null;' +
    'panel.querySelectorAll(".hl-rv-view details").forEach(function(d){d.open=true;});' +
    'var roots=[].slice.call(document.querySelectorAll(".hl-rv-bar,.hl-post-header,.hl-rvsp"))' +
    '.concat([].slice.call(panel.querySelectorAll("[data-rv-chrome],.hl-rv-panel-head")));' +
    'var heads=[].slice.call(panel.querySelectorAll(".hl-rv-source > h2,.hl-rv-source.hl-rv-nohead"));' +
    'var seen=new Set(),count=0,small=[],pseudo=0;' +
    'function vis(el){return !!el&&el.getClientRects().length>0&&getComputedStyle(el).visibility!=="hidden";}' +
    'roots.forEach(function(root){var w=document.createTreeWalker(root,NodeFilter.SHOW_TEXT),n;' +
    'while((n=w.nextNode())){if(!/\\S/.test(n.nodeValue)||seen.has(n))continue;seen.add(n);' +
    'var el=n.parentElement;if(!vis(el)||el.closest(".c3-cover__tex"))continue;count++;var px=parseFloat(getComputedStyle(el).fontSize);' +
    'if(px<' + CHROME_FLOOR_PX + ')small.push({px:px,what:(n.nodeValue.trim()).slice(0,30),cls:String(el.className||el.tagName).slice(0,30)});}});' +
    'var els=[];roots.concat(heads).forEach(function(r){els.push(r);[].slice.call(r.querySelectorAll("*")).forEach(function(e){els.push(e);});});' +
    'var done=new Set();els.forEach(function(el){if(done.has(el))return;done.add(el);if(!vis(el)||el.closest(".c3-cover__tex"))return;' +
    '["::before","::after"].forEach(function(ps){var c=getComputedStyle(el,ps);' +
    'if(!c.content||c.content==="none"||c.content==="normal"||c.content==="\\"\\"")return;' +
    'if(c.display==="none")return;pseudo++;var px=parseFloat(c.fontSize);' +
    'if(px<' + CHROME_FLOOR_PX + ')small.push({px:px,what:ps+" "+c.content.slice(0,24),cls:String(el.className||el.tagName).slice(0,30)});});});' +
    'return {count:count,pseudo:pseudo,small:small.slice(0,8),smallCount:small.length};})(' + JSON.stringify(token) + ')';
}

/* The tab row, concept 3 (T-0556 w6a; it replaces the design D "filled accent chip with its own icon" rule, which pinned the look Joseph replaced).
   From 700 px the tabs are numbered text on a ruled line: every tab carries a number drawn by CSS (a counter in ::before), no tab shows an icon,
   and the selected tab, and only it, has one accent underline (an inset 2px bottom shadow) in the same accent as its number, with a label colour its
   idle neighbours do not have. Below 700 px the approved icon strip stays and has its own row (stripVerdict). */
/* T-0500.1.7.8 (finding 1): also return every background between the tab and the page, nearest first. In the concept 3 layout the
   tab is transparent and the bar behind it paints the fill, so the verdict composites the list and measures the selected tab's paint
   against it; a fill it cannot read leaves the row NOT CHECKED rather than a pass. */
var TAB_LOOK_EXPR = '(function(){function fills(el){var out=[],e=el;while(e){out.push(getComputedStyle(e).backgroundColor);e=e.parentElement;}return out;}' +
  'var tabs=[].slice.call(document.querySelectorAll("[role=tab]"));' +
  'return tabs.map(function(b){var c=getComputedStyle(b),bf=getComputedStyle(b,"::before"),ib=b.querySelector(".hl-rv-tab-icon");' +
  'return {id:b.id,selected:b.getAttribute("aria-selected")==="true",color:c.color,shadow:c.boxShadow,numContent:bf.content,numColor:bf.color,' +
  'iconShown:!!ib&&getComputedStyle(ib).display!=="none"&&ib.getBoundingClientRect().width>0,fills:fills(b)};});})()';
/* The one node-side colour parser: a computed rgb()/rgba() colour, or color(srgb r g b / a) with channels 0 to 1 (what Chrome serialises a
   color-mix() result as), as {r,g,b,a} with 0 to 255 channels, or null. The channels are read from the start of the string; `a` is null when
   what follows them does not close the colour properly. */
function cssRgb(c) {
  var s = String(c), k = 1, tail = /^(?:[,\s/]+([\d.]+%?))?\s*\)$/;
  var m = /^rgba?\(\s*([\d.]+)[,\s]+([\d.]+)[,\s]+([\d.]+)/.exec(s);
  if (!m) { m = /^color\(srgb\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)/.exec(s); k = 255; tail = /^(?:\s*\/\s*([\d.]+%?))?\s*\)$/; }
  if (!m) return null;
  var t = tail.exec(s.slice(m[0].length));
  var a = !t ? null : t[1] === undefined ? 1 : /%$/.test(t[1]) ? parseFloat(t[1]) / 100 : parseFloat(t[1]);
  return { r: m[1] * k, g: m[2] * k, b: m[3] * k, a: a };
}
/* cssRgb for a whole, well-formed colour only: null for anything else */
function rgbaOf(c) { var x = cssRgb(c); return x && x.a !== null ? x : null; }
/* the inset bottom shadow a tab uses as its underline: Chrome serialises it "rgb(88, 166, 255) 0px -2px 0px 0px inset" */
function tabUnderline(shadow) {
  var m = /^(rgba?\([^)]*\)|color\([^)]*\))\s+0px\s+(-?[\d.]+)px\s+0px(?:\s+0px)?\s+inset$/.exec(String(shadow || '').trim());
  return m ? { color: m[1], thick: Math.abs(parseFloat(m[2])) } : null;
}
/* T-0500.1.7.8 (finding 1): the opaque fill a tab is painted on, from the list TAB_LOOK_EXPR returns (nearest first).
   Nothing opaque in the list means the paint cannot be measured, and the row says NOT CHECKED (null). */
function tabFill(fills) {
  if (!fills || !fills.length) return null;
  var base = { r: 0, g: 0, b: 0 }, opaque = false;
  for (var i = fills.length - 1; i >= 0; i--) {   /* farthest first: a nearer layer paints over the ones behind it */
    var c = rgbaOf(fills[i]);
    if (!c || c.a <= 0) continue;
    var a = Math.min(1, c.a);
    base = { r: c.r * a + base.r * (1 - a), g: c.g * a + base.g * (1 - a), b: c.b * a + base.b * (1 - a) };
    if (a >= 1) opaque = true;
  }
  return opaque ? base : null;   /* every layer was translucent: there is no known fill to measure against */
}
function relLum(c) {
  function ch(v) { v = v / 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); }
  return 0.2126 * ch(c.r) + 0.7152 * ch(c.g) + 0.0722 * ch(c.b);
}
/* WCAG 2.x contrast of a foreground (a computed CSS colour, translucent allowed, laid over the fill) against an opaque fill */
function tabContrast(fg, fill) {
  var c = rgbaOf(fg);
  if (!c || !fill) return null;
  var a = Math.min(1, Math.max(0, c.a));
  var over = { r: c.r * a + fill.r * (1 - a), g: c.g * a + fill.g * (1 - a), b: c.b * a + fill.b * (1 - a) };
  var l1 = relLum(over), l2 = relLum(fill);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}
function rgbText(f) { return 'rgb(' + Math.round(f.r) + ', ' + Math.round(f.g) + ', ' + Math.round(f.b) + ')'; }
var TAB_PAINT_FLOOR = 3;   /* WCAG 1.4.11 non-text contrast, and the large-text floor: a selected tab's label is 16-17px bold */
function tabLookVerdict(tabs) {
  if (!tabs || tabs.length < 1) return { notChecked: true, ok: false, detail: 'no tab was rendered, so nothing could be measured' };
  var why = [];
  var numbered = function (t) { var c = String(t.numContent || ''); return c !== '' && c !== 'none' && c !== 'normal' && c !== '""'; };
  tabs.forEach(function (t) { if (!numbered(t)) why.push(t.id + ' carries no number'); if (t.iconShown) why.push(t.id + ' still shows an icon'); });
  var sel = tabs.filter(function (t) { return t.selected; }), idle = tabs.filter(function (t) { return !t.selected; });
  var u = null;
  if (sel.length !== 1) why.push(sel.length + ' tabs selected');
  else {
    u = tabUnderline(sel[0].shadow);
    if (!u || u.thick < 1.99 || u.thick > 4) why.push('the selected tab has no accent underline of 2 to 4 px (box-shadow ' + sel[0].shadow + ')');
    else if (u.color !== sel[0].numColor) why.push('the selected tab\'s underline ' + u.color + ' is not the colour of its number ' + sel[0].numColor);
    /* one tab: there is no idle tab to tell it from, so the comparisons are not made and the row says so */
    idle.forEach(function (t) {
      if (tabUnderline(t.shadow)) why.push('an idle tab (' + t.id + ') also has an underline');
      if (t.numColor === sel[0].numColor) why.push('an idle tab (' + t.id + ') has the selected tab\'s number colour ' + t.numColor);
      if (t.color === sel[0].color) why.push('an idle tab (' + t.id + ') has the selected tab\'s label colour ' + t.color);
    });
  }
  var single = tabs.length === 1;
  /* T-0500.1.7.8 (finding 1): the checks above accepted a selected tab painted in the page fill. The label, the number and
     the underline must clear 3:1 against the fill behind the tab, or the selected state is not painted at all. */
  var paint = null;
  if (sel.length === 1) {
    var fill = tabFill(sel[0].fills);
    if (!fill) return { notChecked: true, ok: false, detail: 'the fill behind the selected tab could not be read (backgrounds: ' + (sel[0].fills && sel[0].fills.length ? sel[0].fills.join(' | ') : 'none returned') + '), so whether it is painted was not measured' };
    var parts = [['label', sel[0].color], ['number', sel[0].numColor]];
    if (u) parts.push(['underline', u.color]);
    var ratios = [];
    parts.forEach(function (part) {
      var r = tabContrast(part[1], fill);
      if (r == null) { why.push('the selected tab\'s ' + part[0] + ' colour ' + part[1] + ' could not be read'); return; }
      ratios.push(part[0] + ' ' + part[1] + ' ' + r.toFixed(1) + ':1');
      if (r < TAB_PAINT_FLOOR - 0.005) why.push('the selected tab\'s ' + part[0] + ' ' + part[1] + ' is ' + r.toFixed(1) + ':1 against ' + rgbText(fill) + ', under the 3:1 floor');
    });
    paint = 'selected ' + sel[0].id + ' painted: ' + ratios.join(', ') + ' against ' + rgbText(fill) + ', floor 3:1';
  }
  return { notChecked: false, ok: why.length === 0, why: why, single: single,
    detail: tabs.length + ' tab(s), all numbered text: selected ' + (sel[0] ? sel[0].id + ' ' + sel[0].color + (u ? ' with a ' + u.thick + 'px ' + u.color + ' underline' : ' with no underline') : 'none') +
      (single ? '; one tab, so no idle tab exists and the idle comparisons were not made' : '; ' + idle.length + ' idle tab(s) with no underline and a different number colour') + (paint ? '; ' + paint : '') + (why.length ? '; ' + why.join('; ') : '') };
}

/* Keyboard, measured with real key events. A synthetic KeyboardEvent dispatched
   from evaluate() proves the listener, not focusability: a tab that is 0x0 or
   outside the layout would still "pass". Input.dispatchKeyEvent goes through
   the browser's own focus handling, and the focused element is read back. */
async function pressKey(page, key, code, vk) {
  for (var type of ['keyDown', 'keyUp']) {
    await page.send('Input.dispatchKeyEvent', {
      type: type, key: key, code: code,
      windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk
    });
  }
  await CDP.sleep(120);
}

/* A real pointer click on an item that is already on screen, without asking the
   page to scroll first.

   `page.click` runs scrollIntoView({block:'center'}) before measuring. For a
   link inside the sticky tab bar's menu, that scrolls the PAGE, which moves the
   sticky bar and its menu, and the hit test then lands on whatever slid under
   the old coordinates. The menu is brought on screen by the caller, so measure
   and dispatch are done on one settled layout instead. */
async function clickMenuLink(page, href) {
  var sel = '.hl-rv-menu a[href="' + href + '"]';
  var pt = await page.json('(function(){' +
    'var a=document.querySelector(' + JSON.stringify(sel) + ');' +
    'if(!a)return null;var r=a.getBoundingClientRect();' +
    'var x=r.x+r.width/2,y=r.y+r.height/2;var hit=document.elementFromPoint(x,y);' +
    'return {x:x,y:y,ok:!!hit&&(hit===a||a.contains(hit)),' +
    'hit:hit?hit.tagName:null,top:Math.round(r.top)};})()');
  if (!pt || !pt.ok) {
    // Name the geometry rather than clicking blind; the caller reports it.
    return pt;
  }
  await page.send('Input.dispatchMouseEvent', {
    type: 'mousePressed', x: pt.x, y: pt.y, button: 'left', clickCount: 1
  });
  await page.send('Input.dispatchMouseEvent', {
    type: 'mouseReleased', x: pt.x, y: pt.y, button: 'left', clickCount: 1
  });
  await CDP.sleep(200);
  return pt;
}

function selectedTabExpr() {
  return '(function(){var a=document.querySelector("[role=tab][aria-selected=true]");' +
    'return {id:a?a.id:null,focus:document.activeElement&&document.activeElement.id};})()';
}

/* The tab whose view holds the primary list its summary line counts. The first
   integer in the summary is the builder's headline figure (tiles, victim rows,
   stages, dated events, hypotheses, indicator chips, judgments), so counting
   the same elements is a real reconciliation rather than a text match. */
var TAB_PRIMARY = {
  overview: '.hl-rv-tile',
  victims: '.hl-rv-victim-card',   /* T-0524.2: the cards are the victims view; the folded table copy is gone (Joseph, 2026-11-13) */
  chain: '.hl-rv-stage',
  timeline: '.hl-rv-marker',
  attribution: '#hypotheses tbody tr',
  indicators: '.hl-rv-chips li',
  confidence: '#judgments tbody tr'
};

/* Which of the report's own table and sentence shapes are present, read from its SOURCE tables in the built page (the
   `.hl-rv-source` blocks, which hold the report's words, never the dashboard views). Per tab: whether the tab was built and
   whether its shape is present. Overview reads four shapes (a victims, a procedure or a chronology table, or the detection
   sentence that reconciles to its engine counts) and counts as present when any one is. */
function serialiseSpecs() {
  var o = {};
  Object.keys(SHAPE_SPECS).forEach(function (k) { o[k] = SHAPE_SPECS[k].map(function (r) { return [r.source, r.flags]; }); });
  return JSON.stringify(o);
}
function serialiseAlt() {
  var o = {};
  Object.keys(SHAPE_ALT).forEach(function (k) { o[k] = SHAPE_ALT[k].map(function (r) { return [r.source, r.flags]; }); });
  return JSON.stringify(o);
}
/* T-0500.1.9 sitefix3 (review F1, F2): what the SOURCE says, read independently of the views.
   For every table in a panel's `.hl-rv-source` blocks it records, separately: whether the headers match a view's shape, and whether the
   table is usable (a header row, at least one data row, and every row as wide as the header; the same test hl-report-tabs.js applies).
   The first version kept only the usable tables, so a table whose headers matched but whose rows were short vanished from the data and the
   view's "missing" notice then passed. Now:
     shape      a usable table with the matching headers exists (the view should draw)
     irregular  tables whose headers match but which are not usable, each with the reason (the view cannot draw them: a FAIL, never a notice)
     rows, ids  the data-row count and the first-column texts of the first usable matching table, the expectation the view is checked against
   Overview reads four shapes, so it carries the expected tile values in the builder's order and the irregular tables of the three it reads.
   The mirror of hl-report-tabs.js is on purpose: a layout that mis-reads a table cannot excuse itself. */
function shapesInPage(SPECS, ALT, ROLE) {
  /* T-0721 P4d: ROLE says which tabs hold the chronology and the detection guidance (a threat report: timeline and indicators; a vulnerability research
     report: disclosure and defend) and whether the Overview draws this kind's facts. Without it the threat vocabulary is read, as before. */
  var R = ROLE || { vuln: false, ind: 'indicators', chron: 'timeline' };
  function txt(n) { return (n.textContent || '').replace(/\s+/g, ' ').trim(); }
  function model(table, index) {
    var trs = [].slice.call(table.rows), m = [];
    trs.forEach(function (tr, ri) {
      if (!m[ri]) m[ri] = [];
      var col = 0;
      [].slice.call(tr.cells).forEach(function (c) {
        while (m[ri][col] !== undefined) col++;
        for (var y = 0; y < c.rowSpan; y++) { if (!m[ri + y]) m[ri + y] = []; for (var x = 0; x < c.colSpan; x++) m[ri + y][col + x] = txt(c); }
        col += c.colSpan;
      });
    });
    var out = { index: index, headers: null, rows: [], valid: false, why: '' };
    if (!m.length || !table.querySelector('th')) { out.why = 'no header cells (th)'; return out; }
    var hr = table.tHead ? table.tHead.rows.length : 1;
    out.headers = m[hr - 1] || null; out.rows = m.slice(hr);
    if (!out.headers) { out.why = 'no header row'; return out; }
    if (!out.rows.length) { out.why = 'no data rows'; return out; }
    for (var i = 0; i < out.rows.length; i++) {
      if (out.rows[i].length !== out.headers.length) { out.why = 'row ' + (i + 1) + ' has ' + out.rows[i].length + ' cell(s), the header has ' + out.headers.length; return out; }
    }
    out.valid = true; return out;
  }
  var tabs = {};
  [].slice.call(document.querySelectorAll('.hl-rv-panel')).forEach(function (p) {
    tabs[p.id.replace(/^tab-/, '')] = [].slice.call(p.querySelectorAll('.hl-rv-source table')).map(function (t, i) { return model(t, i + 1); });
  });
  function matches(m, res) { return !!m.headers && res.every(function (r) { return m.headers.some(function (h) { return new RegExp(r[0], r[1]).test(h); }); }); }
  function hasHeader(m, re) { return !!m.headers && m.headers.some(function (h) { return re.test(h); }); }
  function col(m, re) { return m.headers.findIndex(function (h) { return re.test(h); }); }
  function irregularOf(list) { return list.filter(function (m) { return !m.valid; }).map(function (m) { return { table: m.index, headers: m.headers, rows: m.rows.length, why: m.why }; }); }
  var out = {};
  Object.keys(SPECS).forEach(function (k) {
    var tk = k === 'timeline' ? R.chron : k === 'indicators' ? R.ind : k;   /* the tab that holds this kind of content on this kind of report */
    var cand = (tabs[tk] || []).filter(function (m) { return matches(m, SPECS[k]); });
    if (!cand.length && ALT && ALT[k]) cand = (tabs[tk] || []).filter(function (m) { return matches(m, ALT[k]); });
    var good = cand.filter(function (m) { return m.valid; })[0] || null;
    out[k] = { tab: !!document.getElementById('tab-' + tk), shape: !!good, irregular: irregularOf(cand), rows: good ? good.rows.length : null,
      ids: good ? good.rows.map(function (r) { return r[0]; }) : null };
  });
  /* Overview: the procedure table, then the detection sentence, then the tiles in the order the builder draws them. */
  var chainAll = tabs.chain || [];
  var attackKey = [/Tactic.*Technique/i, /^Status$/i, /Conf/i, /Scope/i];
  var attackCand = chainAll.filter(function (m) { return hasHeader(m, /Tactic.*Technique/i) && hasHeader(m, /^Status$/i); });
  var attack = chainAll.filter(function (m) { return m.valid && attackKey.every(function (r) { return hasHeader(m, r); }); })[0] ||
    attackCand.filter(function (m) { return m.valid; }).sort(function (a, b) { return b.rows.length - a.rows.length; })[0] || null;
  /* T-0500.1.11: a legacy ATT&CK table (no Status column) names a tactic and a technique either in one cell ("Execution / T1059") or in a
     Tactic column beside a Technique (ID) column. It is read only when no Status-bearing table exists, as the layout does, and its columns are
     found by header: the technique ID is the combined cell or the Technique (ID) column, the tactic the combined cell or the Tactic column. */
  function legacyAttackOf(m) {
    return !hasHeader(m, /^Status$/i) && (hasHeader(m, /Tactic.*Technique/i) || hasHeader(m, /^Tactic$/i) && hasHeader(m, /^Technique( ID)?$/i));
  }
  var legacyCand = attack ? [] : chainAll.filter(legacyAttackOf);
  var legacy = null;
  if (!attack) { legacy = legacyCand.filter(function (m) { return m.valid; }).sort(function (a, b) { return b.rows.length - a.rows.length; })[0] || null; attack = legacy; }
  var idCol = !attack ? -1 : col(attack, /Tactic.*Technique/i) >= 0 ? col(attack, /Tactic.*Technique/i) : col(attack, /^Technique( ID)?$/i);
  var attackInfo = { shape: !!attack, legacy: !!legacy, rows: attack ? attack.rows.length : null, ids: attack ? attack.rows.map(function (r) { return r[0]; }) : null,
    others: legacy ? legacyCand.filter(function (m) { return m.valid && m !== legacy; }).map(function (m) { return m.rows.length; }) : [],
    absent: !attack ? [] : [!hasHeader(attack, /^Status$/i) && 'Status', !hasHeader(attack, /Conf/i) && 'Confidence', !hasHeader(attack, /Scope/i) && 'Scope'].filter(Boolean) };
  var rule = null, seen = false;
  [].slice.call(document.querySelectorAll('#tab-' + R.ind + ' .hl-rv-source')).forEach(function (b) {
    var h = b.querySelector('h2'); if (seen || !h || !/Detection|Hunting/i.test(txt(h))) return; seen = true;
    var p = b.querySelector('p'), t = p ? txt(p) : '', mt = t.match(/(\d+) rules\b/), eng = [];
    t.replace(/(\d+) (Sigma|Suricata|YARA) \((\d+) detection, (\d+) hunting\)/g, function (_, a, e, d, hh) { eng.push([+a, +d, +hh]); });
    if (/no YARA/.test(t)) eng.push([0, 0, 0]);
    if (mt && eng.length && eng.every(function (e) { return e[0] === e[1] + e[2]; }) && eng.reduce(function (n, e) { return n + e[0]; }, 0) === +mt[1]) rule = +mt[1];
  });
  /* T-0500.1.7.3 (design D, D3): the tiles in the order the builder draws them. A report with a victim grade table AND an ATT&CK table keeps the five tiles it always had (inside
     access, distinct technique IDs, procedure or mapping rows, rules, observation window). Every other report gets the fallback set, each tile only when its source exists:
     threat level, overall risk score, distinct ATT&CK techniques (its own table, else the detection page's), detection rules (the report's sentence, else the detection page's
     manifest), IOC entries (the feed table, else the report's sentence). The site data is the JSON block the layout writes from _data (hl-report-site-data). */
  var tiles = [], vic = (tabs.victims || []).filter(function (m) { return matches(m, SPECS.victims) && m.valid; })[0];
  var chron = (tabs[R.chron] || []).filter(function (m) { return matches(m, SPECS.timeline) && m.valid; })[0];
  var site = {}; try { site = JSON.parse((document.getElementById('hl-report-site-data') || {}).textContent || '{}') || {}; } catch (e) { site = {}; }
  var rich = !R.vuln && !!(vic && attack);
  /* T-1454.8: the view file's keys, as the layout prints them into the page. A key that is absent changes nothing; keyTexts holds what a tile must then read, value and label. */
  var view = {}; try { view = JSON.parse((document.getElementById('hl-report-view-data') || {}).textContent || '{}') || {}; } catch (e) { view = {}; }
  var hideVictims = !R.vuln && !!view.hide_victim_counts, keyTexts = [];
  if (vic && hideVictims) { if (view.victim_fact) { tiles.push(String(view.victim_fact.value)); keyTexts.push(view.victim_fact.value + ' ' + view.victim_fact.label); } }
  else if (vic && !R.vuln) { var g = col(vic, /Grade/i); tiles.push(String(vic.rows.filter(function (r) { return /^(ACCESS SHOWN|COMPROMISED)\b/.test(r[g]); }).length)); }
  if (R.vuln) {
    /* T-0721 P4d: the facts of a vulnerability research report, in the order its Overview draws them (hl-report-tabs.js vulnOverview), each only when its source
       holds, each read from the report's own header block and sections and never from the page's tiles: the distinct CVE IDs on the Advisory line, the severity word of
       the Highest Severity line, the first token of Fixed In when it starts with a digit, one finding per h3 of the findings tab, and the detection rules. */
    var paras = [].slice.call(document.querySelectorAll('.hl-rv-source > p')), adv = paras.filter(function (q) { return /^Advisory:/.test(txt(q)); })[0], f = {};
    if (adv) adv.innerHTML.split(/<br\s*\/?>/i).forEach(function (frag) {
      var t = frag.replace(/<[^>]*>/g, ' ').replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim(), mm = t.match(/^([A-Za-z][A-Za-z ]*?):\s*(.*)$/);
      if (mm) f[mm[1]] = mm[2];
    });
    var cveIds = {}; ((f.Advisory || '').match(/CVE-\d{4}-\d{4,}/g) || []).forEach(function (c) { cveIds[c] = 1; });
    if (Object.keys(cveIds).length) tiles.push(String(Object.keys(cveIds).length));
    var sev = paras.map(txt).join(' ').match(/(?:^|\s)Highest Severity:\s*(CRITICAL|HIGH|MEDIUM|MODERATE|LOW)\b/i); if (sev) tiles.push(sev[1]);
    var fx = (f['Fixed In'] || '').match(/^(\d[\w.\-]*)\b/); if (fx) tiles.push(fx[1]);
    var nFind = 0; [].slice.call(document.querySelectorAll('#tab-findings .hl-rv-source')).forEach(function (b) { nFind += b.querySelectorAll(':scope > h3').length; });
    if (nFind) tiles.push(String(nFind));
    if (rule !== null) tiles.push(String(rule)); else if (site.rules && site.rules.total > 0) tiles.push(String(site.rules.total));
  } else if (rich) {
    var ids = {}; attack.rows.forEach(function (r) { (r[idCol].match(/T\d{4}(?:\.\d{3})?/g) || []).forEach(function (id) { ids[id] = 1; }); });
    tiles.push(String(Object.keys(ids).length)); tiles.push(String(attack.rows.length));
    if (rule !== null) tiles.push(String(rule));
    if (chron) {
      var dc = col(chron, /^Date|^Time|^When/i), first = chron.rows[0][dc], last = chron.rows[chron.rows.length - 1][dc];
      /* T-0637 (p7, Joseph 2026-11-16): on an inline page the window is the START of the first date cell to the END of the last, so a first cell that is itself a range ("2016-03-04 to 2017-03-20") never gives "A to B to C".
         The dashboard tile keeps the two cells as printed. A cell is a range when it says "to" with a figure on each side; any other cell is used as printed. */
      if (document.querySelector('.hl-report-page.hl-figs-inline')) {
        var edge = function (c, end) { var parts = /\bto\b/.test(c) ? c.split(/\s+to\s+/) : []; return parts.length > 1 && parts.every(function (q) { return /\d/.test(q); }) ? parts[end ? parts.length - 1 : 0].trim() : c; };
        first = edge(first, false); last = edge(last, true);
      }
      if (view.observation_window) keyTexts.push(view.observation_window + ' observation window');
      tiles.push(view.observation_window || first + ' to ' + last);
    }
  } else {
    var meta = [].slice.call(document.querySelectorAll('.hl-rv-source > p')).map(txt).filter(function (t) { return /^(Campaign Identifier|Advisory|Last Updated|Threat Level|Highest Severity):/.test(t); }).join(' ');
    /* the severity word comes from "Threat Level:" (a threat report) or "Highest Severity:" (a vulnerability research report, report-structure-template); the layout reads both the same way (hl-report-tabs.js, severityLine) */
    var th = meta.match(/(?:^|\s)(?:Threat Level|Highest Severity):\s*(CRITICAL|HIGH|MEDIUM|MODERATE|LOW)\b/i); if (th) tiles.push(th[1]);
    var risks = (tabs.overview || []).filter(function (m) { return m.valid && m.headers.some(function (h) { return /^(Risk (Dimension|Factor)|Dimension)$/i.test(h); }) && m.headers.some(function (h) { return /^Score|^Rating/i.test(h); }); });
    var overall = null;
    risks.forEach(function (m) { if (overall) return; var nc = col(m, /^(Risk (Dimension|Factor)|Dimension)$/i), sc = col(m, /^Score|^Rating/i);
      m.rows.forEach(function (r) { if (overall || !/^overall\b/i.test(r[nc])) return; var x = r[sc].match(/^(\d+(?:\.\d+)?)\s*(?:\/\s*(\d+(?:\.\d+)?)|out of\s*(\d+(?:\.\d+)?))?/); if (x) overall = +x[1] + '/' + +(x[2] || x[3] || 10); }); });
    if (!overall) {
      var rs = [].slice.call(document.querySelectorAll('#tab-overview .hl-rv-source')).filter(function (b) { var h = b.querySelector(':scope > h2'); return h && /risk/i.test(txt(h)); })[0];
      var rp = rs && rs.querySelector('p'), found = [];
      if (rp) txt(rp).replace(/(\d+(?:\.\d+)?)\s*(?:\/|out of)\s*10\b/g, function (_, n) { if (found.indexOf(n) < 0) found.push(n); });
      if (found.length === 1) overall = found[0] + '/10';
    }
    if (overall) tiles.push(overall);
    var dtech = site.techniques && site.techniques.rows && site.techniques.rows.length ? site.techniques.rows.length : 0;
    if (attack) { var ids2 = {}; attack.rows.forEach(function (r) { (r[idCol].match(/T\d{4}(?:\.\d{3})?/g) || []).forEach(function (id) { ids2[id] = 1; }); }); tiles.push(String(Object.keys(ids2).length)); }
    else if (dtech) tiles.push(String(dtech));
    if (rule !== null) tiles.push(String(rule)); else if (site.rules && site.rules.total > 0) tiles.push(String(site.rules.total));
    var feedSentence = null, ind = [].slice.call(document.querySelectorAll('#tab-' + R.ind + ' .hl-rv-source')).map(txt).join(' ').match(/(?:carries|contains) (\d+) operator-side indicator entries/i);
    if (site.iocs && site.iocs.total > 0) tiles.push(String(site.iocs.total)); else if (ind) tiles.push(ind[1]);
  }
  var ovIrregular = out.victims.irregular.map(function (x) { return Object.assign({ view: 'victims' }, x); })
    .concat(irregularOf(attackCand.concat(legacyCand)).map(function (x) { return Object.assign({ view: 'chain (procedure table)' }, x); }))
    .concat(out.timeline.irregular.map(function (x) { return Object.assign({ view: 'timeline' }, x); }));
  out.overview = { tab: !!document.getElementById('tab-overview'), shape: tiles.length > 0, irregular: ovIrregular,
    rows: tiles.length, tiles: tiles, ids: null, attackRows: attack ? attack.rows.length : 0 };
  if (hideVictims) out.overview.hideVictimCounts = true;
  if (keyTexts.length) out.overview.keyTexts = keyTexts;
  out.chain.attack = attackInfo;
  return out;
}
/* T-0721 P4d: the expression for one kind (`shapesExprFor(KIND_TABS.vuln)`); SHAPES_EXPR is the threat reading, as it always was. */
function shapesExprFor(role) { return '(' + shapesInPage.toString() + ')(' + serialiseSpecs() + ',' + serialiseAlt() + ',' + JSON.stringify(role) + ')'; }
var SHAPES_EXPR = shapesExprFor(KIND_TABS.threat);
function shapesExpr() { return shapesExprFor(kindTabs()); }

/* The documented "missing" notice of one view (hl-report-tabs.js missing(): "View unavailable: needs ... The full report follows."). */
function viewNoticeExpr(token) {
  return '(function(t){var b=document.getElementById("hl-rv-view-"+t);var n=b?b.querySelector(".hl-rv-unavailable"):null;' +
    'return {notice:n?n.textContent.trim():null};})(' + JSON.stringify(token) + ')';
}
/* The verdict for one view's card, PURE.
   `shape` is whether the report has a usable table or sentence the view reads. `src` is what the SOURCE says (SHAPES[token] from
   shapesInPage, plus `drawnIds` and `drawnTiles` read off the view): `rows` the data-row count the view must draw and its summary must
   state, `ids` the first-column texts, `tiles` the tile values Overview must show, `irregular` the tables whose headers match but whose
   rows do not. T-0500.1.9 sitefix3:
     - a table the report HAS whose rows are irregular FAILS, whether the view says "missing" or draws nothing (the view cannot read it);
       it is never an absent shape, and a usable table elsewhere in the tab does not excuse the broken one;
     - with the shape absent the view must say so in the documented notice and draw none of the elements it would count (J5, PASSES);
     - with the shape present the summary's first integer AND the drawn elements must equal the SOURCE's count. The view is never its own
       expectation: a view that dropped a source row and a summary that agrees with it is a FAIL. Without a source expectation the
       verdict is NOT CHECKED, not a comparison of the view with itself. */
function viewShapeVerdictBase(token, shape, line, primaryCount, notice, src) {
  var need = SHAPE_NEED[token] || 'its table';
  src = src || {};
  var irregular = src.irregular || [];
  if (irregular.length) {
    var what = irregular.map(function (t) { return (t.view ? t.view + ' ' : '') + 'table ' + t.table + ' (' + (t.headers || []).join(' / ') + '): ' + t.why; }).join('; ');
    return { absent: false, irregular: true, ok: false,
      detail: 'the report has ' + need + ' whose rows are irregular, so the view cannot read it (' + what + '); the view says ' + JSON.stringify(notice || '(no notice)') + ', summary ' + JSON.stringify(line) + ', ' + primaryCount + ' ' + TAB_PRIMARY[token] + ' drawn' };
  }
  if (shape === false) {
    var why = [];
    if (!notice || notice.indexOf('View unavailable: needs') !== 0) why.push('the report lacks ' + need + ' but the view shows no "View unavailable: needs ..." notice');
    if (primaryCount > 0) why.push('the view drew ' + primaryCount + ' ' + TAB_PRIMARY[token] + ' element(s) from nothing');
    if (!line) why.push('the card has no summary line');
    return { absent: true, ok: why.length === 0, detail: 'the report lacks ' + need + ': the view says ' + JSON.stringify(notice || '(nothing)') + ', summary ' + JSON.stringify(line) + ', ' + primaryCount + ' ' + TAB_PRIMARY[token] + ' drawn' + (why.length ? '; ' + why.join('; ') : '') };
  }
  var m = String(line || '').match(/\d+/);
  if (notice && /parseable dates/.test(notice)) {
    /* T-0500.1.11: a chronology whose dates do not parse (a row such as "Hours static since discovery | 80+" holds no date) is drawn as no marks
       and printed as written. That is an honest view, but only if the printed table holds EVERY source row and no mark is drawn: the
       view is checked against the SOURCE's row count, so a view that dropped a row and still said "dates do not parse" FAILS. */
    if (typeof src.rows !== 'number' || typeof src.drawnPrinted !== 'number') return { notChecked: true, ok: false, absent: true, detail: 'the report has its ' + need + ' but the dates do not parse (' + JSON.stringify(notice) + '), and the rows the view printed as written were not counted against the source' };
    var whyP = [];
    if (src.drawnPrinted !== src.rows) whyP.push('the view prints ' + src.drawnPrinted + ' row(s) as written, the source has ' + src.rows);
    if (primaryCount > 0) whyP.push('the view draws ' + primaryCount + ' ' + TAB_PRIMARY[token] + ' although it says the dates do not parse');
    return { absent: true, unparsed: true, ok: whyP.length === 0, detail: 'the report has its ' + need + ' but the dates do not parse; the view says so (' + JSON.stringify(notice) + '), draws ' + primaryCount + ' ' + TAB_PRIMARY[token] + ' and prints ' + src.drawnPrinted + ' of the source\'s ' + src.rows + ' rows as written' + (whyP.length ? '; ' + whyP.join('; ') : '') };
  }
  if (typeof src.rows !== 'number') return { notChecked: true, ok: false, detail: 'the report has ' + need + ' but its source rows were not read, so what the view should draw is not known (a view is never checked against itself)' };
  if (!primaryCount) return { absent: false, ok: false, detail: 'the report has ' + need + ' (' + src.rows + ' ' + (token === 'overview' ? 'tiles' : 'rows') + ') but the view drew no ' + TAB_PRIMARY[token] + ' element' + (notice ? ' and says ' + JSON.stringify(notice) : '') + '; summary ' + JSON.stringify(line) };
  /* T-0500.1.7.3: a fallback Overview may hold only the threat-level tile (CRITICAL), whose figure is a word; then the summary states no integer and none is expected */
  var wordsOnly = token === 'overview' && !/\d/.test(String((src.tiles || []).join(' ')));
  if (!m && !wordsOnly) return { absent: false, ok: false, detail: 'the report has ' + need + ' but the summary ' + JSON.stringify(line) + ' states no figure' };
  var why2 = [];
  var wantFigure = token === 'overview' ? Number(String((src.tiles || []).join(' ')).match(/\d+/) || NaN) : src.rows;
  if (wordsOnly && String(line || '').indexOf(String((src.tiles || [])[0] || '\u0000').replace(/\.$/, '')) < 0) why2.push('the summary ' + JSON.stringify(line) + ' does not state the first tile, ' + JSON.stringify((src.tiles || [])[0]));
  if (m && Number(m[0]) !== wantFigure) why2.push('summary states ' + m[0] + ', the source has ' + wantFigure + (token === 'overview' ? ' for the first figure in the tiles' : ' rows'));
  if (primaryCount !== src.rows) why2.push('the view draws ' + primaryCount + ' ' + TAB_PRIMARY[token] + ', the source has ' + src.rows + (token === 'overview' ? ' tiles' : ' rows'));
  var idNote = '';
  if (token === 'overview' && src.drawnTileTexts) missingKeyTexts(src.keyTexts, src.drawnTileTexts).forEach(function (k) { why2.push('no tile reads ' + JSON.stringify(k) + ', the text the view file sets'); });
  if (token === 'overview' && src.tiles && src.drawnTiles) {
    if (JSON.stringify(src.tiles) !== JSON.stringify(src.drawnTiles)) why2.push('tile values ' + JSON.stringify(src.drawnTiles) + ' differ from the source\'s ' + JSON.stringify(src.tiles));
  } else if (src.ids && src.drawnIds) {
    var missing = src.ids.filter(function (id, i) { return src.drawnIds[i] !== id; });
    if (src.drawnIds.length === src.ids.length && missing.length) why2.push(missing.length + ' of ' + src.ids.length + ' row identities differ from the source (first: ' + JSON.stringify(missing[0]) + ')');
    idNote = '; ' + (src.ids.length - missing.length) + ' of ' + src.ids.length + ' row identities match the source';
  }
  return { absent: false, figure: m ? Number(m[0]) : null, count: primaryCount, expected: src.rows, ok: why2.length === 0,
    detail: 'summary "' + (m ? m[0] : JSON.stringify(line)) + '" and ' + primaryCount + ' ' + TAB_PRIMARY[token] + ' vs the source\'s ' + (token === 'overview' ? JSON.stringify(src.tiles) : src.rows + ' rows') + idNote + (why2.length ? '; ' + why2.join('; ') : '') };
}

/* T-0500.1.11: the ATT&CK procedure table of the Attack chain view, checked against the SOURCE table like every other card. `att` is
   SHAPES.chain.attack (shape, legacy, rows, ids, absent: the columns the table does not hold); `drawn` is what the view drew
   (count of `#procedures` rows, their first-column texts, and the text of its `.hl-rv-unstated` note, null when it has none).
     - a table the report has: the view draws every row (count AND first-column identities equal the source), never from a view's own count;
     - a legacy table (no Status column): the view says in `.hl-rv-unstated` which columns the table does not state, naming each one, and a
       table that has a Status column carries no such note (a note on a table that states Status is as wrong as a missing one);
     - no table: the view draws none of its rows. */
function attackVerdict(att, drawn) {
  drawn = drawn || {};
  if (!att.shape) {
    var n0 = typeof drawn.count === 'number' ? drawn.count : 0;
    return { ok: n0 === 0, detail: 'no ATT&CK table in the report; the view draws ' + n0 + ' procedure row(s)' + (n0 ? ' from nothing' : '') };
  }
  if (typeof drawn.count !== 'number') return { notChecked: true, ok: false, detail: 'the report has an ATT&CK table (' + att.rows + ' rows) but the view\'s procedure rows were not read' };
  var why = [];
  if (drawn.count !== att.rows) why.push('the view draws ' + drawn.count + ' procedure rows, the source table has ' + att.rows);
  var diff = (att.ids || []).filter(function (id, i) { return (drawn.ids || [])[i] !== id; });
  if (drawn.count === att.rows && diff.length) why.push(diff.length + ' of ' + att.rows + ' ATT&CK row identities differ from the source (first: ' + JSON.stringify(diff[0]) + ')');
  if (att.legacy) {
    var note = drawn.unstated || '';
    var lacking = (att.absent || []).filter(function (c) { return note.indexOf(c) === -1; });
    if (!note) why.push('the table states no ' + att.absent.join(', ') + ' and the view does not say so');
    else if (lacking.length) why.push('the view\'s note does not name ' + lacking.join(', ') + ', which the table does not state');
    var others = att.others || [], otherRows = others.reduce(function (n, r) { return n + r; }, 0);
    if (note && others.length && note.indexOf('(' + otherRows + ' rows)') === -1) why.push('the report has ' + others.length + ' other ATT&CK mapping table(s) (' + otherRows + ' rows) in the tab and the view\'s note does not say how many it leaves out');
    if (note && !others.length && /other ATT&CK mapping table/.test(note)) why.push('the view\'s note says it leaves out other ATT&CK tables, and the source has none');
  } else if (drawn.unstated) why.push('the table states Status but the view says it does not');
  return { ok: why.length === 0, detail: att.rows + ' ATT&CK rows in the source' + (att.legacy ? ' (no Status column; the view names what is not stated: ' + JSON.stringify(drawn.unstated || null) + ')' : '') + '; the view draws ' + drawn.count + '; ' + (att.rows - diff.length) + ' of ' + att.rows + ' identities match' + (why.length ? '; ' + why.join('; ') : '') };
}
function viewShapeVerdict(token, shape, line, primaryCount, notice, src) {
  var base = viewShapeVerdictBase(token, shape, line, primaryCount, notice, src);
  if (token !== 'chain' || !src || !src.attack || base.notChecked) return base;
  var av = attackVerdict(src.attack, src.drawnAttack);
  if (av.notChecked) return { notChecked: true, ok: false, absent: base.absent, irregular: base.irregular, detail: base.detail + '; ' + av.detail };
  return Object.assign({}, base, { ok: base.ok && av.ok, attackChecked: src.attack.shape, detail: base.detail + '; ATT&CK table: ' + av.detail });
}

/* A 25-date chronology spanning two years, from design-v4 5.4. It is derived
   from the page under test rather than authored: a table that is a chronology
   (a header reading Date/Time/When AND a header reading Observation/Event, the
   two the timeline view reads) has its rows replaced, so the label-thinning
   path runs over 25 real candidates instead of the handful a short chronology
   has. Its columns keep their places and extra columns are filled. A table
   that only has a Time column (a stage table) is not a chronology and is not
   used: the fixture it made was rejected by the view and built no timeline
   (T-0500.1.9). No such table gives null: the report has no chronology. */
function fixtureChronologyRows(heads, dc, ec) {
  var rows = [];
  for (var i = 0; i < 25; i++) {
    var d = new Date(Date.UTC(2024, 10, 15) + i * 30 * 86400000).toISOString().slice(0, 10);
    var cells = heads.map(function () { return 'Fixture'; });
    cells[dc] = d; cells[ec] = 'Fixture observation ' + (i + 1);
    rows.push('<tr>' + cells.map(function (c) { return '<td>' + c + '</td>'; }).join('') + '</tr>');
  }
  return rows.join('');
}
function timelineFixtureHtml(html) {
  var done = false;
  var out = String(html).replace(/<table[\s\S]*?<\/table>/g, function (block) {
    if (done || !/<tbody>/i.test(block)) return block;
    var heads = (block.match(/<th[^>]*>[\s\S]*?<\/th>/g) || []).map(function (h) { return h.replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim(); });
    var dc = heads.findIndex(function (h) { return /^(?:Date|Time|When)/i.test(h); });
    var ec = heads.findIndex(function (h) { return /Observation|Event/i.test(h); });
    if (dc < 0 || ec < 0 || dc === ec) return block;
    done = true;
    return block.replace(/(<tbody>)[\s\S]*?(<\/tbody>)/i, '$1' + fixtureChronologyRows(heads, dc, ec) + '$2');
  });
  return done ? out : null;
}
/* Review F4 (sitefix3): a report with no chronology used to record a PASS for "the 25-date timeline fixture" while saying in its own
   detail that nothing was exercised. The label-thinning algorithm is the layout's, not the report's, so it is exercised on a chronology
   the gate supplies: a Date / Observation section tagged for the Timeline tab is injected into the fetched page ahead of its first tab
   section, 25 rows at 30-day steps, and the real layout builds a timeline from it. That row says the chronology was injected. What the
   report itself shows in place of its absent chronology (no tab, or the documented notice, and no mark drawn) is its own two timeline rows.
   No tab section to inject before gives null, and the fixture rows are NOT CHECKED. */
function timelineInjectedFixtureHtml(html, tab) {
  var str = String(html);
  var m = /<h2\b[^>]*class="[^"]*\bhl-tab-[a-z]+[^"]*"[^>]*>/.exec(str);
  if (!m) return null;
  var block = '<h2 id="hl-gate-fixture-chronology" class="hl-tab-' + (tab || 'timeline') + '">Fixture chronology (injected by the gate)</h2>' +
    '<table><thead><tr><th>Date</th><th>Observation</th></tr></thead><tbody>' + fixtureChronologyRows(['Date', 'Observation'], 0, 1) + '</tbody></table>';
  return str.slice(0, m.index) + block + str.slice(m.index);
}
/* Which fixture the thinning rows run on: the report's own chronology scaled to 25 rows, or (the report has none) the injected one. */
function timelineFixturePlan(html, shapes, timelineTabBuilt, tab) {
  /* T-0500.1.11: a fixture derived from the report's own dated table builds a timeline view only if the page builds a Timeline tab
     (the table sits in whatever section the report put it in: inkognito's two Date / Event tables are in Attack chain sections). With no
     Timeline tab the derived fixture would have nothing to draw, so the layout's thinning is exercised on the injected chronology
     instead, and the row says so. timelineTabBuilt undefined means the caller did not ask (the older calls). */
  var noTab = timelineTabBuilt === false;
  var derived = noTab ? null : timelineFixtureHtml(html);
  if (derived) return { kind: 'derived', html: derived };
  if (noTab || (shapes && shapes.timeline && shapes.timeline.shape === false)) {
    var injected = timelineInjectedFixtureHtml(html, tab);
    if (injected) return { kind: 'injected', html: injected };
    return { kind: 'none', html: null, reason: (noTab ? 'the page builds no ' + (tab && tab !== 'timeline' ? tab.charAt(0).toUpperCase() + tab.slice(1) : 'Timeline') + ' tab' : 'the report has no chronology table') + ' and the fetched page has no tab section to inject one before' };
  }
  return { kind: 'none', html: null, reason: 'the fetched page has no Date/Time/When table to build the fixture from' };
}

/* T-0500.1.9: the tabs the page builds, each with the sections it holds. A section is a `.hl-rv-source` block directly in the panel; the
   first block (before the report's first h2, the campaign record) has no heading and belongs to Overview. */
var TAB_SECTIONS_EXPR = '(function(){return [].slice.call(document.querySelectorAll("[role=tab]")).map(function(t){' +
  'var tok=t.id.replace(/^tabbtn-/,""),p=document.getElementById("tab-"+tok),' +
  'blocks=p?[].slice.call(p.querySelectorAll(":scope > .hl-rv-source")):[];' +
  'return {token:tok,panel:!!p,sections:blocks.length,headed:blocks.filter(function(b){return !!b.querySelector("h2");}).length};});})()';
/* Row 1, PURE: no tab without a section. A tab the page builds that holds no section is an empty tab, the defect the dry run found
   (a report with nothing tagged for Victims or Timeline still got both). */
function emptyTabsVerdict(pageTabs) {
  if (!pageTabs || !pageTabs.length) return { notChecked: true, ok: false, detail: 'no tab was built, so there was nothing to count' };
  var empty = pageTabs.filter(function (t) { return !t.panel || t.sections === 0; });
  return { notChecked: false, ok: empty.length === 0,
    detail: pageTabs.length + ' tab(s) built, ' + empty.length + ' with no section: ' +
      pageTabs.map(function (t) { return t.token + ' ' + t.sections; }).join(', ') +
      (empty.length ? '; empty: ' + empty.map(function (t) { return t.token; }).join(', ') : '') };
}
/* Row 2, PURE: the page builds exactly the tabs the report tags, in the fixed order. Overview may exist beyond the tags only for the
   campaign record (a block with no heading). `authoredTokens` null means the report's tab tags are not known: NOT CHECKED. */
function tabSetVsReportVerdict(pageTabs, authoredTokens) {
  if (!authoredTokens) return { notChecked: true, ok: false, detail: 'the report\'s tab tags are not known (no markdown path, or no hl-tab line), so which tabs it should have is not known; the page built ' + (pageTabs || []).map(function (t) { return t.token; }).join(', ') };
  var built = (pageTabs || []).map(function (t) { return t.token; });
  var missing = authoredTokens.filter(function (t) { return built.indexOf(t) === -1; });
  var extra = built.filter(function (t) {
    if (authoredTokens.indexOf(t) !== -1) return false;
    var info = pageTabs.filter(function (x) { return x.token === t; })[0];
    return !(t === 'overview' && info && info.headed === 0 && info.sections > 0);
  });
  var order = orderedTokens(built);
  var inOrder = order.join(' ') === built.join(' ');
  var why = [];
  if (missing.length) why.push('tagged in the report but not built: ' + missing.join(', '));
  if (extra.length) why.push('built although no section is tagged for it: ' + extra.join(', '));
  if (!inOrder) why.push('built out of the fixed order: ' + built.join(', '));
  return { notChecked: false, ok: why.length === 0,
    detail: 'the report tags ' + authoredTokens.length + ' tab(s) (' + authoredTokens.join(', ') + '), the page built ' + built.length + ' (' + built.join(', ') + ')' + (why.length ? '; ' + why.join('; ') : '') };
}

/* ---------- 4a: the tab bar, and the targets 4a names (p7) ----------------

   WHY THESE ROWS EXIST. design-v4 4a's "Gates added for mobile" asks for two
   things this file did not assert, both found by the review of the
   pilot (review_e74f3dcbe2074ad1, V3 task task_b933cd7c01a04024):

   1. every tab reachable from the TAB BAR at 768x1024 and 812x375. The
      per-viewport loop below cannot cover it: it stops at
      `if (width >= 700) continue;`, which is correct for the phone-only
      dashboard-card rules and wrong for the bar, and the tab rows that do run
      everywhere ask about URL fragments, keyboard and the phone Sections menu,
      never whether a tab has a box on screen at those two sizes.

   2. the 44 by 44 count covered `[data-rv-chrome]` controls and the bar only,
      so the teardown summaries 4a names and the in-tab section navigation were
      never measured at any width.

   The lead measured both by hand on the live preview (p5-report.md, the post-review
   section) because the gate asserted neither. Measured by hand is not
   a gate: the next layout change is then verified by nobody.

   THREE THINGS KEEP THESE ROWS HONEST.

   - The page is scrolled only so the sticky bar is on screen. A tab that needs
     an INNER box scrolled (a tab list with `overflow:hidden` and a fixed width)
     is exactly what 4a forbids -- "nothing hidden off-screen", one tap to
     anywhere -- so clipping ancestors are measured, not scrolled away.
   - A click has to MOVE the selection. Each tab is measured after a different
     tab has been selected by fragment, so a click that never reached the bar
     cannot pass by leaving the already-selected tab in place.
   - A row that measured nothing is NOT CHECKED, never a pass. The bar is built
     by hl-report-tabs.js, so a controller that never ran leaves a page where
     "every tab is fine" is true only because there are no tabs. */

var MIN_TARGET_PX = 43.99;

/* 4a's two sizes for the bar, and the two it names for the 44 px count (390 is
   its phone width; 768 its tablet). */
var TAB_BAR_VIEWPORTS = [[768, 1024, 'tablet'], [812, 375, 'landscape phone'], [390, 844, 'phone icon strip'], [360, 640, 'small phone icon strip']];
var TAB_TARGET_VIEWPORTS = [[390, 844, 'phone'], [768, 1024, 'tablet']];

/* One tab's geometry, read the way a finger meets it: scroll the PAGE so the
   sticky bar is on screen (never an inner scroller), then require a real box,
   inside the viewport width, and inside every clipping ancestor between the
   tab and the document. Rounding is whole pixels because a rect comparison
   against a fractional client width is noise at 767.5. */
function tabGeomExpr(id) {
  return '(function(id){' +
    'var t=document.getElementById(id);if(!t)return {found:false};' +
    'var bar=t.closest(".hl-rv-bar")||t.parentElement;' +
    'var br=bar.getBoundingClientRect();' +
    'if(br.top<2||br.bottom>innerHeight-2){' +
    'if(bar.scrollIntoView)bar.scrollIntoView({block:"center",behavior:"instant"});}' +
    /* the phone strip swipes sideways: a tab off its edge is reached the way a thumb reaches it, by scrolling the strip to it */
    'var strip=t.parentElement;if(strip&&strip.scrollWidth>strip.clientWidth+1){var want=t.offsetLeft-strip.offsetLeft-(strip.clientWidth-t.offsetWidth)/2;strip.scrollLeft=Math.max(0,want);}' +
    'var r=t.getBoundingClientRect();' +
    'var client=document.documentElement.clientWidth;' +
    'var clips=[];' +
    'for(var a=t.parentElement;a&&a!==document.documentElement;a=a.parentElement){' +
    'var c=getComputedStyle(a);' +
    'if(!/auto|scroll|hidden|clip/.test(c.overflowX))continue;' +
    'var ar=a.getBoundingClientRect();' +
    'if(r.left>=ar.left-1&&r.right<=ar.right+1)continue;' +
    'clips.push({cls:"."+String(a.className||a.tagName).split(" ")[0],' +
    'left:Math.round(ar.left),right:Math.round(ar.right)});}' +
    'return {found:true,id:id,text:(t.textContent||"").trim().slice(0,40),' +
    'w:Math.round(r.width),h:Math.round(r.height),' +
    'left:Math.round(r.left),right:Math.round(r.right),client:client,' +
    'rects:t.getClientRects().length,clips:clips,' +
    'barTop:Math.round(br.top),barH:Math.round(br.height),innerH:innerHeight};})(' +
    JSON.stringify(id) + ')';
}

/* Where a click at the middle of that tab would land. A clipped or covered tab
   fails here with the element that would take the tap, rather than dispatching
   a click into whatever slid over it. */
function tabHitExpr(id) {
  return '(function(id){var t=document.getElementById(id);if(!t)return null;' +
    'var r=t.getBoundingClientRect();' +
    'var x=Math.round(r.left+r.width/2),y=Math.round(r.top+r.height/2);' +
    'var hit=document.elementFromPoint(x,y);' +
    'return {x:x,y:y,ok:!!hit&&(hit===t||t.contains(hit)),' +
    'hit:hit?(hit.tagName+"."+String(hit.className||"").split(" ")[0]):null};})(' +
    JSON.stringify(id) + ')';
}

var TAB_CLICK_STATE_EXPR = '(function(){' +
  'var sel=document.querySelector("[role=tab][aria-selected=true]");' +
  'var shown=[].slice.call(document.querySelectorAll("[role=tabpanel]"))' +
  '.filter(function(p){return !p.hidden;});' +
  'return {selected:sel?sel.id:null,shown:shown.map(function(p){return p.id;})};})()';

/* The verdict for one tab in row A. PURE, so a test can feed it the four
   measurements a layout mutant changes without launching a browser. */
function tabReachVerdict(token, geom, hit, after) {
  var id = 'tabbtn-' + token;
  if (!geom || !geom.found) return { ok: false, why: id + ': no tab element on the page' };
  var why = [];
  if (!geom.rects || geom.w <= 0 || geom.h <= 0) {
    why.push('rendered with no box (' + geom.w + 'x' + geom.h + ')');
  }
  if (geom.h < MIN_TARGET_PX) why.push('only ' + geom.h + ' px high, under 44');
  (geom.clips || []).forEach(function (c) {
    why.push('clipped by ' + c.cls + ' (' + c.left + '..' + c.right +
      '), so the reader cannot see all of it');
  });
  if (geom.left < -1 || geom.right > geom.client + 1) {
    why.push('outside the viewport width (' + geom.left + '..' + geom.right +
      ' of 0..' + geom.client + ')');
  }
  if (!hit || !hit.ok) {
    why.push('a tap at the middle of the tab would land on ' +
      ((hit && hit.hit) || 'nothing') + ', not on the tab');
  } else if (!after) {
    why.push('the tap was dispatched but the resulting state could not be read');
  } else {
    if (after.selected !== id) {
      why.push('the tap selected ' + (after.selected || 'nothing') + ', not ' + id);
    }
    if (after.shown.length !== 1 || after.shown[0] !== 'tab-' + token) {
      why.push('after the tap the shown panel(s) were ' +
        (after.shown.join(', ') || 'none') + ', not tab-' + token);
    }
  }
  return { ok: why.length === 0, why: why.length ? id + ': ' + why.join('; ') : '' };
}

/* Row B's measurements for one tab: every teardown summary in the panel, and
   every section link in the panel's section navigation. The in-tab contents
   list starts collapsed on a phone, and a link the reader has not opened yet is
   still the size it will be when they do, so it is opened for the measurement
   and put back. */
function tabTargetExpr(token) {
  return '(function(t){' +
    'var p=document.getElementById("tab-"+t);if(!p)return null;' +
    'function dims(e){var r=e.getBoundingClientRect();' +
    'return {text:(e.textContent||"").trim().replace(/\\s+/g," ").slice(0,44),' +
    'w:Math.round(r.width),h:Math.round(r.height),rects:e.getClientRects().length};}' +
    'var toc=[].slice.call(p.querySelectorAll(".hl-rv-contents"));' +
    'var reopened=[];toc.forEach(function(d){if(!d.open){d.open=true;reopened.push(d);}});' +
    'var sums=[].slice.call(p.querySelectorAll("details.hl-teardown > summary")).map(dims);' +
    'var nav=[].slice.call(p.querySelectorAll(".hl-rv-contents nav a")).map(dims);' +
    'toc.forEach(function(d){if(reopened.indexOf(d)>-1)d.open=false;});' +
    'return {sums:sums,nav:nav};})(' + JSON.stringify(token) + ')';
}

/* The verdict for one row-B group at one width. PURE for the same reason as
   tabReachVerdict, and it carries the denominator: how many were measured, how
   many the page holds, and whether the two agree. A group measured 0 times is
   NOT CHECKED, never a pass, and elements the page holds but no tab panel
   contains are named rather than dropped. */
function targetRowVerdict(rows, docTotal, tabs) {
  var small = [], unrendered = [];
  (rows || []).forEach(function (r) {
    if (!r.rects) unrendered.push(r);
    else if (r.w < MIN_TARGET_PX || r.h < MIN_TARGET_PX) small.push(r);
  });
  var failed = small.concat(unrendered);
  var uncovered = Math.max(0, (docTotal || 0) - (rows || []).length);
  var measured = (rows || []).length;
  var detail;
  if (!measured) {
    detail = '0 were measured: no such element was found in any of the ' + tabs +
      ' tabs, so this row measured nothing' +
      (docTotal ? ' (the page holds ' + docTotal + ', all outside the tab panels)' : '');
  } else {
    detail = measured + ' of ' + docTotal + ' measured across ' + tabs + ' tabs, ' +
      small.length + ' under 44, ' + unrendered.length + ' not rendered' +
      (failed.length ? ': ' + failed.map(function (r) {
        return '"' + r.text + '" ' + r.w + 'x' + r.h + (r.rects ? '' : ' (not rendered)');
      }).join(' | ') : '') +
      (uncovered ? '; ' + uncovered + ' the page holds were not inside any tab panel, ' +
        'so they were not measured' : '');
  }
  return { notChecked: measured === 0, ok: measured > 0 && failed.length === 0 && uncovered === 0, detail: detail };
}

/* The two aggregate chrome-floor rows over every tab and viewport: the 44 px
   control floor and the 13 px text floor. PURE for the same reason as
   targetRowVerdict, and for the defect it fixed (T-0842 R6-01): the 44 px row
   used to PASS on a zero denominator (targetSmall === 0 with targetStates
   unmeasured, printed as "0 control measurements across 0 tab/viewport
   states") while the sibling text row recorded NOT CHECKED for the same
   case. A row that measured nothing says so, on both floors. The target guard
   also covers states read with no control found in any of them (total 0),
   mirroring the text row's `textTotal + textPseudo === 0`. */
function chromeTargetFloorVerdict(states, total, small) {
  if (!states || !total) {
    return { notChecked: true, ok: false,
      detail: '0 control measurements: no chrome control was found in any tab at any viewport, so this row measured nothing' };
  }
  return { notChecked: false, ok: small === 0,
    detail: total + ' control measurements across ' + states +
      ' tab/viewport states with dashboard folds open, ' + small + ' under 44' };
}
function chromeTextFloorVerdict(states, total, pseudo, smallList) {
  if (!states || total + pseudo === 0) {
    return { notChecked: true, ok: false,
      detail: '0 text nodes or generated labels were measured, so this row measured nothing' };
  }
  return { notChecked: false, ok: smallList.length === 0,
    detail: total + ' chrome text nodes and ' + pseudo + ' generated labels measured across ' + states +
      ' tab/viewport states with dashboard folds open, ' + smallList.length + ' under 13 px' +
      (smallList.length ? ': ' + smallList.slice(0, 8).join(' | ') : '') };
}

/* PURE (T-0842 R6-04): the verdict for the real-click chip row. The row was
   written for tall pages, where a working chip must move scrollY; a report
   whose content fits one viewport cannot scroll at all, so `after.y !== before`
   FAILs a fully working chip for geometry the page cannot produce. The outcome
   the row exists for -- the reader ends up at the target -- is what the sibling
   row below already asserts (target in view, its teardown open); this row keeps
   the movement assertion for the tall pages and accepts a target already in
   view when the page had nowhere to scroll. */
function chipScrollVerdict(before, after, targetId) {
  var found = !!(after && after.found);
  var note = '';
  if (found && after.y === before) {
    note = after.inView ? ' (no scroll was needed: the target was already in view)'
      : ' (the target is not in view and scrollY did not move)';
  }
  return { ok: found && (after.y !== before || after.inView),
    detail: 'scrollY ' + before + ' -> ' + (after ? after.y : '?') + ', target #' + targetId +
      (found ? note : ' NOT FOUND IN DOM') };
}

/* v6: the selected tab is distinguishable and every tab has its own accent dot, at desktop width where the tab strip shows. */
/* T-0500.1.10: a report with one tab built a Previous/Next footer with no card in it, an empty <nav aria-label="Read report in order">
   landmark that a screen reader announces and nothing in it. The row reads every navigation landmark in the report page, shown or not
   (a landmark inside a closed or hidden panel is still in the document), and FAILs one with no link or button in it. */
var LANDMARK_EXPR = '(function(){var root=document.querySelector(".hl-report-page")||document.body;' +
  'var navs=[].slice.call(root.querySelectorAll("nav,[role=navigation]"));' +
  'return navs.map(function(n){return {cls:String(n.className||"").slice(0,40),label:n.getAttribute("aria-label")||"",' +
  'targets:n.querySelectorAll("a[href],button").length,panel:(n.closest(".hl-rv-panel")||{}).id||""};});})()';
function emptyLandmarkVerdict(navs) {
  if (!Array.isArray(navs) || navs.length === 0) return { notChecked: true, ok: false, empty: [], detail: 'the page has no navigation landmark, so nothing was measured' };
  var empty = navs.filter(function (n) { return !(n.targets > 0); });
  return { notChecked: false, ok: empty.length === 0, empty: empty,
    detail: navs.length + ' navigation landmark(s) read, ' + empty.length + ' with no link or button in them' +
      (empty.length ? ': ' + empty.slice(0, 6).map(function (n) { return (n.cls || 'nav') + (n.label ? ' "' + n.label + '"' : '') + (n.panel ? ' in #' + n.panel : ''); }).join(' | ') : '') };
}
async function landmarkRows(page, url) {
  var name = 'no navigation landmark on the page is empty';
  await setViewport(page, 1280, 900);
  if (!(await gotoAndWait(page, url))) { check('NOT CHECKED: ' + name, false, 'the tab controller never built at 1280x900 (no .hl-rv-ready), so nothing was measured'); return; }
  var v = emptyLandmarkVerdict(await page.json(LANDMARK_EXPR));
  if (v.notChecked) check('NOT CHECKED: ' + name, false, v.detail);
  else check(name, v.ok, v.detail);
}
var TAB_LOOK_NAME = 'the tabs are numbered text from 700 px, no icons, and the selected tab alone has one accent underline and its own label colour';
var TAB_LOOK_NAME_ONE = 'the only tab is numbered text, selected, with the accent underline (one tab: no idle tab to tell it from)';
async function tabLookRows(page, url) {
  /* 1280 is the desktop row; 700 is the first width of the concept 3 look (the rule starts at 700 px, so its first pixel is measured). */
  var widths = [[1280, 900, ''], [700, 900, 'at 700 px: ']];
  for (var wi = 0; wi < widths.length; wi++) {
    var name = widths[wi][2] + TAB_LOOK_NAME;
    await setViewport(page, widths[wi][0], widths[wi][1]);
    if (!(await gotoAndWait(page, url))) {
      check('NOT CHECKED: ' + name, false, 'the tab controller never built at ' + widths[wi][0] + 'x' + widths[wi][1] + ' (no .hl-rv-ready), so nothing was measured');
      continue;
    }
    await page.evaluate('location.hash="#tab-' + otherTab() + '"');
    await CDP.sleep(150);
    var v = tabLookVerdict(await page.json(TAB_LOOK_EXPR));
    /* T-0500.1.7.3 (c4): a tab's colour and underline change over 0.15s; on a loaded machine the 150 ms wait ended mid-change.
       A verdict that passes is final; one that fails is measured again, up to 12 times 250 ms, and only the last reading counts, so a tab that never settles still FAILs. */
    for (var settle = 0; !v.ok && !v.notChecked && settle < 12; settle++) { await CDP.sleep(250); v = tabLookVerdict(await page.json(TAB_LOOK_EXPR)); }
    if (v.single) name = widths[wi][2] + TAB_LOOK_NAME_ONE;
    if (v.notChecked) { check('NOT CHECKED: ' + name, false, v.detail); continue; }
    check(name, v.ok, v.detail);
    if (wi === 0 && v.ok) {
      /* T-0556 w6a controls: the same page with the concept 3 look broken two ways must FAIL the row. (1) the underline removed from every tab; (2) the underline put on every tab. */
      var ctls = [
        ['the selected tab\'s underline removed makes the tab-look row FAIL', 'html .hl-report-page .hl-rv-tabs button[role=tab]{box-shadow:none !important}'],
        ['an underline on every tab (not only the selected one) makes the tab-look row FAIL', 'html .hl-report-page .hl-rv-tabs button[role=tab]{box-shadow:inset 0 -2px 0 #58a6ff !important}'],
        ['an icon shown on every tab makes the tab-look row FAIL', '.hl-rv-tab-icon{display:inline-flex !important;width:32px !important}']
      ];
      for (var ci = 0; ci < ctls.length; ci++) {
        await page.evaluate('(function(){var s=document.createElement("style");s.id="w6a-tab-ctl";s.textContent=' + JSON.stringify(ctls[ci][1]) + ';document.head.appendChild(s);})()');
        await CDP.sleep(300);
        var cv = tabLookVerdict(await page.json(TAB_LOOK_EXPR));
        await page.evaluate('(function(){var s=document.getElementById("w6a-tab-ctl");if(s)s.remove();})()');
        check('control: ' + ctls[ci][0], cv.ok === false && !cv.notChecked, cv.ok === false ? 'FAILS as designed: ' + cv.detail : 'the control did NOT fire: ' + cv.detail);
      }
    }
  }
}

/* Design v6.1 (T-0500.1.7), Joseph's review of the v6 preview: "no clear separation between anything" and "the text is too small".
   Two rows. (1) The top of the page: v6.1 made it separate panels at least 24 px apart; CONCEPT 3 (T-0556 w6a, replacing that rule, which pinned the look
   Joseph replaced) attaches the header, the tab row and what follows, and separates them with rules. Measured in the browser: the tab row starts where the
   header ends (within 1.5 px, so the two share one edge), the header and the tab row each end in a visible rule of at least 1 px (their own bottom border,
   or the top border of what follows), the toolbar after the tabs is under 24 px away (nothing floats as a panel of its own), and no component overlaps the
   one above it (the header, tab row, toolbar, tab title and data view are sorted by top and each must start at or below the bottom of the one before).
   (2) The type scale: the report's prose stays 18 px, and at desktop widths tab names are 17 px, secondary text and
   table cells 16 px, mono micro-labels 14 px; on a phone secondary text and table cells keep a 15 px floor. Both are measured in the
   browser, not read from the stylesheet. The verdicts are pure so a test can drive each to FAIL. */
var PANEL_GAP_MIN_PX = 23.5;
var PANEL_ATTACH_PX = 1.5;
var PANEL_COMPONENTS = [
  ['featured band', '.hl-rv-feat'],
  ['header', '.hl-post-header'],
  ['bottom line', '.hl-rv-bluf'],   /* T-0556.3: the bottom line is its own box directly under the header card; the tab row attaches to it */
  ['tab row', '.hl-rv-tabs'],
  ['toolbar', '.hl-rv-mobile-line'],
  ['tab title', '.hl-rv-panel:not([hidden]) .hl-rv-panel-head'],
  ['data view', '.hl-rv-panel:not([hidden]) .hl-rv-view'],
  ['first section', '.hl-rv-panel:not([hidden]) .hl-rv-source']
];
var PANEL_EXPR = '(function(){var COMPS=' + JSON.stringify(PANEL_COMPONENTS) + ';' +
  'function vis(e){return !!e&&e.getClientRects().length>0&&getComputedStyle(e).visibility!=="hidden";}' +
  'function rule(cs,side){var w=parseFloat(cs["border"+side+"Width"]);var c=cs["border"+side+"Color"]||"";return w>0&&cs["border"+side+"Style"]!=="none"&&!/rgba\\(.*,\\s*0\\)$/.test(c)?w:0;}' +
  'var out=[];COMPS.forEach(function(c){var e=[].slice.call(document.querySelectorAll(c[1])).filter(vis)[0];if(!e)return;' +
  'var r=e.getBoundingClientRect(),cs=getComputedStyle(e);out.push({name:c[0],top:r.top+scrollY,bottom:r.bottom+scrollY,ruleTop:rule(cs,"Top"),ruleBottom:rule(cs,"Bottom")});});' +
  'return {items:out};})()';
function panelStackVerdict(m, opt) {
  var phone = !!(opt && opt.phone);   /* below 700 px the approved icon strip and its toolbar keep their own spacing (w4 did not restyle them): the toolbar's distance is not part of the rule there; attachment, rules and overlap still are */
  if (!m || !m.items || m.items.length < 3) return { notChecked: true, ok: false, detail: 'fewer than three top components were found, so nothing was measured' };
  var items = m.items.slice().sort(function (a, b) { return a.top - b.top; });
  var named = function (n) { return items.filter(function (x) { return x.name === n; })[0]; };
  var hdr = named('header'), tabs = named('tab row'), bar = named('toolbar');
  if (!hdr || !tabs) return { notChecked: true, ok: false, detail: 'the header or the tab row was not found, so the attachment was not measured' };
  /* T-0500.1.7.8 (finding 7c): the components this tab must have, from the gate's own tab definitions. Every built tab gets a
     panel head (hl-report-tabs.js builds one per tab) and, unless the page is inline, a generated `.hl-rv-view`; the header and
     the tab row exist once per page. 'featured band' (a sponsor booking), 'bottom line' (a BLUF section), 'toolbar' (layout)
     and 'first section' (already required by the tab-set row) stay optional. An absent required component is NOT CHECKED. */
  var required = ['header', 'tab row', 'tab title'].concat(opt && opt.inline ? [] : ['data view']);
  var absent = required.filter(function (n) { return !named(n); });
  if (absent.length) return { notChecked: true, ok: false, detail: 'required component(s) were not found on this tab: ' + absent.join(', ') + ', so the top of the page was not fully measured' };
  var why = [], gaps = [];
  for (var i = 1; i < items.length; i++) {
    var gap = items[i].top - items[i - 1].bottom;
    gaps.push(items[i - 1].name + '->' + items[i].name + ' ' + gap.toFixed(1));
    if (gap < -PANEL_ATTACH_PX) why.push(items[i].name + ' overlaps ' + items[i - 1].name + ' by ' + (-gap).toFixed(1) + ' px');
  }
  var above = named('bottom line') || hdr;   /* T-0556.3 */
  var g1 = tabs.top - above.bottom;
  if (Math.abs(g1) > PANEL_ATTACH_PX) why.push('the tab row is not attached to the ' + (above === hdr ? 'header' : 'bottom line box') + ' (' + g1.toFixed(1) + ' px between them)');
  if (!(above.ruleBottom >= 1 || tabs.ruleTop >= 1)) why.push('no rule between the ' + (above === hdr ? 'header' : 'bottom line box') + ' and the tab row');
  var after = bar || items.filter(function (x) { return x.top >= tabs.bottom - 0.5 && x !== tabs && x.name !== 'featured band'; })[0];
  if (after) {
    var g2 = after.top - tabs.bottom;
    if (!phone && g2 >= PANEL_GAP_MIN_PX) why.push('the ' + after.name + ' floats ' + g2.toFixed(1) + ' px below the tab row (attached is under ' + PANEL_GAP_MIN_PX + ')');
    if (!(tabs.ruleBottom >= 1 || after.ruleTop >= 1 || (after.name === 'toolbar' && after.ruleBottom >= 1))) why.push('no rule under the tab row');
  } else why.push('nothing follows the tab row, so the body was not measured');
  return { notChecked: false, ok: why.length === 0, why: why, gaps: gaps, detail: items.length + ' components, gaps ' + gaps.join(', ') + (why.length ? '; ' + why.join('; ') : '') };
}
var TYPE_SPEC = [
  /* [name, selector, desktop min px, phone min px, kind] */
  /* T-0500.1.11: the campaign-record block that opens a report (no h2: Campaign Identifier, Last Updated, Threat Level, and on some reports a
     sentence about the investigation's status) is metadata at the 16px secondary size, not Executive Summary prose; with the status sentence
     it passes the 200-character test and the row measured it against 18 (open-directory-172-105-0-126). It carries .hl-rv-nohead. */
  ['Executive Summary prose', 'LONGP:.hl-rv-panel:not([hidden]) .hl-rv-source:not(.hl-rv-nohead) > p', 18, 17],
  ['tab name', '.hl-rv-tabs button .hl-rv-tab-full', 16, null],
  ['section panel heading', '.hl-rv-panel:not([hidden]) .hl-rv-source > h2', 20, 18],
  ['data-view summary line', '.hl-rv-panel:not([hidden]) .hl-rv-view-summary p', 16, 15],
  ['stat tile label', '.hl-rv-panel:not([hidden]) .hl-rv-tile > span:not(.hl-rv-tile-destination):not(.hl-rv-value):not(.hl-rv-tile-sub):not(.hl-rv-tile-viz)', 16, 15],
  ['stat tile detail', '.hl-rv-panel:not([hidden]) .hl-rv-tile .hl-rv-tile-sub', 14, 14],
  ['stat tile link', '.hl-rv-panel:not([hidden]) .hl-rv-tile-destination', 14, 14],
  ['how-counted note', '.hl-rv-panel:not([hidden]) .hl-rv-tile-note', 16, 15],
  ['table cell', '.hl-rv-panel:not([hidden]) .hl-rv-source td', 16, 15],
  ['table header', '.hl-rv-panel:not([hidden]) .hl-rv-source th', 14, 14],
  ['toolbar text', '.hl-rv-current-section', 16, 15],
  ['toolbar mono label', '.hl-rv-current', 14, null],
  ['header mono label', '.hl-post-header__badge', 14, 14],
  ['sponsor mono label', '.hl-rvsp__label', 14, 14],
  ['header resource button', '.hl-quicklinks .hl-quicklink__label', 16, 15],
  /* T-0637: the text of an inline figure (a page without figures: inline has none of these elements, so none is measured and the count above is unchanged). The floor is the site's 15px. */
  ['inline figure title', '.hl-fig > figcaption .hl-fig-title', 16, 15],
  ['inline figure subtitle', '.hl-fig > figcaption .hl-fig-sub', 15, 15],
  ['inline chain-story evidence text', '.hl-fig--chain .hl-rv-pev', 15, 15],
  ['inline figure source line', '.hl-fig > .hl-fig-src, .hl-facts-block > .hl-fig-src', 15, 15],
  ['inline facts line', '.hl-fact', 16, 15],
  ['inline fact value', '.hl-fact strong', 16, 15],
  ['inline figure key', '.hl-fig-key', 15, 15],
  ['inline table toolbar chip', '.hl-tbar-chip', 15, 15]
];
var TYPE_EXPR = '(function(){var SPEC=' + JSON.stringify(TYPE_SPEC) + ';' +
  'function vis(e){return e.getClientRects().length>0&&getComputedStyle(e).visibility!=="hidden";}' +
  'return SPEC.map(function(c){var sel=c[1],els;if(sel.indexOf("LONGP:")===0){els=[].slice.call(document.querySelectorAll(sel.slice(6))).filter(function(x){return vis(x)&&x.textContent.length>200;});}' +
  'else els=[].slice.call(document.querySelectorAll(sel)).filter(vis);' +
  'return {name:c[0],n:els.length,px:els.length?Math.min.apply(null,els.map(function(e){return parseFloat(getComputedStyle(e).fontSize);})):null};});})()';
/* T-0500.1.7.8 (finding 7): the categories a tab must actually have measured, from the gate's own tab definitions.
   Every built tab gets a numbered tab label, a section heading (a tab exists only for sections), and the reading bar's
   two labels; every non-inline tab gets the generated view and its summary line. The first built tab (`rowTabs()[0]`)
   holds the report's opening sections, so the prose floor is required there and not on a later tab whose sections may
   all be short. An inline page (`figures: inline`, `.hl-figs-inline`) builds no view band, so it is not held to the
   summary line. A required row with nothing measured is NOT CHECKED, never a silent pass (finding 7(a)). */
var TYPE_REQUIRED_BASE = ['tab name', 'section panel heading', 'toolbar text', 'toolbar mono label'];
var TYPE_REQUIRED_DASHBOARD = ['data-view summary line'];
var TYPE_REQUIRED_FIRST = ['Executive Summary prose'];
/* T-0500.1.7.8 (P2b): the categories the phone layout never paints, so the phone row must not require them. At 390 the
   tab strip is icon chips: `assets/css/hl-report-tabs.css:867` (`@media (max-width: 699px)`) hides `.hl-rv-tab-full`,
   and only the selected chip names itself, with `.hl-rv-tab-label` at 15px (`:864` hides it at rest, `:866` draws it
   on `[aria-selected="true"]`). `:860` in the same block hides `.hl-rv-current` outright, so the reading line keeps
   only `.hl-rv-current-section` (`toolbar text`, drawn and still required). Both are hidden again at 700-1179px
   (`:838`, `:840`), a width the gate does not measure, and both are drawn at 1280. A row the phone does not draw
   cannot be measured there, so requiring it turned every tabbed report's phone row into NOT CHECKED; a row the phone
   does draw and the tab did not measure still is (finding 7(a)). The gate-coverage test pins each name here to a
   TYPE_SPEC row with no phone floor and to the desktop required set, so a row that gains a phone floor or leaves the
   desktop set cannot stay on this list unnoticed. */
var TYPE_PHONE_ABSENT = ['tab name', 'toolbar mono label'];
function requiredTypeRows(opt) {
  opt = opt || {};
  var names = TYPE_REQUIRED_BASE.slice();
  if (opt.phone) names = names.filter(function (n) { return TYPE_PHONE_ABSENT.indexOf(n) < 0; });
  if (!opt.inline) names = names.concat(TYPE_REQUIRED_DASHBOARD);
  if (opt.first) names = names.concat(TYPE_REQUIRED_FIRST);
  return names;
}
function typeScaleVerdict(rows, phone, opt) {
  if (!rows || !rows.length) return { notChecked: true, ok: false, detail: 'nothing was measured' };
  opt = opt || {};
  var absent = requiredTypeRows({ inline: opt.inline, first: opt.first, phone: phone }).filter(function (name) {
    var i = TYPE_SPEC.findIndex(function (r) { return r[0] === name; });
    return i < 0 || !rows[i] || !rows[i].n || rows[i].px == null;
  });
  if (absent.length) return { notChecked: true, ok: false, detail: 'required categories were not measured on this tab: ' + absent.join(', ') + ', so the scale was not measured' };
  var why = [], measured = 0, listed = [];
  rows.forEach(function (r, i) {
    var min = phone ? TYPE_SPEC[i][3] : TYPE_SPEC[i][2];
    if (min == null) return;
    if (!r.n || r.px == null) return; /* an optional element absent from this tab is not a failure; the count below says how many were measured (required categories returned NOT CHECKED above) */
    measured++;
    listed.push(r.name + ' ' + r.px);
    if (r.px < min - 0.01) why.push(r.name + ' is ' + r.px + ' px, floor ' + min);
  });
  if (measured < 8) return { notChecked: true, ok: false, detail: 'only ' + measured + ' of the type-scale elements were found, so the scale was not measured' };
  return { notChecked: false, ok: why.length === 0, why: why, detail: measured + ' elements measured (' + listed.join(', ') + ')' + (why.length ? '; ' + why.join('; ') : '') };
}
async function panelRows(page, url) {
  var states = [[1280, 900, 'desktop 1280', false], [390, 844, 'phone 390', true]];
  for (var i = 0; i < states.length; i++) {
    var w = states[i][0], h = states[i][1], label = states[i][2], phone = states[i][3];
    await setViewport(page, w, h);
    var nameA = 'the top of the page is header, tabs and body attached and separated by rules, nothing overlapping';
    var nameB = 'text is on the v6.1 scale: tab names 16, secondary and table text 16, mono labels 14, phone floor 15';
    if (!(await gotoAndWait(page, url))) {
      check('NOT CHECKED: ' + label + ': ' + nameA, false, 'the tab controller never built, so nothing was measured');
      check('NOT CHECKED: ' + label + ': ' + nameB, false, 'the tab controller never built, so nothing was measured');
      continue;
    }
    var tabsMeasured = [];
    for (var t = 0; t < rowTabs().length; t++) {
      var token = rowTabs()[t]; /* the first tab (overview: tiles, lead) and Attack chain (tables, filters) when the report has it */
      await page.evaluate('location.hash="#tab-' + token + '"');
      await CDP.sleep(250);
      await page.evaluate('window.scrollTo(0,0)');
      await CDP.sleep(150);
      var pv = panelStackVerdict(await page.json(PANEL_EXPR), { phone: phone, inline: INLINE });
      if (pv.notChecked) check('NOT CHECKED: ' + label + ' ' + token + ': ' + nameA, false, pv.detail);
      else check(label + ' ' + token + ': ' + nameA, pv.ok, pv.detail);
      if (t === 0 && pv.ok) {
        /* T-0556 w6a controls on the same page: the tab row pulled 40 px away from the header (the old floating panel), then pushed 20 px up over it, then its rule taken away */
        var pctl = [['the tab row 40 px below the header', '.hl-rv-tabs,.hl-rv-bar{margin-top:40px !important}'], ['the tab row 20 px up over the header', '.hl-rv-tabs{position:relative !important;margin-top:-20px !important}'], ['every rule under the header and the tab row removed', '.hl-post-header,.hl-rv-bluf{border-bottom:0 !important}.hl-rv-tabs{border-bottom:0 !important}.hl-rv-mobile-line{border:0 !important}']];
        for (var pci = 0; pci < pctl.length; pci++) {
          await page.evaluate('(function(){var s=document.createElement("style");s.id="w6a-panel-ctl";s.textContent=' + JSON.stringify(pctl[pci][1]) + ';document.head.appendChild(s);})()');
          await CDP.sleep(200);
          var pcv = panelStackVerdict(await page.json(PANEL_EXPR), { phone: phone, inline: INLINE });
          await page.evaluate('(function(){var s=document.getElementById("w6a-panel-ctl");if(s)s.remove();})()');
          check('control: ' + label + ': ' + pctl[pci][0] + ' makes the top-of-page row FAIL', pcv.ok === false && !pcv.notChecked, pcv.ok === false ? 'FAILS as designed: ' + pcv.detail : 'the control did NOT fire: ' + pcv.detail);
        }
      }
      await page.evaluate('document.querySelectorAll(".hl-rv-view details").forEach(function(d){d.open=true;})');
      var tv = typeScaleVerdict(await page.json(TYPE_EXPR), phone, { token: token, inline: INLINE, first: t === 0 });
      if (tv.notChecked) check('NOT CHECKED: ' + label + ' ' + token + ': ' + nameB, false, tv.detail);
      else check(label + ' ' + token + ': ' + nameB, tv.ok, tv.detail);
    }
  }
}

/* T-0500.1.7.3 (design D, Joseph 2026-11-01) reworked the sponsor rows of T-0500.1.8: the FEATURED (site, Monthly) sponsor is the gold, more
   prominent slot, and the REPORT sponsor is the quiet "This report is sponsored by" foot of the plate. One row, measured in the browser at
   1280 and 390 on two tabs. With a Monthly sponsor in the page's rail data: the featured panel that is drawn at that width (a sticky card in the
   left margin from 1440 px, a band above the plate below it, exactly one of the two) is gold (a gold border, a flat dark warm fill with no gradient since T-0556 w1, the label
   "Featured sponsor" in cream), shows a visible tagline and a visible, real "Visit" element (aria-hidden, inside the sponsor's link, inside the
   panel; with several sponsors, logos only). With a report sponsor: the foot sits inside the plate, labelled "This report is sponsored by",
   with no gold, no gradient, no Visit and no "Featured"; no gold report band is in the page. With no report sponsor there is no foot. The
   tab-foot card is the report card (quiet: no gold, no Visit) when the page has a report sponsor, else the gold featured card. A page with no
   sponsor at all draws none of it. No sponsor mark sits on the reading line. The verdict is pure so a test can drive each failure. */
var GOLD_LABEL = 'rgb(244, 233, 200)';
var FEATURED_LABEL = "Featured sponsor of The Hunter's Ledger";
var FEATURED_PANEL_LABEL = 'Featured sponsor';
var BAND_LABEL = 'This report is sponsored by';
var FEATURED_WIDE_PX = 1440;
function isGoldColour(c) { var x = rgbaOf(c); return !!x && x.a > 0.2 && x.r >= 170 && x.r <= 215 && x.g >= 130 && x.g <= 175 && x.b >= 30 && x.b <= 75; }
var FEATURED_EXPR = '(function(){' +
  'function vis(e){if(!e)return false;var cs=getComputedStyle(e);return e.getClientRects().length>0&&cs.visibility!=="hidden"&&cs.display!=="none"&&e.getBoundingClientRect().height>0;}' +
  'function one(sel,root){return [].slice.call((root||document).querySelectorAll(sel)).filter(vis)[0]||null;}' +
  'function measure(root,k){if(!root)return null;var r=root.getBoundingClientRect(),cs=getComputedStyle(root);' +
  'var lab=root.querySelector(k.label),items=[].slice.call(root.querySelectorAll(k.item));' +
  'return {w:r.width,h:r.height,border:cs.borderTopColor,borderW:parseFloat(cs.borderTopWidth),image:cs.backgroundImage!=="none",' +
  'cls:root.className,text:root.textContent.replace(/\\s+/g," ").trim(),' +
  'label:lab?lab.textContent.trim():null,labelVisible:vis(lab),labelColor:lab?getComputedStyle(lab).color:null,' +
  'many:!!root.querySelector(".hl-rvsp__zone--many")||root.classList.contains("is-many")||root.classList.contains("hl-rv-feat--many")||root.querySelectorAll(k.item).length>1,' +
  'items:items.length,withTagline:items.filter(function(i){return !!i.querySelector(k.tag);}).length,' +
  'taglines:[].slice.call(root.querySelectorAll(k.tag)).map(function(e){return {vis:vis(e),len:e.textContent.trim().length};}),' +
  'ctas:[].slice.call(root.querySelectorAll(k.cta)).map(function(e){var b=e.getBoundingClientRect();return {vis:vis(e),text:e.textContent.trim(),ariaHidden:e.getAttribute("aria-hidden"),inLink:!!e.closest("a[href]"),' +
  'inside:b.left>=r.left-1&&b.right<=r.right+1&&b.top>=r.top-1&&b.bottom<=r.bottom+1,tag:e.tagName};})};}' +
  'var wide=innerWidth>=' + FEATURED_WIDE_PX + ';' +
  'var band=one(".hl-rv-feat"),fcard=one(".hl-rv-featcard"),card=one(".hl-rv-panel:not([hidden]) .hl-rv-sponsor-card");' +
  'var b=measure(band,{label:".hl-rv-feat__label",item:".hl-rv-feat__item",tag:".hl-rv-feat__tagline",cta:".hl-rv-feat__cta"});' +
  'var fc=measure(fcard,{label:".hl-rv-featcard__label",item:".hl-rv-featcard__item",tag:".hl-rv-featcard__tagline",cta:".hl-rv-featcard__cta"});' +
  'var c=measure(card,{label:".hl-rv-sponsor-card__label",item:".hl-rv-sponsor-card__item",tag:".hl-rv-sponsor-card__tagline",cta:".hl-rv-sponsor-card__cta"});' +
  'if(c)c.isReport=card.classList.contains("is-report");' +
  'var foot=one(".hl-rvsp--report"),hdr=document.querySelector(".hl-report-page .hl-post-header"),f=null;' +
  'if(foot){var fl=foot.querySelector(".hl-rvsp__label");f=measure(foot,{label:".hl-rvsp__label",item:".hl-rvsp__item",tag:".hl-rvsp__tagline",cta:".hl-rvsp__cta"});f.inPlate=!!(hdr&&hdr.contains(foot));' +
  'f.borderTopOfFoot=getComputedStyle(foot).borderTopColor;f.gold=!!(foot.querySelector(".hl-rvsp__cta"));}' +
  'return {wide:wide,reportSponsors:document.querySelectorAll(".hl-rvsp--report .hl-rvsp__item").length,siteItems:document.querySelectorAll(".hl-sponsor-rail .hl-sponsor-rail__item").length,' +
  'band:b,featCard:fc,foot:f,goldBandInDom:!!document.querySelector(".hl-rv-reportband"),card:c,' +
  'markPresent:!!document.querySelector(".hl-rv-sponsor-mark,.hl-rv-sponsor-mark__label")};})()';
function featuredPanelWhy(name, p, kind, label) {
  /* kind: 'gold' (the featured band, margin card and site tab-foot card) or 'quiet' (the report foot and the report tab-foot card) */
  var why = [];
  if (!p) { why.push(name + ' was not found'); return why; }
  var gold = isGoldColour(p.border);
  if (kind === 'gold') {
    if (!gold) why.push(name + ' has no gold border (' + p.borderW + 'px ' + p.border + ')');
    if (p.image) why.push(name + ' paints a gradient fill (the gold panel is a flat warm fill since T-0556 w1)');
    if (p.label !== label) why.push(name + ' label is ' + JSON.stringify(p.label) + ', not "' + label + '"');
    else if (!p.labelVisible) why.push(name + ' label is not visible');
    else if (p.labelColor !== GOLD_LABEL) why.push(name + ' label is ' + p.labelColor + ', not cream ' + GOLD_LABEL);
    var shownTaglines = p.taglines.filter(function (t) { return t.vis && t.len > 0; }).length;
    var shownCtas = p.ctas.filter(function (c) { return c.vis; }).length;
    if (p.many) {
      if (shownTaglines) why.push(name + ' shows ' + shownTaglines + ' tagline(s) with several sponsors (logos only expected)');
      if (shownCtas) why.push(name + ' shows ' + shownCtas + ' Visit element(s) with several sponsors (logos only expected)');
    } else {
      if (!p.withTagline) why.push(name + ' has no sponsor tagline in the markup, so no tagline could be measured');
      else if (shownTaglines < p.withTagline) why.push(name + ' shows ' + shownTaglines + ' of ' + p.withTagline + ' tagline(s)');
      if (!p.ctas.length) why.push(name + ' has no Visit element');
      p.ctas.forEach(function (c) {
        if (!c.vis) why.push(name + ' Visit element is not visible');
        if (!/^Visit\b/.test(c.text)) why.push(name + ' Visit element reads ' + JSON.stringify(c.text));
        if (c.ariaHidden !== 'true') why.push(name + ' Visit element is not aria-hidden (it would double the link name)');
        if (!c.inLink) why.push(name + ' Visit element is not inside the sponsor link');
        if (!c.inside) why.push(name + ' Visit element sits outside the panel');
        if (c.tag !== 'SPAN') why.push(name + ' Visit element is a ' + c.tag + ', not the span the markup carries');
      });
    }
  } else {
    if (gold) why.push(name + ' has a gold border on a report sponsor');
    if (/Featured/i.test(p.text)) why.push(name + ' says "Featured" on a report sponsor');
    if (p.ctas.length) why.push(name + ' carries a Visit element on a report sponsor');
  }
  return why;
}
function featuredSponsorVerdict(m) {
  if (!m) return { notChecked: true, ok: false, detail: 'nothing was measured' };
  var why = [], measured = [];
  if (m.markPresent) why.push('a sponsor mark is on the reading line (Joseph removed it for both sponsor kinds)');
  if (m.goldBandInDom) why.push('the gold report band is still in the page (design D removed it: the report sponsor is the plate foot)');
  var drawn = (m.band ? 1 : 0) + (m.featCard ? 1 : 0);
  if (m.siteItems === 0) {
    if (drawn) why.push('a featured sponsor panel is drawn although the page has no Monthly sponsor');
  } else {
    var want = m.wide ? m.featCard : m.band, other = m.wide ? m.band : m.featCard;
    if (other) why.push('the ' + (m.wide ? 'band' : 'margin card') + ' is drawn at a width that shows the ' + (m.wide ? 'margin card' : 'band') + ' (exactly one featured panel is expected)');
    if (!want) why.push('the featured ' + (m.wide ? 'margin card' : 'band') + ' was not found with ' + m.siteItems + ' Monthly sponsor(s) on the page');
    else { measured.push(m.wide ? 'margin card' : 'band'); why = why.concat(featuredPanelWhy('the featured ' + (m.wide ? 'card' : 'band'), want, 'gold', FEATURED_PANEL_LABEL)); }
  }
  if (m.reportSponsors === 0) {
    if (m.foot) why.push('a report sponsor foot is drawn on a page with no report sponsor');
    if (m.siteItems === 0 && m.card) why.push('a tab-foot card is drawn with no sponsor on the page');
    if (m.siteItems === 0) return { notChecked: false, ok: why.length === 0, none: true, why: why, detail: 'no sponsor on this page: 0 panels expected, ' + (drawn + (m.card ? 1 : 0) + (m.markPresent ? 1 : 0)) + ' drawn' + (why.length ? '; ' + why.join('; ') : '') };
    if (!m.card) why.push('the tab-foot card was not found with ' + m.siteItems + ' site sponsor(s) on the page');
    else if (m.card.isReport) why.push('the tab-foot card is the report-sponsor card with no report sponsor');
    else { measured.push('tab-foot card'); why = why.concat(featuredPanelWhy('the tab-foot card', m.card, 'gold', FEATURED_LABEL)); }
  } else {
    if (!m.foot) why.push('the report sponsor foot was not found with ' + m.reportSponsors + ' report sponsor(s) on the page');
    else {
      measured.push('report foot');
      if (!m.foot.inPlate) why.push('the report sponsor foot is not inside the plate (the header box)');
      if (m.foot.label !== BAND_LABEL) why.push('the report sponsor foot label is ' + JSON.stringify(m.foot.label) + ', not "' + BAND_LABEL + '"');
      if (m.foot.image) why.push('the report sponsor foot has a gradient fill (it is the quiet line)');
      why = why.concat(featuredPanelWhy('the report sponsor foot', Object.assign({}, m.foot, { border: m.foot.borderTopOfFoot }), 'quiet'));
    }
    if (!m.card) why.push('the tab-foot card was not found'); else if (!m.card.isReport) why.push('the tab-foot card is the featured site card although the page has a report sponsor'); else { measured.push('tab-foot card (report)'); why = why.concat(featuredPanelWhy('the report-sponsor card', m.card, 'quiet')); }
  }
  if (!measured.length) return { notChecked: true, ok: false, detail: 'a sponsor is on the page but no sponsor element could be measured' };
  return { notChecked: false, ok: why.length === 0, why: why, detail: (m.reportSponsors === 0 ? 'site sponsor, no report sponsor' : 'report sponsor' + (m.siteItems ? ' and site sponsor' : '')) + ': ' + measured.join(', ') + ' measured at ' + (m.wide ? 'a wide' : 'a narrow') + ' width' + (why.length ? '; ' + why.join('; ') : '') };
}
async function featuredSponsorRows(page, url) {
  var states = [[1280, 900, 'desktop 1280'], [1440, 900, 'desktop 1440'], [390, 844, 'phone 390']];
  var name = 'the featured sponsor is the gold card in the left margin (wide) or the gold band (narrow), the report sponsor the quiet plate foot, the Monthly sponsor the gold tab-foot card, and no sponsor mark sits on the reading line';
  for (var i = 0; i < states.length; i++) {
    await setViewport(page, states[i][0], states[i][1]);
    if (!(await gotoAndWait(page, url))) { check('NOT CHECKED: ' + states[i][2] + ': ' + name, false, 'the tab controller never built, so nothing was measured'); continue; }
    for (var t = 0; t < rowTabs().length; t++) {
      var token = rowTabs()[t];
      await page.evaluate('location.hash="#tab-' + token + '"');
      await CDP.sleep(250);
      await page.evaluate('window.scrollTo(0,0)');
      await CDP.sleep(150);
      var fv = featuredSponsorVerdict(await page.json(FEATURED_EXPR));
      if (fv.notChecked) check('NOT CHECKED: ' + states[i][2] + ' ' + token + ': ' + name, false, fv.detail);
      else check(states[i][2] + ' ' + token + ': ' + name, fv.ok, fv.detail);
    }
  }
}

/* T-0500.1.8, reworked by T-0500.1.7.3 (design D): the featured sponsor's PLACEMENT. From 1440 px it is a fixed card in the left margin, at least
   140 px wide, inside the viewport and at least 16 px clear of the report column; below 1440 it is a band above the plate, in the page flow
   and not hidden; the site's own Sponsors rail is never drawn. The expected mode is stated per viewport, so a card that is hidden, or fixed where
   the margin is too narrow, FAILS. */
var RAIL_STATES = [[1280, 900, 'band'], [1439, 900, 'band'], [1440, 900, 'card'], [1600, 900, 'card'], [1920, 1080, 'card'], [2560, 1300, 'card'], [390, 844, 'band']];
var RAIL_CLEAR_MIN_PX = 16;
var RAIL_EXPR = '(function(){var r=document.querySelector(".hl-rv-featcard"),b=document.querySelector(".hl-rv-feat"),old=document.querySelector(".hl-sponsor-rail"),col=document.querySelector(".hl-report-page .hl-post-header");' +
  'function vis(e){return !!e&&e.getClientRects().length>0&&getComputedStyle(e).display!=="none"&&getComputedStyle(e).visibility!=="hidden";}' +
  'if(!col||(!r&&!b))return {present:false};var c=col.getBoundingClientRect();' +
  'function box(e){if(!e||!vis(e))return null;var cs=getComputedStyle(e),x=e.getBoundingClientRect();return {position:cs.position,left:x.left,right:x.right,top:x.top,bottom:x.bottom,width:x.width,height:x.height};}' +
  'return {present:true,card:box(r),band:box(b),oldRailDrawn:vis(old),colLeft:c.left,colRight:c.right,colTop:c.top,vw:document.documentElement.clientWidth,iw:innerWidth};})()';
function railVerdict(m, expect) {
  if (!m || !m.present) return { notChecked: true, ok: false, detail: 'no featured sponsor panel is in the page, so there was nothing to place' };
  var why = [], box = expect === 'card' ? m.card : m.band, other = expect === 'card' ? m.band : m.card;
  if (m.oldRailDrawn) why.push('the site Sponsors rail is drawn on a tabbed page (the featured sponsor replaces it)');
  if (other) why.push('the ' + (expect === 'card' ? 'band' : 'card') + ' is drawn where the ' + expect + ' is expected');
  if (!box || !box.width || !box.height) { why.push('the featured ' + expect + ' is hidden'); }
  else {
    if (expect === 'card') {
      if (box.position !== 'fixed') why.push('the card is ' + box.position + ', not fixed in the left margin');
      var clear = m.colLeft - box.right;
      if (clear < RAIL_CLEAR_MIN_PX) why.push('the card is ' + clear.toFixed(1) + ' px from the column (at least ' + RAIL_CLEAR_MIN_PX + ' needed)');
      if (box.left < 0) why.push('the card starts at ' + box.left.toFixed(1) + ' px, outside the viewport');
      if (box.width < 139.5 || box.width > 200.5) why.push('the card is ' + box.width.toFixed(1) + ' px wide (140 to 200 expected)');
    } else {
      if (box.position === 'fixed') why.push('the band is fixed; it should be in the page flow');
      if (box.bottom > m.colTop + 1) why.push('the band ends at ' + box.bottom.toFixed(1) + ' px, below the top of the plate (' + m.colTop.toFixed(1) + ')');
      if (box.height > 170) why.push('the band is ' + box.height.toFixed(1) + ' px tall, not a band');
    }
  }
  return { notChecked: false, ok: why.length === 0, why: why, detail: expect + ' mode: ' + (box ? 'position ' + box.position + ', ' + box.width.toFixed(1) + 'x' + box.height.toFixed(1) + ' px at x ' + box.left.toFixed(1) + ' to ' + box.right.toFixed(1) : 'not drawn') + ', plate starts at ' + m.colLeft.toFixed(1) + (expect === 'card' && box ? ' (clear ' + (m.colLeft - box.right).toFixed(1) + ' px)' : '') + (why.length ? '; ' + why.join('; ') : '') };
}
async function sponsorRailRows(page, url) {
  var name = 'the featured sponsor is the fixed margin card from 1440 px and the band above the plate below it, and the site rail is never drawn';
  for (var i = 0; i < RAIL_STATES.length; i++) {
    var s = RAIL_STATES[i];
    await setViewport(page, s[0], s[1]);
    if (!(await gotoAndWait(page, url))) { check('NOT CHECKED: ' + s[0] + 'x' + s[1] + ': ' + name, false, 'the tab controller never built, so nothing was measured'); continue; }
    await page.evaluate('window.scrollTo(0,0)');
    await CDP.sleep(200);
    var rv = railVerdict(await page.json(RAIL_EXPR), s[2]);
    if (rv.notChecked) check('NOT CHECKED: ' + s[0] + 'x' + s[1] + ': ' + name, false, rv.detail);
    else check(s[0] + 'x' + s[1] + ' (' + s[2] + '): ' + name, rv.ok, rv.detail);
  }
}

/* T-0500.1.7.3 (Joseph's screenshot, 2026-11-01): a sticky tab-bar band painted a black bar across the left-margin sponsor card while scrolling.
   The card must never be overlapped by any sticky or fixed bar at any scroll position. Measured at 1440 and 1600 at several scroll offsets:
   no other fixed or sticky element's box intersects the card's box, and the topmost element at five points inside the card belongs to the card.
   The control re-creates the defect (a full-width sticky band over the card's stacking level) on the same page and the verdict must FAIL. */
var STICKY_STATES = [[1440, 900], [1600, 900]];
var STICKY_EXPR = '(function(){var card=document.querySelector(".hl-rv-featcard");function vis(e){return !!e&&e.getClientRects().length>0&&getComputedStyle(e).display!=="none"&&getComputedStyle(e).visibility!=="hidden";}' +
  'if(!vis(card))return {present:false,y:scrollY};var r=card.getBoundingClientRect(),over=[],covered=[];' +
  'document.querySelectorAll("body *").forEach(function(e){if(card.contains(e)||e.contains(card))return;var cs=getComputedStyle(e);if(cs.position!=="sticky"&&cs.position!=="fixed")return;if(!vis(e))return;if(parseFloat(cs.opacity)<0.02||cs.pointerEvents==="none")return;' +
  'var b=e.getBoundingClientRect();if(b.width>0&&b.height>0&&b.left<r.right&&b.right>r.left&&b.top<r.bottom&&b.bottom>r.top)over.push((e.className&&String(e.className).split(" ")[0])||e.tagName);});' +
  'var pts=[[0.2,0.1],[0.8,0.1],[0.5,0.5],[0.2,0.9],[0.8,0.9]];pts.forEach(function(p){var x=r.left+r.width*p[0],y=r.top+r.height*p[1];var t=document.elementFromPoint(x,y);if(!t||!card.contains(t))covered.push((t&&((t.className&&String(t.className).split(" ")[0])||t.tagName))||"nothing");});' +
  'return {present:true,y:scrollY,card:{l:r.left,t:r.top,r:r.right,b:r.bottom},over:over,covered:covered};})()';
function stickyOverlapVerdict(samples) {
  if (!samples || !samples.length || !samples.some(function (x) { return x.present; })) return { notChecked: true, ok: false, detail: 'the margin card was not drawn at any measured position, so nothing was measured' };
  var why = [], n = 0;
  samples.forEach(function (x) {
    if (!x.present) return; n++;
    if (x.over.length) why.push('at scroll ' + Math.round(x.y) + ' ' + x.over.join(', ') + ' overlaps the card');
    if (x.covered.length) why.push('at scroll ' + Math.round(x.y) + ' the topmost element over the card is ' + x.covered.join(', ') + ', not the card');
  });
  return { notChecked: false, ok: why.length === 0, why: why, detail: n + ' scroll position(s) measured, the card box tested against every sticky and fixed element and five points inside it' + (why.length ? '; ' + why.join('; ') : '') };
}
/* T-0556 w6a: the card now sits below the masthead and the pinned nav (top follows --c3-fixed-top), so the control also drops it to 20px from the top, under the bar that sticks there, to re-create the overlap it was written to catch */
var STICKY_CONTROL_CSS = '.hl-rv-featcard{z-index:1 !important;top:20px !important}.hl-rv-bar{width:100vw !important;margin-left:calc(50% - 50vw) !important;margin-right:calc(50% - 50vw) !important;z-index:60 !important}' +
  '.hl-rv-bar::before{content:"";position:absolute;inset:0;background:#111;z-index:-1}';
async function stickyFeaturedCardRows(page, url) {
  var name = 'the featured sponsor card is never overlapped by a sticky bar, at any scroll position';
  for (var i = 0; i < STICKY_STATES.length; i++) {
    var w = STICKY_STATES[i][0], h = STICKY_STATES[i][1];
    await setViewport(page, w, h);
    if (!(await gotoAndWait(page, url))) { check('NOT CHECKED: ' + w + 'x' + h + ': ' + name, false, 'the tab controller never built, so nothing was measured'); continue; }
    for (var pass = 0; pass < 2; pass++) {
      if (pass === 1) await page.evaluate('(function(){var st=document.createElement("style");st.id="hl-sticky-control";st.textContent=' + JSON.stringify(STICKY_CONTROL_CSS) + ';document.head.appendChild(st);})()');
      var total = await page.json('Math.max(0,document.documentElement.scrollHeight-innerHeight)');
      var samples = [];
      var ys = [0, 300, 900, 1800, 3000, 6000, total];
      for (var k = 0; k < ys.length; k++) {
        await page.evaluate('window.scrollTo(0,' + Math.min(ys[k], total) + ')');
        await CDP.sleep(120);
        samples.push(await page.json(STICKY_EXPR));
      }
      var v = stickyOverlapVerdict(samples);
      if (pass === 0) {
        if (v.notChecked) check('NOT CHECKED: ' + w + 'x' + h + ': ' + name, false, v.detail); else check(w + 'x' + h + ': ' + name, v.ok, v.detail);
      } else {
        check('control: ' + w + 'x' + h + ': with the defect re-created (a full-width sticky band over the card) the overlap row FAILS',
          v.ok === false && !v.notChecked, v.ok === false ? 'FAILS as designed: ' + v.detail : 'the control did NOT fire: ' + v.detail);
      }
    }
    await page.evaluate('window.scrollTo(0,0)');
  }
}

/* T-0500.1.7.3 (design D) rows 4 to 7: no numerals on the tab buttons, the plate's button column, the "i" popovers, and no report text hidden at rest.
   Each is a pure verdict over a browser measurement and each has a control that re-creates the defect on the same page and must FAIL. */

/* (4) 0 numerals on tab buttons: the button text (label, short label, icon alt) holds no digit; no minutes element is on a button. */
var NUMERAL_EXPR = '(function(){var tabs=[].slice.call(document.querySelectorAll("[role=tab]"));' +
  'return tabs.map(function(b){var t=b.textContent.replace(/\\s+/g," ").trim();return {id:b.id,text:t,digits:/\\d/.test(t),minutes:!!b.querySelector(".hl-rv-tab-time,small")};});})()';
function numeralVerdict(tabs) {
  if (!tabs || !tabs.length) return { notChecked: true, ok: false, detail: 'no tab button was rendered, so nothing was measured' };
  var bad = tabs.filter(function (t) { return t.digits || t.minutes; });
  return { notChecked: false, ok: bad.length === 0, why: bad.map(function (t) { return t.id + ' reads ' + JSON.stringify(t.text) + (t.minutes ? ' with a minutes element' : ''); }),
    detail: tabs.length + ' tab button(s) measured, ' + bad.length + ' with a numeral or minutes' + (bad.length ? ': ' + bad.map(function (t) { return t.id + ' ' + JSON.stringify(t.text); }).join('; ') : '') };
}
async function numeralRows(page, url) {
  var name = 'no tab button carries a numeral or minutes (the large numeral sits beside the tab title only)';
  var states = [[1440, 900], [390, 844]];
  for (var i = 0; i < states.length; i++) {
    await setViewport(page, states[i][0], states[i][1]);
    if (!(await gotoAndWait(page, url))) { check('NOT CHECKED: ' + states[i][0] + 'x' + states[i][1] + ': ' + name, false, 'the tab controller never built, so nothing was measured'); continue; }
    var v = numeralVerdict(await page.json(NUMERAL_EXPR));
    if (v.notChecked) check('NOT CHECKED: ' + states[i][0] + 'x' + states[i][1] + ': ' + name, false, v.detail); else check(states[i][0] + 'x' + states[i][1] + ': ' + name, v.ok, v.detail);
    if (i === 0) {
      await page.evaluate('(function(){var t=document.querySelector("[role=tab]");var n=document.createElement("small");n.className="hl-rv-tab-time";n.textContent="01 9 min";t.appendChild(n);})()');
      var c = numeralVerdict(await page.json(NUMERAL_EXPR));
      check('control: a numeral and minutes put back on a tab button make the numeral row FAIL', c.ok === false && !c.notChecked, c.ok === false ? 'FAILS as designed: ' + c.detail : 'the control did NOT fire: ' + c.detail);
    }
  }
}

/* (5) The plate's button column: Read the full report first, then the page's own Detections, IOC feed, STIX and MISP, then Share. The expected
   list is built from the report's front matter (detection_page, ioc_feed, stix_bundle) and _data/misp_events.yml, not from the page's own DOM.
   At 1100 px and wider the buttons are one column at the right of the title; on a phone they sit inside the plate. */
var PLATE_EXPR = '(function(){function vis(e){var r=e.getBoundingClientRect();return r.width>0&&r.height>0&&getComputedStyle(e).visibility!=="hidden";}' +
  'var h=document.querySelector(".hl-report-page .hl-post-header"),a=h&&h.querySelector(".hl-rv-actions"),t=h&&h.querySelector(".hl-post-header__title");' +
  'if(!h||!a)return {present:false};var hr=h.getBoundingClientRect(),tr=t?t.getBoundingClientRect():null;' +
  'var btns=[].slice.call(a.querySelectorAll("a.hl-quicklink,button.hl-quicklink")).filter(vis).map(function(b){var r=b.getBoundingClientRect(),l=b.querySelector(".hl-quicklink__label");return {label:l?l.textContent.trim():b.textContent.trim(),l:r.left,t:r.top,r:r.right,b:r.bottom,w:r.width,h:r.height};});' +
  'var cv=h.querySelector(".hl-rv-cover"),cr=cv?cv.getBoundingClientRect():null;' +
  'return {present:true,iw:innerWidth,hdr:{l:hr.left,t:hr.top,r:hr.right,b:hr.bottom},titleL:tr?tr.left:null,titleR:tr?tr.right:null,cover:cr&&cr.width>0&&cr.height>0?{l:cr.left,t:cr.top,r:cr.right,b:cr.bottom}:null,btns:btns};})()';
function frontMatterLinks(mdText) {
  var fm = /^---\n([\s\S]*?)\n---/.exec(mdText || ''); if (!fm) return null;
  var has = function (k) { return new RegExp('^' + k + ':\\s*\\S', 'm').test(fm[1]); };
  return { detect: has('detection_page'), ioc: has('ioc_feed'), stix: has('stix_bundle') };
}
function expectedPlateLabels(links, hasMisp) {
  var out = ['Read the full report'];
  if (links.detect) out.push('Detections'); if (links.ioc) out.push('IOC Feed'); if (links.stix) out.push('STIX'); if (hasMisp) out.push('MISP');
  out.push('Share'); return out;
}
function plateColumnVerdict(m, expected) {
  if (!m || !m.present) return { notChecked: true, ok: false, detail: 'no button column was found in the plate, so nothing was measured' };
  if (!expected) return { notChecked: true, ok: false, detail: 'the report front matter could not be read, so the expected buttons are not known' };
  var got = m.btns.map(function (b) { return b.label; }), why = [];
  if (got.join('|') !== expected.join('|')) why.push('the plate has [' + got.join(', ') + '] but the page has [' + expected.join(', ') + ']');
  m.btns.forEach(function (b) { if (b.h < 43.5 || b.w < 43.5) why.push(b.label + ' is ' + b.w.toFixed(0) + 'x' + b.h.toFixed(0) + ' px, under 44'); if (b.l < m.hdr.l || b.r > m.hdr.r + 0.5 || b.t < m.hdr.t || b.b > m.hdr.b + 0.5) why.push(b.label + ' is outside the plate'); });
  /* T-0556 w6a, concept 3: the buttons are a ROW at the LEFT of the plate (flex-wrap), beside the cover, not a column at the right of the title.
     They read in the page's order (a button is on a later visual row, or to the right of the one before on the same row), the first button of every
     visual row starts at one left edge, which is the title's left edge on a wide plate, and no button touches the cover. */
  var cv = m.cover;
  if (m.btns.length > 1) {
    for (var k = 1; k < m.btns.length; k++) {
      var pb = m.btns[k - 1], cb = m.btns[k], later = cb.t >= pb.t + pb.h / 2, right = Math.abs(cb.t - pb.t) < pb.h / 2 && cb.l >= pb.r - 0.5;
      if (!later && !right) why.push(cb.label + ' is not after ' + pb.label + ' in reading order (' + cb.l.toFixed(0) + ',' + cb.t.toFixed(0) + ' against ' + pb.l.toFixed(0) + ',' + pb.t.toFixed(0) + ')');
    }
    for (var o1 = 0; o1 < m.btns.length; o1++) for (var o2 = o1 + 1; o2 < m.btns.length; o2++) { var x1 = m.btns[o1], x2 = m.btns[o2]; if (x1.l < x2.r - 0.5 && x2.l < x1.r - 0.5 && x1.t < x2.b - 0.5 && x2.t < x1.b - 0.5) why.push(x2.label + ' overlaps ' + x1.label); }
    var starts = [];
    m.btns.forEach(function (b, k2) { if (k2 === 0 || b.t >= m.btns[k2 - 1].t + m.btns[k2 - 1].h / 2) starts.push(Math.round(b.l)); });
    if (starts.some(function (x) { return Math.abs(x - starts[0]) > 1; })) why.push('the rows of buttons do not start at one left edge (' + starts.join(', ') + ')');
  }
  if (m.titleL !== null && m.btns.length && Math.abs(m.btns[0].l - m.titleL) > 1) why.push('the button row starts at ' + m.btns[0].l.toFixed(0) + ' px, not at the title\'s left edge (' + m.titleL.toFixed(0) + ')');
  if (cv) m.btns.forEach(function (b) { if (b.l < cv.r - 0.5 && b.r > cv.l + 0.5 && b.t < cv.b - 0.5 && b.b > cv.t + 0.5) why.push(b.label + ' overlaps the cover'); });
  if (m.iw >= 900 && cv && m.btns.some(function (b) { return b.r > cv.l + 0.5; })) why.push('a button reaches the right-hand cover column (cover starts at ' + cv.l.toFixed(0) + ' px)');
  return { notChecked: false, ok: why.length === 0, why: why, detail: got.length + ' button(s) [' + got.join(', ') + '] against [' + expected.join(', ') + ']' + (why.length ? '; ' + why.join('; ') : '') };
}
async function plateRows(page, url, mdText) {
  var name = 'the plate button row holds Read the full report, the page\'s own Detections, IOC feed, STIX and MISP links, and Share, in reading order, from one left edge and clear of the cover';
  var links = frontMatterLinks(mdText);
  var states = [[1280, 900], [1440, 900], [390, 844]];
  for (var i = 0; i < states.length; i++) {
    await setViewport(page, states[i][0], states[i][1]);
    if (!(await gotoAndWait(page, url))) { check('NOT CHECKED: ' + states[i][0] + 'x' + states[i][1] + ': ' + name, false, 'the tab controller never built, so nothing was measured'); continue; }
    var canonical = await page.json('(function(){var l=document.querySelector("link[rel=canonical]");return l?l.href:null;})()');
    var misp = mispEventFor(new URL(canonical || url).pathname);
    var expected = links && misp !== undefined ? expectedPlateLabels(links, !!misp) : null;
    var v = plateColumnVerdict(await page.json(PLATE_EXPR), expected);
    if (v.notChecked) check('NOT CHECKED: ' + states[i][0] + 'x' + states[i][1] + ': ' + name, false, v.detail); else check(states[i][0] + 'x' + states[i][1] + ': ' + name, v.ok, v.detail);
    if (i === 0 && expected && expected.length > 2) {
      /* the control hides the first of the page's own links (Detections where the page has one, else the next), whatever this report carries */
      var victim = expected[1];
      await page.evaluate('(function(v){var b=[].slice.call(document.querySelectorAll(".hl-rv-actions .hl-quicklink")).filter(function(x){var l=x.querySelector(".hl-quicklink__label");return l&&l.textContent.trim()===v;})[0];if(b)b.style.display="none";})(' + JSON.stringify(victim) + ')');
      var c = plateColumnVerdict(await page.json(PLATE_EXPR), expected);
      check('control: with the ' + victim + ' button hidden the plate-row row FAILS', c.ok === false && !c.notChecked, c.ok === false ? 'FAILS as designed: ' + c.detail : 'the control did NOT fire: ' + c.detail);
      /* T-0556 w6a: two geometry controls on a fresh load: the row reversed (reading order broken) and the row pushed to the right of the title (the old column's side) */
      var geo = [['the buttons in reverse order', '.hl-report-page .hl-rv-actions{flex-direction:row-reverse !important;justify-content:flex-end !important}'], ['the button row pushed away from the title\'s left edge', '.hl-report-page .hl-rv-actions{margin-left:48px !important}']];
      for (var gi = 0; gi < geo.length; gi++) {
        if (!(await gotoAndWait(page, url))) { check('NOT CHECKED: control: ' + geo[gi][0], false, 'the page did not rebuild for the control'); continue; }
        await page.evaluate('(function(){var s=document.createElement("style");s.textContent=' + JSON.stringify(geo[gi][1]) + ';document.head.appendChild(s);})()');
        await CDP.sleep(200);
        var gv = plateColumnVerdict(await page.json(PLATE_EXPR), expected);
        check('control: ' + geo[gi][0] + ' makes the plate-row row FAIL', gv.ok === false && !gv.notChecked, gv.ok === false ? 'FAILS as designed: ' + gv.detail : 'the control did NOT fire: ' + gv.detail);
      }
    }
  }
}

/* (6) The "i" popovers are reachable by keyboard and by tap. Each "i" button in the open tab: focusable (tabIndex 0, not disabled), named,
   collapsed at rest with its note hidden and in the DOM, opens on a real key press (Enter) and on a real pointer press, shows its note inside
   the viewport, and closes on Escape. The note text must be generated chrome, never inside a report section. */
var INFO_EXPR = '(function(){return [].slice.call(document.querySelectorAll(".hl-rv-panel:not([hidden]) .hl-rv-info")).map(function(b,i){var p=document.getElementById(b.getAttribute("aria-controls"));var r=b.getBoundingClientRect();' +
  'return {i:i,label:b.getAttribute("aria-label"),tabIndex:b.tabIndex,disabled:b.disabled,w:r.width,h:r.height,expanded:b.getAttribute("aria-expanded"),hasPop:!!p,popHidden:!!p&&p.hidden,popTextLen:p?p.textContent.trim().length:0,popInReport:!!(p&&p.closest(".hl-rv-source")&&!(document.querySelector(".hl-figs-inline")&&p.hasAttribute("data-rv-chrome"))),chrome:b.hasAttribute("data-rv-chrome")&&!!p&&p.hasAttribute("data-rv-chrome")};});})()';
/* Every "i" button of the open tab is probed (review F3 of T-0500.1.7.3): opened by Enter and by a real pointer press, its note's rectangle read on all four sides against the
   viewport, closed by Escape; then once more with the button scrolled to the bottom edge of the screen, where a note placed below it has no room. */
function infoFits(b, vw, vh) { return !!b && b.r - b.l > 0 && b.l >= -0.5 && b.r <= vw + 0.5 && b.t >= -0.5 && b.b <= vh + 0.5; }
/* The bottom-edge probe aims to put the button's bottom 8 px above the bottom of the screen. More room than this below it means the page could not scroll that far, so the
   condition was never produced and nothing about a note with no room below was measured (review P2, T-0500.1.7.7). 12 accepts a fractional scroll position, not a gap the probe
   could have closed. */
var EDGE_ROOM_MAX = 12;
function infoVerdict(rows, probe) {
  if (!rows || !rows.length) return { notChecked: true, ok: false, detail: 'this tab has no "i" popover, so nothing was measured' };
  var why = [];
  rows.forEach(function (r) {
    var n = 'i #' + r.i + ' (' + r.label + ')';
    if (!r.label) why.push(n + ' has no accessible name');
    if (r.tabIndex < 0 || r.disabled) why.push(n + ' cannot take focus');
    if (r.w < 43.5 || r.h < 43.5) why.push(n + ' is ' + r.w.toFixed(0) + 'x' + r.h.toFixed(0) + ' px, under 44');
    if (!r.hasPop || !r.popHidden || r.expanded !== 'false' || r.popTextLen === 0) why.push(n + ' is not collapsed at rest with its note in the DOM');
    if (r.popInReport || !r.chrome) why.push(n + ' note is not generated chrome');
  });
  var probes = !probe ? null : Array.isArray(probe.probes) ? probe.probes : null, vw = probe && probe.vw, vh = probe && probe.vh, edgeRoom = null;
  if (!probes) why.push('the open/close probe did not run');
  else {
    if (probes.length !== rows.length) why.push(probes.length + ' of the tab\'s ' + rows.length + ' "i" buttons were probed');
    probes.forEach(function (p) {
      var n = 'i #' + p.i;
      if (!p.keyOpened) why.push('pressing Enter on ' + n + ' did not open its note');
      if (!p.tapOpened) why.push('a pointer press on ' + n + ' did not open its note');
      if (p.keyOpened && !infoFits(p.box, vw, vh)) why.push('the note of ' + n + ' is not inside the viewport (' + (p.box ? 'left ' + Math.round(p.box.l) + ', top ' + Math.round(p.box.t) + ', right ' + Math.round(p.box.r) + ', bottom ' + Math.round(p.box.b) : 'not drawn') + ' in ' + vw + 'x' + vh + ')');
      if (!p.edgeOpened) why.push('pressing Enter on ' + n + ' scrolled to the bottom edge of the screen did not open its note');
      else if (!infoFits(p.edgeBox, vw, vh)) why.push('the note of ' + n + ' at the bottom edge of the screen is not inside the viewport (' + (p.edgeBox ? 'left ' + Math.round(p.edgeBox.l) + ', top ' + Math.round(p.edgeBox.t) + ', right ' + Math.round(p.edgeBox.r) + ', bottom ' + Math.round(p.edgeBox.b) : 'not drawn') + ' in ' + vw + 'x' + vh + ')');
      if (!p.escCloses) why.push('Escape did not close the note of ' + n);
      if (p.edgeRoom !== null && p.edgeRoom !== undefined) edgeRoom = edgeRoom === null ? p.edgeRoom : Math.min(edgeRoom, p.edgeRoom);
    });
  }
  var nOpen = probes ? probes.filter(function (p) { return p.keyOpened; }).length : 0, nTap = probes ? probes.filter(function (p) { return p.tapOpened; }).length : 0;
  var nFit = probes ? probes.filter(function (p) { return p.keyOpened && infoFits(p.box, vw, vh); }).length : 0, nEdge = probes ? probes.filter(function (p) { return p.edgeOpened && infoFits(p.edgeBox, vw, vh); }).length : 0;
  var nEsc = probes ? probes.filter(function (p) { return p.escCloses; }).length : 0;
  /* A probe that never got the button near the bottom measured the centred case only: the claim in the detail line below ("at the bottom edge") would be false. With no other
     fault the row is NOT CHECKED; with one, the fault is a FAIL and the unmeasured edge is named beside it (a FAIL must never be hidden behind a NOT CHECKED). */
  var unachieved = probes ? probes.filter(function (p) { return typeof p.edgeRoom === 'number' && p.edgeRoom > EDGE_ROOM_MAX; }) : [];
  var edgeGap = unachieved.length ? 'the bottom edge of the screen was not reached for ' + unachieved.length + ' of ' + probes.length + ' "i" button(s): ' + unachieved.map(function (p) { return '#' + p.i + ' had ' + Math.round(p.edgeRoom) + ' px of room below it'; }).join(', ') + ' (the probe puts the button 8 px above the bottom; more than ' + EDGE_ROOM_MAX + ' means the page could not scroll that far), so what a note does with no room below it was not measured' : null;
  if (edgeGap && !why.length) return { notChecked: true, ok: false, why: why, detail: edgeGap };
  if (edgeGap) why.push(edgeGap);
  return { notChecked: false, ok: why.length === 0, why: why, detail: rows.length + ' "i" button(s) measured' + (probes ? ', ' + probes.length + ' probed; of those Enter opens ' + nOpen + ', a press opens ' + nTap + ', inside the viewport on all four sides ' + nFit + ' (centred) and ' + nEdge + ' (at the bottom edge' + (edgeRoom !== null ? ', least room below the button ' + Math.round(edgeRoom) + ' px' : '') + '), Escape closes ' + nEsc : '') + (why.length ? '; ' + why.slice(0, 4).join('; ') + (why.length > 4 ? '; and ' + (why.length - 4) + ' more' : '') : '') };
}
async function pressEnter(pg) {
  for (var type of ['keyDown', 'keyUp']) await pg.send('Input.dispatchKeyEvent', { type: type, key: 'Enter', code: 'Enter', text: type === 'keyDown' ? '\r' : undefined, windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
  await CDP.sleep(150);
}
async function infoProbe(page) {
  var Q = function (i) { return 'document.querySelectorAll(".hl-rv-panel:not([hidden]) .hl-rv-info")[' + i + ']'; };
  var n = await page.json('document.querySelectorAll(".hl-rv-panel:not([hidden]) .hl-rv-info").length');
  var vp = await page.json('({w:innerWidth,h:innerHeight})'), probes = [];
  /* Timing, not a weaker test: the page is read again every 50 ms for up to 2 s until the wanted state shows (a note that never opens still FAILs). The first sweep of the corpus, with four browsers at once, read "Enter did not open" on a fixed 200 ms in 3 of 44 reports, none of them on a re-run alone. */
  var settle = async function (i, want) { var v = await state(i); for (var k = 0; k < 40 && v !== want; k++) { await CDP.sleep(50); v = await state(i); } return v; };
  var focusOn = async function (i) { for (var k = 0; k < 40; k++) { if (await page.json('(function(){var b=' + Q(i) + ';return !!b&&document.activeElement===b;})()')) return true; await CDP.sleep(50); await page.evaluate('(function(){var b=' + Q(i) + ';if(b)b.focus({preventScroll:true});})()'); } return false; };
  var state = function (i) { return page.json('(function(){var b=' + Q(i) + ';var p=b&&document.getElementById(b.getAttribute("aria-controls"));return !!p&&!p.hidden&&b.getAttribute("aria-expanded")==="true";})()'); };
  var box = function (i) { return page.json('(function(){var b=' + Q(i) + ';var p=b&&document.getElementById(b.getAttribute("aria-controls"));if(!p||p.hidden)return null;var r=p.getBoundingClientRect();return {l:r.left,t:r.top,r:r.right,b:r.bottom};})()'); };
  /* The bottom-edge probe scrolls UP from the button's centred place to bring it down against the bottom of the screen, so it needs room ABOVE the button; a page whose tab
     starts near the top has none, and a row that silently measured nothing at the edge passed before review P2 of T-0500.1.7.7. A hidden spacer ahead of the page body gives
     every page that room. It is removed before the probe returns, so no later row measures a stretched page. */
  await page.evaluate('(function(){var s=document.getElementById("hl-rv-gate-tail");if(!s){s=document.createElement("div");s.id="hl-rv-gate-tail";s.setAttribute("aria-hidden","true");s.style.cssText="height:140vh;width:1px;visibility:hidden;pointer-events:none;";document.body.insertBefore(s,document.body.firstChild);}})()');
  for (var i = 0; i < n; i++) {
    var pr = { i: i, keyOpened: false, tapOpened: false, escCloses: false, box: null, edgeOpened: false, edgeBox: null, edgeRoom: null };
    await page.evaluate('(function(){var b=' + Q(i) + ';if(b){b.scrollIntoView({block:"center",behavior:"instant"});b.focus();}})()'); await CDP.sleep(150); await focusOn(i);
    await pressEnter(page); await CDP.sleep(200);
    pr.keyOpened = await settle(i, true); pr.box = await box(i);
    await pressKey(page, 'Escape', 'Escape', 27); await CDP.sleep(150);
    pr.escCloses = (await settle(i, false)) === false;
    await page.evaluate('(function(){[].slice.call(document.querySelectorAll("[data-hl-probe]")).forEach(function(x){x.removeAttribute("data-hl-probe");});var b=' + Q(i) + ';if(b)b.setAttribute("data-hl-probe","1");})()');
    try { await page.click('[data-hl-probe]'); } catch (e) { /* reported below */ }
    await CDP.sleep(200); pr.tapOpened = await settle(i, true);
    await pressKey(page, 'Escape', 'Escape', 27); await CDP.sleep(150);
    /* the bottom edge: the button's lower edge 8 px above the bottom of the screen (as far as the page can scroll), where a note placed below it has no room */
    pr.edgeRoom = await page.json('(function(){var b=' + Q(i) + ';if(!b)return null;b.scrollIntoView({block:"center",behavior:"instant"});var r=b.getBoundingClientRect();window.scrollBy({top:r.bottom-(innerHeight-8),behavior:"instant"});b.focus({preventScroll:true});return innerHeight-b.getBoundingClientRect().bottom;})()'); await CDP.sleep(200); await focusOn(i);
    await pressEnter(page); await CDP.sleep(200);
    pr.edgeOpened = await settle(i, true); pr.edgeBox = await box(i);
    await pressKey(page, 'Escape', 'Escape', 27); await CDP.sleep(150);
    probes.push(pr);
  }
  await page.evaluate('(function(){var s=document.getElementById("hl-rv-gate-tail");if(s)s.remove();})()');
  return { probes: probes, vw: vp.w, vh: vp.h };
}
async function infoRows(page, url) {
  var name = 'every "i" popover of the tab is reachable by keyboard and by tap, collapsed at rest, inside the viewport on all four sides when open (centred and at the bottom edge of the screen), and closed by Escape';
  var states = [[1280, 900], [390, 844]];
  async function prepare(w, h) {
    await setViewport(page, w, h);
    if (!(await gotoAndWait(page, url))) return false;
    /* T-0637: an inline page has no view band, so its only "i" is the filter console's (Attack chain), inside the teardown that holds the ATT&CK table: open that teardown first */
    await page.evaluate('location.hash="#tab-' + (INLINE && hasTab('chain') ? 'chain' : firstTab()) + '"'); await CDP.sleep(250);
    if (INLINE) { await page.evaluate('(function(){[].slice.call(document.querySelectorAll(".hl-rv-panel:not([hidden]) .hl-rv-info")).forEach(function(b){for(var d=b.closest("details");d;d=d.parentElement&&d.parentElement.closest("details"))d.open=true;});})()'); await CDP.sleep(200); }
    var open = await page.json('(function(){var t=document.querySelector(".hl-rv-panel:not([hidden]) .hl-rv-view-summary button[aria-expanded=false]:not(.hl-rv-info)");if(t)t.click();return !!t;})()');
    if (open) await CDP.sleep(250);
    return true;
  }
  for (var i = 0; i < states.length; i++) {
    var w = states[i][0], h = states[i][1];
    if (!(await prepare(w, h))) { check('NOT CHECKED: ' + w + 'x' + h + ': ' + name, false, 'the tab controller never built, so nothing was measured'); continue; }
    var rows = await page.json(INFO_EXPR);
    /* T-0721 P4d: on an inline page the only "i" popover is the Attack chain filter console's (the comment in prepare above); a vulnerability research report has no Attack chain tab, so there is none to find by definition */
    if (!rows.length && INLINE && isVulnKind() && !hasTab('chain')) { notApplicableRow(w + 'x' + h + ': ' + name, noThreatTabReason('Attack chain tab, and so no Attack chain filter console, the only "i" popover an inline page has') ); continue; }
    if (!rows.length) { check('NOT CHECKED: ' + w + 'x' + h + ': ' + name, false, 'this report\'s ' + firstTab() + ' tab has no "i" popover (no generated figure with a how-counted note), so nothing was measured'); continue; }
    var v = infoVerdict(rows, await infoProbe(page));
    check(w + 'x' + h + ': ' + name, v.ok, v.detail);
    if (i === 0) {
      /* each control starts from a fresh load, so one broken button never hides the next control's result */
      var ctlRun = async function (label, setup, needTwo) {
        if (needTwo && rows.length < 2 && !INLINE) { check('NOT CHECKED: control: ' + label, false, 'this tab has ' + rows.length + ' "i" button, so there is no later button to break'); return; }
        if (!(await prepare(w, h))) { check('NOT CHECKED: control: ' + label, false, 'the tab controller never built'); return; }
        await page.evaluate(setup);
        var c2 = infoVerdict(await page.json(INFO_EXPR), await infoProbe(page));
        check('control: ' + label, c2.ok === false && !c2.notChecked, c2.ok === false ? 'FAILS as designed: ' + c2.detail : 'the control did NOT fire: ' + c2.detail);
      };
      await ctlRun('an "i" button whose handler is gone makes the popover row FAIL', '(function(){var b=document.querySelector(".hl-rv-panel:not([hidden]) .hl-rv-info");if(b){var c=b.cloneNode(true);b.replaceWith(c);}})()', false);
      await ctlRun('a LATER "i" button (the last of the tab) whose handler is gone makes the popover row FAIL, though the first still works', (INLINE ? '(function(){var b=document.querySelector(".hl-rv-panel:not([hidden]) .hl-rv-info"),p=b&&document.getElementById(b.getAttribute("aria-controls"));if(!b||!p)return;var b2=b.cloneNode(true),p2=p.cloneNode(true);p2.id=p.id+"-gate";b2.setAttribute("aria-controls",p2.id);b.parentNode.appendChild(b2);b.parentNode.appendChild(p2);})();' : '') + '(function(){var a=document.querySelectorAll(".hl-rv-panel:not([hidden]) .hl-rv-info");var b=a[a.length-1];if(b){var c=b.cloneNode(true);b.replaceWith(c);}})()', true);
      await ctlRun('a note forced below the bottom of the viewport makes the popover row FAIL', '(function(){var s=document.createElement("style");s.textContent=".hl-rv-pop{position:fixed !important;top:100vh !important;bottom:auto !important;transform:none !important;}";document.head.appendChild(s);})()', false);
      await ctlRun('a note forced above the top of the viewport makes the popover row FAIL', '(function(){var s=document.createElement("style");s.textContent=".hl-rv-pop{position:fixed !important;top:-2000px !important;bottom:auto !important;transform:none !important;}";document.head.appendChild(s);})()', false);
    }
  }
}

/* (7) No report text is hidden at rest. Every paragraph, list item and table cell of the report's own sections in the open tab is drawn (a
   box with area, not display:none, not visibility:hidden), except inside a closed <details> (a teardown is the report's own fold). The check
   covers the open tab, then the next, and it reports how many it measured. The control hides one report paragraph and the row must FAIL. */
var TEXT_HIDDEN_EXPR = '(function(){var n=0,skipped=0,hidden=[];var secs=[].slice.call(document.querySelectorAll(".hl-rv-panel:not([hidden]) .hl-rv-source"));' +
  'secs.forEach(function(s){[].slice.call(s.querySelectorAll("p,li,td,th,h2,h3,h4,figcaption")).forEach(function(e){if(!e.textContent.trim())return;var d=e.closest("details");if(d&&!d.open&&d!==e)return;if(e.closest(".hl-rv-pop")){skipped++;return;}' +
  'var cs=getComputedStyle(e),r=e.getBoundingClientRect();n++;if(cs.display==="none"||cs.visibility==="hidden"||r.width===0||r.height===0)hidden.push((e.tagName+" "+e.textContent.trim().slice(0,40)));});});' +
  'return {sections:secs.length,measured:n,skipped:skipped,hidden:hidden.slice(0,6),hiddenCount:hidden.length};})()';
function textHiddenVerdict(m) {
  if (!m || !m.sections || !m.measured) return { notChecked: true, ok: false, detail: 'no report paragraph was measured in the open tab (' + (m ? m.sections + ' sections, ' + m.measured + ' text blocks' : 'nothing measured') + ')' };
  return { notChecked: false, ok: m.hiddenCount === 0, why: m.hidden, detail: m.sections + ' report section(s), ' + m.measured + ' text block(s) measured' + (m.skipped ? ' (' + m.skipped + ' generated popover note(s) left out: they are shut on purpose)' : '') + ', ' + m.hiddenCount + ' hidden' + (m.hiddenCount ? ': ' + m.hidden.join(' | ') : '') };
}
async function textHiddenRows(page, url) {
  var name = 'no report text is hidden at rest in the open tab';
  var states = [[1280, 900], [390, 844]];
  for (var i = 0; i < states.length; i++) {
    await setViewport(page, states[i][0], states[i][1]);
    if (!(await gotoAndWait(page, url))) { check('NOT CHECKED: ' + states[i][0] + 'x' + states[i][1] + ': ' + name, false, 'the tab controller never built, so nothing was measured'); continue; }
    for (var t = 0; t < rowTabs().length; t++) {
      await page.evaluate('location.hash="#tab-' + rowTabs()[t] + '"'); await CDP.sleep(250);
      var v = textHiddenVerdict(await page.json(TEXT_HIDDEN_EXPR));
      if (v.notChecked) check('NOT CHECKED: ' + states[i][0] + 'x' + states[i][1] + ' ' + rowTabs()[t] + ': ' + name, false, v.detail); else check(states[i][0] + 'x' + states[i][1] + ' ' + rowTabs()[t] + ': ' + name, v.ok, v.detail);
    }
    if (i === 0) {
      await page.evaluate('(function(){var p=[].slice.call(document.querySelectorAll(".hl-rv-panel:not([hidden]) .hl-rv-source p")).filter(function(x){return !x.closest(".hl-rv-pop");})[0];if(p)p.style.display="none";})()');
      var c = textHiddenVerdict(await page.json(TEXT_HIDDEN_EXPR));
      check('control: with one report paragraph hidden the text-hidden row FAILS', c.ok === false && !c.notChecked, c.ok === false ? 'FAILS as designed: ' + c.detail : 'the control did NOT fire: ' + c.detail);
    }
  }
}

/* T-0500.1.7.3 (design D, D3): the Overview's scan layer. Each row compares what the layout drew with an expectation read from the SOURCE (SHAPES, the report's own
   tables, or the site-data block the layout writes from _data), never from the view's own count, and each has a control that re-creates the defect on the same page and must FAIL. */
var RISK_EXPR = '(function(){function txt(n){return (n.textContent||"").replace(/\\s+/g," ").trim();}var P=document.getElementById("tab-overview");if(!P)return {panel:false};' +
  'var out={panel:true,tables:[],rows:[],bars:0,barsWithFill:0,panelDrawn:!!P.querySelector(".hl-rv-pn--risk")};' +
  '[].slice.call(P.querySelectorAll(".hl-rv-source table")).forEach(function(t){var trs=[].slice.call(t.rows);if(!trs.length||!t.querySelector("th"))return;var hr=t.tHead?t.tHead.rows.length:1;' +
  'var heads=[].slice.call(trs[hr-1].cells).map(txt);var body=trs.slice(hr).map(function(r){return [].slice.call(r.cells).map(txt);});if(!body.length||body.some(function(r){return r.length!==heads.length;}))return;' +
  'var nc=heads.findIndex(function(h){return /^(Risk (Dimension|Factor)|Dimension)$/i.test(h);}),sc=heads.findIndex(function(h){return /^Score|^Rating/i.test(h);});if(nc<0||sc<0)return;' +
  'var wc=heads.findIndex(function(h,i){return i!==nc&&i!==sc&&!/^Weight/i.test(h)&&!/^Severity$/i.test(h)&&/Rationale|Justification|Business Impact|Assessment|Evidence|Notes?|Key Driver|Explanation/i.test(h);});' +
  'out.tables.push({n:body.length,names:body.map(function(r){return r[nc];}),why:wc<0?null:body.map(function(r){return r[wc];})});});' +
  'out.rows=[].slice.call(P.querySelectorAll(".hl-rv-riskrow")).map(function(li){var w=li.querySelector(".hl-rv-riskwhy");return {name:txt(li.querySelector(".hl-rv-riskname")),why:w?txt(w):null,bar:!!li.querySelector(".hl-rv-riskbar")};});' +
  'out.bars=P.querySelectorAll(".hl-rv-riskbar").length;out.barsWithFill=P.querySelectorAll(".hl-rv-riskbar > i").length;return out;})()';
/* Risk bars: one bar for every row of every risk table the report's Overview holds, in its order, each beside its own justification text when the table has that column. */
function riskBarVerdict(m) {
  if (!m || !m.panel) return { notChecked: true, ok: false, detail: 'no Overview panel was found, so nothing was measured' };
  var src = (m.tables || []).reduce(function (n, t) { return n + t.n; }, 0);
  if (!src) return { notChecked: true, ok: false, detail: 'this report\'s Overview holds no risk table (0 source rows), so there is nothing to compare the bars with' + (m.bars ? '; ' + m.bars + ' bar(s) are drawn from nothing' : '') };
  var names = [], why = [], bad = [];
  m.tables.forEach(function (t) { names = names.concat(t.names); why = why.concat(t.why || t.names.map(function () { return null; })); });
  if (m.rows.length !== src) bad.push('the view draws ' + m.rows.length + ' risk rows, the source tables have ' + src);
  if (m.bars !== src) bad.push('the view draws ' + m.bars + ' bars, the source tables have ' + src);
  if (m.barsWithFill !== m.bars) bad.push((m.bars - m.barsWithFill) + ' bar(s) have no fill element');
  var nameDiff = names.filter(function (n, i) { return !m.rows[i] || m.rows[i].name !== n; });
  if (m.rows.length === src && nameDiff.length) bad.push(nameDiff.length + ' of ' + src + ' row names differ from the source (first: ' + JSON.stringify(nameDiff[0]) + ')');
  var whyDiff = why.filter(function (w, i) { return w !== null && (!m.rows[i] || m.rows[i].why !== w); });
  if (m.rows.length === src && whyDiff.length) bad.push(whyDiff.length + ' justification text(s) differ from the source cell or are not drawn (first: ' + JSON.stringify(String(whyDiff[0]).slice(0, 50)) + ')');
  return { notChecked: false, ok: bad.length === 0, why: bad, detail: m.bars + ' bar(s) against ' + src + ' source row(s) in ' + m.tables.length + ' risk table(s); the denominator is the source table rows' + (bad.length ? '; ' + bad.join('; ') : '') };
}
var HEAT_EXPR = '(function(){var P=document.getElementById("tab-overview");if(!P)return {panel:false};var h=P.querySelector(".hl-rv-heat");var site={};try{site=JSON.parse((document.getElementById("hl-report-site-data")||{}).textContent||"{}")||{};}catch(e){}' +
  'var cols=h?[].slice.call(h.querySelectorAll(".hl-rv-heatcol")).map(function(c){var b=c.querySelector(".hl-rv-heathead strong");return {head:b?+b.textContent:NaN,cells:c.querySelectorAll(".hl-rv-cell").length};}):[];' +
  'return {panel:true,drawn:!!h,cells:h?h.querySelectorAll(".hl-rv-cell").length:0,cols:cols,siteRows:site.techniques&&site.techniques.rows?site.techniques.rows.length:0};})()';
/* Heat strip: one cell for every procedure row (or mapping row) of the report's ATT&CK table, else one for every technique its detection page covers; each tactic column's printed count is its cells. */
function heatVerdict(m, attackRows) {
  if (!m || !m.panel) return { notChecked: true, ok: false, detail: 'no Overview panel was found, so nothing was measured' };
  var want = typeof attackRows === 'number' && attackRows > 0 ? attackRows : (m.siteRows || 0), from = typeof attackRows === 'number' && attackRows > 0 ? 'the report\'s ATT&CK table rows' : 'the detection page\'s technique rows';
  if (!want) return { notChecked: true, ok: false, detail: 'the report has no ATT&CK table and its detection page lists no technique (0 source rows)' + (m.cells ? '; ' + m.cells + ' cell(s) are drawn from nothing' : '') };
  var bad = [];
  if (!m.drawn) bad.push('no heat strip is drawn');
  if (m.cells !== want) bad.push('the strip draws ' + m.cells + ' cells, ' + from + ' number ' + want);
  var sum = m.cols.reduce(function (n, c) { return n + c.cells; }, 0);
  if (sum !== m.cells) bad.push('the columns hold ' + sum + ' cells, the strip ' + m.cells);
  m.cols.forEach(function (c, i) { if (c.head !== c.cells) bad.push('column ' + (i + 1) + ' states ' + c.head + ' and holds ' + c.cells); });
  return { notChecked: false, ok: bad.length === 0, why: bad, detail: m.cells + ' cell(s) in ' + m.cols.length + ' tactic column(s) against ' + want + ' (' + from + ')' + (bad.length ? '; ' + bad.join('; ') : '') };
}
var SQUARES_EXPR = '(function(){var P=document.getElementById("tab-overview");if(!P)return {panel:false};var g=P.querySelector(".hl-rv-squares");' +
  'var legend=[].slice.call(P.querySelectorAll(".hl-rv-pn--grades .hl-rv-key strong")).reduce(function(n,e){return n+(+e.textContent||0);},0);' +
  'return {panel:true,drawn:!!g,squares:g?g.querySelectorAll(".hl-rv-sq").length:0,legend:legend};})()';
/* Victim squares: one square for every row of the victim grade table, and the legend's counts add up to the same number. */
function squaresVerdict(m, victimRows, hidden) {
  if (!m || !m.panel) return { notChecked: true, ok: false, detail: 'no Overview panel was found, so nothing was measured' };
  if (hidden) return { notChecked: false, ok: !m.squares && !m.legend, detail: 'the view file says hide_victim_counts: ' + m.squares + ' square(s) and a legend total of ' + m.legend + ' are drawn' };
  if (!victimRows) return { notChecked: true, ok: false, detail: 'this report has no victim grade table (0 source rows)' + (m.squares ? '; ' + m.squares + ' square(s) are drawn from nothing' : '') };
  var bad = [];
  if (!m.drawn) bad.push('no grade squares are drawn');
  if (m.squares !== victimRows) bad.push('the panel draws ' + m.squares + ' squares, the victim table has ' + victimRows + ' rows');
  if (m.legend !== victimRows) bad.push('the legend counts add up to ' + m.legend + ', the table has ' + victimRows + ' rows');
  return { notChecked: false, ok: bad.length === 0, why: bad, detail: m.squares + ' square(s), legend total ' + m.legend + ', against ' + victimRows + ' victim table row(s)' + (bad.length ? '; ' + bad.join('; ') : '') };
}
var JUDG_EXPR = '(function(){var P=document.getElementById("tab-overview");if(!P)return {panel:false};var p=P.querySelector(".hl-rv-pn--judg");var chips=p?[].slice.call(p.querySelectorAll(".hl-rv-jchip")):[];' +
  'var all=chips.filter(function(c){return c.dataset.rvConf==="";})[0];var rest=chips.filter(function(c){return c.dataset.rvConf!=="";});' +
  'var hidden=p?[].slice.call(p.querySelectorAll(".hl-rv-jrow")).filter(function(r){return r.hidden;}).length:0;' +
  'var src=null;[].slice.call(document.querySelectorAll("#tab-confidence .hl-rv-source table")).some(function(t){var hs=[].slice.call(t.rows[0]?t.rows[0].cells:[]).map(function(c){return c.textContent.replace(/\\s+/g," ").trim();});var ci=hs.findIndex(function(h){return /Confidence/i.test(h);});if(ci<0||!hs.some(function(h){return /Claim|Judgment|Finding/i.test(h);}))return false;src=[].slice.call(t.rows).slice(1).map(function(r){return r.cells[ci]?r.cells[ci].textContent.replace(/\\s+/g," ").trim():"";});return true;});' +
  'return {panel:true,drawn:!!p,rows:p?p.querySelectorAll(".hl-rv-jrow").length:0,hidden:hidden,printed:src,labels:rest.map(function(c){return c.querySelector("span").textContent;}),words:p?[].slice.call(p.querySelectorAll(".hl-rv-jrow")).map(function(r){var w=r.querySelector(".hl-rv-jword");return w?w.textContent:null;}):[],all:all?+all.querySelector("strong").textContent:null,sum:rest.reduce(function(n,c){return n+(+c.querySelector("strong").textContent||0);},0),folded:!!(p&&p.closest("details"))};})()';
/* Judgments: every row of the judgments table, shown in full (none hidden at rest, no fold), with chip counts that add up to the rows. */
function judgmentsVerdict(m, judgmentRows, printed) {
  if (!m || !m.panel) return { notChecked: true, ok: false, detail: 'no Overview panel was found, so nothing was measured' };
  if (!judgmentRows) return { notChecked: true, ok: false, detail: 'this report has no judgments table (0 source rows)' + (m.rows ? '; ' + m.rows + ' row(s) are drawn from nothing' : '') };
  var bad = [];
  if (!m.drawn) bad.push('no judgments view is drawn');
  if (m.rows !== judgmentRows) bad.push('the view draws ' + m.rows + ' judgments, the source table has ' + judgmentRows);
  if (m.hidden) bad.push(m.hidden + ' judgment(s) are hidden at rest');
  if (m.folded) bad.push('the view sits inside a fold');
  if (m.all !== judgmentRows) bad.push('the All chip says ' + m.all + ', the table has ' + judgmentRows);
  if (m.sum !== judgmentRows) bad.push('the chip counts add up to ' + m.sum + ', the table has ' + judgmentRows);
  /* the chips are grouped: the five canonical levels and one "Other / ranges" chip, never one chip per printed string */
  var ALLOWED = ['DEFINITE', 'HIGH', 'MODERATE', 'LOW', 'INSUFFICIENT', 'Other / ranges'];
  (m.labels || []).forEach(function (l) { if (ALLOWED.indexOf(l) === -1) bad.push('chip ' + JSON.stringify(l) + ' is not one of the five levels or "Other / ranges"'); });
  if ((m.labels || []).length > 6) bad.push(m.labels.length + ' level chips are drawn, at most 6 are allowed');
  /* each row keeps its rating exactly as the source table prints it */
  printed = printed || m.printed;
  if (printed && printed.length === (m.words || []).length) { var drift = printed.filter(function (w, i) { return m.words[i] !== w; }); if (drift.length) bad.push(drift.length + ' row(s) show a rating that differs from the printed one (first: ' + JSON.stringify(drift[0]) + ')'); }
  return { notChecked: false, ok: bad.length === 0, why: bad, detail: m.rows + ' judgment row(s), chips ' + JSON.stringify(m.labels || []) + ' total ' + m.sum + ', against ' + judgmentRows + ' source row(s)' + (bad.length ? '; ' + bad.join('; ') : '') };
}
var TILESRC_EXPR = '(function(){return [].slice.call(document.querySelectorAll("#tab-overview .hl-rv-tilecell")).map(function(c){var t=c.querySelector(".hl-rv-tile"),p=c.querySelector(".hl-rv-pop");' +
  'return {kind:t?t.dataset.rvTile||null:null,value:t?t.querySelector("strong").textContent:null,pop:p?p.textContent.replace(/\\s+/g," ").trim():"",hidden:p?p.hidden:null};});})()';
/* Every tile says where its number is read from: its popover holds "How counted: ... From <source>." and it is a tile of a named kind. */
function tileSourceVerdict(rows) {
  if (!rows || !rows.length) return { notChecked: true, ok: false, detail: 'this report\'s Overview draws no tile, so nothing was measured' };
  var bad = [];
  rows.forEach(function (r) { var n = 'tile ' + JSON.stringify(r.value);
    if (!r.kind) bad.push(n + ' has no kind');
    if (!/How counted: .+ From .+\./.test(r.pop)) bad.push(n + ' states no source in its note: ' + JSON.stringify(r.pop.slice(0, 60)));
    if (r.hidden !== true) bad.push(n + ' note is not hidden at rest'); });
  return { notChecked: false, ok: bad.length === 0, why: bad, detail: rows.length + ' tile(s) measured, ' + bad.length + ' without a stated source' + (bad.length ? ': ' + bad.join('; ') : '') };
}
var LINKPROBE_EXPR = '(function(){var hits=[].slice.call(document.querySelectorAll("#tab-overview .hl-rv-hit"));var by={};hits.forEach(function(h){by[h.dataset.rvHit]=(by[h.dataset.rvHit]||0)+1;});' +
  'var keys=Object.keys(by).filter(function(k){return [].slice.call(document.querySelectorAll("#tab-overview [data-rv-key]")).some(function(e){return e.dataset.rvKey===k;});});' +
  'var k=keys[0];if(!k)return {hits:hits.length,key:null};var el=[].slice.call(document.querySelectorAll("#tab-overview [data-rv-key]")).filter(function(e){return e.dataset.rvKey===k;})[0];el.setAttribute("data-rv-probe","1");' +
  'return {hits:hits.length,key:k,want:by[k],text:[].slice.call(document.querySelectorAll("#tab-overview .hl-rv-source")).map(function(e){return e.textContent;}).join(" ").replace(/\\s+/g," ")};})()';
var LINKSTATE_EXPR = '(function(){var el=document.querySelector("[data-rv-probe]");var k=el?el.dataset.rvKey:null;var lit=[].slice.call(document.querySelectorAll(".hl-rv-hit.is-lit"));' +
  'var bar=document.querySelector(".hl-rv-showbar");var br=bar&&!bar.hidden?bar.getBoundingClientRect():null;var go=bar?bar.querySelector(".hl-rv-showbar-go"):null;' +
  'return {lit:lit.length,litOther:lit.filter(function(s){return s.dataset.rvHit!==k;}).length,pressed:el?el.getAttribute("aria-pressed"):null,barShown:!!(br&&br.width>0&&br.height>0),goEnabled:!!(go&&!go.disabled),' +
  'text:[].slice.call(document.querySelectorAll("#tab-overview .hl-rv-source")).map(function(e){return e.textContent;}).join(" ").replace(/\\s+/g," "),firstTop:(function(){var f=[].slice.call(document.querySelectorAll(".hl-rv-hit")).filter(function(s){return s.dataset.rvHit===k;})[0];if(!f)return null;var r=f.getBoundingClientRect();return {t:r.top,b:r.bottom};})(),ih:innerHeight};})()';
/* Linked highlighting: pressing a key in a panel lights exactly the spans the prose wraps for it, adds no word (the Overview's text is the same before and after), a second press
   clears it, and on a phone a pinned key shows the "Show in the summary" bar, whose button brings the first place into view. */
function linkVerdict(probe, pressed, cleared, phone, shown) {
  if (!probe || probe.key === null) return { notChecked: true, ok: false, detail: probe ? 'the summary names no grade, tactic or organisation that a panel offers (' + probe.hits + ' wrapped place(s)), so there was nothing to light' : 'the probe did not run' };
  var bad = [];
  if (pressed.lit !== probe.want) bad.push('pressing the key lit ' + pressed.lit + ' place(s), the prose wraps ' + probe.want + ' for it');
  if (pressed.litOther) bad.push(pressed.litOther + ' place(s) of another key lit as well');
  if (pressed.pressed !== 'true') bad.push('the pressed key does not say aria-pressed="true"');
  if (pressed.text !== probe.text) bad.push('the Overview text changed when the key was pressed');
  if (cleared.lit !== 0) bad.push('a second press left ' + cleared.lit + ' place(s) lit');
  if (phone) {
    if (!pressed.barShown) bad.push('on a phone the pinned key shows no "Show in the summary" bar');
    else if (!shown || !shown.top || shown.top.t < -1 || shown.top.b > shown.top.ih + 1) bad.push('"Show in the summary" did not bring the first place into view');
  }
  return { notChecked: false, ok: bad.length === 0, why: bad, detail: 'key ' + JSON.stringify(probe.key) + ': ' + probe.want + ' wrapped place(s), ' + pressed.lit + ' lit on a press, ' + cleared.lit + ' after the second' + (phone ? '; phone bar shown: ' + pressed.barShown : '') + (bad.length ? '; ' + bad.join('; ') : '') };
}
async function openOverview(page, url, w, h) {
  await setViewport(page, w, h);
  if (!(await gotoAndWait(page, url))) return false;
  await page.evaluate('location.hash="#tab-' + firstTab() + '"'); await CDP.sleep(250); /* the first built tab is Overview whenever the article holds anything */
  var open = await page.json('(function(){var t=document.querySelector("#tab-overview .hl-rv-view-summary button[aria-expanded=false]:not(.hl-rv-info)");if(t)t.click();return !!t;})()');
  if (open) await CDP.sleep(250);
  return true;
}
async function overviewScanRows(page, url) {
  if (INLINE) { await inlineFigureRows(page, url); return; }   /* T-0637: the band is not built; the figures are measured where they now are */
  var states = [[1280, 900], [390, 844]];
  var attackRows = SHAPES && SHAPES.chain && SHAPES.chain.attack && SHAPES.chain.attack.shape ? SHAPES.chain.attack.rows : null;
  var victimRows = SHAPES && SHAPES.victims && SHAPES.victims.shape ? SHAPES.victims.rows : 0;
  var victimsHidden = !!(SHAPES && SHAPES.overview && SHAPES.overview.hideVictimCounts);
  var judgmentRows = SHAPES && SHAPES.confidence && SHAPES.confidence.shape ? SHAPES.confidence.rows : 0;
  function row(name, w, h, v) { var n = w + 'x' + h + ': ' + name; if (v.notChecked) check('NOT CHECKED: ' + n, false, v.detail); else check(n, v.ok, v.detail); }
  function ctl(name, v) { check('control: ' + name, v.ok === false && !v.notChecked, v.ok === false ? 'FAILS as designed: ' + v.detail : 'the control did NOT fire: ' + v.detail); }
  var N = { risk: 'risk bars: one bar for every row of the report\'s risk table(s), each beside its own justification', heat: 'the tactic heat strip draws one cell for every ATT&CK procedure row (or detection technique) and each column states its own count',
    sq: 'the victim grade squares: one square for every row of the victim table', jd: 'the judgments view shows every row of the judgments table, none hidden, with chip counts that add up',
    tile: 'every Overview tile says where its number is read from', link: 'linked highlighting: a pressed grade, tactic or organisation lights the places in the summary that name it, adds no word, clears on a second press' };
  for (var i = 0; i < states.length; i++) {
    var w = states[i][0], h = states[i][1];
    if (!(await openOverview(page, url, w, h))) { check('NOT CHECKED: ' + w + 'x' + h + ': Overview scan rows', false, 'the tab controller never built, so nothing was measured'); continue; }
    var vRisk = riskBarVerdict(await page.json(RISK_EXPR)), vHeat = heatVerdict(await page.json(HEAT_EXPR), attackRows), vSq = squaresVerdict(await page.json(SQUARES_EXPR), victimRows, victimsHidden);
    var vJd = judgmentsVerdict(await page.json(JUDG_EXPR), judgmentRows), vTile = tileSourceVerdict(await page.json(TILESRC_EXPR));
    row(N.risk, w, h, vRisk); row(N.heat, w, h, vHeat); row(N.sq, w, h, vSq); row(N.jd, w, h, vJd); row(N.tile, w, h, vTile);
    var probe = await page.json(LINKPROBE_EXPR), phone = w < 700;
    if (!probe || probe.key === null) row(N.link, w, h, linkVerdict(probe));
    else {
      try { await page.click('[data-rv-probe]'); } catch (e) { /* the state below says so */ }
      await CDP.sleep(200);
      var pressed = await page.json(LINKSTATE_EXPR), shown = null;
      if (phone && pressed.barShown) { try { await page.click('.hl-rv-showbar-go'); } catch (e) { /* reported below */ } await CDP.sleep(250); shown = { top: await page.json(LINKSTATE_EXPR).then(function (s) { return s.firstTop ? { t: s.firstTop.t, b: s.firstTop.b, ih: s.ih } : null; }) }; }
      if (phone && pressed.barShown) { try { await page.click('.hl-rv-showbar-off'); } catch (e) { /* the second press below clears */ } await CDP.sleep(150); }
      else { try { await page.click('[data-rv-probe]'); } catch (e) { /* reported below */ } await CDP.sleep(200); }
      var cleared = await page.json(LINKSTATE_EXPR);
      row(N.link, w, h, linkVerdict(probe, pressed, cleared, phone, shown));
    }
    if (i === 0) {
      // controls, each on this same page: one risk row removed, one heat cell removed, one square removed, one judgment hidden, a tile note without its source, a key whose handler is gone
      var ctls = [
        [vRisk, 'with one risk row removed the risk-bar row FAILS', '(function(){var r=document.querySelector("#tab-overview .hl-rv-riskrow");if(r)r.remove();})()', function () { return page.json(RISK_EXPR).then(riskBarVerdict); }],
        [vHeat, 'with one heat cell removed the heat-strip row FAILS', '(function(){var c=document.querySelector("#tab-overview .hl-rv-heat .hl-rv-cell");if(c)c.remove();})()', function () { return page.json(HEAT_EXPR).then(function (m) { return heatVerdict(m, attackRows); }); }],
        [vSq, 'with one grade square removed the squares row FAILS', '(function(){var c=document.querySelector("#tab-overview .hl-rv-sq");if(c)c.remove();})()', function () { return page.json(SQUARES_EXPR).then(function (m) { return squaresVerdict(m, victimRows); }); }],
        [vJd, 'with one judgment hidden the judgments row FAILS', '(function(){var c=document.querySelector("#tab-overview .hl-rv-jrow");if(c)c.hidden=true;})()', function () { return page.json(JUDG_EXPR).then(function (m) { return judgmentsVerdict(m, judgmentRows); }); }],
        [vTile, 'a tile note that names no source makes the tile-source row FAIL', '(function(){var p=document.querySelector("#tab-overview .hl-rv-tilecell .hl-rv-pop small");if(p)p.textContent="How counted: a number.";})()', function () { return page.json(TILESRC_EXPR).then(tileSourceVerdict); }]
      ];
      for (var ci = 0; ci < ctls.length; ci++) {
        if (ctls[ci][0] === vSq && victimsHidden) continue;   /* no square to remove */
        if (ctls[ci][0].notChecked) { check('NOT CHECKED: control: ' + ctls[ci][1], false, 'the row it controls measured nothing on this report (' + ctls[ci][0].detail + '), so there is nothing to break'); continue; }
        await page.evaluate(ctls[ci][2]); ctl(ctls[ci][1], await ctls[ci][3]());
      }
      if (probe && probe.key !== null) {
        await page.evaluate('(function(){var e=document.querySelector("[data-rv-probe]");var c=e.cloneNode(true);e.replaceWith(c);var s=document.querySelector(".hl-rv-hit.is-lit");})()');
        try { await page.click('[data-rv-probe]'); } catch (e) { /* the verdict says so */ }
        await CDP.sleep(200);
        var cp = await page.json(LINKSTATE_EXPR);
        ctl('a key whose handler is gone makes the linked-highlighting row FAIL', linkVerdict(probe, cp, { lit: 0 }, false));
      }
    }
  }
}

/* ---------- T-0500.1.7.3 c3 (design D, D4): the Attack chain rows ----------
   Measured from the page's own source tables (the stage table, the ATT&CK table and the report's "carries the case" list), never from the view being checked. Each row has a
   control that re-creates the defect on the same page and must FAIL. A row measures nothing (NOT CHECKED) on a report that lacks its source: no stage table, no list, no joins. */
function chainMeasure() {
  var P = document.getElementById('tab-chain'); if (!P) return { panel: false };
  function t(e) { return e ? e.textContent.replace(/\s+/g, ' ').trim() : ''; }
  var tables = [].slice.call(P.querySelectorAll('.hl-rv-source table')).map(function (tb) {
    var hr = tb.tHead ? tb.tHead.rows[0] : tb.rows[0];
    return { el: tb, hs: [].slice.call(hr.cells).map(t), rows: tb.querySelectorAll('tbody tr').length, cells: [].slice.call(tb.querySelectorAll('tbody tr')).map(function (tr) { return [].slice.call(tr.cells).map(t); }) };
  });
  function has(m, re) { return m.hs.some(function (h) { return re.test(h); }); }
  var stageSrc = tables.filter(function (m) { return has(m, /^(Stage|Phase)$/i) && has(m, /What.*(did|does|happens)/i); })[0] || null;
  var attackSrc = tables.filter(function (m) { return has(m, /Tactic.*Technique/i) || has(m, /^Tactic$/i) && has(m, /^Technique( ID)?$/i); }).sort(function (a, b) { return b.rows - a.rows; })[0] || null;
  var keySrc = attackSrc ? tables.filter(function (m) { return m !== attackSrc && m.rows < attackSrc.rows && has(m, /Tactic.*Technique/i) && has(m, /^Status$/i) && has(m, /^Evidence/i); })[0] || null : null;
  var inl = !!document.querySelector('.hl-figs-inline');   /* T-0637: the console and the filtered rows are on the report's own table */
  var con = P.querySelector('.hl-rv-console'), proc = P.querySelector('.hl-rv-procedures'), tbl = proc ? proc.querySelector('table') : (inl && attackSrc ? attackSrc.el : null);
  var rows = tbl ? [].slice.call(tbl.tBodies[0].rows) : [];
  var chips = con ? [].slice.call(con.querySelectorAll('.hl-rv-facets .hl-rv-fchip')).map(function (c) { return { f: c.dataset.rvFacet, v: c.dataset.rvValue, n: +c.querySelector('strong').textContent }; }) : [];
  var nodes = [].slice.call(P.querySelectorAll('.hl-rv-flow .hl-rv-fnode')), cards = [].slice.call(P.querySelectorAll('.hl-rv-stage'));
  var th = tbl ? tbl.querySelector('thead th') : null, tid = rows.length ? rows[0].querySelector('.hl-rv-tid') : null;
  var note = con ? [].slice.call(con.querySelectorAll('.hl-rv-pn-note')).map(t).join(' ') : '';
  var km = note.match(/(\d+) of (\d+) list rows matched/);
  /* F2 (review of T-0500.1.7.3): the identities and the evidence text, read from the report's own source tables and from the drawn rows, so the verdict can compare WHICH rows are marked and WHAT they say */
  var TID = /T\d{4}(?:\.\d{3})?/;
  function ix(m, re, d) { for (var i = 0; i < m.hs.length; i++) if (re.test(m.hs[i])) return i; return d; }
  var sId = attackSrc ? ix(attackSrc, /Tactic.*Technique/i, 0) : 0, sNm = attackSrc ? ix(attackSrc, /^Name$/i, 1) : 1;
  var srcRows = attackSrc ? attackSrc.cells.map(function (c) { return { id: ((c[sId] || '').match(TID) || [''])[0], name: c[sNm] || '' }; }) : [];
  var kId = keySrc ? ix(keySrc, /Tactic.*Technique/i, 0) : 0, kNm = keySrc ? ix(keySrc, /^Name$/i, 1) : 1, kEv = keySrc ? ix(keySrc, /^Evidence/i, -1) : -1;
  var keyList = keySrc ? keySrc.cells.map(function (c) { return { id: ((c[kId] || '').match(TID) || [''])[0], name: c[kNm] || '', ev: kEv >= 0 ? c[kEv] || '' : '' }; }) : [];
  var drawn = rows.map(function (r) {
    var nc = r.cells[sNm] ? r.cells[sNm].cloneNode(true) : null;
    if (nc) [].slice.call(nc.querySelectorAll('.hl-rv-carry, .hl-rv-ev')).forEach(function (x) { x.remove(); });
    var tidEl = r.querySelector('.hl-rv-tid'), evp = r.querySelector('.hl-rv-ev p');
    return { carry: !!r.querySelector('.hl-rv-carry'), ev: evp ? t(evp) : null, id: tidEl ? t(tidEl) : (((r.cells[0] ? t(r.cells[0]) : '').match(TID)) || [''])[0], name: nc ? t(nc) : '' };
  });
  return {
    attackAligned: attackSrc ? attackSrc.cells.every(function (c) { return c.length === attackSrc.hs.length; }) : null,
    panel: true, console: !!con, search: !!(con && con.querySelector('input[type=search]')), chips: chips, rows: rows.length, hiddenRows: rows.filter(function (r) { return r.hidden; }).length,
    count: con ? t(con.querySelector('.hl-rv-count')) : null, stageSrc: stageSrc ? stageSrc.rows : 0, attackSrc: attackSrc ? attackSrc.rows : 0, keySrc: keySrc ? keySrc.rows : 0,
    nodes: nodes.length, cards: cards.length,
    nodeCounts: nodes.map(function (n) { var s = n.querySelector('.hl-rv-fct'); var m = s && s.textContent.match(/^(\d+) linked/); return m ? +m[1] : null; }),
    storyRows: cards.map(function (c) { return c.querySelectorAll('a.hl-rv-procedure').length; }),
    nodeRows: nodes.map(function (n) { var v = n.getAttribute('data-rv-rows'); return v === null ? null : (v ? v.split(',').length : 0); }),
    thPos: th ? getComputedStyle(th).position : null, tidFont: tid ? getComputedStyle(tid).fontFamily : null, tidCount: P.querySelectorAll('.hl-rv-procedures td .hl-rv-tid').length,
    carry: P.querySelectorAll('.hl-rv-procedures .hl-rv-carry').length, ev: P.querySelectorAll('.hl-rv-procedures .hl-rv-ev p').length, keyMatched: km ? +km[1] : null, keyTotal: km ? +km[2] : null, srcRows: srcRows, keyList: keyList, drawn: drawn,
    tac: P.querySelectorAll('.hl-rv-procedures button.hl-rv-tac').length, inline: inl, attached: !!(inl && con && tbl && con.closest('.hl-tbar') && con.closest('.hl-tbar').nextElementSibling && con.closest('.hl-tbar').nextElementSibling.contains(tbl)),
    dashCopies: P.querySelectorAll('.hl-rv-procedures, .hl-rv-table').length, marks: tbl ? tbl.querySelectorAll('.hl-rv-carry, .hl-rv-ev, .hl-rv-tac').length : 0, innerW: innerWidth, mini: !!P.querySelector('.hl-rv-minibar'), miniHidden: P.querySelector('.hl-rv-minibar') ? P.querySelector('.hl-rv-minibar').hidden : null
  };
}
function chainState() {
  var P = document.getElementById('tab-chain'), con = P.querySelector('.hl-rv-console'), rows = [].slice.call(P.querySelectorAll('.hl-rv-procedures tbody tr'));
  if (!rows.length && document.querySelector('.hl-figs-inline')) { var bar = con.closest('.hl-tbar'), nx = bar && bar.nextElementSibling, tb = nx && nx.querySelector('table'); rows = tb ? [].slice.call(tb.tBodies[0].rows) : []; }
  var pressed = [].slice.call(con.querySelectorAll('.hl-rv-facets .hl-rv-fchip[aria-pressed=true]')).map(function (c) { return c.dataset.rvFacet + ':' + c.dataset.rvValue; });
  return { shown: rows.filter(function (r) { return !r.hidden; }).length, total: rows.length, count: con.querySelector('.hl-rv-count').textContent.replace(/\s+/g, ' ').trim(), pressed: pressed,
    resetShown: [].slice.call(con.querySelectorAll('button')).some(function (b) { return b.textContent === 'Reset filters' && !b.hidden; }) };
}
function chainMini() {
  var P = document.getElementById('tab-chain'), m = P.querySelector('.hl-rv-minibar'), con = P.querySelector('.hl-rv-console'); if (!m) return { present: false };
  var r = m.getBoundingClientRect(), c = con.getBoundingClientRect(), card = document.querySelector('.hl-rv-featcard'), cr = card && getComputedStyle(card).display !== 'none' ? card.getBoundingClientRect() : null;
  var bar = document.querySelector('.hl-rv-bar .hl-rv-mobile-line'), br = bar ? bar.getBoundingClientRect() : null;
  var mi = m.querySelector('input'), main = con.querySelector('.hl-rv-csearch input');
  return { present: true, hidden: m.hidden, w: r.width, h: r.height, left: r.left, right: r.right, top: r.top, colLeft: c.left, colRight: c.right, cardRight: cr ? cr.right : null, barBottom: br ? br.bottom : null, hasSearch: !!mi, tableH: (document.querySelector('#tab-chain .hl-rv-procedures') || (function () { var bar = con.closest('.hl-tbar'), nx = bar && bar.nextElementSibling; return nx && nx.querySelector('table'); })() || { getBoundingClientRect: function () { return { height: 0 }; } }).getBoundingClientRect().height, miniValue: mi ? mi.value : null, mainValue: main ? main.value : null };
}
function chainLight() {
  var P = document.getElementById('tab-chain'), b = P.querySelector('.hl-rv-procedures button.hl-rv-tac') || (document.querySelector('.hl-figs-inline') ? P.querySelector('.hl-rv-console .hl-rv-fchip[data-rv-facet="Tactic"]') : null); if (!b) return { tactic: null };
  var name = b.dataset.rvTactic || b.dataset.rvValue, cards = [].slice.call(P.querySelectorAll('.hl-rv-stage'));
  var nodes = [].slice.call(P.querySelectorAll('.hl-rv-flow .hl-rv-fnode'));
  /* T-0637 (p4): the dashboard draws no tactic button unless a stage has a linked procedure row, so the row is NOT CHECKED there; an inline page always has the console's Tactic chips, so the same condition is read from the stage nodes */
  if (document.querySelector('.hl-figs-inline') && !nodes.some(function (n) { return (n.getAttribute('data-rv-rows') || '') !== ''; })) return { tactic: null, nodes: nodes.length, noLinks: true };
  var inl = !!document.querySelector('.hl-figs-inline') && !cards.length;   /* T-0637: no story cards; each node names the tactics of the rows it links */
  var expect = inl ? nodes.map(function (n, i) { return (n.getAttribute('data-rv-tactics') || '').split('|').indexOf(name) >= 0 ? i : -1; }).filter(function (i) { return i >= 0; })
    : cards.map(function (c, i) { return [].slice.call(c.querySelectorAll('a.hl-rv-procedure .hl-rv-pname small')).some(function (s) { return s.textContent.indexOf(name) === 0; }) ? i : -1; }).filter(function (i) { return i >= 0; });
  return { tactic: name, expect: expect, lit: nodes.map(function (n, i) { return n.classList.contains('is-linked') ? i : -1; }).filter(function (i) { return i >= 0; }),
    litCards: cards.map(function (n, i) { return n.classList.contains('hl-rv-stage-lit') ? i : -1; }).filter(function (i) { return i >= 0; }), read: (P.querySelector('.hl-rv-linkread') || {}).textContent || '', inline: inl };
}
var CHAIN_EXPR = '(' + chainMeasure.toString() + ')()', CHAINSTATE_EXPR = '(' + chainState.toString() + ')()', CHAINMINI_EXPR = '(' + chainMini.toString() + ')()', CHAINLIGHT_EXPR = '(' + chainLight.toString() + ')()';
/* The console: a chip for every facet value, each with its count over the table; the Status, Confidence and Tactic counts add up to the table's rows (every row has one of each);
   a press shows exactly that many rows; a second press and Reset bring every row back; the count line is empty at rest. */
function consoleVerdict(m, pressed, cleared, attackRows) {
  if (!m || !m.panel) return { notChecked: true, ok: false, detail: 'no Attack chain panel was found, so nothing was measured' };
  if (!attackRows) return { notChecked: true, ok: false, detail: 'this report has no ATT&CK table (0 source rows)' };
  if (m.inline && m.attackAligned === false) return { notChecked: true, ok: false, detail: INLINE_SPAN_WHY };
  var bad = [];
  if (!m.console) bad.push('no filter console is drawn');
  if (!m.search) bad.push('the console has no search box');
  if (m.rows !== attackRows) bad.push('the procedure table draws ' + m.rows + ' rows, the source table has ' + attackRows);
  if (m.count !== '') bad.push('the count line reads ' + JSON.stringify(m.count) + ' at rest; it shows only while filtered');
  var by = {}; (m.chips || []).forEach(function (c) { by[c.f] = (by[c.f] || 0) + c.n; });
  ['Status', 'Confidence', 'Tactic'].forEach(function (f) { if (by[f] !== undefined && by[f] !== attackRows) bad.push(f + ' chip counts add up to ' + by[f] + ', the table has ' + attackRows + ' rows'); });
  if (!(m.chips || []).length) bad.push('no facet chip is drawn');
  var first = (m.chips || [])[0];
  if (first && pressed) {
    if (pressed.shown !== first.n) bad.push('pressing ' + first.f + ' ' + first.v + ' shows ' + pressed.shown + ' rows, its chip says ' + first.n);
    if (!new RegExp('^Showing ' + first.n + ' of ' + attackRows + ' ').test(pressed.count)) bad.push('the count line reads ' + JSON.stringify(pressed.count) + ' while filtered');
    if (pressed.pressed.length !== 1) bad.push(pressed.pressed.length + ' chips are pressed after one press');
  }
  if (cleared && (cleared.shown !== attackRows || cleared.count !== '' || cleared.pressed.length)) bad.push('a second press leaves ' + cleared.shown + ' of ' + attackRows + ' rows, count ' + JSON.stringify(cleared.count));
  return { notChecked: false, ok: bad.length === 0, why: bad, detail: (m.chips || []).length + ' chip(s) over ' + attackRows + ' source row(s); Status/Confidence/Tactic totals ' + JSON.stringify(by) + (bad.length ? '; ' + bad.join('; ') : '') };
}
/* The slim bar: hidden at rest, drawn once the console has scrolled past, inside the report column (never over the margin card), under the reading line, sharing the console's search. */
function miniVerdict(atRest, scrolled, typed) {
  if (!atRest || !atRest.present) return { notChecked: true, ok: false, detail: 'this report draws no filter console (no ATT&CK table), so there is no slim bar' };
  if (atRest.tableH !== undefined && atRest.tableH < 700) return { notChecked: true, ok: false, detail: 'the procedure table is ' + Math.round(atRest.tableH) + ' px tall, shorter than the screen, so the console never scrolls past while the table is still in view' };
  var bad = [];
  if (atRest.hidden !== true) bad.push('the slim bar is drawn at rest');
  if (!scrolled || scrolled.hidden) bad.push('the slim bar is not drawn once the console has scrolled past');
  else {
    if (scrolled.left < scrolled.colLeft - 1 || scrolled.right > scrolled.colRight + 1) bad.push('the bar spans ' + Math.round(scrolled.left) + '..' + Math.round(scrolled.right) + ', outside the report column ' + Math.round(scrolled.colLeft) + '..' + Math.round(scrolled.colRight));
    if (scrolled.cardRight !== null && scrolled.left < scrolled.cardRight) bad.push('the bar starts at ' + Math.round(scrolled.left) + ', over the featured card (right edge ' + Math.round(scrolled.cardRight) + ')');
    if (scrolled.barBottom !== null && scrolled.top < scrolled.barBottom - 1) bad.push('the bar top ' + Math.round(scrolled.top) + ' is above the reading line bottom ' + Math.round(scrolled.barBottom));
    if (!scrolled.hasSearch) bad.push('the slim bar has no search box');
  }
  if (typed && typed.miniValue !== typed.mainValue) bad.push('the slim bar search says ' + JSON.stringify(typed.miniValue) + ' and the console search ' + JSON.stringify(typed.mainValue));
  return { notChecked: false, ok: bad.length === 0, why: bad, detail: 'hidden at rest ' + atRest.hidden + '; scrolled: ' + (scrolled ? Math.round(scrolled.left) + '..' + Math.round(scrolled.right) + ' in column ' + Math.round(scrolled.colLeft) + '..' + Math.round(scrolled.colRight) : 'not measured') + (bad.length ? '; ' + bad.join('; ') : '') };
}
/* The stage flow: a node and a story card for every row of the report's stage table, each node counting exactly the procedure rows its story card lists. */
function flowVerdict(m) {
  if (!m || !m.panel) return { notChecked: true, ok: false, detail: 'no Attack chain panel was found, so nothing was measured' };
  if (!m.stageSrc) return { notChecked: true, ok: false, detail: 'this report has no stage table (0 source rows)' + (m.nodes ? '; ' + m.nodes + ' node(s) are drawn from nothing' : '') };
  var bad = [];
  if (m.nodes !== m.stageSrc) bad.push('the flow draws ' + m.nodes + ' nodes, the stage table has ' + m.stageSrc + ' rows');
  if (m.inline) {
    /* T-0637 inline mode (Joseph kept the chain story): a story stage for every stage row, and each node's count equals both its story stage's rows and the table rows it filters to. */
    if (m.cards !== m.stageSrc) bad.push('the chain story draws ' + m.cards + ' stage(s), the stage table has ' + m.stageSrc + ' rows');
    (m.nodeCounts || []).forEach(function (n, i) { var r = (m.nodeRows || [])[i], st = (m.storyRows || [])[i]; if (n !== null && (n !== r || n !== st)) bad.push('node ' + (i + 1) + ' says ' + n + ' linked, it carries ' + r + ' table row(s) and its story stage lists ' + st); });
  } else {
  if (m.cards !== m.stageSrc) bad.push('the story draws ' + m.cards + ' stage cards, the stage table has ' + m.stageSrc + ' rows');
  (m.nodeCounts || []).forEach(function (n, i) { if (n !== null && n !== (m.storyRows || [])[i]) bad.push('node ' + (i + 1) + ' says ' + n + ' linked, its story card lists ' + (m.storyRows || [])[i]); });
  }
  return { notChecked: false, ok: bad.length === 0, why: bad, detail: m.nodes + ' node(s), ' + m.cards + ' story card(s) against ' + m.stageSrc + ' stage row(s)' + (bad.length ? '; ' + bad.join('; ') : '') };
}
/* Linked tactic highlighting: focusing a tactic lights exactly the stages whose linked rows carry that tactic (measured from the story's own rows); leaving clears it. */
function lightVerdict(lit, cleared) {
  if (!lit || lit.tactic === null) return { notChecked: true, ok: false, detail: 'this report has no stage table with linked procedure rows, so the table draws no tactic button' + (lit && lit.noLinks ? ' (inline page: ' + lit.nodes + ' stage node(s), none linked to a procedure row, so no stage can be lit by a tactic)' : '') };
  var bad = [];
  if (lit.lit.join(',') !== lit.expect.join(',')) bad.push('lit stage node(s) [' + lit.lit.join(',') + '], the story rows with tactic ' + lit.tactic + ' are in stage(s) [' + lit.expect.join(',') + ']');
  if (!lit.inline && lit.litCards.join(',') !== lit.expect.join(',')) bad.push('lit story card(s) [' + lit.litCards.join(',') + '], expected [' + lit.expect.join(',') + ']');
  if (!lit.expect.length && !/appears in no stage/.test(lit.read)) bad.push('the tactic is in no stage and the line does not say so');
  if (cleared && (cleared.lit.length || cleared.litCards.length)) bad.push('leaving the tactic leaves ' + cleared.lit.length + ' node(s) lit');
  return { notChecked: false, ok: bad.length === 0, why: bad, detail: 'tactic ' + lit.tactic + ' lights stage(s) [' + lit.lit.join(',') + '] of the ' + lit.expect.length + ' the story rows name' + (bad.length ? '; ' + bad.join('; ') : '') };
}
/* The procedure table: every source row drawn, a sticky header (from 900 px wide), the technique IDs in monospace, a mark and an evidence note on exactly the rows of the report's own "carries the case" list. */
function chainTableVerdict(m, attackRows) {
  if (!m || !m.panel) return { notChecked: true, ok: false, detail: 'no Attack chain panel was found, so nothing was measured' };
  if (!attackRows) return { notChecked: true, ok: false, detail: 'this report has no ATT&CK table (0 source rows)' };
  var bad = [];
  if (m.rows !== attackRows) bad.push('the table draws ' + m.rows + ' rows, the source has ' + attackRows);
  if (m.innerW >= 900 && m.thPos !== 'sticky') bad.push('the header is ' + m.thPos + ', not sticky');
  if (m.tidCount && !/mono|Consolas|Menlo|Courier/i.test(m.tidFont || '')) bad.push('technique IDs are set in ' + m.tidFont);
  if (m.keySrc) {
    if (m.keyTotal !== m.keySrc) bad.push('the console note names ' + m.keyTotal + ' list rows, the report\'s list has ' + m.keySrc);
    if (m.keyMatched === null) bad.push('the key list is not accounted for in the note');
    else if (m.carry !== m.keyMatched) bad.push(m.carry + ' row(s) are marked, the note says ' + m.keyMatched + ' matched');
    if (m.ev !== m.carry) bad.push(m.ev + ' evidence note(s) for ' + m.carry + ' marked row(s)');
  } else { if (m.carry) bad.push(m.carry + ' row(s) are marked but the report has no key list'); if (m.ev) bad.push(m.ev + ' evidence note(s) drawn but the report has no key list'); }
  /* Counts alone pass a mark and its evidence moved to the wrong row, the evidence replaced by other text (review F1 of T-0500.1.7.3, finding F2), or an unmarked row drawn as
     another technique (review P2, T-0500.1.7.7). The expected marks are derived from the report's own two source tables by the rule the note states: a list row marks the first
     source row with the same technique ID and name that no earlier list row marked. EVERY drawn row is then the source row it should be, marked or not; a marked row additionally
     carries exactly its list row's evidence text. With no list there is nothing to mark, but the drawn rows are still the source's rows. */
  if (!m.srcRows || !m.drawn) bad.push('the identities of the drawn rows were not measured');
  else {
    var want = {}, claimed = {};
    (m.keyList || []).forEach(function (k) {
      if (!k.id) return;
      for (var i = 0; i < m.srcRows.length; i++) { if (claimed[i] || m.srcRows[i].id !== k.id || m.srcRows[i].name.toLowerCase() !== k.name.toLowerCase()) continue; claimed[i] = true; want[i] = k.ev; break; }
    });
    var wrong = [];
    for (var di = 0; di < Math.max(m.drawn.length, m.srcRows.length); di++) {
      var d = m.drawn[di], sr = m.srcRows[di], should = want[di] !== undefined;
      if (!d || !sr) { wrong.push('row ' + (di + 1) + ' exists in only one of the drawn table and the source table'); continue; }
      var tag = 'row ' + (di + 1) + ' (' + sr.id + ' ' + sr.name + ')';
      if (d.id !== sr.id || d.name.toLowerCase() !== sr.name.toLowerCase()) wrong.push(tag + ' is drawn as ' + d.id + ' ' + d.name);
      if (!m.keySrc) continue;   /* no list: the marks were reported above, the identity above still applies */
      if (should && !d.carry) wrong.push(tag + ' should carry the mark and does not');
      else if (!should && d.carry) wrong.push(tag + ' carries a mark the report\'s list does not give it');
      else if (should && d.ev !== want[di]) wrong.push(tag + ' shows evidence ' + JSON.stringify(String(d.ev).slice(0, 60)) + ', the list says ' + JSON.stringify(String(want[di]).slice(0, 60)));
    }
    if (wrong.length) bad.push(wrong.length + ' procedure-row fault(s): ' + wrong.slice(0, 3).join('; '));
  }
  return { notChecked: false, ok: bad.length === 0, why: bad, detail: m.rows + ' row(s) against ' + attackRows + '; ' + m.carry + ' marked of ' + m.keySrc + ' list row(s)' + (bad.length ? '; ' + bad.join('; ') : '') };
}
var INLINE_SPAN_WHY = 'the report\'s ATT&CK table has rows whose cells do not line up with its header columns (a cell that spans rows, such as a tactic written once for the rows under it, leaves the rows after it a cell short), so the page draws no filter console on it, because hiding a row would hide the spanned cell and shift the cells of the rows after it; there is no console to measure';
/* T-0637: the inline-figures page's version of the procedure-table row. The console is attached directly above the report's own ATT&CK table, which keeps every row (none hidden at rest) and carries no generated mark, no tactic button
   and no second copy of itself in a view. */
function inlineChainTableVerdict(m, attackRows) {
  if (!m || !m.panel) return { notChecked: true, ok: false, detail: 'no Attack chain panel was found, so nothing was measured' };
  if (!attackRows) return { notChecked: true, ok: false, detail: 'this report has no ATT&CK table (0 source rows)' };
  if (m.attackAligned === false) return { notChecked: true, ok: false, detail: INLINE_SPAN_WHY };
  var bad = [];
  if (m.rows !== attackRows) bad.push('the report\'s table has ' + m.rows + ' row(s) on the page, the source has ' + attackRows);
  if (m.hiddenRows) bad.push(m.hiddenRows + ' row(s) hidden at rest');
  if (!m.attached) bad.push('the filter console is not attached directly above the report\'s own ATT&CK table');
  if (m.dashCopies) bad.push(m.dashCopies + ' generated table copy or copies on the tab');
  if (m.marks) bad.push(m.marks + ' generated mark(s), evidence note(s) or tactic button(s) inside the report\'s table');
  return { notChecked: false, ok: bad.length === 0, why: bad, detail: m.rows + ' row(s) against ' + attackRows + ', ' + m.hiddenRows + ' hidden, console attached ' + m.attached + ', ' + m.dashCopies + ' table copies' + (bad.length ? '; ' + bad.join('; ') : '') };
}
/* The phone icon tab strip (390 and 360): every tab is an icon with its accessible name, only the selected one shows its label, the strip is the tablist, and the Sections menu still lists every tab. */
function stripMeasure() {
  var tl = document.querySelector('.hl-rv-tabs'), tabs = tl ? [].slice.call(tl.querySelectorAll('[role=tab]')) : [];
  function vis(e) { var r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden'; }
  var menuBtn = document.querySelector('.hl-rv-mobile-line > button[aria-controls="hl-rv-sections"]');
  return { present: !!tl && vis(tl), tabs: tabs.length, named: tabs.filter(function (b) { return (b.getAttribute('aria-label') || '').length > 3; }).length, icons: tabs.filter(function (b) { return !!b.querySelector('svg'); }).length,
    labelsShown: tabs.filter(function (b) { var l = b.querySelector('.hl-rv-tab-label'); return l && vis(l); }).length, selected: tabs.filter(function (b) { return b.getAttribute('aria-selected') === 'true'; }).length,
    selectedLabelShown: tabs.filter(function (b) { var l = b.querySelector('.hl-rv-tab-label'); return b.getAttribute('aria-selected') === 'true' && l && vis(l); }).length,
    minW: tabs.length ? Math.min.apply(null, tabs.map(function (b) { return b.getBoundingClientRect().width; })) : 0, minH: tabs.length ? Math.min.apply(null, tabs.map(function (b) { return b.getBoundingClientRect().height; })) : 0,
    scrolls: tl ? tl.scrollWidth > tl.clientWidth + 1 : false, menu: !!menuBtn && vis(menuBtn), numerals: tabs.filter(function (b) { return /\d/.test(b.textContent); }).length };
}
var STRIP_EXPR = '(' + stripMeasure.toString() + ')()';
function stripVerdict(m, expectTabs) {
  if (!m) return { notChecked: true, ok: false, detail: 'nothing was measured' };
  var bad = [];
  if (!m.present) bad.push('the tab strip is not shown on a phone');
  if (m.tabs !== expectTabs) bad.push(m.tabs + ' tab(s) in the strip, the report builds ' + expectTabs);
  if (m.named !== m.tabs) bad.push((m.tabs - m.named) + ' tab(s) have no accessible name');
  if (m.icons !== m.tabs) bad.push((m.tabs - m.icons) + ' tab(s) have no icon');
  if (m.selected !== 1) bad.push(m.selected + ' tabs are selected');
  if (m.selectedLabelShown !== 1 || m.labelsShown !== 1) bad.push(m.labelsShown + ' label(s) are shown, the selected tab alone should show one');
  if (m.minW < 43.99 || m.minH < 43.99) bad.push('the smallest tab is ' + Math.round(m.minW) + ' by ' + Math.round(m.minH) + ' px');
  if (!m.menu) bad.push('the Sections menu button is gone');
  if (m.numerals) bad.push(m.numerals + ' tab(s) carry a digit');
  return { notChecked: false, ok: bad.length === 0, why: bad, detail: m.tabs + ' icon tab(s), strip ' + (m.scrolls ? 'swipes' : 'fits') + ', Sections menu ' + (m.menu ? 'kept' : 'GONE') + (bad.length ? '; ' + bad.join('; ') : '') };
}
/* Plate buttons share one left edge at 390 px: Read the full report, the first of the page's own links and Share start at the same x (the Share indent Joseph saw). */
function plateEdgeMeasure() {
  var q = document.querySelector('.hl-quicklinks'); if (!q) return { present: false };
  var items = [].slice.call(q.children).filter(function (c) { var r = c.getBoundingClientRect(); return r.width > 0 && r.height > 0; });
  function btn(c) { return c.matches('a,button') ? c : c.querySelector('a,button'); }
  var lefts = items.map(function (c) { return Math.round(btn(c).getBoundingClientRect().left * 10) / 10; });
  var rights = items.map(function (c) { return btn(c).getBoundingClientRect().right; });
  var share = q.querySelector('.hl-rv-share-btn'), sr = share ? share.getBoundingClientRect() : null;
  var cs = getComputedStyle(q), cols = cs.display === 'grid' ? cs.gridTemplateColumns.split(' ').map(parseFloat).filter(function (n) { return !isNaN(n); }) : [];
  var x = q.getBoundingClientRect().left + (parseFloat(cs.paddingLeft) || 0) + (parseFloat(cs.borderLeftWidth) || 0), gap = parseFloat(cs.columnGap) || 0, colLefts = [];
  cols.forEach(function (w) { colLefts.push(x); x += w + gap; });
  return { present: true, n: items.length, minLeft: Math.min.apply(null, lefts), colLefts: colLefts, shareLeft: sr ? sr.left : null, maxRight: Math.max.apply(null, rights), shareRight: sr ? sr.right : null };
}
var PLATEEDGE_EXPR = '(' + plateEdgeMeasure.toString() + ')()';
function plateEdgeVerdict(m) {
  if (!m || !m.present) return { notChecked: true, ok: false, detail: 'the page has no plate button column' };
  var bad = [];
  if (m.shareLeft === null) return { notChecked: true, ok: false, detail: 'the page has no Share button' };
  /* Share sits on one of the grid's own column edges: the first column when it has the row or a row to itself, the second beside a partner. Anything else is an indent. */
  var edges = (m.colLefts || []).concat([m.minLeft]);
  if (!edges.some(function (e) { return Math.abs(m.shareLeft - e) <= 1; })) bad.push('Share starts at ' + m.shareLeft.toFixed(1) + ', the grid\'s column edges are ' + edges.map(function (e) { return e.toFixed(1); }).join(' and '));
  return { notChecked: false, ok: bad.length === 0, why: bad, detail: m.n + ' plate button(s); Share left ' + m.shareLeft.toFixed(1) + ', grid left ' + m.minLeft.toFixed(1) + (bad.length ? '; ' + bad.join('; ') : '') };
}
/* The page settles a little after the first scroll (the panel's images and folds), so the console is scrolled past in two passes, the second from where the first landed. */
async function scrollPastConsole(page) {
  var expr = '(function(){var e=document.querySelector("#tab-chain .hl-rv-console");if(e)window.scrollTo({top:e.getBoundingClientRect().bottom+scrollY-90,behavior:"instant"});})()';   /* instant: the page's smooth scrolling would still be on its way after the wait when the console is thousands of pixels down (an inline page keeps it in the text, under the report's own sections) */
  await page.evaluate(expr); await CDP.sleep(350); await page.evaluate(expr); await CDP.sleep(450);
}
async function chainRows(page, url) {
  var attackRows = SHAPES && SHAPES.chain && SHAPES.chain.attack && SHAPES.chain.attack.shape ? SHAPES.chain.attack.rows : null;
  var N = { con: 'the filter console: a chip for every facet value with its count, the counts add up to the table\'s rows, a press shows exactly that many rows, a second press clears, the count line shows only while filtered',
    mini: 'the slim sticky bar appears once the console has scrolled past, stays inside the report column clear of the margin card and under the reading line, and shares the console\'s search',
    flow: 'the stage flow draws a card and a story stage for every row of the report\'s stage table, each counting the procedure rows its story lists',
    light: 'linked tactic highlighting: a focused tactic lights exactly the stages whose linked rows carry it, and leaving clears it',
    tbl: 'the procedure table draws every source row with a sticky header and monospace technique IDs, and marks exactly the rows of the report\'s own "carries the case" list, each with its evidence',
    tblIn: 'the filter console sits directly above the report\'s own ATT&CK table, which keeps every row and carries no generated mark or second copy' };
  var tacSel = INLINE ? '#tab-chain .hl-rv-console .hl-rv-fchip[data-rv-facet="Tactic"]' : '#tab-chain .hl-rv-procedures button.hl-rv-tac';
  function row(name, w, h, v) { var n = w + 'x' + h + ': ' + name; if (v.notChecked) check('NOT CHECKED: ' + n, false, v.detail); else check(n, v.ok, v.detail); }
  function ctl(name, v) { check('control: ' + name, v.ok === false && !v.notChecked, v.ok === false ? 'FAILS as designed: ' + v.detail : 'the control did NOT fire: ' + v.detail); }
  var states = [[1440, 900], [1280, 900], [390, 844]];
  for (var i = 0; i < states.length; i++) {
    var w = states[i][0], h = states[i][1], phone = w < 700;
    await setViewport(page, w, h);
    if (!(await gotoAndWait(page, url))) { check('NOT CHECKED: ' + w + 'x' + h + ': Attack chain rows', false, 'the tab controller never built, so nothing was measured'); continue; }
    if (!hasTab('chain')) {
      if (isVulnKind()) notApplicableRow(w + 'x' + h + ': Attack chain rows', noThreatTabReason('Attack chain tab'));
      else check('NOT CHECKED: ' + w + 'x' + h + ': Attack chain rows', false, 'the report has no Attack chain tab');
      continue;
    }
    await page.evaluate('location.hash="#tab-chain"'); await CDP.sleep(250);
    if (phone) { await page.json('(function(){var t=document.querySelector("#tab-chain .hl-rv-view-summary button[aria-expanded=false]:not(.hl-rv-info)");if(t)t.click();return !!t;})()'); await CDP.sleep(250); }
    if (INLINE) { await page.evaluate('(function(){[].slice.call(document.querySelectorAll("#tab-chain .hl-rv-source table")).forEach(function(tb){for(var d=tb.closest("details");d;d=d.parentElement&&d.parentElement.closest("details"))d.open=true;});})()'); await CDP.sleep(250); }   /* the report\'s table may sit in a closed teardown, with its console */
    var m = await page.json(CHAIN_EXPR);
    if (w === 1440) {
      /* one pass at 1440 for the slim bar against the margin card; the console, flow, light and table rows run at 1280 and 390 */
      var mAtRest = await page.json(CHAINMINI_EXPR);
      await scrollPastConsole(page);
      var sc = await page.json(CHAINMINI_EXPR), vM = miniVerdict(mAtRest, sc, null);
      row(N.mini, w, h, vM);
      if (!vM.notChecked) {
        await page.evaluate('(function(){var m=document.querySelector("#tab-chain .hl-rv-minibar");if(m){m.style.cssText="position:fixed;left:0;right:0;top:80px;width:100vw;display:block";m.hidden=false;}})()'); await CDP.sleep(150);
        ctl('1440x900: a slim bar drawn full width across the margin card makes the slim-bar row FAIL', miniVerdict(mAtRest, await page.json(CHAINMINI_EXPR), null));
      }
      continue;
    }
    if (phone) { await page.evaluate('(function(){var b=document.querySelector("#tab-chain .hl-rv-console .hl-rv-ftoggle");if(b)b.click();})()'); await CDP.sleep(150); }
    var first = (m.chips || [])[0], pressedState = null, clearedState = null;
    if (first) {
      var sel = '#tab-chain .hl-rv-console .hl-rv-facets .hl-rv-fchip[data-rv-facet=' + JSON.stringify(first.f) + '][data-rv-value=' + JSON.stringify(first.v) + ']';
      try { await page.click(sel); } catch (e) { /* the verdict says so */ }
      await CDP.sleep(200); pressedState = await page.json(CHAINSTATE_EXPR);
      try { await page.click(sel); } catch (e) { /* reported below */ }
      await CDP.sleep(200); clearedState = await page.json(CHAINSTATE_EXPR);
    }
    var vC = consoleVerdict(m, pressedState, clearedState, attackRows); row(N.con, w, h, vC);
    var vF = flowVerdict(m); row(N.flow, w, h, vF);
    if (INLINE) { await page.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: 2, y: 2 }); await CDP.sleep(100); }   /* the chip is lit by focus here: a pointer left on a chip by the presses above would light (and re-light) it by hover */
    await page.evaluate('(function(){var b=document.querySelector(' + JSON.stringify(tacSel) + ');if(b){b.scrollIntoView({block:"center"});b.focus();}})()'); await CDP.sleep(200);
    var lit = await page.json(CHAINLIGHT_EXPR); await page.evaluate('(function(){var b=document.querySelector(' + JSON.stringify(tacSel) + ');if(b)b.blur();})()'); await CDP.sleep(150);
    var vL = lightVerdict(lit, await page.json(CHAINLIGHT_EXPR)); row(N.light, w, h, vL);
    var vT = INLINE ? inlineChainTableVerdict(m, attackRows) : chainTableVerdict(m, attackRows); row(INLINE ? N.tblIn : N.tbl, w, h, vT);
    if (!phone) {
      await page.evaluate('(function(){window.scrollTo(0,0);})()'); await CDP.sleep(450);
      var rest = await page.json(CHAINMINI_EXPR);
      await scrollPastConsole(page);
      await page.evaluate('(function(){var i=document.querySelector("#tab-chain .hl-rv-minibar input");if(i){i.value="T10";i.dispatchEvent(new Event("input",{bubbles:true}));}})()'); await CDP.sleep(200);
      if (INLINE) await scrollPastConsole(page);   /* the rows the filter hides shift the page (scroll anchoring) under a table that sits in the text, so the console is put back above the reading line before the bar is read */
      var vM2 = miniVerdict(rest, await page.json(CHAINMINI_EXPR), await page.json(CHAINMINI_EXPR)); row(N.mini, w, h, vM2);
      await page.evaluate('(function(){window.scrollTo(0,0);var i=document.querySelector("#tab-chain .hl-rv-console .hl-rv-csearch input");if(i){i.value="";i.dispatchEvent(new Event("input",{bubbles:true}));}})()'); await CDP.sleep(150);
    }
    /* T-0524.2: a report with no "carries the case" list (the house standard from 2026-11-13, no separate key table) still gets
       three real controls: a mark or an evidence note injected into the drawn table must make the table row FAIL, because the
       report gives no row to mark. The page is put back after each. */
    function noKeyCtl(js, label) { return [vT, label, async function () {
      await page.evaluate('(function(){var rows=[].slice.call(document.querySelectorAll("#tab-chain .hl-rv-procedures tbody tr"));window.__hlNK=[];' + js + '})()');
      var v = chainTableVerdict(await page.json(CHAIN_EXPR), attackRows);
      await page.evaluate('(function(){(window.__hlNK||[]).forEach(function(n){n.remove();});window.__hlNK=null;})()');
      return v; }]; }
    if (w === 1280) {
      var ctls = [
        [vC, 'a chip whose handler is gone makes the console row FAIL', async function () {
          await page.evaluate('(function(){var c=document.querySelector("#tab-chain .hl-rv-console .hl-rv-facets .hl-rv-fchip");var n=c.cloneNode(true);c.replaceWith(n);})()');
          var s = '#tab-chain .hl-rv-console .hl-rv-facets .hl-rv-fchip'; try { await page.click(s); } catch (e) { /* reported by the verdict */ } await CDP.sleep(200);
          var ps = await page.json(CHAINSTATE_EXPR); return consoleVerdict(m, ps, null, attackRows); }],
        [vF, 'with one stage node removed the flow row FAILS', async function () { await page.evaluate('(function(){var n=document.querySelector("#tab-chain .hl-rv-flow .hl-rv-fnode");if(n)n.closest("li").remove();})()'); return flowVerdict(await page.json(CHAIN_EXPR)); }],
        /* review F2 (T-0500.1.7.3 c5): equal counts, wrong content. Each control changes the page, reads the verdict, and puts the page back before the next control. */
        (!m.keySrc) ? noKeyCtl('var n=document.createElement("span");n.className="hl-rv-carry";rows[0].cells[0].appendChild(n);window.__hlNK.push(n);', 'with no key list, a carries-the-case mark injected into the first row makes the table row FAIL') : [vT, 'a carries-the-case mark and its evidence moved to another row (counts unchanged) makes the table row FAIL', async function () {
          var moved = await page.json('(function(){var P=document.getElementById("tab-chain"),rows=[].slice.call(P.querySelectorAll(".hl-rv-procedures tbody tr"));var from=rows.filter(function(r){return r.querySelector(".hl-rv-carry");})[0],to=rows.filter(function(r){return !r.querySelector(".hl-rv-carry");})[0];if(!from||!to)return false;var a=from.querySelector(".hl-rv-carry"),b=from.querySelector(".hl-rv-ev"),cell=to.cells[a.parentNode.cellIndex];window.__hlC5={a:a,b:b,home:a.parentNode};cell.appendChild(a);cell.appendChild(b);return true;})()');
          var v = moved ? chainTableVerdict(await page.json(CHAIN_EXPR), attackRows) : { notChecked: true, ok: false, detail: 'every row of the table is marked, so there is no unmarked row to move a mark to' };
          await page.evaluate('(function(){var s=window.__hlC5;if(s){s.home.appendChild(s.a);s.home.appendChild(s.b);window.__hlC5=null;}})()');
          return v; }],
        (!m.keySrc) ? noKeyCtl('var n=document.createElement("div");n.className="hl-rv-ev";n.innerHTML="<p>Invented evidence</p>";rows[0].cells[rows[0].cells.length-1].appendChild(n);window.__hlNK.push(n);', 'with no key list, an evidence note injected into a row makes the table row FAIL') : [vT, 'the evidence text of a marked row replaced by other text (counts unchanged) makes the table row FAIL', async function () {
          var old = await page.json('(function(){var p=document.querySelector("#tab-chain .hl-rv-procedures .hl-rv-ev p");if(!p)return null;var o=p.textContent;p.textContent="Invented evidence that the report does not give.";window.__hlC5o={p:p,o:o};return o;})()');
          var v = old !== null ? chainTableVerdict(await page.json(CHAIN_EXPR), attackRows) : { notChecked: true, ok: false, detail: 'no evidence note is drawn' };
          await page.evaluate('(function(){var s=window.__hlC5o;if(s){s.p.textContent=s.o;window.__hlC5o=null;}})()');
          return v; }],
        (!m.keySrc) ? noKeyCtl('var r=rows[rows.length-1];var n=document.createElement("span");n.className="hl-rv-carry";r.cells[0].appendChild(n);window.__hlNK.push(n);', 'with no key list, a carries-the-case mark injected into the last row makes the table row FAIL') : [vT, 'with one carries-the-case mark removed the table row FAILS', async function () { await page.evaluate('(function(){var n=document.querySelector("#tab-chain .hl-rv-procedures .hl-rv-carry");if(n)n.remove();})()'); return chainTableVerdict(await page.json(CHAIN_EXPR), attackRows); }],
        [vL, 'a tactic button whose handler is gone makes the highlighting row FAIL', async function () {
          /* the handlers sit on the view body, so a copy without them: stop the events before they reach it */
          await page.evaluate('(function(){var P=document.getElementById("tab-chain");P.addEventListener("focusin",function(e){e.stopImmediatePropagation();},true);P.addEventListener("mouseover",function(e){e.stopImmediatePropagation();},true);})()');
          await page.evaluate('(function(){var b=document.querySelector(' + JSON.stringify(tacSel) + ');b.focus();})()'); await CDP.sleep(150);
          return lightVerdict(await page.json(CHAINLIGHT_EXPR), null); }]
      ];
      if (INLINE) {
        /* the controls of the dashboard table (a mark moved to another row, evidence replaced) have no table of their own here; two take their place, each re-creating a defect of the report's table */
        ctls = ctls.filter(function (c) { return !/carries-the-case|evidence/.test(c[1]); });
        ctls.push([vT, 'a generated mark injected into the report\'s own ATT&CK table makes the table row FAIL', async function () {
          await page.evaluate('(function(){var t=document.querySelector("#tab-chain .hl-rv-console").closest(".hl-tbar").nextElementSibling.querySelector("table");var n=document.createElement("span");n.className="hl-rv-carry";t.tBodies[0].rows[0].cells[0].appendChild(n);window.__hlNK=[n];})()');
          var v = inlineChainTableVerdict(await page.json(CHAIN_EXPR), attackRows);
          await page.evaluate('(function(){(window.__hlNK||[]).forEach(function(n){n.remove();});window.__hlNK=null;})()');
          return v; }]);
        ctls.push([vT, 'a second copy of the ATT&CK table drawn on the tab makes the table row FAIL', async function () {
          await page.evaluate('(function(){var t=document.querySelector("#tab-chain .hl-rv-console").closest(".hl-tbar").nextElementSibling.querySelector("table").cloneNode(true);var d=document.createElement("section");d.className="hl-rv-procedures";d.appendChild(t);document.getElementById("tab-chain").appendChild(d);window.__hlNK=[d];})()');
          var v = inlineChainTableVerdict(await page.json(CHAIN_EXPR), attackRows);
          await page.evaluate('(function(){(window.__hlNK||[]).forEach(function(n){n.remove();});window.__hlNK=null;})()');
          return v; }]);
      }
      for (var ci = 0; ci < ctls.length; ci++) {
        if (ctls[ci][0].notChecked) { check('NOT CHECKED: control: ' + ctls[ci][1], false, 'the row it controls measured nothing on this report (' + ctls[ci][0].detail + '), so there is nothing to break'); continue; }
        ctl(ctls[ci][1], await ctls[ci][2]());
      }
    }
  }
  /* the phone icon strip, at the two phone sizes, and the plate's left edge at 390 */
  var phones = [[390, 844], [360, 640]];
  for (var pi = 0; pi < phones.length; pi++) {
    var pw = phones[pi][0], ph = phones[pi][1];
    await setViewport(page, pw, ph);
    if (!(await gotoAndWait(page, url))) { check('NOT CHECKED: ' + pw + 'x' + ph + ': phone icon tab strip', false, 'the tab controller never built, so nothing was measured'); continue; }
    var sm = await page.json(STRIP_EXPR), vS = stripVerdict(sm, liveTokens().length);
    row('the phone icon tab strip: every tab is an icon with its accessible name, only the selected tab shows its label, the Sections menu is kept', pw, ph, vS);
    if (pi === 0) {
      var pe = await page.json(PLATEEDGE_EXPR), vE = plateEdgeVerdict(pe); row('the plate buttons, Share included, start at one left edge', pw, ph, vE);
      if (!vS.notChecked) {
        await page.evaluate('(function(){var b=document.querySelector(".hl-rv-tabs [role=tab]");b.removeAttribute("aria-label");b.querySelector(".hl-rv-tab-label").style.display="none";})()');
        ctl(pw + 'x' + ph + ': a tab with no accessible name makes the phone-strip row FAIL', stripVerdict(await page.json(STRIP_EXPR), liveTokens().length));
      }
      if (!vE.notChecked) {
        await page.evaluate('(function(){var s=document.querySelector(".hl-rv-share");if(s)s.style.cssText="padding:0 8px";})()'); await CDP.sleep(100);
        ctl(pw + 'x' + ph + ': Share given the old 8px side padding makes the plate-edge row FAIL', plateEdgeVerdict(await page.json(PLATEEDGE_EXPR)));
      }
    }
  }
}

/* T-0500.1.7.1, reworked by T-0500.1.7.3 (design D): Share is the last labelled button of the plate's button column (it was a corner icon).
   Geometry at three widths: present, labelled "Share this report" with the visible word "Share", a 44 px target inside the plate's button column
   (inside the header box), overlapping neither the eyebrow line, the title, the bottom line nor the other buttons, keyboard-focusable with
   a visible focus ring, with an aria-live region beside it. Behaviour at one width: with no share sheet a click writes the page address to the
   clipboard and says "Link copied" in view; with a share sheet it calls it with the page address and does not touch the clipboard. */
var SHARE_VIEWPORTS = [[1280, 900], [768, 1024], [390, 844]];
var SHARE_EXPR = '(function(){var h=document.querySelector(".hl-report-page .hl-post-header"),b=document.querySelector(".hl-rv-share-btn");' +
  'function R(e){var r=e.getBoundingClientRect();return {l:r.left,t:r.top,r:r.right,b:r.bottom,w:r.width,h:r.height};}' +
  'function vis(e){var r=e.getBoundingClientRect();return r.width>0&&r.height>0&&getComputedStyle(e).visibility!=="hidden";}' +
  'if(!h)return {header:false};var out={header:true,hdr:R(h),present:!!b,shareStillThere:!!document.querySelector(".hl-share-btn")};if(!b)return out;' +
  'out.btn=R(b);out.label=b.getAttribute("aria-label");out.tag=b.tagName;out.type=b.type;out.disabled=b.disabled;out.tabIndex=b.tabIndex;out.inHeader=h.contains(b);' +
  'var lbl=b.querySelector(".hl-quicklink__label");out.visibleLabel=lbl?lbl.textContent.trim():null;var act=b.closest(".hl-rv-actions");out.inActions=!!act;out.lastInActions=!!act&&act.lastElementChild===b.parentElement;' +
  'var others=[].slice.call(h.querySelectorAll(".hl-post-header__eyebrow > *,.hl-post-header__title,.hl-rv-bluf,.hl-quicklinks .hl-quicklink:not(.hl-rv-share-btn),.hl-quicklinks .hl-cta:not(.hl-rv-share-btn)")).filter(vis);' +
  'out.checked=others.length;out.overlaps=others.filter(function(e){var o=R(e);return o.l<out.btn.r-0.5&&o.r>out.btn.l+0.5&&o.t<out.btn.b-0.5&&o.b>out.btn.t+0.5;}).map(function(e){return (e.className||e.tagName).toString().split(" ")[0];});' +
  'var live=document.querySelector(".hl-rv-share [role=status][aria-live]");out.live=!!live;out.liveText=live?live.textContent:null;' +
  'b.focus();var cs=getComputedStyle(b);out.focused=document.activeElement===b;out.outlineStyle=cs.outlineStyle;out.outlineWidth=parseFloat(cs.outlineWidth);out.focusVisible=b.matches(":focus-visible");b.blur();' +
  'return out;})()';
function shareGeometryVerdict(m) {
  if (!m || !m.header) return { notChecked: true, ok: false, detail: 'no report header was found, so nothing was measured' };
  var why = [];
  if (m.shareStillThere) why.push('the old Share button is still in the resource row');
  if (!m.present) { why.push('there is no share icon button in the header'); return { notChecked: false, ok: false, why: why, detail: why.join('; ') }; }
  if (m.label !== 'Share this report') why.push('aria-label is ' + JSON.stringify(m.label) + ', not "Share this report"');
  if (m.tag !== 'BUTTON' || m.type !== 'button') why.push('it is a ' + m.tag + ' (type ' + m.type + '), not a type=button button');
  if (m.btn.w < 44 - 0.5 || m.btn.h < 44 - 0.5) why.push('the target is ' + m.btn.w.toFixed(1) + 'x' + m.btn.h.toFixed(1) + ' px, under 44');
  if (!m.inHeader || m.btn.l < m.hdr.l || m.btn.r > m.hdr.r + 0.5 || m.btn.t < m.hdr.t || m.btn.b > m.hdr.b) why.push('it is not inside the header box');
  if (!m.inActions) why.push('it is not in the plate\'s button column');
  else if (!m.lastInActions) why.push('it is not the last button of the column');
  if (m.visibleLabel !== 'Share') why.push('its visible label is ' + JSON.stringify(m.visibleLabel) + ', not "Share"');
  var fromRight = m.hdr.r - m.btn.r, fromTop = m.btn.t - m.hdr.t;
  if (m.overlaps.length) why.push('it overlaps ' + m.overlaps.join(', '));
  if (m.disabled || m.tabIndex < 0 || !m.focused) why.push('it cannot take keyboard focus (tabIndex ' + m.tabIndex + ', focused ' + m.focused + ')');
  else if (m.outlineStyle === 'none' || !(m.outlineWidth >= 2) || !m.focusVisible) why.push('no visible focus ring (outline ' + m.outlineStyle + ' ' + m.outlineWidth + 'px, :focus-visible ' + m.focusVisible + ')');
  if (!m.live) why.push('no aria-live status region beside it');
  return { notChecked: false, ok: why.length === 0, why: why, detail: 'button ' + m.btn.w.toFixed(0) + 'x' + m.btn.h.toFixed(0) + ' px, ' + fromRight.toFixed(1) + ' px from the right and ' + fromTop.toFixed(1) + ' px from the top of the header box, ' + m.checked + ' neighbouring element(s) checked for overlap, focus ring ' + m.outlineWidth + 'px' + (why.length ? '; ' + why.join('; ') : '') };
}
function shareBehaviourVerdict(m) {
  if (!m) return { notChecked: true, ok: false, detail: 'nothing was measured' };
  var why = [];
  if (!m.href) why.push('the page address was not read');
  if (m.writes.length !== 1 || m.writes[0] !== m.href) why.push('the clipboard got ' + JSON.stringify(m.writes) + ', not the page address');
  if (m.status !== 'Link copied') why.push('the live region says ' + JSON.stringify(m.status) + ', not "Link copied"');
  if (!m.statusVisible) why.push('"Link copied" is not drawn in view');
  if (m.shares.length !== 1 || !m.shares[0] || m.shares[0].url !== m.href) why.push('with a share sheet present it was called with ' + JSON.stringify(m.shares) + ', not the page address');
  if (m.writesAfterShare !== m.writes.length) why.push('with a share sheet present the clipboard was written as well');
  return { notChecked: false, ok: why.length === 0, why: why, detail: 'no share sheet: clipboard written ' + m.writes.length + ' time(s), status ' + JSON.stringify(m.status) + (m.statusVisible ? ' in view' : ' NOT in view') + '; share sheet present: called ' + m.shares.length + ' time(s), clipboard written ' + (m.writesAfterShare - m.writes.length) + ' more time(s)' + (why.length ? '; ' + why.join('; ') : '') };
}
async function shareRows(page, url) {
  var nameA = 'Share is a labelled 44 px button, the last of the plate\'s button column, clear of the eyebrow, title, bottom line and buttons, with a focus ring';
  var nameB = 'clicking the share icon copies the page address and says "Link copied", or hands it to the share sheet when there is one';
  for (var i = 0; i < SHARE_VIEWPORTS.length; i++) {
    var w = SHARE_VIEWPORTS[i][0], h = SHARE_VIEWPORTS[i][1];
    await setViewport(page, w, h);
    if (!(await gotoAndWait(page, url))) { check('NOT CHECKED: ' + w + 'x' + h + ': ' + nameA, false, 'the tab controller never built, so nothing was measured'); continue; }
    await page.evaluate('window.scrollTo(0,0)');
    await CDP.sleep(200);
    var gv = shareGeometryVerdict(await page.json(SHARE_EXPR));
    if (gv.notChecked) check('NOT CHECKED: ' + w + 'x' + h + ': ' + nameA, false, gv.detail);
    else check(w + 'x' + h + ': ' + nameA, gv.ok, gv.detail);
  }
  await setViewport(page, 1280, 900);
  if (!(await gotoAndWait(page, url))) { check('NOT CHECKED: ' + nameB, false, 'the tab controller never built, so nothing was measured'); return; }
  await page.evaluate('window.scrollTo(0,0)');
  var m = await page.json('(function(){var st={writes:[],shares:[]};window.__rvShare=st;' +
    'Object.defineProperty(navigator,"share",{value:undefined,configurable:true});' +
    'Object.defineProperty(navigator,"clipboard",{value:{writeText:function(t){st.writes.push(t);return Promise.resolve();}},configurable:true});' +
    'var b=document.querySelector(".hl-rv-share-btn");if(!b)return null;b.click();return {started:true};})()');
  if (!m) { check(nameB, false, 'there is no share icon button to click'); return; }
  await CDP.sleep(400);
  var afterCopy = await page.json('(function(){var s=document.querySelector(".hl-rv-share-status"),r=s?s.getBoundingClientRect():null;' +
    'return {href:location.href,writes:window.__rvShare.writes.slice(),status:s?s.textContent:null,statusVisible:!!r&&r.width>0&&r.height>0&&r.top>=0&&r.bottom<=innerHeight&&r.left>=0&&r.right<=innerWidth};})()');
  var afterShare = await page.json('(function(){var st=window.__rvShare;Object.defineProperty(navigator,"share",{value:function(d){st.shares.push({url:d.url,title:d.title});return Promise.resolve();},configurable:true});' +
    'document.querySelector(".hl-rv-share-btn").click();return {shares:st.shares.slice(),writes:st.writes.length};})()');
  var bv = shareBehaviourVerdict({ href: afterCopy.href, writes: afterCopy.writes, status: afterCopy.status, statusVisible: afterCopy.statusVisible, shares: afterShare.shares, writesAfterShare: afterShare.writes });
  check(nameB, bv.ok, bv.detail);
}

/* T-0500.1.7.1: the MISP button. A tabbed report renders the same MISP quick link a normal report does (one lookup in _layouts/post.html against
   _data/misp_events.yml, matched on the page's URL): when the lookup finds an event there is a MISP button in the header's button row, linking to
   that event; when it finds none there is no button and nothing else in its place. The expectation is read from the data file for the page's own
   URL, so a page whose URL has no event is checked for the absence, and the Share button is gone in both. */
var mispData = null;   /* the last file read and parsed: { key, doc } */
function mispEventFor(pathname, file) {
  try {
    var f = file || path.join(ROOT, '_data', 'misp_events.yml'), st = fs.statSync(f, { bigint: true });
    var key = [f, st.dev, st.ino, st.size, st.mtimeNs, st.ctimeNs].join('|');
    if (!mispData || mispData.key !== key) mispData = { key: key, doc: (yaml || require('js-yaml')).load(fs.readFileSync(f, 'utf8')) };
    var doc = mispData.doc;
    var ev = (doc && doc.events || []).filter(function (e) { return e.report_url === pathname; })[0];
    return ev ? ev.event_url : null;
  } catch (e) { return undefined; }
}
var MISP_EXPR = '(function(){function vis(e){var r=e.getBoundingClientRect();return r.width>0&&r.height>0&&getComputedStyle(e).visibility!=="hidden";}' +
  'var h=document.querySelector(".hl-report-page .hl-post-header"),links=[].slice.call(document.querySelectorAll(".hl-quicklinks a.hl-quicklink")).filter(function(a){return /^MISP\\b/.test((a.querySelector(".hl-quicklink__label")||{}).textContent||"");});' +
  'var a=links[0]||null,r=a?a.getBoundingClientRect():null;' +
  'return {count:links.length,shareStillThere:!!document.querySelector(".hl-share-btn"),found:!!a,href:a?a.getAttribute("href"):null,target:a?a.target:null,rel:a?a.rel:null,' +
  'label:a?a.getAttribute("aria-label"):null,cls:a?a.className:null,visible:a?vis(a):false,w:r?r.width:0,h:r?r.height:0,inHeader:!!(a&&h&&h.contains(a)),' +
  'inRow:!!(a&&a.closest(".hl-quicklinks")),icon:!!(a&&a.querySelector(".hl-quicklink__icon svg"))};})()';
function mispVerdict(m, expectedHref, pathname) {
  if (!m) return { notChecked: true, ok: false, detail: 'nothing was measured' };
  if (expectedHref === undefined) return { notChecked: true, ok: false, detail: '_data/misp_events.yml could not be read, so it is not known whether this page has an event' };
  var why = [];
  if (m.shareStillThere) why.push('the old Share button is still in the resource row');
  if (expectedHref === null) {
    if (m.found) why.push('a MISP button is drawn although _data/misp_events.yml has no event for ' + pathname);
    return { notChecked: false, ok: why.length === 0, none: true, why: why, detail: 'no MISP event for ' + pathname + ' in _data/misp_events.yml: 0 buttons expected, ' + m.count + ' drawn' + (why.length ? '; ' + why.join('; ') : '') };
  }
  if (!m.found) why.push('the data has a MISP event for ' + pathname + ' but no MISP button is drawn');
  else {
    if (m.count !== 1) why.push(m.count + ' MISP buttons (1 expected)');
    if (m.href !== expectedHref) why.push('it links to ' + m.href + ', not the event ' + expectedHref);
    if (m.target !== '_blank' || !/noopener/.test(m.rel || '')) why.push('it does not open in a new tab with noopener (' + m.target + ', ' + m.rel + ')');
    if (!/MISP event for this report/.test(m.label || '')) why.push('its aria-label is ' + JSON.stringify(m.label));
    if (!/\bhl-quicklink\b/.test(m.cls || '') || !m.inRow || !m.icon) why.push('it is not the normal report markup (class ' + m.cls + ', in the quicklinks row ' + m.inRow + ', icon ' + m.icon + ')');
    if (!m.visible) why.push('it is not visible');
    if (!m.inHeader) why.push('it is not in the header box');
    if (m.w < 43.5 || m.h < 43.5) why.push('it is ' + m.w.toFixed(1) + 'x' + m.h.toFixed(1) + ' px, under 44');
  }
  return { notChecked: false, ok: why.length === 0, why: why, detail: 'MISP event ' + expectedHref + ': ' + m.count + ' button(s), ' + m.w.toFixed(0) + 'x' + m.h.toFixed(0) + ' px' + (why.length ? '; ' + why.join('; ') : '') };
}
async function mispRows(page, url) {
  var name = 'the header button row has the MISP button when the page has a MISP event, and no Share button';
  /* the page's own URL is its canonical link (Jekyll's page.url, the thing the layout's lookup matches); a local render served at another path
     still names the URL it stands for. With no canonical link the request path is the best available answer. */
  var states = [[1280, 900], [390, 844]];
  for (var i = 0; i < states.length; i++) {
    await setViewport(page, states[i][0], states[i][1]);
    if (!(await gotoAndWait(page, url))) { check('NOT CHECKED: ' + states[i][0] + 'x' + states[i][1] + ': ' + name, false, 'the tab controller never built, so nothing was measured'); continue; }
    await page.evaluate('window.scrollTo(0,0)');
    await CDP.sleep(150);
    var canonical = await page.json('(function(){var l=document.querySelector("link[rel=canonical]");return l?l.href:null;})()');
    var pathname = new URL(canonical || url).pathname;
    var expected = mispEventFor(pathname);
    var v = mispVerdict(await page.json(MISP_EXPR), expected, pathname);
    if (v.notChecked) check('NOT CHECKED: ' + states[i][0] + 'x' + states[i][1] + ': ' + name, false, v.detail);
    else check(states[i][0] + 'x' + states[i][1] + ': ' + name, v.ok, v.detail);
  }
}

/* T-0500.1.9 (Joseph 2026-10-30, audit H07 and F2; review F3 in sitefix3): the ATT&CK coverage strip and the Navigator layer download are
   back on tabbed pages, ONE STRIP FOR EVERY MAPPING TABLE the report has.
   A mapping table is decided by a RULE, found here without the strip's own parser so a page that never loaded attack-coverage.js cannot
   excuse itself: a table in the report's own words (`.hl-rv-source`, never the generated views, which carry a copy of the procedure table
   and were counted as a third mapping table on the pilot) in which at least one row pairs a technique ID with a tactic that resolves to one
   of the 15 ATT&CK tactics (or the three aliases attack-coverage.js accepts). A table that carries technique IDs but resolves no tactic gets
   no strip by attack-coverage.js's own definition (a strip of unmapped techniques is noise), and the row says so for that table, by rule.
   Each mapping table is paired with the strip that stands before it in the same section; a table without one FAILS, however many other
   tables have theirs. Every strip is measured: its 15 tactic bars, a count of more than 0 techniques, marked as generated chrome so the
   completeness gate does not count its words, painted, and a "Navigator layer" button that, clicked, offers a .json file whose layer lists as
   many techniques as the strip counts. A report with no mapping table is NOT CHECKED, never a pass.
   Two controls serve the page with attack-coverage.js changed and require this row to FAIL: the script removed, and the strip of the LAST
   mapping table not drawn (a partial loss when the report has two or more tables). */
/* T-1082: the tactic names and aliases come from _data/attack_shapes.json, the same file the strip and the publish gate read. The page
   measurement stays independent of the strip's own parser (it takes the names, not the parser). Matching is lower-case, so an alias is
   listed by its key. */
/* (read near the top, inside the guarded path: T-1082 r1 F4) */
function attackTablesInPage(TACTICS) {
  function txt(n) { return (n.textContent || '').replace(/\s+/g, ' ').trim(); }
  function vis(e) { var r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden'; }
  var names = TACTICS.map(function (t) { return t.toLowerCase(); });
  function tactic(raw) {
    var t = String(raw || '').replace(/[\s\/|:]+$/, '').trim();
    if (!t) return false;
    if (names.indexOf(t.toLowerCase()) !== -1) return true;
    var parts = t.split('/');
    return parts.length > 1 && parts.some(function (p) { return names.indexOf(p.trim().toLowerCase()) !== -1; });
  }
  var ID = /\bT\d{4}(?:\.\d{3})?\b/;
  function grid(table) {
    var trs = [].slice.call(table.rows), m = [];
    trs.forEach(function (tr, ri) {
      if (!m[ri]) m[ri] = [];
      var col = 0;
      [].slice.call(tr.cells).forEach(function (c) {
        while (m[ri][col] !== undefined) col++;
        for (var y = 0; y < c.rowSpan; y++) { if (!m[ri + y]) m[ri + y] = []; for (var x = 0; x < c.colSpan; x++) m[ri + y][col + x] = txt(c); }
        col += c.colSpan;
      });
    });
    return m.slice(table.tHead ? table.tHead.rows.length : 0);
  }
  function judge(table) {
    var rows = grid(table), withId = 0, mapped = 0, ids = {}, idRows = 0;
    rows.forEach(function (cells) {
      var idx = -1;
      for (var i = 0; i < cells.length; i++) { if (ID.test(cells[i] || '')) { idx = i; break; } }
      if (idx === -1) return;
      withId++;
      var own = cells[idx], before = own.slice(0, own.search(ID)), ok = tactic(before);
      for (var j = idx - 1; j >= 0 && !ok; j--) ok = tactic(cells[j]);
      if (ok) { mapped++; (own.match(/\bT\d{4}(?:\.\d{3})?\b/g) || []).forEach(function (id) { ids[id] = 1; idRows++; }); }   /* T-0637 (p7): the technique IDs of the mapped rows, read here, so a moved Navigator layer is held to a count this row found itself */
    });
    return { withId: withId, mapped: mapped, ids: Object.keys(ids).length, idRows: idRows };
  }
  function label(table) {
    for (var n = table; n && n !== document.body; n = n.parentElement) {
      for (var p = n.previousElementSibling; p; p = p.previousElementSibling) { if (/^H[1-6]$/.test(p.tagName)) return txt(p).slice(0, 60); }
    }
    return '';
  }
  var blocks = [].slice.call(document.querySelectorAll('.hl-rv-source'));
  var tables = [].slice.call(document.querySelectorAll('.hl-rv-source table'));
  var strips = [].slice.call(document.querySelectorAll('.hl-attack')), used = [];
  var list = tables.map(function (t, i) {
    var j = judge(t), panel = t.closest('[role=tabpanel]');
    return { table: t, index: i + 1, label: label(t), panel: panel ? panel.id : null, rows: grid(t).length, withId: j.withId, mapped: j.mapped > 0, strip: null, heatFig: null, ids: j.ids, idRows: j.idRows };
  });
  /* T-0637 (p7): the figure placed directly before a table is its heat map when it is a technique heat map: the next table after the figure is that table (the placement row holds the same rule) */
  [].slice.call(document.querySelectorAll('figure.hl-fig--heat')).forEach(function (f) {
    var nx = tables.filter(function (t) { return !f.contains(t) && (f.compareDocumentPosition(t) & Node.DOCUMENT_POSITION_FOLLOWING); })[0];
    var hx = nx && list.filter(function (y) { return y.table === nx; })[0];
    if (hx) hx.heatFig = f;
  });
  /* T-0862.1: a strip that names its table (data-hl-attack-for, attack-coverage.js) pairs with that table only; a strip that names none (an older page, or a control's injected strip) pairs by
     position as before. Two mapping tables in one teardown put both strips above it, where position gave the first table the second table's strip. */
  list.filter(function (x) { return x.mapped; }).forEach(function (x) {
    var block = x.table.closest('.hl-rv-source'), best = null, own = x.table.getAttribute('data-hl-attack-id');
    strips.forEach(function (s) {
      if (used.indexOf(s) !== -1 || !block || !block.contains(s)) return;
      var sfor = s.getAttribute('data-hl-attack-for');
      if (sfor) { if (own && sfor === own) best = s; return; }
      if (best && best.getAttribute('data-hl-attack-for')) return;   /* the table's own strip wins over a positional one */
      if (s.compareDocumentPosition(x.table) & Node.DOCUMENT_POSITION_FOLLOWING) best = s;
    });
    if (best) { used.push(best); x.strip = best; }
  });
  return { blocks: blocks.length, list: list, strips: strips, unpaired: strips.length - used.length, tablesRead: tables.length, vis: vis, inline: !!document.querySelector('.hl-report-page.hl-figs-inline') };
}
var ATTACK_STRIP_EXPR = '(async function(){var T=(' + attackTablesInPage.toString() + ')(' + JSON.stringify(ATTACK_TACTICS) + ');' +
  /* T-0637 (p7): a table whose technique heat map is drawn above it (inline figures) has no strip; its Navigator layer button is measured on the heat map's source line instead, by the same click and the same download read */
  'async function dlOf(btn){var dl=null;if(btn){var cap=null,old=HTMLAnchorElement.prototype.click;HTMLAnchorElement.prototype.click=function(){cap={href:this.href,download:this.download};};' +
  'try{btn.click();}finally{HTMLAnchorElement.prototype.click=old;}' +
  'if(cap){try{var j=JSON.parse(await (await fetch(cap.href)).text());dl={file:cap.download,techniques:(j.techniques||[]).length,domain:j.domain||null};}catch(e){dl={file:cap.download,error:String(e)};}}else dl={error:"clicking the button offered no file"};}return dl;}' +
    /* T-0862.1: a loose button is one outside the heat map's source line that is not in another table's own strip (data-hl-attack-for naming a different table): that strip's button is its table's, not a stray copy of this one */
  'async function measureHeat(f,own){var src=f.querySelector(":scope > .hl-fig-src"),exp=src?[].slice.call(src.querySelectorAll(".hl-attack__export")):[],btn=exp[0]||null;' +
  'var loose=[].slice.call(document.querySelectorAll(".hl-attack__export")).filter(function(b){if(exp.indexOf(b)!==-1)return false;var st=b.closest(".hl-attack"),sf=st&&st.getAttribute("data-hl-attack-for");return !(sf&&own&&sf!==own);}).length;' +
  'return {exportCount:exp.length,exportVisible:btn?T.vis(btn):false,exportText:btn?btn.textContent.trim():null,download:await dlOf(btn),loose:loose};}' +
  'async function measure(st){var exp=[].slice.call(st.querySelectorAll(".hl-attack__export")),btn=exp[0]||null,dl=await dlOf(btn);' +
  'var cnt=(st.querySelector(".hl-attack__count")||{}).textContent||"",n=cnt.match(/(\\d+) techniques/);' +
  'return {chrome:st.hasAttribute("data-rv-chrome"),segs:st.querySelectorAll(".hl-attack__seg").length,techniques:n?Number(n[1]):0,count:cnt,visible:T.vis(st),' +
  'exportCount:exp.length,exportVisible:btn?T.vis(btn):false,exportText:btn?btn.textContent.trim():null,download:dl};}' +
  'var tables=[];for(var i=0;i<T.list.length;i++){var x=T.list[i];' +
  /* T-0500.1.11: a strip is drawn beside its mapping table, in whichever tab holds that table. A strip in a tab that is not selected is not painted,
     so the tab that holds the table is selected before its strip is measured (the old row measured every strip with the Attack chain tab open). */
  'if((x.strip||x.heatFig)&&x.panel&&location.hash!=="#"+x.panel){location.hash="#"+x.panel;await new Promise(function(r){setTimeout(r,300);});}' +
  'tables.push({index:x.index,label:x.label,panel:x.panel,rows:x.rows,withId:x.withId,mapped:x.mapped,ids:x.ids,idRows:x.idRows,strip:x.strip?await measure(x.strip):null,heat:x.heatFig?await measureHeat(x.heatFig,x.table.getAttribute("data-hl-attack-id")):null});}' +
  'return JSON.stringify({sourceBlocks:T.blocks,tablesRead:T.tablesRead,stripsOnPage:T.strips.length,unpaired:T.unpaired,inline:T.inline,tables:tables});})()';
function attackStripVerdict(m) {
  if (!m) return { notChecked: true, ok: false, detail: 'nothing was measured' };
  if (!m.sourceBlocks) return { notChecked: true, ok: false, detail: 'the page has no .hl-rv-source section, so there is no report text to read mapping tables from' };
  var want = (m.tables || []).filter(function (t) { return t.mapped; });
  var skipped = (m.tables || []).filter(function (t) { return !t.mapped && t.withId > 0; });
  var skipNote = skipped.length ? '; no strip expected for ' + skipped.map(function (t) { return 'table ' + t.index + (t.label ? ' (' + t.label + ')' : ''); }).join(', ') +
    ': it carries technique IDs but no row pairs one with an ATT&CK tactic, so attack-coverage.js maps nothing from it' : '';
  if (!want.length) return { notChecked: true, ok: false, noMapping: true, detail: 'no ATT&CK mapping table on this report (no row of the ' + m.tablesRead + ' source table(s) pairs a technique ID with an ATT&CK tactic), so no strip is expected' + skipNote };
  var why = [], parts = [];
  want.forEach(function (t) {
    var name = 'mapping table ' + t.index + (t.label ? ' (' + t.label + ')' : '') + (t.panel ? ' in ' + t.panel : '');
    var s = t.strip;
    if (m.inline && t.heat) {
      /* T-0637 (p7, Joseph 2026-11-16, 3b): the heat map above this table shows what the coverage strip shows, so no strip is drawn for it; its Navigator layer button is on the heat map's source line, and works. */
      var h = t.heat, hw = [];
      if (s) hw.push('a coverage strip is still drawn above the heat map that shows the same thing');
      if (h.exportCount !== 1) hw.push(h.exportCount ? h.exportCount + ' Navigator layer buttons on the heat map\'s source line (1 expected)' : 'has no Navigator layer button on its heat map\'s source line');
      else {
        if (!/Navigator layer/.test(h.exportText || '')) hw.push('the download button reads ' + JSON.stringify(h.exportText));
        if (!h.exportVisible) hw.push('the Navigator layer button is not painted');
        if (!h.download || h.download.error) hw.push('the Navigator layer button offered no usable file (' + (h.download ? h.download.error : 'no result') + ')');
        else if (!/\.json$/.test(h.download.file || '') || !(h.download.techniques > 0)) hw.push('the download is ' + JSON.stringify(h.download.file) + ' with ' + h.download.techniques + ' technique(s) in its layer');
        else if (t.ids > 0 && (h.download.techniques < t.ids || h.download.techniques > t.idRows)) hw.push('the download lists ' + h.download.techniques + ' techniques, the table has ' + t.ids + ' distinct technique IDs on ' + t.idRows + ' mapped rows');
      }
      if (h.loose) hw.push(h.loose + ' further Navigator layer button(s) are drawn outside the heat map\'s source line');
      hw.forEach(function (x) { why.push(name + ': ' + x); });
      parts.push('table ' + t.index + ': heat map, no strip, Navigator layer on its source line' + (h.download && h.download.file ? ', download ' + h.download.file + ' with ' + h.download.techniques : ''));
      return;
    }
    if (!s) { why.push(name + ' has no coverage strip (' + m.stripsOnPage + ' strip(s) on the page for ' + want.length + ' mapping table(s))'); return; }
    var w = [];
    if (!s.chrome) w.push('the strip is not marked data-rv-chrome, so the completeness gate would count its words as report text');
    if (s.segs !== 15) w.push('the strip has ' + s.segs + ' tactic bars (15 expected)');
    if (!(s.techniques > 0)) w.push('the strip counts ' + s.techniques + ' techniques (' + JSON.stringify(s.count) + ')');
    if (!s.visible) w.push('the strip is not painted');
    if (s.exportCount !== 1) w.push(s.exportCount + ' Navigator layer buttons in the strip (1 expected)');
    else {
      if (!/Navigator layer/.test(s.exportText || '')) w.push('the download button reads ' + JSON.stringify(s.exportText));
      if (!s.exportVisible) w.push('the Navigator layer button is not painted');
      if (!s.download || s.download.error) w.push('the Navigator layer button offered no usable file (' + (s.download ? s.download.error : 'no result') + ')');
      else if (!/\.json$/.test(s.download.file || '') || !(s.download.techniques > 0)) w.push('the download is ' + JSON.stringify(s.download.file) + ' with ' + s.download.techniques + ' technique(s) in its layer');
      else if (s.download.techniques !== s.techniques) w.push('the strip counts ' + s.techniques + ' techniques but its download lists ' + s.download.techniques);
    }
    w.forEach(function (x) { why.push(name + ': ' + x); });
    parts.push('table ' + t.index + ': ' + s.segs + ' bars, ' + s.techniques + ' techniques' + (s.download && s.download.file ? ', download ' + s.download.file + ' with ' + s.download.techniques : ''));
  });
  var have = want.filter(function (t) { return t.strip || (m.inline && t.heat); }).length;
  return { notChecked: false, ok: why.length === 0, why: why,
    detail: have + ' strip(s) for ' + want.length + ' mapping table(s) (' + m.tablesRead + ' source table(s) read; ' + m.stripsOnPage + ' strip(s) on the page, ' + m.unpaired + ' with no mapping table of their own): ' + parts.join('; ') + skipNote + (why.length ? '; ' + why.join('; ') : '') };
}
/* The partial-loss control's verdict (T-1099), pure so it is testable. The copy skips the LAST mapping table, so the row must FAIL, every
   line it gives must name that table (a line about another table means the row blamed the wrong element), and one of the lines must be the
   loss itself: no strip, or no Navigator layer button. It used to demand exactly one line. That held while every table drew a strip, but
   on a table whose technique heat map sits above it (T-0637 p7) the skipped table is left with no button on the heat map's source line AND
   no data-hl-attack-id, so the first table's strip button has nothing to pair against and is also counted as drawn outside the source line:
   two lines, both about the last table, both true. */
function lastStripLossOk(pv, pm) {
  if (!pv || pv.ok || !pv.why || !pv.why.length) return false;
  var mapped = ((pm && pm.tables) || []).filter(function (t) { return t.mapped; });
  if (!mapped.length) return false;
  var last = mapped[mapped.length - 1];
  var prefix = 'mapping table ' + last.index;
  var namesLast = pv.why.every(function (w) { return w.indexOf(prefix + ' ') === 0 || w.indexOf(prefix + ':') === 0; });
  return namesLast && pv.why.some(function (w) { return /has no coverage strip|has no Navigator layer button/.test(w); });
}
function attackStripControlHtml(html) {
  var out = String(html).replace(/<script\b[^>]*attack-coverage\.js[^>]*><\/script>/, '');
  return out === html ? null : out;
}
async function attackStripRows(page, url, html) {
  var name = 'every ATT&CK mapping table has its coverage strip beside it, in whichever tab holds the table, with a working Navigator layer download (an inline page that draws the technique heat map above the table draws no strip there: the heat map\'s source line carries the button)';
  /* T-0500.1.11: the strip is drawn next to the report's ATT&CK mapping table, in the Attack chain tab when the page builds one and in
     whichever tab holds that table otherwise (a one-tab report: the Overview, as the gate has always measured it). The page is opened
     on a tab it built; asking for #tab-chain on a page without one selected nothing. */
  var stripTab = hasTab('chain') ? 'chain' : firstTab();
  var states = [[1280, 900], [390, 844]];
  /* T-0721 P4d: a vulnerability research report has no ATT&CK mapping table by definition. When the page is that kind and the read of its source tables finds none,
     the strip rows and their three controls have nothing to measure and are NOT APPLICABLE, with the count of tables read; a vulnerability research report that
     did carry such a table runs every row below as a threat report does. */
  if (isVulnKind()) {
    await setViewport(page, 1280, 900);
    if (await gotoAndWait(page, url + '#tab-' + stripTab)) {
      await CDP.sleep(250);
      var v0 = attackStripVerdict(JSON.parse(await page.evaluate(ATTACK_STRIP_EXPR)));
      if (v0.noMapping) {
        var why0 = 'a vulnerability research report has no ATT&CK mapping table by definition, and none was found: ' + v0.detail;
        states.forEach(function (st) { notApplicableRow(st[0] + 'x' + st[1] + ': ' + name, why0); });
        ['control: the strip row FAILS on a copy of the page without attack-coverage.js',
         'control: the strip row FAILS on a copy of the page that does not draw the strip of the last mapping table',
         'control: the strip row FAILS on a copy of the page whose strips are hidden, in the tab that holds each mapping table'].forEach(function (cn) { notApplicableRow(cn, why0); });
        await restoreReportPage(page, url);
        return;
      }
    }
  }
  for (var i = 0; i < states.length; i++) {
    await setViewport(page, states[i][0], states[i][1]);
    var label = states[i][0] + 'x' + states[i][1] + ': ' + name;
    if (!(await gotoAndWait(page, url + '#tab-' + stripTab))) { check('NOT CHECKED: ' + label, false, 'the tab controller never built, so nothing was measured'); continue; }
    await CDP.sleep(250);
    var v = attackStripVerdict(JSON.parse(await page.evaluate(ATTACK_STRIP_EXPR)));
    if (v.notChecked) check('NOT CHECKED: ' + label, false, v.detail);
    else check(label, v.ok, v.detail);
  }
  /* The control: the same page with attack-coverage.js removed. The row above must FAIL on it, or the row cannot see a missing strip.
     T-0842 R6-03: a page without the tag records its own NOT CHECKED and the controls BELOW still run -- the moment the tag disappears
     from the layout is exactly the moment they are worth the most, and each already guards its own "cannot build" case. */
  var cname = 'control: the strip row FAILS on a copy of the page without attack-coverage.js';
  var ctl = attackStripControlHtml(html);
  if (!ctl) { check('NOT CHECKED: ' + cname, false, 'the fetched page has no attack-coverage.js script tag to remove, so there is no strip to take away'); }
  else {
    var cpath = new URL(url).pathname + '__no-attack-strip/';
    var csrv = await SERVER.start({ [cpath]: ctl }, { root: ROOT, base: BASE });
    try {
      await setViewport(page, 1280, 900);
      /* T-0913 A5: a control copy whose tab controller never built records its own NOT CHECKED and the controls BELOW still run (the same remedy as the missing tag above). */
      if (!(await gotoAndWait(page, csrv.origin + cpath + '#tab-' + stripTab))) check('NOT CHECKED: ' + cname, false, 'the tab controller never built on the control copy');
      else {
        await CDP.sleep(250);
        var cv = attackStripVerdict(JSON.parse(await page.evaluate(ATTACK_STRIP_EXPR)));
        if (cv.notChecked) check('NOT CHECKED: ' + cname, false, cv.detail);
        else check(cname, !cv.ok && /has no coverage strip|has no Navigator layer button/.test(cv.why.join(' ')), 'the row said: ' + (cv.ok ? 'PASS (it cannot see a missing strip)' : cv.why.join('; ')));
      }
    } finally {
      csrv.close();
    }
  }
  /* The partial-loss control (review F3): the strip of the LAST mapping table is not drawn and every other strip is. With two or more
     mapping tables this is a partial loss, the case a row that measured only the first strip could not see; with one it is the same
     total loss as above. The row must name the table that lost its strip. */
  var pname = 'control: the strip row FAILS on a copy of the page that does not draw the strip of the last mapping table';
  var partial = mutatedTabsScript([MUT_DROP_LAST_STRIP], 'attack-coverage.js');
  if (!partial) { check('NOT CHECKED: ' + pname, false, 'attack-coverage.js no longer contains the text the control changes (' + MUT_DROP_LAST_STRIP[0] + '), so no copy could be built'); }
  else {
    var ppath = new URL(url).pathname + '__last-strip-lost/';
    var psrv = await SERVER.start({ [ppath]: html }, { root: ROOT, base: BASE, files: { '/assets/js/attack-coverage.js': partial } });
    try {
      await setViewport(page, 1280, 900);
      if (!(await gotoAndWait(page, psrv.origin + ppath + '#tab-' + stripTab))) check('NOT CHECKED: ' + pname, false, 'the tab controller never built on the control copy');
      else {
        await CDP.sleep(250);
        var pm = JSON.parse(await page.evaluate(ATTACK_STRIP_EXPR));
        var pv = attackStripVerdict(pm);
        var expectedN = (pm.tables || []).filter(function (t) { return t.mapped; }).length;
        if (pv.notChecked) check('NOT CHECKED: ' + pname, false, pv.detail);
        else check(pname, lastStripLossOk(pv, pm), 'the report has ' + expectedN + ' mapping table(s); the row said: ' + (pv.ok ? 'PASS (it cannot see a lost strip)' : pv.why.join('; ')));
      }
    } finally {
      psrv.close();
    }
  }
  /* T-0500.1.11: the row selects the tab that holds each mapping table, so a strip hidden in its own tab must still FAIL it. This copy hides
     every strip with one rule; the row must name each mapping table's strip as not painted. A row that measured only the strips of the open
     tab, or that never opened the holding tab, would pass here for a table in a tab it did not open. */
  var hname = 'control: the strip row FAILS on a copy of the page whose strips are hidden, in the tab that holds each mapping table';
  var hidden = String(html).replace('</head>', '<style>.hl-attack{display:none !important} .hl-fig-src > .hl-attack__export{display:none !important}</style></head>');   /* the second rule hides a Navigator layer button moved onto a heat map (T-0637 p7) */
  if (hidden === String(html)) check('NOT CHECKED: ' + hname, false, 'the fetched page has no </head> to put the hiding rule in front of, so no copy could be built');
  else {
    var hpath = new URL(url).pathname + '__strips-hidden/';
    var hsrv = await SERVER.start({ [hpath]: hidden }, { root: ROOT, base: BASE });
    try {
      await setViewport(page, 1280, 900);
      if (!(await gotoAndWait(page, hsrv.origin + hpath + '#tab-' + stripTab))) check('NOT CHECKED: ' + hname, false, 'the tab controller never built on the control copy');
      else {
        await CDP.sleep(250);
        var hm = JSON.parse(await page.evaluate(ATTACK_STRIP_EXPR));
        var hv = attackStripVerdict(hm);
        var wantN = (hm.tables || []).filter(function (t) { return t.mapped; }).length;
        var namedSet = {}; if (!hv.notChecked) (hv.why || []).forEach(function (x) { var mt = /not painted/.test(x) && x.match(/^mapping table \d+/); if (mt) namedSet[mt[0]] = 1; });
        var named = Object.keys(namedSet).length;   /* one per mapping table, whether its strip or its heat map's button was hidden */
        if (hv.notChecked) check('NOT CHECKED: ' + hname, false, hv.detail);
        else check(hname, !hv.ok && named === wantN, 'the report has ' + wantN + ' mapping table(s); the row named ' + named + ' table(s) whose strip or Navigator layer button is not painted: ' + (hv.ok ? 'PASS (it cannot see a hidden strip)' : hv.why.slice(0, 2).join('; ')));
      }
    } finally {
      hsrv.close();
    }
  }
  /* T-0637 (p7, 3b): on an inline page that draws a technique heat map above a mapping table the strip is not drawn. The control draws one back, above that heat map, on the page itself; the row must FAIL and say so.
     A page that draws no heat map has nothing to put a strip above, so it has no such control (it keeps its strips, and the rows above measure them). */
  var sname = 'control: the strip row FAILS on a copy of the page where a coverage strip is drawn back above the technique heat map';
  await setViewport(page, 1280, 900);
  if (await gotoAndWait(page, url + '#tab-' + stripTab)) {
    await CDP.sleep(250);
    var added = await page.json('(function(){var f=document.querySelector(".hl-figs-inline figure.hl-fig--heat");if(!f)return false;var s=document.createElement("div");s.className="hl-attack";s.setAttribute("data-rv-chrome","");s.innerHTML="<div class=\\"hl-attack__head\\"><span class=\\"hl-attack__count\\">1 techniques</span></div>";f.parentNode.insertBefore(s,f);return true;})()');
    if (added) {
      var sv = attackStripVerdict(JSON.parse(await page.evaluate(ATTACK_STRIP_EXPR)));
      if (sv.notChecked) check('NOT CHECKED: ' + sname, false, sv.detail);
      else check(sname, !sv.ok && /a coverage strip is still drawn above the heat map/.test((sv.why || []).join(' ')), 'the row said: ' + (sv.ok ? 'PASS (it cannot see a strip above the heat map)' : sv.why.join('; ')));
    }
  }
  await restoreReportPage(page, url);
}

/* T-0500.1.9: two controls for the rows that decide what the page builds and what each view shows. Each serves the page with ONE change
   to hl-report-tabs.js (page-server `files`) and requires the row under test to FAIL on it. The mutations are exact text; if the script
   no longer contains that text the control is NOT CHECKED, never a pass, because a control that mutated nothing proves nothing.
     1. every tab is built whether or not it holds a section (the old behaviour), on a page whose timeline sections are moved to the Attack
        chain tab, so the Timeline tab is empty: the "no tab without a section" row must FAIL, and PASS on the same page with the real script.
     2. every view's notice is dropped and its summary line replaced: the card verdict must FAIL for every tab, whether the report has the
        view's table (a figure that does not reconcile) or lacks it (no "View unavailable" notice). */
var TABS_SCRIPT_PATH = '/assets/js/hl-report-tabs.js';
var MUT_FORCE_TABS = ['var present = ALL_TOKENS.map(function (t) { return sections.some(function (s) { return s.token === t; }); });',
  'var present = ALL_TOKENS.map(function () { return true; });'];
var MUT_NO_NOTICE = ["function missing(parent, need) { make('p', 'hl-rv-unavailable', 'View unavailable: needs ' + need + '. The full report follows.', parent); }",
  'function missing(parent, need) { }'];
/* the strip of the last mapping table is never drawn (attack-coverage.js init loops over every mapping table) */
var MUT_DROP_LAST_STRIP = ['findMappingTables(body).forEach(function (table) {', 'findMappingTables(body).slice(0, -1).forEach(function (table) {'];
/* label thinning off: every axis label is kept, so 25 dates cannot be 25 non-overlapping labels */
/* the strip switched off: an inline page falls back to the date-axis lanes (the control for the strip rows) */
var MUT_NO_STRIP = ["if (inline) { var st = drawStrip(horizontal, rows, lanes, show);", "if (false) { var st = drawStrip(horizontal, rows, lanes, show);"];
/* the strip's slots shrunk to 20 px with no widening: markers 44 px wide then overlap (the control for the 25-date strip row) */
var MUT_TIGHT_STRIP = ["var STRIP = { pitch: 44, min: 4, k: 6, labelFrom: 6, edge: 4 };", "var STRIP = { pitch: 20, min: 0, k: 0, labelFrom: 6, edge: 0 };"];
var MUT_NO_THIN = ['if (box.left < last + 6) n.hidden = true; else { last = box.right; drawn++; }', '{ last = box.right; drawn++; }'];
function thinExpr(fw) {
  return '(function(){var e=document.querySelector("#tab-' + chronTab() + ' .hl-rv-axis");if(!e)return {width:' + fw + ',missing:true};' +
    'var boxes=[].slice.call(e.children).filter(function(n){return !n.hidden;}).map(function(n){return n.getBoundingClientRect();});' +
    'return {width:' + fw + ',candidates:Number(e.dataset.candidates),drawn:Number(e.dataset.drawn),' +
    'overlaps:boxes.filter(function(x,i){return boxes.some(function(y,j){return j>i&&x.left<y.right&&x.right>y.left;});}).length};})()';
}
function thinOk(x) { return x.candidates === 25 && x.drawn > 0 && x.drawn < 25 && x.overlaps === 0; }
/* every table the layout reads loses its last data row before any view is built, so each view, its summary and Overview's tiles shrink TOGETHER
   and agree with each other; the source tables in the article are untouched. A check that compares a view with itself passes this. */
var MUT_DROP_SOURCE_ROW = ['function find(tok, required) {', 'models.forEach(function (m) { if (m.rows.length > 1) m.rows = m.rows.slice(0, -1); }); function find(tok, required) {'];
/* The fetched page with one data cell removed from the last row of the first source table that a view reads (a table whose headers match
   a shape the report HAS), so the table is irregular and the layout cannot read it. Returns the page and the candidate's place, or null. */
/* A victim table and a procedure table, injected ahead of the first tab section, for the two source-table controls when the report has no
   table of its own that a view reads (the controls need a source row to drop and a row to shorten; a report without them cannot show
   either control, and a control that cannot run must not turn a clean report into a NOT CHECKED). Returns null with no tab section to
   inject before. */
function controlFixtureHtml(html) {
  var str = String(html);
  var m = /<h2\b[^>]*class="[^"]*\bhl-tab-[a-z]+[^"]*"[^>]*>/.exec(str);
  if (!m) return null;
  var tr = function (cells) { return '<tr>' + cells.map(function (c) { return '<td>' + c + '</td>'; }).join('') + '</tr>'; };
  var block = '<h2 id="hl-gate-fixture-victims" class="hl-tab-victims">Fixture victims (injected by the gate)</h2>' +
    '<table><thead><tr><th>Organisation</th><th>Grade</th></tr></thead><tbody>' + tr(['Fixture A', 'ACCESS SHOWN']) + tr(['Fixture B', 'REACHED']) + tr(['Fixture C', 'LISTED']) + '</tbody></table>' +
    '<h2 id="hl-gate-fixture-chain" class="hl-tab-chain">Fixture procedures (injected by the gate)</h2>' +
    '<table><thead><tr><th>Tactic / Technique</th><th>Name</th><th>Status</th><th>Conf.</th><th>Scope</th></tr></thead><tbody>' +
    tr(['Execution / T1059.001', 'Fixture one', 'OBSERVED', 'HIGH', 'fixture']) + tr(['Discovery / T1082', 'Fixture two', 'INFERRED', 'LOW', 'fixture']) + tr(['Discovery / T1083', 'Fixture three', 'OBSERVED', 'HIGH', 'fixture']) + '</tbody></table>';
  return str.slice(0, m.index) + block + str.slice(m.index);
}
function irregularTableCandidates(html, shapes) {
  var out = [], blocks = String(html).match(/<table[\s\S]*?<\/table>/g) || [];
  blocks.forEach(function (block, i) {
    var tb = /<tbody>[\s\S]*<\/tbody>/i.exec(block);
    if (!tb || !/<tr[\s\S]*?<td/i.test(tb[0])) return;
    var heads = (block.match(/<th[^>]*>[\s\S]*?<\/th>/g) || []).map(function (h) { return h.replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim(); });
    var tokens = Object.keys(SHAPE_SPECS).filter(function (t) {
      return (!shapes || (shapes[t] && shapes[t].shape)) && SHAPE_SPECS[t].every(function (re) { return heads.some(function (h) { return re.test(h); }); });
    });
    if (tokens.length) out.push({ blockIndex: i, tokens: tokens, heads: heads });
  });
  return out;
}
function irregularTableHtml(html, candidate) {
  var n = -1;
  return String(html).replace(/<table[\s\S]*?<\/table>/g, function (block) {
    n++;
    if (n !== candidate.blockIndex) return block;
    return block.replace(/<tbody>[\s\S]*<\/tbody>/i, function (tb) {
      var rows = tb.match(/<tr[\s\S]*?<\/tr>/g) || [];
      var last = rows[rows.length - 1];
      var cut = last.replace(/<td[^>]*>(?:(?!<td)[\s\S])*?<\/td>(?![\s\S]*<td)/, '');
      return tb.replace(last, cut);
    });
  });
}
var MUT_BAD_LINE = ['line.textContent = builders[t](body);', "builders[t](body); line.textContent = 'x';"];
var MUT_IGNORE_FLAG = ["var inline = !!(page && page.classList.contains('hl-figs-inline'));", 'var inline = false;'];   /* T-0637 */
function mutatedTabsScript(mutations, file) {
  var src;
  try { src = fs.readFileSync(path.join(ROOT, 'assets', 'js', file || 'hl-report-tabs.js'), 'utf8'); } catch (e) { return null; }
  var out = src;
  for (var i = 0; i < mutations.length; i++) {
    if (out.indexOf(mutations[i][0]) === -1) return null;
    out = out.split(mutations[i][0]).join(mutations[i][1]);
  }
  return out;
}
/* What a view drew, for the card verdict: its summary line, the count of its primary elements, its notice, the first-column text of
   each row it drew (for the views that draw their source table) and, for Overview, every tile's value. */
var IDENT_SEL = {
  victims: '.hl-rv-victim-card > h3',
  attribution: '#hypotheses tbody tr td:first-child',
  indicators: '.hl-rv-chips li code',
  confidence: '#judgments tbody tr td:first-child'
};
function viewFactsExpr(tokens) {
  return '(function(tokens){var P=' + JSON.stringify(TAB_PRIMARY) + ',I=' + JSON.stringify(IDENT_SEL) + ';function tx(e){return (e.textContent||"").replace(/\\s+/g," ").trim();}' +
    'return tokens.map(function(t){var b=document.getElementById("hl-rv-view-"+t);var n=b?b.querySelector(".hl-rv-unavailable"):null;' +
    'var s=document.querySelector("#tab-"+t+" .hl-rv-view-summary p");var sel=P[t];var c=0;try{c=document.querySelectorAll("#tab-"+t+" "+sel).length;}catch(e){}' +
    'var ids=null;if(I[t]){ids=[].slice.call(document.querySelectorAll("#tab-"+t+" "+I[t])).map(tx);}' +
    'var tiles=t==="overview"?[].slice.call(document.querySelectorAll("#tab-overview .hl-rv-tile strong")).map(tx):null;' +
    'var tileTexts=t==="overview"?[].slice.call(document.querySelectorAll("#tab-overview .hl-rv-tile")).map(tx):null;' +
    'var attack=null;if(t==="chain"){var rows=[].slice.call(document.querySelectorAll("#tab-chain #procedures tbody tr td:first-child"));var u=document.querySelector("#hl-rv-view-chain .hl-rv-unstated");attack={count:rows.length,ids:rows.map(tx),unstated:u?tx(u):null};}' +
    'var printed=t===' + JSON.stringify(chronTab()) + '?document.querySelectorAll("#hl-rv-view-' + chronTab() + ' #chronology tbody tr").length:null;' +
    'return {token:t,line:s?s.textContent.trim():"",count:c,notice:n?n.textContent.trim():null,ids:ids,tiles:tiles,tileTexts:tileTexts,attack:attack,printed:printed};});})(' + JSON.stringify(tokens) + ')';
}
/* The card verdict for one view from one page measurement: the SOURCE expectation (SHAPES[token]) plus what the view drew. */
function cardVerdict(info, fact) {
  var src = Object.assign({}, info || {}, { drawnIds: fact.ids, drawnTiles: fact.tiles, drawnTileTexts: fact.tileTexts, drawnAttack: fact.attack, drawnPrinted: fact.printed });
  return viewShapeVerdict(fact.token, info ? info.shape : true, fact.line, fact.count, fact.notice, src);
}
async function tabControlRows(page, url, html) {
  var nameA = 'control: the "no tab without a section" row FAILS on a copy of the page whose script builds every tab, and PASSES on the same page with the real script';
  var nameB = 'control: the card row FAILS for every view on a copy of the page whose views lose their notice and their figure';
  await setViewport(page, 1280, 900);
  var forced = mutatedTabsScript([MUT_FORCE_TABS]);
  if (!forced) check('NOT CHECKED: ' + nameA, false, 'hl-report-tabs.js no longer contains the text the control changes (' + MUT_FORCE_TABS[0].slice(0, 60) + '...), so no copy could be built');
  else {
    var KT = kindTabs();   /* T-0721 P4d: the threat control moves the timeline sections to chain; the vulnerability research control moves the disclosure sections to method */
    var moved = String(html).replace(new RegExp('hl-tab-' + KT.emptyFrom, 'g'), 'hl-tab-' + KT.emptyTo);
    var cpath = new URL(url).pathname + '__empty-tab-control/';
    var forcedSrv = await SERVER.start({ [cpath]: moved }, { root: ROOT, base: BASE, files: { [TABS_SCRIPT_PATH]: forced } });
    var realSrv = await SERVER.start({ [cpath]: moved }, { root: ROOT, base: BASE });
    try {
      var tabsOf = async function (origin) {
        if (!(await gotoAndWait(page, origin + cpath))) return null;
        return await page.json(TAB_SECTIONS_EXPR);
      };
      var onForced = await tabsOf(forcedSrv.origin), onReal = await tabsOf(realSrv.origin);
      if (!onForced || !onReal) check('NOT CHECKED: ' + nameA, false, 'the tab controller never built on a control copy');
      else {
        var fv = emptyTabsVerdict(onForced), rv = emptyTabsVerdict(onReal);
        var fired = !fv.ok && new RegExp('empty: .*' + KT.emptyFrom).test(fv.detail);
        check(nameA, fired && rv.ok, 'forced copy: ' + (fv.ok ? 'PASS (the row cannot see an empty tab)' : fv.detail) + ' | real script, ' + KT.emptyFrom + ' sections moved to ' + KT.emptyTo + ': ' + rv.detail);
      }
    } finally { forcedSrv.close(); realSrv.close(); }
  }
  if (INLINE) {
    /* T-0637: the three card controls below break the cards of the dashboard, which an inline page does not build (they would "fail" on a page with no cards at all, for the wrong reason). Their inline counterpart:
       on a copy of the page whose script ignores the flag the band comes back and the figures do not, and the placement row must FAIL. */
    var nameI = 'control: the placement row FAILS on a copy of the page whose script ignores figures: inline (the band is built, the figures are not)';
    var ignoring = mutatedTabsScript([MUT_IGNORE_FLAG]);
    if (!ignoring) check('NOT CHECKED: ' + nameI, false, 'hl-report-tabs.js no longer contains the text the control changes (' + MUT_IGNORE_FLAG[0].slice(0, 60) + '...), so no copy could be built');
    else if (!SHAPES) check('NOT CHECKED: ' + nameI, false, 'the report\'s table shapes were not read, so what the page should draw is not known');
    else {
      var ipath0 = new URL(url).pathname + '__ignore-flag-control/';
      var isrv0 = await SERVER.start({ [ipath0]: html }, { root: ROOT, base: BASE, files: { [TABS_SCRIPT_PATH]: ignoring } });
      try {
        if (!(await gotoAndWait(page, isrv0.origin + ipath0))) check('NOT CHECKED: ' + nameI, false, 'the tab controller never built on the control copy');
        else {
          var iv0 = inlinePlacementVerdict(await page.json(inlineExpr()), SHAPES);
          check(nameI, iv0.ok === false && !iv0.notChecked, iv0.ok === false ? 'FAILS as designed: ' + iv0.detail.slice(0, 300) : 'the control did NOT fire: ' + iv0.detail);
        }
      } finally { isrv0.close(); }
    }
    await restoreReportPage(page, url);
    return;
  }
  if (isVulnKind()) {
    /* T-0721 P4d: the card controls below read the threat views (victims, chain, attribution, indicators); a vulnerability research page in the dashboard layout
       (figures: dashboard, which is not the default) has no reading of its own tabs here, so one NOT CHECKED row says so rather than three rows judged on the wrong vocabulary. */
    check('NOT CHECKED: the dashboard-layout card controls (figures: dashboard) on a vulnerability research report', false, 'the card rows and their controls read the threat views and have no reading of the vulnerability research tabs; this kind is gated in the inline layout, the default, and this page is the dashboard layout');
    await restoreReportPage(page, url);
    return;
  }
  var broken = mutatedTabsScript([MUT_NO_NOTICE, MUT_BAD_LINE]);
  if (!broken) check('NOT CHECKED: ' + nameB, false, 'hl-report-tabs.js no longer contains the text the control changes, so no broken copy could be built');
  else if (!SHAPES) check('NOT CHECKED: ' + nameB, false, 'the report\'s table shapes were not read, so what each view should show is not known');
  else {
    var bpath = new URL(url).pathname + '__broken-views-control/';
    var bsrv = await SERVER.start({ [bpath]: html }, { root: ROOT, base: BASE, files: { [TABS_SCRIPT_PATH]: broken } });
    try {
      if (!(await gotoAndWait(page, bsrv.origin + bpath))) check('NOT CHECKED: ' + nameB, false, 'the tab controller never built on the broken copy');
      else {
        var facts = await page.json(viewFactsExpr(liveTokens()));
        var held = [], missed = [];
        facts.forEach(function (f) {
          var info = SHAPES[f.token];
          var v = cardVerdict(info, f);
          (v.ok || v.notChecked ? missed : held).push(f.token + (info && info.shape ? ' (table present)' : ' (table absent)'));
        });
        check(nameB, missed.length === 0 && held.length === facts.length,
          held.length + ' of ' + facts.length + ' views failed the card verdict on the broken copy: ' + held.join(', ') + (missed.length ? '; PASSED although broken: ' + missed.join(', ') : ''));
      }
    } finally { bsrv.close(); }
  }

  /* The two source-table controls below need a table to drop a row from and a table to shorten. A report that has such tables is tested on
     its own; a report that has none (a plain draft with no victim, procedure or other view table) is tested on a victim and a procedure
     table the gate injects, and the row names are marked, so a clean report is neither NOT CHECKED nor a pass without a measurement. */
  var ownLoss = !!SHAPES && TAB_TOKENS.some(function (t) { return SHAPES[t] && (SHAPES[t].shape || t === 'chain' && SHAPES.chain.attack && SHAPES.chain.attack.shape) && (t === 'overview' ? SHAPES.overview.attackRows > 1 : t === 'chain' ? SHAPES.chain.rows > 1 || SHAPES.chain.attack && SHAPES.chain.attack.rows > 1 : SHAPES[t].rows > 1); });
  var ownCands = SHAPES ? irregularTableCandidates(html, SHAPES) : [];
  var injectedHtml = (ownLoss && ownCands.length) ? null : controlFixtureHtml(html);
  var lossHtml = ownLoss ? html : injectedHtml, lossNote = ownLoss ? '' : ' (on a victim and a procedure table the gate injected: the report has no table of its own whose view has two or more rows)';
  var irrHtml = ownCands.length ? html : injectedHtml, irrCands = ownCands.length ? ownCands : (injectedHtml ? irregularTableCandidates(injectedHtml, null) : []);
  var irrNote = ownCands.length ? '' : ' (on a table the gate injected: the report has no table of its own that a view reads)';

  /* Review F2 (sitefix3): the views are checked against the SOURCE table, not against themselves. This copy drops the last data row of
     every table the layout reads before a view is built, so each view, its summary line and Overview's tiles agree with each other and are
     one row short of the article. The card verdict must FAIL for every view whose source table has two or more rows (and for Overview
     when the procedure table has two or more); the unmutated page passes the same rows. */
  var nameC = 'control: the card row FAILS for every view that has two or more source rows on a copy of the page that drops the last source row from each view and its summary' + lossNote;
  var lossy = mutatedTabsScript([MUT_DROP_SOURCE_ROW]);
  if (!lossy) check('NOT CHECKED: ' + nameC, false, 'hl-report-tabs.js no longer contains the text the control changes (' + MUT_DROP_SOURCE_ROW[0] + '), so no copy could be built');
  else if (!lossHtml) check('NOT CHECKED: ' + nameC, false, 'the report has no table a view reads with two or more rows and the fetched page has no tab section to inject one before');
  else {
    var lpath = new URL(url).pathname + '__source-row-loss-control/';
    var lsrv = await SERVER.start({ [lpath]: lossHtml }, { root: ROOT, base: BASE, files: { [TABS_SCRIPT_PATH]: lossy } });
    try {
      if (!(await gotoAndWait(page, lsrv.origin + lpath))) check('NOT CHECKED: ' + nameC, false, 'the tab controller never built on the control copy');
      else {
        /* the source tables are the article's own and the mutation leaves them alone, so the expectation is read from this very page */
        var lshapes = await page.json(shapesExpr());
        var lbuilt = await page.json(TAB_SECTIONS_EXPR);
        var lfacts = await page.json(viewFactsExpr(lbuilt.map(function (t) { return t.token; })));
        var applies = [], caught = [], uncaught = [];
        lfacts.forEach(function (f) {
          var info = lshapes[f.token];
          var attackRows = f.token === 'chain' && info && info.attack && info.attack.shape ? info.attack.rows : 0;
          if (!info || !info.shape && !attackRows) return;
          var qualifies = f.token === 'overview' ? info.attackRows > 1 : f.token === 'chain' ? info.rows > 1 || attackRows > 1 : info.rows > 1;
          if (!qualifies) return;
          applies.push(f.token);
          var v = cardVerdict(info, f);
          (!v.ok && !v.notChecked ? caught : uncaught).push(f.token);
        });
        if (!applies.length) check('NOT CHECKED: ' + nameC, false, 'no view of the control page reads a table with two or more rows, so there is no source row to drop');
        else check(nameC, uncaught.length === 0, caught.length + ' of ' + applies.length + ' views failed on the copy that lost a source row: ' + caught.join(', ') + (uncaught.length ? '; PASSED although a source row was lost: ' + uncaught.join(', ') : ''));
      }
    } finally { lsrv.close(); }
  }

  /* Review F1 (sitefix3): a table the report HAS whose rows are irregular is a FAIL, not a "missing" view. This copy removes one data
     cell from the last row of a source table a view reads, so the layout cannot read the table and shows its "view unavailable" notice. The
     card verdict must FAIL for that view and name the table; the same report with its table intact does not. */
  var nameD = 'control: the card row FAILS on a copy of the page whose source table has a short row, though the view shows the "unavailable" notice' + irrNote;
  if (!irrHtml || !irrCands.length) check('NOT CHECKED: ' + nameD, false, 'the report has no table with data rows that a view reads and the fetched page has no tab section to inject one before');
  else {
    var result = null, tried = 0;
    for (var ci = 0; ci < Math.min(irrCands.length, 3) && !(result && result.hit); ci++) {
      tried++;
      var ipath = new URL(url).pathname + '__irregular-table-control' + ci + '/';
      var isrv = await SERVER.start({ [ipath]: irregularTableHtml(irrHtml, irrCands[ci]) }, { root: ROOT, base: BASE });
      try {
        if (!(await gotoAndWait(page, isrv.origin + ipath))) { result = { hit: false, why: 'the tab controller never built on the control copy' }; continue; }
        var ishapes = await page.json(shapesExpr());
        var ibuilt = await page.json(TAB_SECTIONS_EXPR);
        var ifacts = await page.json(viewFactsExpr(ibuilt.map(function (t) { return t.token; })));
        var hits = [], passed = [];
        ifacts.forEach(function (f) {
          var info = ishapes[f.token];
          if (!info || !info.irregular || !info.irregular.length) return;
          var v = cardVerdict(info, f);
          (!v.ok && !v.notChecked && v.irregular ? hits : passed).push(f.token + ': ' + v.detail.slice(0, 200));
        });
        result = { hit: hits.length + passed.length > 0, hits: hits, passed: passed };
      } finally { isrv.close(); }
    }
    if (!result || !result.hit) check('NOT CHECKED: ' + nameD, false, 'removing a cell from ' + tried + ' candidate table(s) did not make any view\'s table irregular on the page' + (result && result.why ? ' (' + result.why + ')' : ''));
    else check(nameD, result.passed.length === 0 && result.hits.length > 0, result.hits.length + ' view(s) failed as irregular' + (result.hits.length ? ': ' + result.hits[0] : '') + (result.passed.length ? '; PASSED although the table is irregular: ' + result.passed.join(' | ') : ''));
  }

  await restoreReportPage(page, url);
}

/* T-0500.1.7.1: the timeline marks (Joseph, 2026-10-30: "a pretty good amount larger") and their legend. At 1280 and 768 the swim-lane dots are at
   least 32 px (30 on a phone width) and their numbers at least 18 px; at 390 the vertical list's dots are at least 24 px and its numbers 18 px.
   No two marks overlap, no mark overlaps an axis date, and every event is present as a mark, as a dated list item and as a row of the table. The
   legend's four swatches carry the same paint as the dots of the same kind (or, with no dot of that kind on this report, the status colour the
   dots would take), and none is grey. */
var TIMELINE_VIEWPORTS = [[1280, 900], [768, 1024], [390, 844]];
var STATUS_QUALITIES = ['given', 'year-inferred', 'range', 'disputed'];
/* T-0721 P4d: CH is the tab that holds the chronology on this kind of report (timeline, or disclosure for a vulnerability research report); TIMELINE_EXPR is the threat reading. */
function timelineExprFor(CH) { return '(function(){function vis(e){var r=e.getBoundingClientRect();return r.width>0&&r.height>0&&getComputedStyle(e).visibility!=="hidden";}' +
  'function R(e){var r=e.getBoundingClientRect();return {l:r.left,t:r.top,r:r.right,b:r.bottom,w:r.width,h:r.height};}' +
  'function paint(e){var cs=getComputedStyle(e),bg=cs.backgroundColor;return /^rgba\\(0, 0, 0, 0\\)$|^transparent$/.test(bg)?cs.borderTopColor:bg;}' +
  'var Q=' + JSON.stringify(STATUS_QUALITIES) + ';' +
  'var sw=[].slice.call(document.querySelectorAll(".hl-rv-marker > .hl-rv-symbol")).filter(vis);' +
  'var vsw=[].slice.call(document.querySelectorAll(".hl-rv-vertical-marker > .hl-rv-symbol")).filter(vis);' +
  'var dots=sw.length?sw:vsw;var horizontal=sw.length>0;' +
  'var nums=[].slice.call(document.querySelectorAll(horizontal?".hl-rv-marker > span:last-child":".hl-rv-vnum")).filter(vis).map(function(e){return parseFloat(getComputedStyle(e).fontSize);});' +
  'var marks=[].slice.call(document.querySelectorAll(horizontal?".hl-rv-marker":".hl-rv-vertical-marker")).filter(vis).map(R);' +
  'var axis=[].slice.call(document.querySelectorAll(".hl-rv-axis span")).filter(vis).map(R);' +
  'var kinds={};Q.forEach(function(q){var d=dots.filter(function(e){return e.parentNode.classList.contains("hl-rv-"+q);})[0];kinds[q]=d?paint(d):null;});' +
  'var dotList=dots.map(function(e){var k=null;Q.forEach(function(q){if(e.parentNode.classList.contains("hl-rv-"+q))k=q;});return {q:k,paint:paint(e)};});' +
  'var markEls=[].slice.call(document.querySelectorAll(horizontal?".hl-rv-marker":".hl-rv-vertical-marker")).filter(vis);' +
  'var numberList=markEls.map(function(mk){var e=horizontal?mk.querySelector(":scope > span:last-child"):(mk.querySelector(".hl-rv-vnum")||(mk.parentNode&&mk.parentNode.querySelector(".hl-rv-vnum")));if(!e)return {present:false};var cs=getComputedStyle(e),r=e.getBoundingClientRect();var clipped=/inset\\(\\s*(50|100)%/.test(cs.clipPath||"")||(cs.clip&&/rect\\(0(px)?, 0(px)?, 0(px)?, 0(px)?\\)/.test(cs.clip));return {present:true,w:r.width,h:r.height,visibility:cs.visibility,display:cs.display,opacity:parseFloat(cs.opacity),clipped:!!clipped,text:e.textContent.trim(),fs:parseFloat(cs.fontSize)};});' +
  'var refs={};[["given","--rv-ok"],["year-inferred","--rv-warn"],["range","--rv-warn"],["disputed","--rv-bad"]].forEach(function(p){var s=document.createElement("span");s.style.color="var("+p[1]+")";document.body.appendChild(s);refs[p[0]]=getComputedStyle(s).color;s.remove();});' +
  'var legend=Q.map(function(q){var it=document.querySelector(".hl-rv-timeline-legend .hl-rv-legend-item.hl-rv-"+q),s=it?it.querySelector(".hl-rv-symbol"):null;return {q:q,found:!!s,visible:s?vis(s):false,paint:s?paint(s):null,w:s?s.getBoundingClientRect().width:0,h:s?s.getBoundingClientRect().height:0};});' +
  'return {vw:innerWidth,horizontal:horizontal,dotCount:dots.length,dotMin:dots.length?Math.min.apply(null,dots.map(function(e){var r=e.getBoundingClientRect();return Math.min(r.width,r.height);})):null,' +
  'numMin:nums.length?Math.min.apply(null,nums):null,numCount:nums.length,marks:marks,axis:axis,kinds:kinds,dots:dotList,numbers:numberList,refs:refs,legend:legend,' +
  'inline:!!document.querySelector(".hl-figs-inline"),events:document.querySelectorAll(".hl-rv-vertical-timeline li").length,markerTotal:document.querySelectorAll(".hl-rv-marker").length,' +
  'dated:[].slice.call(document.querySelectorAll(".hl-rv-vertical-timeline .hl-rv-date")).filter(function(e){return e.textContent.trim().length>0;}).length,' +
  'tableRows:(function(){var d=document.querySelectorAll(".hl-rv-chronology-table tbody tr").length;if(d||!document.querySelector(".hl-figs-inline"))return d;var f=document.querySelector("figure.hl-fig--timeline");if(!f)return 0;var tb=[].slice.call(document.querySelectorAll("#tab-' + CH + ' .hl-rv-source table")).filter(function(t){return !!(f.compareDocumentPosition(t)&4);})[0];return tb&&tb.tBodies[0]?tb.tBodies[0].rows.length:0;})()};})()'; }
var TIMELINE_EXPR = timelineExprFor('timeline');
function timelineExpr() { return timelineExprFor(chronTab()); }
function overlapPairs(rects) {
  var hits = 0;
  for (var i = 0; i < rects.length; i++) for (var j = i + 1; j < rects.length; j++) {
    var a = rects[i], b = rects[j];
    if (a.l < b.r - 1 && a.r > b.l + 1 && a.t < b.b - 1 && a.b > b.t + 1) hits++;
  }
  return hits;
}
function timelineVerdict(m) {
  if (!m || !m.dotCount) return { notChecked: true, ok: false, detail: 'no timeline mark was visible, so no size was measured' };
  var why = [];
  var minDot = m.horizontal ? (m.vw >= 700 ? 32 : 28) : 24;
  if (m.dotMin < minDot - 0.01) why.push('the smallest mark is ' + m.dotMin.toFixed(1) + ' px (at least ' + minDot + ' expected)');
  if (!Array.isArray(m.numbers) || !m.numbers.length || m.numbers.length !== m.marks.length) return { notChecked: true, ok: false, detail: 'the event numbers could not be measured for every mark (' + (Array.isArray(m.numbers) ? m.numbers.length : 'none') + ' number(s) against ' + m.marks.length + ' mark(s))' };
  var badNums = [];
  m.numbers.forEach(function (n, i) {
    var f = [];
    if (!n || !n.present) f.push('missing');
    else {
      if (!(n.w > 0 && n.h > 0)) f.push('zero-size box');
      if (n.visibility === 'hidden' || n.visibility === 'collapse') f.push('visibility hidden');
      if (n.display === 'none') f.push('display none');
      if (n.clipped) f.push('clipped to nothing');
      if (n.opacity === 0) f.push('transparent');
      if (!n.text) f.push('empty text');
      if (!(n.fs >= 18 - 0.01)) f.push('font ' + n.fs + ' px, at least 18 expected');
    }
    if (f.length) badNums.push('event number ' + (i + 1) + ' is ' + f.join(', '));
  });
  if (badNums.length) why.push(badNums.length + ' of ' + m.numbers.length + ' event number(s) not present and legible: ' + badNums.slice(0, 4).join('; '));
  if (m.numMin == null) why.push('no event number was measured'); else if (m.numMin < 18 - 0.01) why.push('the smallest event number is ' + m.numMin + ' px (at least 18 expected)');
  var hits = overlapPairs(m.marks);
  if (hits) why.push(hits + ' pair(s) of marks overlap');
  var axisHits = 0;
  m.marks.forEach(function (mk) { m.axis.forEach(function (ax) { if (mk.l < ax.r - 1 && mk.r > ax.l + 1 && mk.t < ax.b - 1 && mk.b > ax.t + 1) axisHits++; }); });
  if (axisHits) why.push(axisHits + ' mark(s) overlap a date label');
  /* T-0637 (p1b): an inline page draws one strip of markers and no vertical list, so the list's rows are not asked for; the markers are still counted against the table's rows, and the strip has its own row (inlineTimelineVerdict) */
  if (!m.inline) {
    if (!m.events || m.events !== m.tableRows) why.push(m.events + ' dated list item(s) against ' + m.tableRows + ' table row(s)');
    if (m.dated !== m.events) why.push(m.dated + ' of ' + m.events + ' list items carry their date');
  }
  if (m.markerTotal !== m.tableRows) why.push(m.markerTotal + ' swim-lane mark(s) against ' + m.tableRows + ' table row(s)');
  return { notChecked: false, ok: why.length === 0, why: why, detail: (m.inline ? 'event strip' : m.horizontal ? 'swim lanes' : 'vertical list') + ': ' + m.dotCount + ' mark(s), smallest ' + m.dotMin.toFixed(1) + ' px, numbers from ' + m.numMin + ' px, ' + m.marks.length + ' box(es) and ' + m.axis.length + ' date label(s) checked for overlap, ' + (m.inline ? m.markerTotal + ' marks' : m.events + ' events') + ' against ' + m.tableRows + ' table rows' + (why.length ? '; ' + why.join('; ') : '') };
}
function legendVerdict(m) {
  if (!m || !m.legend) return { notChecked: true, ok: false, detail: 'nothing was measured' };
  if (!Array.isArray(m.dots) || m.dots.length !== m.dotCount || m.dots.some(function (d) { return !d || !d.q || !d.paint; })) return { notChecked: true, ok: false, detail: 'not every timeline dot could be measured (' + (Array.isArray(m.dots) ? m.dots.length : 'none') + ' of ' + m.dotCount + ', or a dot of no known kind)' };
  var why = [], compared = 0, vsToken = 0, refSet = {};
  Object.keys(m.refs).forEach(function (k) { refSet[m.refs[k]] = true; });
  m.legend.forEach(function (it) {
    if (!it.found || !it.visible) { why.push('the ' + it.q + ' swatch is missing or hidden'); return; }
    if (it.w < 14 || it.h < 14) why.push('the ' + it.q + ' swatch is ' + it.w.toFixed(0) + 'x' + it.h.toFixed(0) + ' px');
    var same = m.dots.filter(function (d) { return d.q === it.q; });
    if (same.length) { compared += same.length; var off = same.filter(function (d) { return d.paint !== it.paint; }); if (off.length) why.push('the ' + it.q + ' swatch is ' + it.paint + ' but a ' + it.q + ' dot is ' + off[0].paint + ' (' + off.length + ' of ' + same.length + ' differ)'); }
    else { vsToken++; if (it.paint !== m.refs[it.q]) why.push('the ' + it.q + ' swatch is ' + it.paint + ', not the status colour ' + m.refs[it.q] + ' (no ' + it.q + ' dot on this report to compare)'); }
    if (!refSet[it.paint]) why.push('the ' + it.q + ' swatch (' + it.paint + ') is not a status colour (grey or black)');
  });
  return { notChecked: false, ok: why.length === 0, why: why, detail: m.legend.length + ' swatch(es): ' + compared + ' compared with a dot of the same kind, ' + vsToken + ' with the status colour (no such dot on this report)' + (why.length ? '; ' + why.join('; ') : '') };
}
/* The rows for a Timeline tab whose chronology has rows with no parseable date (T-0500.1.11, fix5a). Pure, so a test can drive each branch.
     unp   what the page shows: { notice, printed, drawn }  (the notice text, the rows printed in the tab, the marks and legends drawn)
     want  the SOURCE table's row count, or null when the source rows were not read
   Returns the rows to report, in order:
     1. the printed-rows row, PASS or FAIL under a name of its own (no mark drawn and every source row printed as written); with want null it is NOT CHECKED
     2. the marks row and 3. the legend row, always NOT CHECKED, under the names the rows carry on every other report, because nothing was drawn to measure */
function unparsedTimelineRows(unp, want, vp, nameA, nameB) {
  var nameP = vp + ': the timeline tab of a chronology whose dates do not parse draws no mark and prints every source row as written';
  var rows = [];
  var base = 'the chronology has rows with no parseable date, so the layout draws no timeline mark and says ' + JSON.stringify(unp.notice);
  if (want === null) {
    rows.push({ name: 'NOT CHECKED: ' + nameP, pass: false, detail: base + '; its source rows were not read, so the printed table was not counted' });
  } else {
    rows.push({ name: nameP, pass: unp.drawn === 0 && unp.printed === want,
      detail: base + ': ' + unp.drawn + ' mark(s) or legend(s) drawn, ' + unp.printed + ' of the source\'s ' + want + ' row(s) printed as written' });
  }
  var why = 'the chronology\'s dates do not parse, so the layout draws no mark and the gate has nothing to measure here (' +
    (want === null ? 'its source rows were not counted' : unp.printed + ' of ' + want + ' source row(s) printed as written, matched in the row above') + ')';
  rows.push({ name: 'NOT CHECKED: ' + vp + ': ' + nameA, pass: false, detail: why });
  rows.push({ name: 'NOT CHECKED: ' + vp + ': ' + nameB, pass: false, detail: why });
  return rows;
}
/* T-0637 (p1b): the inline timeline is ONE row of markers in the order the report prints the events, spaced by order with each gap widened by the time between the two
   events (not a linear date axis). What a reader can see is measured here, in a real browser, and each property has a control that must FAIL:
     the count of markers is the count of chronology rows; left to right they are in report order; no two markers overlap and their centres are at least a marker apart;
     the gap between neighbours never shrinks as the time between them grows (hours read from the report's own table, not from the script's data attributes), and a gap
     ten times longer in time is wider on screen; a label says how long wherever the time is 6 hours or more, and nowhere else, in words that match the table; no label
     overlaps another label or a marker; the strip is about one marker row plus labels tall and the whole figure is bounded; a strip wider than the page scrolls in its
     own box and the page itself does not. */
function inlineTimelineMeasure(CH) {
  var f = document.querySelector('figure.hl-fig--timeline');   /* CH: the tab that holds the chronology on this kind of report (T-0721 P4d) */
  if (!f) return { found: false };
  var doc = document.documentElement;
  function R(e) { var r = e.getBoundingClientRect(); return { l: r.left, t: r.top, r: r.right, b: r.bottom, w: r.width, h: r.height }; }
  var strip = f.querySelector('.hl-strip');
  var tb = [].slice.call(document.querySelectorAll('#tab-' + (CH || 'timeline') + ' .hl-rv-source table')).filter(function (t) { return !!(f.compareDocumentPosition(t) & 4); })[0];
  var dates = [];
  if (tb && tb.tBodies[0]) {
    var heads = [].slice.call(tb.tHead ? tb.tHead.rows[0].cells : []).map(function (c) { return c.textContent.replace(/\s+/g, ' ').trim(); });
    var dc = heads.findIndex(function (h) { return /^Date|^Time|^When/i.test(h); });
    dates = [].slice.call(tb.tBodies[0].rows).map(function (r) { return dc >= 0 && r.cells[dc] ? r.cells[dc].textContent.replace(/\s+/g, ' ').trim() : ''; });
  }
  var markers = [].slice.call(f.querySelectorAll('.hl-rv-marker')).map(function (b) { var r = R(b); return { ev: +b.dataset.rvEvent, cx: (r.l + r.r) / 2, l: r.l, r: r.r, t: r.t, b: r.b, gapH: b.dataset.rvGapH === undefined ? null : +b.dataset.rvGapH }; });
  var labels = [].slice.call(f.querySelectorAll('.hl-strip-gap')).map(function (g) { var rg = document.createRange(); rg.selectNodeContents(g); var r = rg.getBoundingClientRect(); return { forEv: +g.dataset.rvGapFor, text: g.textContent.replace(/\s+/g, ' ').trim(), gapH: +g.dataset.rvGapH, l: r.left, r: r.right, t: r.top, b: r.bottom }; });
  var cs = strip ? getComputedStyle(strip) : null;
  return {
    found: true, vw: window.innerWidth, fig: R(f), figH: f.getBoundingClientRect().height,
    strip: strip ? { h: strip.getBoundingClientRect().height, clientW: strip.clientWidth, scrollW: strip.scrollWidth, ovx: cs.overflowX } : null,
    lanes: f.querySelectorAll('.hl-strip-lane').length, callout: !!f.querySelector('.hl-rv-callout'),
    markers: markers, labels: labels, dates: dates, tableRows: dates.length,
    pageOverflow: doc.scrollWidth - doc.clientWidth, vertical: f.querySelectorAll('.hl-rv-vertical-timeline li').length && getComputedStyle(f.querySelector('.hl-rv-vertical-timeline')).display !== 'none'
  };
}
function inlineTimelineExprFor(chron) { return '(' + inlineTimelineMeasure.toString() + ')(' + JSON.stringify(chron) + ')'; }
var INLINE_TIMELINE_EXPR = inlineTimelineExprFor('timeline');
function inlineTimelineExpr() { return inlineTimelineExprFor(chronTab()); }
var INLINE_STRIP_LABEL_FROM_H = 6;   /* hours from which a gap is labelled: the figure's source line states the same number */
/* T-0637 (p5): mirrors the page. stripStamp (hl-report-tabs.js) reads an ISO date, with an optional time, from the printed cell; where there is none it falls back to the
   chronology row's own coordinate, which chronologyRows gives from "Oct 30, 2026" or "Oct 31 (inferred)" by Date.parse of the text without its brackets plus the table's one
   year (none when the table names two years), taken as a UTC calendar day. `years` is every 20xx in the table's date cells, as chronologyRows builds it. NaN = the page cannot place it either. */
function inlineStamp(display, years) {
  var m = String(display).match(/(\d{4}-\d{2}-\d{2})(?:[ T]+(\d{2}:\d{2}(?::\d{2})?))?/);
  if (m) return Date.parse(m[1] + 'T' + (m[2] || '00:00') + 'Z');
  if (years && years.length === 1) { var t = Date.parse(String(display).replace(/\s*\(.*?\)/g, '') + ' ' + years[0]); if (!isNaN(t)) return Date.parse(new Date(t).toISOString().slice(0, 10)); }
  return NaN;
}
function inlineGapWords(hours) {
  var h = Math.abs(hours), sign = hours < 0 ? '-' : '+', d = h / 24;
  if (Math.round(h) < 24) return sign + Math.round(h) + ' h';
  if (d < 60) return sign + Math.round(d) + ' d';
  if (d < 730) return sign + Math.round(d / 30.44) + ' mo';
  return sign + Math.round(d / 365.25) + ' yr';
}
function boxesOverlap(a, b) { return a.l < b.r - 1 && a.r > b.l + 1 && a.t < b.b - 1 && a.b > b.t + 1; }
function inlineTimelineVerdict(m) {
  if (!m || !m.found || !m.markers || !m.markers.length) return { notChecked: true, ok: false, detail: 'no timeline strip was drawn on this page, so nothing was measured' };
  var why = [], n = m.markers.length, mk = m.markers.slice().sort(function (a, b) { return a.ev - b.ev; });
  if (m.vertical) why.push('the vertical list is still shown (the strip is the one drawing)');
  if (n !== m.tableRows) why.push(n + ' marker(s) against ' + m.tableRows + ' chronology row(s)');
  // order: sorted by x, the report-order indices must read 0..n-1
  var byX = m.markers.slice().sort(function (a, b) { return a.cx - b.cx; });
  if (!byX.every(function (x, i) { return x.ev === i; })) why.push('the markers are not in report order from left to right (x order reads ' + byX.slice(0, 8).map(function (x) { return x.ev + 1; }).join(',') + (n > 8 ? '...' : '') + ')');
  // overlap and pitch
  var boxes = m.markers.map(function (x) { return { l: x.l, r: x.r, t: x.t, b: x.b }; }), hits = 0;
  for (var i = 0; i < boxes.length; i++) for (var j = i + 1; j < boxes.length; j++) if (boxesOverlap(boxes[i], boxes[j])) hits++;
  if (hits) why.push(hits + ' pair(s) of markers overlap');
  var tight = 0; for (var k = 1; k < mk.length; k++) if (mk[k].cx - mk[k - 1].cx < 43.5) tight++;
  if (tight) why.push(tight + ' neighbour pair(s) closer than one 44 px marker');
  // hours between neighbours, from the report's own table, and the script's own record of them. A date the page cannot place either leaves these date-dependent rows
  // unmeasured (named below); the order, overlap, count and height findings above and below stand on their own.
  var years = {}; m.dates.forEach(function (d) { (String(d).match(/\b20\d{2}\b/g) || []).forEach(function (y) { years[y] = 1; }); }); years = Object.keys(years);
  var exp = [null], bad = 0, undated = 0;
  for (var q = 1; q < m.dates.length; q++) { var h = (inlineStamp(m.dates[q], years) - inlineStamp(m.dates[q - 1], years)) / 3600000; exp[q] = h; if (isNaN(h)) undated++; }
  var gaps = [], grewChecked = 0, want = [];
  if (!undated) {
  for (var r = 1; r < mk.length; r++) if (mk[r].gapH === null || Math.abs(mk[r].gapH - exp[r]) > 0.02) bad++;
  if (bad) why.push(bad + ' marker(s) carry an elapsed-time value that is not the table\'s');
  // spacing grows with the time between neighbours: never narrower for a longer time, and wider for a time ten times longer
  for (var g = 1; g < mk.length; g++) gaps.push({ h: Math.abs(exp[g]), d: mk[g].cx - mk[g - 1].cx });
  var mono = 0, grow = 0;
  for (var a2 = 0; a2 < gaps.length; a2++) for (var b2 = 0; b2 < gaps.length; b2++) {
    if (gaps[a2].h < gaps[b2].h && gaps[a2].d > gaps[b2].d + 0.75) mono++;
    if (10 * (gaps[a2].h + 1) <= gaps[b2].h + 1) { grewChecked++; if (!(gaps[b2].d > gaps[a2].d + 3)) grow++; }
  }
  if (mono) why.push(mono + ' pair(s) of gaps where the shorter time is drawn wider');
  if (grow) why.push(grow + ' pair(s) of gaps where ten times the time is not drawn at least 3 px wider');
  // gap labels: one wherever the time is 6 hours or more, in the table's own figures, none elsewhere, each between its two markers
  for (var w = 1; w < mk.length; w++) if (Math.abs(exp[w]) >= INLINE_STRIP_LABEL_FROM_H) want.push(w);
  var got = m.labels.map(function (l) { return l.forEv; }).sort(function (x, y) { return x - y; });
  if (want.join(',') !== got.join(',')) why.push('labels on gaps [' + got.join(',') + '] where the table has long gaps at [' + want.join(',') + ']');
  var wrongText = m.labels.filter(function (l) { return l.text !== inlineGapWords(exp[l.forEv]); });
  if (wrongText.length) why.push(wrongText.length + ' label(s) say something other than the table\'s elapsed time (first: "' + wrongText[0].text + '" for ' + (exp[wrongText[0].forEv] === undefined ? '?' : inlineGapWords(exp[wrongText[0].forEv])) + ')');
  }
  var misplaced = m.labels.filter(function (l) { var a = mk[l.forEv - 1], b = mk[l.forEv]; var c = (l.l + l.r) / 2; return !a || !b || c < a.cx - 1 || c > b.cx + 1; });
  if (misplaced.length) why.push(misplaced.length + ' label(s) not between their two markers');
  var lh = 0; for (var x1 = 0; x1 < m.labels.length; x1++) { for (var x2 = x1 + 1; x2 < m.labels.length; x2++) if (boxesOverlap(m.labels[x1], m.labels[x2])) lh++; for (var x3 = 0; x3 < boxes.length; x3++) if (boxesOverlap(m.labels[x1], boxes[x3])) lh++; }
  if (lh) why.push(lh + ' overlap(s) of a gap label with another label or a marker');
  // height: the strip is about one marker row plus labels; the whole figure is bounded when it is a single lane with no callout
  var lanes = Math.max(1, m.lanes), stripMax = 130 + (lanes - 1) * 100;
  if (!m.strip) why.push('no .hl-strip scroller around the markers');
  else {
    if (m.strip.h > stripMax) why.push('the strip is ' + Math.round(m.strip.h) + ' px tall (at most ' + stripMax + ' for ' + lanes + ' lane(s))');
    if (m.strip.scrollW > m.strip.clientW + 1 && !/^(auto|scroll)$/.test(m.strip.ovx)) why.push('the strip is wider than its box (' + m.strip.scrollW + ' of ' + m.strip.clientW + ' px) and does not scroll');
  }
  /* bounds include the figure panel (padding, the title and subtitle (p6; the FIGURE eyebrow and 18px caption before 2026-11-16); Joseph 2026-11-15): about 120 px over the strip alone; the old stacked tower was 1,270-1,650 px */ var figMax = m.vw >= 1000 ? 420 : (m.vw >= 700 ? 480 : 620), bounded = lanes === 1 && !m.callout;
  if (bounded && m.figH > figMax) why.push('the figure is ' + Math.round(m.figH) + ' px tall (at most ' + figMax + ' at ' + m.vw + ' px wide)');
  if (m.pageOverflow > 1) why.push('the page scrolls sideways by ' + m.pageOverflow + ' px');
  if (undated && !why.length) return { notChecked: true, ok: false, detail: undated + ' gap(s) between dates the page itself cannot place (no ISO date, and not one month and day under a single year), so the spacing was not compared with elapsed time; the order, overlap, count and height checks found nothing' };
  return { notChecked: false, ok: why.length === 0, why: why, grew: grewChecked, gapsN: gaps.length, detail: n + ' marker(s) against ' + m.tableRows + ' chronology row(s); ' + hits + ' overlapping pair(s), ' + m.labels.length + ' gap label(s) of ' + want.length + ' expected, ' + gaps.length + ' gap(s) compared for growth (' + grewChecked + ' pair(s) a factor of ten apart)' + (undated ? '; ' + undated + ' gap(s) between dates the page cannot place were not compared with elapsed time' : '') + '; strip ' + (m.strip ? Math.round(m.strip.h) + ' px tall, content ' + m.strip.scrollW + ' in a ' + m.strip.clientW + ' px box' : 'absent') + '; figure ' + Math.round(m.figH) + ' px tall at ' + m.vw + ' px' + (bounded ? ' (bound ' + figMax + ')' : ' (' + lanes + ' lane(s)' + (m.callout ? ', with a callout' : '') + ': no whole-figure bound applied)') + (why.length ? '; ' + why.join('; ') : '') };
}
async function timelineRows(page, url, html) {
  var nameA = 'the timeline marks are large (dots 32 px, numbers 18 px; smaller on a phone), never overlap, and every event is present';
  var nameB = 'the timeline legend swatches carry the same colours as the dots';
  for (var i = 0; i < TIMELINE_VIEWPORTS.length; i++) {
    var w = TIMELINE_VIEWPORTS[i][0], h = TIMELINE_VIEWPORTS[i][1];
    await setViewport(page, w, h);
    if (!(await gotoAndWait(page, url))) { check('NOT CHECKED: ' + w + 'x' + h + ': ' + nameA, false, 'the tab controller never built, so nothing was measured'); check('NOT CHECKED: ' + w + 'x' + h + ': ' + nameB, false, 'the tab controller never built, so nothing was measured'); continue; }
    var CT = chronTab();   /* T-0721 P4d: the tab that holds the chronology on this kind of report: timeline, or disclosure for a vulnerability research report */
    if (hasTab(CT)) await page.evaluate('location.hash="#tab-' + CT + '"');
    await CDP.sleep(450);
    /* on a phone the data view starts folded: open it, as a reader would, before measuring */
    await page.evaluate('(function(){var b=document.querySelector("#tab-' + CT + ' .hl-rv-view-summary button");if(b&&b.getAttribute("aria-expanded")==="false")b.click();})()');
    await CDP.sleep(450);
    /* T-0500.1.9 (J5): a report without a Date / Observation chronology table (or without a timeline tab at all) is not a failure. The
       row then checks what the page shows INSTEAD: no timeline tab, or the documented "View unavailable" notice, and no mark drawn. */
    var tlTab = liveTokens().indexOf(CT) >= 0;
    if (!tlTab || (SHAPES && SHAPES.timeline && SHAPES.timeline.shape === false)) {
      var drawnExpr = 'document.querySelectorAll(".hl-rv-marker, .hl-rv-vertical-marker, .hl-rv-timeline-legend, figure.hl-fig--timeline").length';
      var drawn = await page.json(drawnExpr);
      /* T-0637 (p4): an inline page builds no timeline view, so there is no "View unavailable" notice to read: the report's own section is the whole tab, and the row asks that nothing of the timeline figure is drawn from a table that is not there */
      var tlNotice = tlTab && !INLINE ? (await page.json(viewNoticeExpr(CT))).notice : null;
      var noneOk = drawn === 0 && (!tlTab || INLINE || (tlNotice && tlNotice.indexOf('View unavailable: needs') === 0));
      var noneDetail = tlTab
        ? 'the report has no Date / Observation chronology table: ' + (INLINE ? 'the inline page draws no timeline figure for it' : 'the timeline view says ' + JSON.stringify(tlNotice)) + ' and draws ' + drawn + ' mark(s), legend(s) or timeline figure(s)'
        : 'the report tags no section for the ' + CT + ' tab, so the page builds none: ' + drawn + ' mark(s) or legend(s) drawn';
      check(w + 'x' + h + ': ' + nameA, noneOk, noneDetail);
      check(w + 'x' + h + ': ' + nameB, noneOk, noneDetail);
      if (INLINE && tlTab && i === 0) {
        /* control (known positive): a timeline mark and a figure put on the page where the report has no chronology table must make the same verdict FAIL */
        await page.evaluate('(function(){var p=document.getElementById("tab-' + CT + '")||document.body;var f=document.createElement("figure");f.className="hl-fig hl-fig--timeline";f.id="hl-gate-tl-ctl";p.appendChild(f);})()'); await CDP.sleep(100);
        var cdrawn = await page.json(drawnExpr);
        await page.evaluate('(function(){var f=document.getElementById("hl-gate-tl-ctl");if(f)f.remove();})()');
        check('control: a timeline figure drawn on a report with no chronology table makes the no-timeline row FAIL', cdrawn > 0 && drawn === 0, cdrawn > 0 ? 'FAILS as designed: ' + cdrawn + ' timeline figure(s) or mark(s) drawn from no table' : 'the control did NOT fire: ' + cdrawn + ' drawn');
      }
      continue;
    }
    /* T-0500.1.11: a chronology table whose dates do not parse is a table the report HAS, so SHAPES says shape true, yet the view draws no mark
       and says so ("View unavailable: needs a chronology with parseable dates"). The marks and the legend are then NOT CHECKED: the gate cannot
       test a mark that is not there, and a PASS under the mark rows' names (b23fix) said it had. What the page shows INSTEAD is a row of its own,
       counted against the SOURCE table: no mark or legend drawn, the notice present, every source row printed as written (fix5a). */
    var unp = await page.json('(function(){var b=document.getElementById("hl-rv-view-' + CT + '"),n=b?b.querySelector(".hl-rv-unavailable"):null;return {notice:n?n.textContent.trim():null,printed:document.querySelectorAll("#hl-rv-view-' + CT + ' #chronology tbody tr").length,drawn:document.querySelectorAll(".hl-rv-marker, .hl-rv-vertical-marker, .hl-rv-timeline-legend").length};})()');
    if (unp && unp.notice && /parseable dates/.test(unp.notice)) {
      var want = SHAPES && SHAPES.timeline && typeof SHAPES.timeline.rows === 'number' ? SHAPES.timeline.rows : null;
      unparsedTimelineRows(unp, want, w + 'x' + h, nameA, nameB).forEach(function (row) { check(row.name, row.pass, row.detail); });
      continue;
    }
    if (INLINE) {
      /* T-0637 (p4): a chronology with a row the page cannot place (a date cell such as "80+") draws no timeline on an inline page, as the dashboard draws no mark and says "dates do not parse": the marks and the legend are NOT CHECKED, and the figure-placement row is the one that checks nothing is drawn from it */
      var tim = await page.json(inlineExpr());
      if (!(tim.figs || []).some(function (f) { return f.kind === 'timeline'; }) && tim.chronParses === false) {
        var whyNC = 'the chronology has a row with no date the page can place, so the inline page draws no timeline figure (the figure-placement row checks that none is drawn); there is no mark or legend to measure';
        check('NOT CHECKED: ' + w + 'x' + h + ': ' + nameA, false, whyNC); check('NOT CHECKED: ' + w + 'x' + h + ': ' + nameB, false, whyNC);
        continue;
      }
    }
    var m = await page.json(timelineExpr());
    var tv = timelineVerdict(m), lv = legendVerdict(m);
    if (tv.notChecked) check('NOT CHECKED: ' + w + 'x' + h + ': ' + nameA, false, tv.detail); else check(w + 'x' + h + ': ' + nameA, tv.ok, tv.detail);
    if (lv.notChecked) check('NOT CHECKED: ' + w + 'x' + h + ': ' + nameB, false, lv.detail); else check(w + 'x' + h + ': ' + nameB, lv.ok, lv.detail);
    if (INLINE) await inlineTimelineStripRows(page, url, html, w, h, i === 0);
  }
}
var INLINE_STRIP_ROW = 'the timeline is one row of markers in report order, spaced by order and widened by the time between events, labelled where the gap is long, and the figure is bounded in height';
/* The strip row at one viewport, and (first viewport only) its controls: each is a real fault put on the live page that the same verdict must FAIL on. */
async function inlineTimelineStripRows(page, url, html, w, h, withControls) {
  var tag = w + 'x' + h + ': ';
  var mm = await page.json(inlineTimelineExpr()), v = inlineTimelineVerdict(mm);
  if (v.notChecked) { check('NOT CHECKED: ' + tag + INLINE_STRIP_ROW, false, v.detail); return; }
  check(tag + INLINE_STRIP_ROW, v.ok, v.detail);
  if (!withControls) return;
  function ctl(name, vv) { check('control: ' + name, vv.ok === false && !vv.notChecked, vv.ok === false ? 'FAILS as designed: ' + (vv.why || [vv.detail]).slice(0, 2).join('; ') : 'the control did NOT fire: ' + vv.detail); }
  var faults = [
    ['markers at an equal pitch (no widening with elapsed time) make the strip row FAIL', '(function(){[].slice.call(document.querySelectorAll("figure.hl-fig--timeline .hl-rv-marker")).forEach(function(b){b.style.left=(22+60*(+b.dataset.rvEvent))+"px";});})()'],
    ['two markers drawn on top of each other make the strip row FAIL', '(function(){var b=document.querySelectorAll("figure.hl-fig--timeline .hl-rv-marker");if(b.length>1)b[1].style.left=b[0].style.left;})()'],
    ['markers in reverse order make the strip row FAIL', '(function(){var b=[].slice.call(document.querySelectorAll("figure.hl-fig--timeline .hl-rv-marker"));var n=b.length;b.forEach(function(x){x.style.left=(22+60*(n-1-(+x.dataset.rvEvent)))+"px";});})()'],
    ['a strip stretched to 600 px tall (the old tower) makes the strip row FAIL', '(function(){[].slice.call(document.querySelectorAll("figure.hl-fig--timeline .hl-rv-rail")).forEach(function(r){r.style.height="600px";});})()'],
    ['a marker removed makes the strip row FAIL', '(function(){var b=document.querySelector("figure.hl-fig--timeline .hl-rv-marker");if(b)b.remove();})()']
  ];
  for (var i = 0; i < faults.length; i++) {
    /* T-0637 (p4): the equal-pitch fault is told from the right spacing only by a pair of gaps whose times are a factor of ten apart (a shorter time drawn wider needs a strictly shorter time); a report whose few events hold no such pair cannot show the widening, so this control is NOT CHECKED there */
    if (i === 0 && !(v.grew > 0)) {
      /* T-1106: the report's own chronology holds no such pair, so the control runs on a copy of the page whose chronology dates the gate rewrites to ones that do (lib/chronology-fixture.js); the page's own script draws the strip from them. Before: NOT CHECKED on every such report. */
      await equalPitchOnFixture(page, url, html, faults[0], v, ctl, w, h);
      continue;
    }
    await gotoAndWait(page, url);
    await page.evaluate('location.hash=' + JSON.stringify('#tab-' + chronTab())); await CDP.sleep(350);   /* only reached when the report has a timeline tab: timelineRows returns before this for a page without one */
    await page.evaluate(faults[i][1]); await CDP.sleep(150);
    ctl(faults[i][0], inlineTimelineVerdict(await page.json(inlineTimelineExpr())));
  }
  // the layout this replaces: the same page with the strip switched off falls back to the date-axis lanes, where 11 of 13 (082) or 18 of 21 (083) events stack in one column
  var cname = 'control: the strip row FAILS on a copy of the page whose layout stacks the markers by date again (the tower)';
  var tower = mutatedTabsScript([MUT_NO_STRIP]);
  if (!tower || !html) { check('NOT CHECKED: ' + cname, false, !html ? 'the fetched page was not passed to the timeline rows, so no copy could be served' : 'hl-report-tabs.js no longer contains the text the control changes (' + MUT_NO_STRIP[0].slice(0, 50) + '...)'); }
  else {
    var tpath = new URL(url).pathname;
    var tsrv = await SERVER.start({ [tpath]: html }, { root: ROOT, base: BASE, files: { [TABS_SCRIPT_PATH]: tower } });
    try {
      await setViewport(page, 1280, 900);
      if (!(await gotoAndWait(page, tsrv.origin + tpath + '#tab-' + chronTab()))) check('NOT CHECKED: ' + cname, false, 'the tab controller never built on the control copy');
      else { await CDP.sleep(400); ctl(cname.replace(/^control: /, ''), inlineTimelineVerdict(await page.json(inlineTimelineExpr()))); }
    } finally { tsrv.close(); }
  }
  await setViewport(page, w, h);
}

/* T-1106: the equal-pitch control on a chronology the gate injects. Two rows, so the control is a control of the control: the fixture strip must PASS the strip verdict with at least one pair of gaps compared for growth (else the fixture proves nothing), and the same strip with its markers set at an equal pitch must FAIL it. */
async function equalPitchOnFixture(page, url, html, fault, v, ctl, w, h) {
  var name = 'control: ' + fault[0];
  var fx = html ? CHRONO_FIXTURE.rewrite(html) : null;
  if (!fx) { check('NOT CHECKED: ' + name, false, 'this report has ' + v.gapsN + ' gap(s) between its events and none pair is a factor of ten apart in time, and its page has no chronology table of three rows or more to put dates that do pair into, so an equal pitch cannot be told from the right spacing here'); return; }
  var fpath = new URL(url).pathname + '__equal-pitch/';
  var fsrv = await SERVER.start({ [fpath]: fx.html }, { root: ROOT, base: BASE });
  try {
    await setViewport(page, 1280, 900);
    if (!(await gotoAndWait(page, fsrv.origin + fpath + '#tab-' + chronTab()))) { check('NOT CHECKED: ' + name, false, 'the tab controller never built on the copy with the injected chronology'); return; }
    await page.evaluate('location.hash=' + JSON.stringify('#tab-' + chronTab())); await CDP.sleep(450);
    var fv = inlineTimelineVerdict(await page.json(inlineTimelineExpr()));
    if (fv.notChecked || !(fv.grew > 0)) { check('NOT CHECKED: ' + name, false, 'the copy with the injected chronology (' + fx.rows + ' rows) did not give a strip with a pair of gaps to compare: ' + (fv.detail || 'no pair compared')); return; }
    if (!fv.ok) { check('NOT CHECKED: ' + name, false, 'the strip drawn from the injected chronology fails its own row before any fault is put in (' + (fv.why || []).slice(0, 2).join('; ') + '), so the control has no clean strip to start from'); return; }
    await page.evaluate(fault[1]); await CDP.sleep(150);
    var fm = inlineTimelineVerdict(await page.json(inlineTimelineExpr()));
    check(name, fm.ok === false && !fm.notChecked, fm.ok === false ? 'FAILS as designed, on a chronology the gate injects (' + fx.rows + ' rows, ' + fv.grew + ' pair(s) of gaps compared; the unmutated strip PASSES): ' + (fm.why || [fm.detail]).slice(0, 2).join('; ') : 'the control did NOT fire: ' + fm.detail);
  } finally { fsrv.close(); await setViewport(page, w, h); }
}

/* Row A, at the two sizes 4a names for the bar. */
async function tabBarRows(page, url) {
  for (var v = 0; v < TAB_BAR_VIEWPORTS.length; v++) {
    var width = TAB_BAR_VIEWPORTS[v][0], height = TAB_BAR_VIEWPORTS[v][1];
    var vlabel = TAB_BAR_VIEWPORTS[v][2];
    var rowName = 'every tab is rendered in the bar, at least 44 px high, and a tap selects it';
    await setViewport(page, width, height);
    /* setViewport already turns touch on below 1024; state it here so this row
       cannot silently change meaning if that threshold ever moves. */
    await page.send('Emulation.setTouchEmulationEnabled', { enabled: true, maxTouchPoints: 5 });
    if (!(await gotoAndWait(page, url))) {
      check('NOT CHECKED: ' + width + 'x' + height + ': ' + rowName, false,
        'the tab controller never built at this viewport (no .hl-rv-ready), so no tab ' +
        'could be measured');
      continue;
    }
    var measuredA = 0, badA = [];
    for (var t = 0; t < liveTokens().length; t++) {
      var token = liveTokens()[t], id = 'tabbtn-' + token;
      /* A DIFFERENT tab first, so the tap below has to move the selection. */
      var other = liveTokens()[(t + Math.max(1, Math.floor(liveTokens().length / 2))) % liveTokens().length];
      await page.evaluate('location.hash=' + JSON.stringify('#tab-' + other));
      await CDP.sleep(120);
      var geom = await page.json(tabGeomExpr(id));
      if (geom && geom.found) measuredA++;
      var hit = null, after = null;
      if (geom && geom.found && geom.rects && geom.w > 0 && geom.h > 0 &&
          !(geom.clips || []).length) {
        hit = await page.json(tabHitExpr(id));
        if (hit && hit.ok) {
          await page.send('Input.dispatchMouseEvent', {
            type: 'mousePressed', x: hit.x, y: hit.y, button: 'left', clickCount: 1
          });
          await page.send('Input.dispatchMouseEvent', {
            type: 'mouseReleased', x: hit.x, y: hit.y, button: 'left', clickCount: 1
          });
          await CDP.sleep(220);
          after = await page.json(TAB_CLICK_STATE_EXPR);
        }
      }
      var verdict = tabReachVerdict(token, geom, hit, after);
      if (!verdict.ok) badA.push(width + 'x' + height + ' ' + verdict.why);
    }
    var detailA = measuredA + ' of ' + liveTokens().length + ' tabs measured at ' +
      width + 'x' + height + ' (' + vlabel + ') with touch emulation, each inside the ' +
      'viewport width and at least 44 px high, a real tap selecting it and showing its ' +
      'own panel' + (badA.length ? '; ' + badA.length + ' failing: ' + badA.join(' | ') : '');
    if (!measuredA) {
      check('NOT CHECKED: ' + width + 'x' + height + ': ' + rowName, false,
        'no element with a tab id was on the page, so this row measured nothing; the ' +
        'bar is built by hl-report-tabs.js and it did not build one here');
    } else {
      check(width + 'x' + height + ': ' + rowName, badA.length === 0, detailA);
    }
  }
}

/* Row B, at 390 and 768, selecting each tab in turn so a hidden panel's
   summaries and links are measured rather than skipped. On a phone the
   dashboard view opens as a collapsed card, so it is opened with its own
   control first, the same route the chrome-target loop uses. */
async function tabTargetRows(page, url) {
  for (var v = 0; v < TAB_TARGET_VIEWPORTS.length; v++) {
    var width = TAB_TARGET_VIEWPORTS[v][0], height = TAB_TARGET_VIEWPORTS[v][1];
    await setViewport(page, width, height);
    if (!(await gotoAndWait(page, url))) {
      check('NOT CHECKED: ' + width + ' px: the teardown summaries and section links ' +
        'are at least 44 by 44 px', false,
        'the tab controller never built at ' + width + 'x' + height +
        ' (no .hl-rv-ready), so nothing was measured');
      continue;
    }
    var sums = [], links = [];
    for (var t = 0; t < liveTokens().length; t++) {
      var token = liveTokens()[t];
      await page.evaluate('location.hash=' + JSON.stringify('#tab-' + token));
      await CDP.sleep(100);
      var card = false;
      if (width < 700) {
        card = await page.json('(function(t){var b=document.getElementById("hl-rv-view-"+t);' +
          'return b?b.hidden:false;})(' + JSON.stringify(token) + ')');
        if (card) {
          card = await clickToggle(page, token);
          await CDP.sleep(140);
        }
      }
      var m = await page.json(tabTargetExpr(token));
      if (m) {
        sums = sums.concat(m.sums);
        links = links.concat(m.nav);
      }
      if (card) {
        await clickToggle(page, token);
        await CDP.sleep(80);
      }
    }
    var doc = await page.json('(function(){return {' +
      'sums:document.querySelectorAll("details.hl-teardown > summary").length,' +
      'nav:document.querySelectorAll(".hl-rv-contents nav a").length};})()');
    var sumV = targetRowVerdict(sums, doc.sums, liveTokens().length);
    var linkV = targetRowVerdict(links, doc.nav, liveTokens().length);
    var sumName = 'every teardown summary in every tab is at least 44 by 44 px';
    var linkName = 'every section link in every tab\'s section navigation is at least ' +
      '44 by 44 px';
    if (sumV.notChecked) {
      check('NOT CHECKED: ' + width + ' px: ' + sumName, false, sumV.detail);
    } else {
      check(width + ' px: ' + sumName, sumV.ok, sumV.detail);
    }
    if (linkV.notChecked) {
      check('NOT CHECKED: ' + width + ' px: ' + linkName, false, linkV.detail);
    } else {
      check(width + ' px: ' + linkName, linkV.ok, linkV.detail);
    }
  }
}

/* T-0500.1.9.1: box fit. Two rows and three controls (lib/box-fit.js says what is measured and what is excluded, with its reasons).
   The page-level scroll row above sees only a page that moves sideways; Joseph found, on a phone, the next/previous cards 44px tall
   with their text hanging 100px below and their accent edge a third of their text, and no row saw it.
     1. no element hangs out of its box: on every tab and in one-page mode, at the five tab viewports, with every teardown open
     2. every accent edge is as long as the block it marks
   Controls, each a copy of the page served with ONE appended rule (page-server `files`), each naming the next/previous card (every tab
   of a multi-tab report has one):
     wide      a card given a fixed 80px width and nowrap text: the hang row must FAIL, the bar row must PASS
     short     a card whose accent edge is a 3px strip 20px long on a taller card: the bar row must FAIL, the hang row must PASS
     shipped   the defect itself, restored: at 390px a card in the column list takes flex 1 1 0 and is held at 44px by the control
               floor: BOTH rows must FAIL
   A control whose selector is not on the page, or whose mutation moved nothing, is NOT CHECKED, never a pass. */
/* T-1106: a report tab holds more than the default 1500 nodes, and the panel itself is a pixel short of its content, so its painted-content walk stopped at the cap and the hang row (and every control copy measured with it) read NOT CHECKED on the Brazil report. The walk cap is raised here; a walk that still stops at it is still a counted exclusion and NOT CHECKED. */
var BOX_WALK_CAP = 40000;
var BOX_EXPR = BOXFIT.exprFor('.hl-report-page', { walkCap: BOX_WALK_CAP });
var BOX_EXPR_NO_MARK = BOXFIT.exprFor('.hl-report-page', { walkCap: BOX_WALK_CAP, centredMark: false });
var BOX_CSS_PATH = '/assets/css/hl-report-tabs.css';
var BOX_CONTROLS = [
  { key: 'wide', vp: [1280, 900, 'desktop'], hang: false, bar: true,
    css: '\n.hl-report-page .hl-rv-nextprev a { width: 80px !important; flex: none !important; white-space: nowrap !important; }\n' },
  { key: 'short', vp: [1280, 900, 'desktop'], hang: true, bar: false,
    css: '\n.hl-report-page .hl-rv-nextprev a { position: relative !important; border-left-width: 1px !important; }\n' +
      '.hl-report-page .hl-rv-nextprev a::before { content: ""; position: absolute; left: -1px; top: 0; width: 3px; height: 20px; background: var(--acc); }\n' },
  { key: 'shipped', vp: [390, 844, 'phone'], hang: false, bar: false,
    css: '\n@media (max-width: 699px) { .hl-report-page .hl-rv-nextprev a { flex: 1 1 0 !important; } }\n' }
];
/* The layout's own footer shape (hl-report-tabs.js card()): a nav of two cards, each a link with a direction line, a name, a question
   and a reading time, carrying the tab's hue. Appended to the panel and, like the real footer, last in it, and marked as the layout marks everything it builds (data-rv-chrome, which the 44px control floor keys on: without it the 390px defect cannot be restored). */
var BOX_INJECT_CARD_EXPR = '(function(tab){var p=document.getElementById("tab-"+tab);if(!p)return false;' +
  'function mk(t){var e=document.createElement(t);e.setAttribute("data-rv-chrome","");e.setAttribute("data-pagefind-ignore","");return e;}' +
  'var n=mk("nav");n.className="hl-rv-nextprev";n.setAttribute("aria-label","Read report in order (injected control)");' +
  '["Previous","Next"].forEach(function(dir){var a=mk("a");a.href="#tab-"+tab;a.setAttribute("data-rv-hue",tab);' +
  '[["small",dir],["strong","Overview"],["span","What happened and how bad is it?"],["small","12 min read"]].forEach(function(x){' +
  'var e=mk(x[0]);e.textContent=x[1];a.appendChild(e);});n.appendChild(a);});p.appendChild(n);return true;})(__TAB__)';
/* T-0500.1.11: two more controls for the hang row, each on content the gate injects into a tab panel (as the next/previous card is when a
   report builds none), because the page under test may have neither a row-spanning table nor a stage card.
     span   two tables in a report-text block: one whose row-spanning cell lies inside the three rows it spans (the PULSAR-RAT shape: a "Tactic"
            cell over three technique rows; the old row called its tr 135px of content in a 45px box) and one whose row-spanning cell holds a
            block taller than the rows it spans (a negative bottom margin lets it hang out). The hang row must report nothing for the first
            and a fault for the second.
     stage  a stage card holding one unbroken 90-character token, as opendirectory-45's stage 2 holds a call chain: on the shipped stylesheet the
            card breaks the token and the hang row reports nothing for it; on a copy with the old overflow-wrap (normal) it reports the card. */
var BOX_INJECT_SPAN_EXPR = '(function(tab){var p=document.getElementById("tab-"+tab);if(!p)return false;var d=document.createElement("div");d.className="hl-rv-source";d.setAttribute("data-rv-chrome","");d.setAttribute("data-pagefind-ignore","");' +
  'function tr(cells){return "<tr>"+cells.join("")+"</tr>";}' +
  'd.innerHTML="<table class=\\"hl-gate-span-fit\\"><thead><tr><th>Tactic</th><th>Technique</th></tr></thead><tbody>"+tr(["<td rowspan=\\"3\\">Initial Access</td>","<td>T1566.001 Spearphishing Attachment</td>"])+tr(["<td>T1566.002 Spearphishing Link</td>"])+tr(["<td>T1190 Exploit Public-Facing Application</td>"])+"</tbody></table>"+' +
  '"<table class=\\"hl-gate-span-spill\\"><thead><tr><th>Tactic</th><th>Technique</th></tr></thead><tbody>"+tr(["<td rowspan=\\"2\\"><div style=\\"height:240px;margin-bottom:-210px;background:#c33\\">Execution</div></td>","<td>T1059.001 PowerShell</td>"])+tr(["<td>T1204.002 Malicious File</td>"])+"</tbody></table>";' +
  'p.appendChild(d);return true;})(__TAB__)';
var BOX_INJECT_STAGE_EXPR = '(function(tab){var p=document.getElementById("tab-"+tab);if(!p)return false;var d=document.createElement("div");d.className="hl-rv-stages hl-gate-stage-ctl";d.style.cssText="width:17rem;max-width:100%;padding-left:0";d.setAttribute("data-rv-chrome","");d.setAttribute("data-pagefind-ignore","");' +
  'var tok="";for(var i=0;i<9;i++)tok+="Assembly.Load";' +
  'd.innerHTML="<article class=\\"hl-rv-stage\\"><details class=\\"hl-rv-stage-detail\\" open><summary>Stage 2</summary><p>"+tok+"</p></details></article>";' +
  'p.appendChild(d);return true;})(__TAB__)';
var BOX_OLD_WRAP_CSS = '\n.hl-report-page.hl-report-page .hl-rv-stage.hl-rv-stage { overflow-wrap: normal !important; }\n';
/* T-0500.1.11 fix5a: the inline code chip. A paragraph holding a chip whose text ends in a space, on a full last line, let the chip's closing
   edge (5px padding + 1px border) hang 5.2px past the paragraph (rovodev-mirai-matrix-c2, a teardown paragraph at 360px). The stylesheet now gives such a
   paragraph 6px of right padding. The control injects 225 paragraphs (T-0556 w1: was 45; each chip length now also at five box widths, 0 to 8px narrower in 2px steps, because a font change moved the one residue that used to land in the zone) whose chip text runs from 14 to 58 characters (every residue of a line, so one lands
   in the zone) and measures them at 360px on the shipped stylesheet (0 faults expected) and on a copy with the padding put back to 0 (at least 1). */
var BOX_INJECT_CODE_EXPR = '(function(tab){var p=document.getElementById("tab-"+tab);if(!p)return false;var d=document.createElement("div");d.className="hl-rv-source hl-gate-code-ctl";d.setAttribute("data-rv-chrome","");d.setAttribute("data-pagefind-ignore","");' +
  'var h="";for(var k=14;k<=58;k++){var t=new Array(k+1).join("x");for(var m=0;m<=8;m+=2){h+="<p style=\\"margin-right:"+m+"px\\">Raw <code>| "+t+" | </code> and more</p>";}}d.innerHTML=h;p.appendChild(d);return true;})(__TAB__)';
var BOX_OLD_CODE_CSS = '\n.hl-report-page.hl-report-page .hl-post-content.hl-post-content :is(p, li, dd):has(code) { padding-right: 0 !important; }\n';
/* T-0500.1.11 fix5a: the process tree's kind chip. Its sheet says white-space: nowrap; in a node whose summary text column is narrower than the chip (three or more deep on a phone) the chip hung out
   of the summary and was clipped by the node (opendirectory-62 at 390 and 360px). The control injects one node with a chip no phone column can hold, with the widget's own class names, and measures it at
   360px on the shipped stylesheet (0 faults expected) and on a copy with the chip put back to nowrap (at least 1). */
var BOX_INJECT_KIND_EXPR = '(function(tab){var p=document.getElementById("tab-"+tab);if(!p)return false;var d=document.createElement("div");d.className="hl-ptree";d.setAttribute("data-rv-chrome","");d.setAttribute("data-pagefind-ignore","");' +
  'd.innerHTML="<ul class=\\"hl-ptree-root\\"><li class=\\"hl-ptree-item hl-gate-kind-ctl\\" data-kind=\\"dropper\\"><details class=\\"hl-ptree-node\\" open><summary><span class=\\"pt-rail\\" aria-hidden=\\"true\\"></span>"+' +
  '"<svg class=\\"pt-chevron\\" viewBox=\\"0 0 24 24\\" aria-hidden=\\"true\\"><path d=\\"M9 5l7 7-7 7\\"/></svg><span class=\\"pt-headline\\"><span class=\\"pt-line1\\"><span class=\\"pt-name\\">launcher.exe</span></span></span>"+' +
  '"<span class=\\"pt-kind\\">Side-loaded vendor component, dropper stage two of three</span></summary><div class=\\"pt-detail\\"><p class=\\"pt-why\\">Injected control node.</p></div></details></li></ul>";p.appendChild(d);return true;})(__TAB__)';
var BOX_OLD_KIND_CSS = '\n@media (max-width: 720px) { .hl-report-page.hl-report-page .hl-ptree .pt-kind.pt-kind { white-space: nowrap !important; max-width: none !important; } }\n';
/* T-0500.1.11 fix5a: the process tree's timing bead. A 7px circle on a 3px line, placed at left:N% and pulled back by half its width, hangs 3.5px past
   the line at 0% and 2px above and below it everywhere: the hang row called that a fault (opendirectory-62, 88 faults in 18 places) and the 'short'
   control, which needs the hang row to PASS, failed with it. The row now excuses an empty mark whose centre lies on its aria-hidden track and which lies
   inside the track's parent. The control injects, with the widget's own class names (so the widget's own stylesheet rules place the bead), three tracks:
     fit   beads at 0% and 100%                      shipped expression: 0 faults;   expression with the exclusion off (the old row): faults
     off   a bead at 160% (its centre is off the line) shipped expression: a fault
     big   a 90px bead on the line                   shipped expression: a fault (it leaves the track's row) */
var BOX_INJECT_MARK_EXPR = '(function(tab){var p=document.getElementById("tab-"+tab);if(!p)return false;var d=document.createElement("div");d.className="hl-ptree hl-gate-mark-ctl";d.setAttribute("data-rv-chrome","");d.setAttribute("data-pagefind-ignore","");' +
  'function tr(cls,beads){var h="<div style=\\"padding:10px 12px\\"><span class=\\"pt-track "+cls+"\\" aria-hidden=\\"true\\" style=\\"display:block;width:300px\\">";beads.forEach(function(b){h+="<i style=\\"background:#999;"+b+"\\"></i>";});return h+"</span></div>";}' +
  'd.innerHTML=tr("hl-gate-mark-fit",["left:0%","left:100%"])+tr("hl-gate-mark-off",["left:160%"])+tr("hl-gate-mark-big",["left:50%;width:90px;height:90px"]);p.appendChild(d);return true;})(__TAB__)';
async function boxFitState(page, label, hash) {
  await page.evaluate('location.hash=' + JSON.stringify(hash));
  await CDP.sleep(90);
  /* T-0500.1.7.3 (c4): opening a <details> starts a transform transition on its chevron (0.12s); measured mid-turn the 16px
     icon's bounding box is wider than its box (1.6px past its span on gotenberg, on the control copy), a fault that comes and goes
     with timing. The rows judge where things END UP, so transitions are switched off in the page before anything is opened. */
  await page.evaluate('(function(){if(!document.getElementById("hl-gate-no-transition")){var s=document.createElement("style");s.id="hl-gate-no-transition";' +
    's.textContent="*,*::before,*::after{transition:none!important;animation:none!important}";document.head.appendChild(s);}})()');
  /* every teardown open and, on a phone, every data view's body open: a closed one is the reader's to open, a defect inside it is still a defect */
  await page.evaluate('(function(){document.querySelectorAll("details").forEach(function(d){d.open=true;});' +
    'document.querySelectorAll("button[aria-expanded=false][id^=hl-rv-toggle-]").forEach(function(b){b.click();});})()');
  await CDP.sleep(120);
  var m = await page.json(BOX_EXPR);
  m.label = label;
  if (m.notChecked) return { label: label, notChecked: m.notChecked };
  return m;
}
async function boxFitMeasure(page, url) {
  var states = [];
  for (var v = 0; v < TAB_VIEWPORTS.length; v++) {
    var w = TAB_VIEWPORTS[v][0], h = TAB_VIEWPORTS[v][1];
    await setViewport(page, w, h);
    if (!(await gotoAndWait(page, url))) { states.push({ label: w + 'x' + h, notChecked: 'the tab controller never built at ' + w + 'x' + h }); continue; }
    var views = liveTokens().map(function (t) { return ['#tab-' + t, t]; }).concat([['#one-page', 'one-page']]);
    for (var i = 0; i < views.length; i++) states.push(await boxFitState(page, w + 'x' + h + ' ' + views[i][1], views[i][0]));
  }
  return states;
}
async function boxFitRows(page, url, html) {
  var nameHang = 'no element on any tab hangs out of its box, at the five tab viewports with every teardown open';
  var nameBar = 'every accent edge is as long as the block it marks, at the five tab viewports with every teardown open';
  var states = await boxFitMeasure(page, url);
  [['hang', nameHang], ['bar', nameBar]].forEach(function (x) {
    var v = BOXFIT.verdict(states, x[0]);
    if (v.notChecked) check('NOT CHECKED: ' + x[1], false, v.detail);
    else check(x[1], v.ok, v.detail);
  });
  var base;
  try { base = fs.readFileSync(path.join(ROOT, 'assets', 'css', 'hl-report-tabs.css'), 'utf8'); } catch (e) { base = null; }
  var tab = otherTab();
  for (var c = 0; c < BOX_CONTROLS.length; c++) {
    var ctl = BOX_CONTROLS[c];
    var cname = 'control: on a copy of the page with ' + ({
      wide: 'a next/previous card given content wider than its box, the hang row FAILS and the bar row PASSES',
      short: 'a next/previous card whose accent edge is forced shorter than its block, the bar row FAILS and the hang row PASSES',
      shipped: 'the 390px column-card defect restored (flex 1 1 0 held at 44px), both rows FAIL'
    })[ctl.key];
    if (!base) { check('NOT CHECKED: ' + cname, false, 'assets/css/hl-report-tabs.css could not be read, so no copy could be built'); continue; }
    var cpath = new URL(url).pathname + '__box-fit-' + ctl.key + '/';
    var srv = await SERVER.start({ [cpath]: html }, { root: ROOT, base: BASE, files: { [BOX_CSS_PATH]: base + ctl.css } });
    try {
      await setViewport(page, ctl.vp[0], ctl.vp[1]);
      if (!(await gotoAndWait(page, srv.origin + cpath))) { check('NOT CHECKED: ' + cname, false, 'the tab controller never built on the control copy'); continue; }
      var injected = false;
      if (!(await page.evaluate('!!document.querySelector("#tab-' + tab + ' .hl-rv-nextprev a")'))) {
        /* A report with one tab builds no next/previous footer (T-0500.1.10). The control still has to prove the rows can
           see a card defect, so the gate puts a card of the layout's own shape into the copy, the way it injects a table
           for a report that has none. Nothing on the tab panel is left to chance: no panel, nothing injected, NOT CHECKED. */
        injected = await page.evaluate(BOX_INJECT_CARD_EXPR.replace('__TAB__', JSON.stringify(tab)));
        if (!injected) { check('NOT CHECKED: ' + cname, false, 'the page has no next/previous card on the ' + tab + ' tab and the copy has no panel to put one in'); continue; }
      }
      var st = await boxFitState(page, ctl.vp[0] + 'x' + ctl.vp[1] + ' ' + tab, '#tab-' + tab);
      var hv = BOXFIT.verdict([st], 'hang'), bv = BOXFIT.verdict([st], 'bar');
      if (hv.notChecked || bv.notChecked) { check('NOT CHECKED: ' + cname, false, 'the control copy measured no elements: ' + hv.detail); continue; }
      var names = function (v) { return v.findings.some(function (f) { return /hl-rv-nextprev/.test(f.path); }); };
      var hangOk = ctl.hang ? hv.ok : (!hv.ok && names(hv)), barOk = ctl.bar ? bv.ok : (!bv.ok && names(bv));
      check(cname, hangOk && barOk,
        (injected ? '(on a card the gate injected: the report has one tab and builds no next/previous footer) ' : '') +
        'hang row: ' + (hv.ok ? 'PASS' : 'FAIL ' + hv.count + ' fault(s), first: ' + BOXFIT.describe(hv.findings[0])) +
        ' | bar row: ' + (bv.ok ? 'PASS' : 'FAIL ' + bv.count + ' fault(s), first: ' + BOXFIT.describe(bv.findings[0])));
    } finally { srv.close(); }
  }
  var spanName = 'control: the hang row ignores a row-spanning table cell that lies inside the rows it spans and FAILS one that hangs out of them (two tables the gate injects)';
  await setViewport(page, 1280, 900);
  if (!(await gotoAndWait(page, url))) check('NOT CHECKED: ' + spanName, false, 'the tab controller never built, so nothing was injected');
  else if (!(await page.evaluate(BOX_INJECT_SPAN_EXPR.replace('__TAB__', JSON.stringify(tab))))) check('NOT CHECKED: ' + spanName, false, 'the page has no ' + tab + ' tab panel to put the two tables in');
  else {
    var sst = await boxFitState(page, '1280x900 ' + tab, '#tab-' + tab);
    var shv = BOXFIT.verdict([sst], 'hang');
    if (shv.notChecked) check('NOT CHECKED: ' + spanName, false, 'the control page measured no elements: ' + shv.detail);
    else {
      var onFit = shv.findings.filter(function (f) { return /hl-gate-span-fit/.test(f.path); }), onSpill = shv.findings.filter(function (f) { return /hl-gate-span-spill/.test(f.path); });
      check(spanName, onFit.length === 0 && onSpill.length > 0, 'row-spanning cell inside its three rows: ' + onFit.length + ' fault(s) (0 expected); row-spanning cell hanging out of its two rows: ' + onSpill.length + ' fault(s)' + (onSpill.length ? ', first: ' + BOXFIT.describe(onSpill[0]) : ' (at least 1 expected)'));
    }
  }
  var stName = 'control: a stage card holding one unbroken 90-character token stays inside its box, and the hang row FAILS it on a copy with the old overflow-wrap (a card the gate injects)';
  if (!base) check('NOT CHECKED: ' + stName, false, 'assets/css/hl-report-tabs.css could not be read, so no copy could be built');
  else {
    var stRes = [];
    for (var sv = 0; sv < 2; sv++) {
      var spath = new URL(url).pathname + '__box-fit-stage' + sv + '/';
      var ssrv = await SERVER.start({ [spath]: html }, { root: ROOT, base: BASE, files: sv ? { [BOX_CSS_PATH]: base + BOX_OLD_WRAP_CSS } : {} });
      try {
        await setViewport(page, 1280, 900);
        if (!(await gotoAndWait(page, ssrv.origin + spath)) || !(await page.evaluate(BOX_INJECT_STAGE_EXPR.replace('__TAB__', JSON.stringify(tab))))) { stRes.push(null); continue; }
        var sst2 = await boxFitState(page, '1280x900 ' + tab, '#tab-' + tab);
        var shv2 = BOXFIT.verdict([sst2], 'hang');
        stRes.push(shv2.notChecked ? null : shv2.findings.filter(function (f) { return /hl-gate-stage-ctl/.test(f.path + ' ' + f.sig); }));
      } finally { ssrv.close(); }
    }
    if (!stRes[0] || !stRes[1]) check('NOT CHECKED: ' + stName, false, 'a control page did not build, had no ' + tab + ' tab panel to put the card in, or measured no elements');
    else check(stName, stRes[0].length === 0 && stRes[1].length > 0, 'shipped stylesheet: ' + stRes[0].length + ' fault(s) on the card (0 expected); old overflow-wrap: ' + stRes[1].length + ' fault(s)' + (stRes[1].length ? ', first: ' + BOXFIT.describe(stRes[1][0]) : ' (at least 1 expected)'));
  }
  var cdName = 'control: a paragraph holding an inline code chip that ends in a space keeps the chip inside its box at 360px, and the hang row FAILS it on a copy with the old padding (225 paragraphs the gate injects)';
  if (!base) check('NOT CHECKED: ' + cdName, false, 'assets/css/hl-report-tabs.css could not be read, so no copy could be built');
  else {
    var cdRes = [];
    for (var cv = 0; cv < 2; cv++) {
      var cdpath = new URL(url).pathname + '__box-fit-code' + cv + '/';
      var cdsrv = await SERVER.start({ [cdpath]: html }, { root: ROOT, base: BASE, files: cv ? { [BOX_CSS_PATH]: base + BOX_OLD_CODE_CSS } : {} });
      try {
        await setViewport(page, 360, 800);
        if (!(await gotoAndWait(page, cdsrv.origin + cdpath)) || !(await page.evaluate(BOX_INJECT_CODE_EXPR.replace('__TAB__', JSON.stringify(tab))))) { cdRes.push(null); continue; }
        var cdst = await boxFitState(page, '360x800 ' + tab, '#tab-' + tab);
        var cdv = BOXFIT.verdict([cdst], 'hang');
        cdRes.push(cdv.notChecked ? null : cdv.findings.filter(function (f) { return /hl-gate-code-ctl/.test(f.path + ' ' + f.sig); }));
      } finally { cdsrv.close(); }
    }
    if (!cdRes[0] || !cdRes[1]) check('NOT CHECKED: ' + cdName, false, 'a control page did not build, had no ' + tab + ' tab panel to put the paragraphs in, or measured no elements');
    else check(cdName, cdRes[0].length === 0 && cdRes[1].length > 0, 'shipped stylesheet: ' + cdRes[0].length + ' fault(s) on the 225 paragraphs (0 expected); old padding: ' + cdRes[1].length + ' fault(s)' + (cdRes[1].length ? ', first: ' + BOXFIT.describe(cdRes[1][0]) : ' (at least 1 expected)'));
  }
  var mkName = 'control: the hang row ignores a timing bead centred on the end of its track and FAILS a bead whose centre is off the track or that leaves the track\'s row, and the old row (exclusion off) FAILS the first (three tracks the gate injects)';
  await setViewport(page, 1280, 900);
  if (!(await gotoAndWait(page, url))) check('NOT CHECKED: ' + mkName, false, 'the tab controller never built, so nothing was injected');
  else if (!(await page.evaluate(BOX_INJECT_MARK_EXPR.replace('__TAB__', JSON.stringify(tab))))) check('NOT CHECKED: ' + mkName, false, 'the page has no ' + tab + ' tab panel to put the tracks in');
  else {
    await page.evaluate('location.hash=' + JSON.stringify('#tab-' + tab));
    await CDP.sleep(90);
    var mkNew = await page.json(BOX_EXPR), mkOld = await page.json(BOX_EXPR_NO_MARK);
    if (mkNew.notChecked || !mkNew.measured) check('NOT CHECKED: ' + mkName, false, 'the control page measured no elements');
    else {
      var onTrack = function (m, cls) { return (m.hang || []).filter(function (f) { return f.path.indexOf(cls) >= 0; }); };
      var nFit = onTrack(mkNew, 'hl-gate-mark-fit').length, nOff = onTrack(mkNew, 'hl-gate-mark-off').length, nBig = onTrack(mkNew, 'hl-gate-mark-big').length, oFit = onTrack(mkOld, 'hl-gate-mark-fit').length;
      check(mkName, nFit === 0 && nOff > 0 && nBig > 0 && oFit > 0, 'beads at 0% and 100% of a track: ' + nFit + ' fault(s) (0 expected), ' + oFit + ' with the exclusion off (at least 1 expected); bead at 160%: ' + nOff + ' fault(s) (at least 1 expected); 90px bead on the track: ' + nBig + ' fault(s) (at least 1 expected); ' + (mkNew.excluded && mkNew.excluded['centred mark on a decorative track'] || 0) + ' bead(s) excused on this page');
    }
  }
  var kdName = 'control: a process-tree node whose kind chip is wider than a phone column keeps the chip inside its summary at 360px, and the hang row FAILS it on a copy with the old nowrap (a node the gate injects)';
  if (!base) check('NOT CHECKED: ' + kdName, false, 'assets/css/hl-report-tabs.css could not be read, so no copy could be built');
  else {
    var kdRes = [];
    for (var kv = 0; kv < 2; kv++) {
      var kdpath = new URL(url).pathname + '__box-fit-kind' + kv + '/';
      var kdsrv = await SERVER.start({ [kdpath]: html }, { root: ROOT, base: BASE, files: kv ? { [BOX_CSS_PATH]: base + BOX_OLD_KIND_CSS } : {} });
      try {
        await setViewport(page, 360, 800);
        if (!(await gotoAndWait(page, kdsrv.origin + kdpath)) || !(await page.evaluate(BOX_INJECT_KIND_EXPR.replace('__TAB__', JSON.stringify(tab))))) { kdRes.push(null); continue; }
        var kdst = await boxFitState(page, '360x800 ' + tab, '#tab-' + tab);
        var kdv = BOXFIT.verdict([kdst], 'hang');
        kdRes.push(kdv.notChecked ? null : kdv.findings.filter(function (f) { return /hl-gate-kind-ctl/.test(f.path + ' ' + f.sig); }));
      } finally { kdsrv.close(); }
    }
    if (!kdRes[0] || !kdRes[1]) check('NOT CHECKED: ' + kdName, false, 'a control page did not build, had no ' + tab + ' tab panel to put the node in, or measured no elements');
    else check(kdName, kdRes[0].length === 0 && kdRes[1].length > 0, 'shipped stylesheet: ' + kdRes[0].length + ' fault(s) on the node (0 expected); old nowrap: ' + kdRes[1].length + ' fault(s)' + (kdRes[1].length ? ', first: ' + BOXFIT.describe(kdRes[1][0]) : ' (at least 1 expected)'));
  }
  await restoreReportPage(page, url);
}

/* T-0500.1.10.1: the collapsed data view. Two rows and three controls (lib/box-fit.js, "the collapsed data view", says what is measured).
   Joseph, on a phone, saw the collapsed Data view bar drawn as a whole rounded card with the curated note hanging under it, touching its
   bottom edge. The box-fit rows above open every view before they measure and judge each box against its own content, so neither could.
     1. with each data view collapsed, no visible element of the view overlaps a painted sibling
     2. with each data view collapsed, a bar with rounded bottom corners has no visible sibling under it
   Both over every tab at 1280 and 390 px. Controls, each a copy of the page served with ONE appended rule, all on a view that has the
   curated note (the report's own, or one the gate injects the way the layout builds it):
     overlap   the note given its old margin -8px: row 1 must FAIL, row 2 must PASS                  (1280)
     rounded   the bar given its old full radius with the note under it: row 2 must FAIL, row 1 PASS (390)
     shipped   both old rules restored: BOTH rows must FAIL                                         (390)
   A control whose view or note is not on the page, or whose mutation was not measured, is NOT CHECKED, never a pass. */
var VIEW_VIEWPORTS = [[1280, 900, 'desktop'], [390, 844, 'phone']];
/* the class lists are doubled so the old rule outweighs the fixed one (:has() counts as its most specific argument): a copy whose mutation lost the cascade would move nothing and prove nothing */
var VIEW_OLD_NOTE = '.hl-report-page.hl-report-page .hl-rv-view.hl-rv-view > .hl-rv-curated.hl-rv-curated { margin-top: -8px !important; padding-top: 0 !important; }\n';
var VIEW_OLD_BAR = '.hl-report-page.hl-report-page .hl-rv-view.hl-rv-view > .hl-rv-view-summary.hl-rv-view-summary:has(button[aria-expanded="false"]) { border-bottom: 0 !important; border-radius: 7px !important; }\n';
var VIEW_CONTROLS = [
  { key: 'overlap', vp: [1280, 900, 'desktop'], overlap: false, rounded: true, css: '\n' + VIEW_OLD_NOTE },
  { key: 'rounded', vp: [390, 844, 'phone'], overlap: true, rounded: false, css: '\n' + VIEW_OLD_BAR },
  { key: 'shipped', vp: [390, 844, 'phone'], overlap: false, rounded: false, css: '\n' + VIEW_OLD_NOTE + VIEW_OLD_BAR }
];
var VIEW_INJECT_NOTE_EXPR = '(function(tab){var v=document.querySelector("#tab-"+tab+" .hl-rv-view");if(!v)return false;' +
  'var p=document.createElement("p");p.className="hl-rv-curated";p.setAttribute("data-rv-chrome","");p.setAttribute("data-pagefind-ignore","");' +
  'p.textContent="View selections curated for this report (injected control).";v.appendChild(p);return true;})(__TAB__)';
async function viewCollapsedState(page, label, hash) {
  await page.evaluate('location.hash=' + JSON.stringify(hash));
  await CDP.sleep(90);
  /* every data view collapsed: on a phone they start so, on a desktop the reader's Hide button does it */
  await page.evaluate('document.querySelectorAll("button[aria-expanded=true][id^=hl-rv-toggle-]").forEach(function(b){b.click();})');
  await CDP.sleep(120);
  var m = await page.json(BOXFIT.VIEW_EXPR);
  if (m.notChecked) return { label: label, notChecked: m.notChecked };
  m.label = label;
  return m;
}
async function viewFitRows(page, url, html) {
  if (INLINE) { await inlineFitRows(page, url); return; }   /* T-0637: there is no data view to collapse; the figures are fit-tested where they are */
  var nameOverlap = 'with each data view collapsed, no visible element of the view overlaps a painted sibling, on every tab at 1280 and 390 px';
  var nameRounded = 'with each data view collapsed, a summary bar with rounded bottom corners has no visible sibling under it, on every tab at 1280 and 390 px';
  var states = [];
  for (var v = 0; v < VIEW_VIEWPORTS.length; v++) {
    var w = VIEW_VIEWPORTS[v][0], h = VIEW_VIEWPORTS[v][1];
    await setViewport(page, w, h);
    if (!(await gotoAndWait(page, url))) { states.push({ label: w + 'x' + h, notChecked: 'the tab controller never built at ' + w + 'x' + h }); continue; }
    var toks = liveTokens();
    for (var i = 0; i < toks.length; i++) states.push(await viewCollapsedState(page, w + 'x' + h + ' ' + toks[i], '#tab-' + toks[i]));
  }
  [['overlap', nameOverlap], ['rounded', nameRounded]].forEach(function (x) {
    var vd = BOXFIT.viewVerdict(states, x[0]);
    if (vd.notChecked) check('NOT CHECKED: ' + x[1], false, vd.detail);
    else check(x[1], vd.ok, vd.detail);
  });
  var base;
  try { base = fs.readFileSync(path.join(ROOT, 'assets', 'css', 'hl-report-tabs.css'), 'utf8'); } catch (e) { base = null; }
  for (var c = 0; c < VIEW_CONTROLS.length; c++) {
    var ctl = VIEW_CONTROLS[c];
    var cname = 'control: on a copy of the page with ' + ({
      overlap: 'the curated note given its old margin of -8px over the collapsed bar, the overlap row FAILS and the rounded row PASSES',
      rounded: 'the collapsed bar given its old full radius with the curated note under it, the rounded row FAILS and the overlap row PASSES',
      shipped: 'both old rules restored (the card Joseph saw on a phone), both rows FAIL'
    })[ctl.key];
    if (!base) { check('NOT CHECKED: ' + cname, false, 'assets/css/hl-report-tabs.css could not be read, so no copy could be built'); continue; }
    var cpath = new URL(url).pathname + '__view-fit-' + ctl.key + '/';
    var srv = await SERVER.start({ [cpath]: html }, { root: ROOT, base: BASE, files: { [BOX_CSS_PATH]: base + ctl.css } });
    try {
      await setViewport(page, ctl.vp[0], ctl.vp[1]);
      if (!(await gotoAndWait(page, srv.origin + cpath))) { check('NOT CHECKED: ' + cname, false, 'the tab controller never built on the control copy'); continue; }
      var tab = await page.evaluate('(function(){var n=document.querySelector(".hl-rv-view > .hl-rv-curated");var p=n&&n.closest("[id^=tab-]");return p?p.id.replace("tab-",""):null;})()');
      var injected = false;
      if (!tab) {
        /* a report whose curation names none of the views builds no note; the control still has to show the rows can see the defect, so the
           gate puts a note of the layout's shape into a view of the copy, the way it injects a card or a table elsewhere */
        tab = otherTab();
        injected = await page.evaluate(VIEW_INJECT_NOTE_EXPR.replace('__TAB__', JSON.stringify(tab)));
        if (!injected) { check('NOT CHECKED: ' + cname, false, 'the page has no data view on the ' + tab + ' tab to put a curated note in'); continue; }
      }
      var st = await viewCollapsedState(page, ctl.vp[0] + 'x' + ctl.vp[1] + ' ' + tab, '#tab-' + tab);
      var ov = BOXFIT.viewVerdict([st], 'overlap'), rv = BOXFIT.viewVerdict([st], 'rounded');
      if (ov.notChecked || rv.notChecked) { check('NOT CHECKED: ' + cname, false, 'the control copy measured no collapsed data view: ' + ov.detail); continue; }
      var inView = function (vd) { return vd.findings.some(function (f) { return /hl-rv-view/.test(f.view); }); };
      var ovOk = ctl.overlap ? ov.ok : (!ov.ok && inView(ov)), rvOk = ctl.rounded ? rv.ok : (!rv.ok && inView(rv));
      check(cname, ovOk && rvOk,
        (injected ? '(on a note the gate injected: no view of this report carries one) ' : '') +
        'overlap row: ' + (ov.ok ? 'PASS' : 'FAIL ' + ov.count + ' fault(s), first: ' + ov.detail.split('; ')[0]) +
        ' | rounded row: ' + (rv.ok ? 'PASS' : 'FAIL ' + rv.count + ' fault(s), first: ' + rv.detail.split('; ')[0]));
    } finally { srv.close(); }
  }
  await restoreReportPage(page, url);
}

/* ---------- T-0637: the inline-figures rows ----------
   A report whose front matter says `figures: inline` builds no generated view band (hl-report-tabs.js, .hl-figs-inline). Its figures sit in the text, each directly before the
   report table it is drawn from, and a table's filters share one slim toolbar above that table. These rows replace the rows that assert the band (the cards, the Overview scan rows,
   the view-collapsed fit rows) and measure the same things where they now are: the figure counts against the report's own tables, the placement, the one-table-once rule, the
   toolbars, and what one-page mode and print do with them. Every expectation is read from the source tables (SHAPES, the article with scripts off), never from the figure itself,
   and each row has a control that re-creates the defect on the same page and must FAIL. A kind of figure the report has no table for is not a row: the placement row compares
   the set drawn with the set the report's tables support, so a figure drawn from nothing FAILS there. */
function inlineMeasure(ROLE) {
  var R = ROLE || { ind: 'indicators', chron: 'timeline' };   /* T-0721 P4d: the tab that holds the chronology and the detection guidance on this kind of report */
  function t(e) { return e ? e.textContent.replace(/\s+/g, ' ').trim() : ''; }
  function has(hs, re) { return hs.some(function (h) { return re.test(h); }); }
  function heads(tb) { var hr = tb.tHead ? tb.tHead.rows[0] : tb.rows[0]; return [].slice.call(hr.cells).map(t); }
  var all = [].slice.call(document.querySelectorAll('table'));
  var src = [].slice.call(document.querySelectorAll('.hl-rv-source table'));
  var meta = src.map(function (tb, i) {
    var p = tb.closest('.hl-rv-panel'), body = tb.tBodies[0], hs = heads(tb);
    return { i: i, tab: p ? p.id.replace(/^tab-/, '') : '', hs: hs, n: body ? body.rows.length : 0, hidden: body ? [].slice.call(body.rows).filter(function (r) { return r.hidden; }).length : 0,
      closed: (function () { var d = tb.closest('details'); return !!d && !d.open; })(), names: body ? [].slice.call(body.rows).map(function (r) { return t(r.cells[0]); }) : [] };
  });
  function pick(tab, f) { return meta.filter(function (m) { return m.tab === tab && f(m.hs); }); }
  var RISK_HEAD = /^(Risk (Dimension|Factor)|Dimension)$/i, RISK_SCORE = /^Score|^Rating/i;
  var found = {
    victims: pick('victims', function (h) { return has(h, /Organisation|Organization|Victim/i) && has(h, /Grade/i); })[0] || null,
    stages: pick('chain', function (h) { return has(h, /^(Stage|Phase)$/i) && has(h, /What.*(did|does|happens)/i); })[0] || null,   /* the same two header pairs the page reads (and the gate's SHAPES) */
    attack: pick('chain', function (h) { return has(h, /Tactic.*Technique/i) && has(h, /^Status$/i); }).sort(function (a, b) { return b.n - a.n; })[0] ||
      pick('chain', function (h) { return has(h, /Tactic.*Technique/i) || has(h, /^Tactic$/i) && has(h, /^Technique( ID)?$/i); }).sort(function (a, b) { return b.n - a.n; })[0] || null,
    chron: pick(R.chron, function (h) { return has(h, /^Date|^Time|^When/i) && has(h, /Observation|Event/i); })[0] || null,
    judg: pick('confidence', function (h) { return has(h, /Claim|Judgment/i) && has(h, /Confidence/i); })[0] || pick('confidence', function (h) { return has(h, /Claim|Judgment|Finding/i) && has(h, /Confidence/i); })[0] || null,
    indic: pick(R.ind, function (h) { return has(h, /^Indicator/i) && has(h, /Action/i); })[0] || null,
    risks: pick('overview', function (h) { return h.some(function (x) { return RISK_HEAD.test(x); }) && h.some(function (x) { return RISK_SCORE.test(x); }); })
  };
  // the detection sentence, as the layout reads it
  var rule = null, detBlock = null;
  [].slice.call(document.querySelectorAll('#tab-' + R.ind + ' .hl-rv-source')).forEach(function (b) {
    var h = b.querySelector(':scope > h2'); if (detBlock || !h || !/Detection|Hunting/i.test(t(h))) return; detBlock = b;
    var p = b.querySelector('p'), tx = p ? t(p) : '', mt = tx.match(/(\d+) rules\b/), eng = [];
    tx.replace(/(\d+) (Sigma|Suricata|YARA) \((\d+) detection, (\d+) hunting\)/g, function (_, a, e, d, hh) { eng.push([+a, +d, +hh]); });
    if (/no YARA/.test(tx)) eng.push([0, 0, 0]);
    if (mt && eng.length && eng.every(function (e) { return e[0] === e[1] + e[2]; }) && eng.reduce(function (n, e) { return n + e[0]; }, 0) === +mt[1]) rule = +mt[1];
  });
  var detTable = detBlock ? detBlock.querySelector('table') : null;
  function nextTable(el) {
    for (var i = 0; i < src.length; i++) { if (el.compareDocumentPosition(src[i]) & Node.DOCUMENT_POSITION_FOLLOWING && !el.contains(src[i])) return i; }
    return -1;
  }
  /* review_e42fb4aa0c894315 (P2): a figure in a tab that is not shown has no boxes, so its caption/drawing/source order cannot be read. Each is measured with its hidden ancestors (tab panels, closed teardowns) shown for the read, then put back; one still unmeasured makes the row NOT CHECKED, never PASS. */
  function geo(f) {
    var undo = [];
    if (!f.getClientRects().length) for (var a = f.parentElement; a; a = a.parentElement) {
      if (a.hidden) { undo.push((function (el) { return function () { el.hidden = true; }; })(a)); a.hidden = false; }
      if (a.tagName === 'DETAILS' && !a.open) { undo.push((function (el) { return function () { el.open = false; }; })(a)); a.open = true; }
    }
    var cap = f.firstElementChild, last = f.lastElementChild, dr = f.querySelector('.hl-fig-draw');
    function box(el) { return !!el && el.getClientRects().length > 0; }
    var g = { rendered: f.getClientRects().length > 0, capTop: cap ? cap.getBoundingClientRect().top : 0, drawTop: dr ? dr.getBoundingClientRect().top : 0, srcTop: last ? last.getBoundingClientRect().top : 0, hasDraw: !!dr, boxes: box(cap) && box(last) && (!dr || box(dr)) };
    undo.reverse().forEach(function (u) { u(); });
    return g;
  }
  /* review_e42fb4aa0c894315 (P2): "directly before its source table" means the first element after the figure that is not generated chrome is that table or holds it, not merely that it is the next table somewhere later. */
  /* allowed between a figure and its table: generated chrome only (an authored teardown holding the table is handled below) */
  function skip(el) { return el.hasAttribute('data-rv-chrome') || /^(SCRIPT|STYLE|TEMPLATE)$/.test(el.tagName); }
  function adjacentTo(f, tbl) {
    if (!tbl) return false;
    for (var n = f; n && !(n.classList && n.classList.contains('hl-rv-panel')); n = n.parentElement) {
      /* every node after the figure counts, text included (review: bare text between the figure and the table passed) */
      var s = n.nextSibling, text = false;
      while (s && !(s.nodeType === 1 && !skip(s))) { if (s.nodeType === 3 && /\S/.test(s.nodeValue)) { text = true; break; } s = s.nextSibling; }
      if (text) return false;
      if (!s) continue;
      if (s === tbl) return true;
      if (!s.contains(tbl)) return false;
      /* the authored teardown that holds the table is the boundary review_e42fb4aa0c894315 allows: its own summary, headings and notes come before the table by design */
      if (s.tagName === 'DETAILS') return true;
      /* inside a wrapper, everything before the table on the way down must be chrome too (review round 2: prose inside the wrapper passed) */
      for (var c = tbl; c !== s; c = c.parentElement) for (var q = c.previousSibling; q; q = q.previousSibling) { if (q.nodeType === 3) { if (/\S/.test(q.nodeValue)) return false; } else if (q.nodeType === 1 && !skip(q)) return false; }
      return true;
    }
    return false;
  }
  var figs = [].slice.call(document.querySelectorAll('figure.hl-fig')).map(function (f) {
    var g = geo(f), nx = nextTable(f);
    var kind = (f.className.match(/hl-fig--(\w+)/) || [])[1] || '', prev = f.previousElementSibling, cap = f.firstElementChild, last = f.lastElementChild;
    var cs = getComputedStyle(f);
    var capTitle = cap ? cap.querySelector('.hl-fig-title') : null, capSub = cap ? cap.querySelector('.hl-fig-sub') : null;
    return { title: capTitle ? t(capTitle) : '', sub: capSub ? t(capSub) : '', titlePx: capTitle ? parseFloat(getComputedStyle(capTitle).fontSize) : 0, subPx: capSub ? parseFloat(getComputedStyle(capSub).fontSize) : 0,
      kind: kind, tab: (f.closest('.hl-rv-panel') || {}).id || '', next: nx, adj: nx >= 0 && adjacentTo(f, src[nx]), prevTag: prev ? prev.tagName : '', prevText: prev ? t(prev).slice(0, 160) : '', prevChrome: !!(prev && prev.hasAttribute('data-rv-chrome')),
      capOk: !!cap && cap.tagName === 'FIGCAPTION' && t(cap).length > 0, cap: cap ? t(cap) : '', srcOk: !!last && last.classList.contains('hl-fig-src') && t(last).length > 0, src: last ? t(last) : '',
      chrome: f.hasAttribute('data-rv-chrome') && f.hasAttribute('data-pagefind-ignore'), inDetailsClosed: !!(f.closest('details') && !f.closest('details').open),
      style: { bg: cs.backgroundColor, bt: parseFloat(cs.borderTopWidth), bb: parseFloat(cs.borderBottomWidth), bl: parseFloat(cs.borderLeftWidth), br: parseFloat(cs.borderRightWidth), rad: cs.borderTopLeftRadius, shadow: cs.boxShadow },
      capPx: cap ? parseFloat(getComputedStyle(cap).fontSize) : 0, srcPx: last ? parseFloat(getComputedStyle(last).fontSize) : 0, capFont: cap ? getComputedStyle(cap).fontFamily : '', srcFont: last ? getComputedStyle(last).fontFamily : '',
      capTop: g.capTop, drawTop: g.drawTop, srcTop: g.srcTop, rendered: g.rendered, hasDraw: g.hasDraw, boxes: g.boxes };
  });
  /* T-0637 (p6, Joseph 2026-11-16): nothing says FIGURE as a title. Every figcaption on the page, and the elements inside it, are read for text the stylesheet draws (::before, ::after) as well as the words themselves. */
  var kickers = [], noPseudo = /jsdom/i.test(navigator.userAgent);   /* jsdom does not implement pseudo-element styles (and says so on stderr for each call): its pages are measured for text only */
  if (!noPseudo) [].slice.call(document.querySelectorAll('figcaption')).forEach(function (c) {
    [c].concat([].slice.call(c.querySelectorAll('*'))).forEach(function (el) {
      ['::before', '::after'].forEach(function (ps) {
        var ct = getComputedStyle(el, ps).content;
        if (ct && ct !== 'none' && ct !== 'normal' && /figure/i.test(ct)) kickers.push((c.closest('figure') && c.closest('figure').className || 'figure') + ' ' + el.tagName.toLowerCase() + ps + ' draws ' + ct);
      });
    });
  });
  var facts = [].slice.call(document.querySelectorAll('#tab-overview .hl-facts .hl-fact')).map(function (f) { return { value: t(f.querySelector('strong')), text: t(f), title: f.title || '' }; });
  var fb = document.querySelector('#tab-overview .hl-facts-block');
  var fbPrev = fb ? fb.previousElementSibling : null;
  function hereTab(sel) { return [].slice.call(document.querySelectorAll(sel)); }
  var grade = {}, gf = document.querySelector('figure.hl-fig--grades');
  if (gf) { gf.querySelectorAll('.hl-rv-sq').forEach(function (s) { grade[s.dataset.rvGrade] = (grade[s.dataset.rvGrade] || 0) + 1; }); }
  var keyCounts = {}; hereTab('figure.hl-fig--grades .hl-fig-key').forEach(function (k) { var g = t(k).replace(/^\d+\s*/, ''); keyCounts[g] = +t(k.querySelector('strong')); });
  var victimGrades = {}; if (found.victims) { var vt = src[found.victims.i], gc = heads(vt).findIndex(function (h) { return /Grade/i.test(h); });
    [].slice.call(vt.tBodies[0].rows).forEach(function (r) { var m = t(r.cells[gc]).match(/^(ACCESS SHOWN|COMPROMISED|REACHED|LISTED|CURRENT)/); var g = m ? m[1] : 'OTHER'; victimGrades[g] = (victimGrades[g] || 0) + 1; }); }
  var heat = { cells: hereTab('figure.hl-fig--heat .hl-rv-heat .hl-rv-cell:not(.hl-rv-cell--sw)').length, cols: hereTab('figure.hl-fig--heat .hl-rv-heatcol').map(function (c) { return { n: +t(c.querySelector('.hl-rv-heathead strong')), cells: c.querySelectorAll('.hl-rv-heatcells .hl-rv-cell').length }; }) };
  var risk = hereTab('figure.hl-fig--risk').map(function (f) { return { names: [].slice.call(f.querySelectorAll('.hl-rv-riskrow .hl-rv-riskname')).map(t), bars: f.querySelectorAll('.hl-rv-riskbar').length, fills: f.querySelectorAll('.hl-rv-riskbar > i').length, why: f.querySelectorAll('.hl-rv-riskwhy').length }; });
  var dist = { segs: hereTab('figure.hl-fig--dist .hl-rv-distbar > span').length, keys: hereTab('figure.hl-fig--dist .hl-fig-key strong').map(function (s) { return +t(s); }) };
  var flow = { nodes: hereTab('figure.hl-fig--chain .hl-rv-flow .hl-rv-fnode').length, cards: hereTab('figure.hl-fig--chain .hl-rv-stage').length };
  var diamond = hereTab('figure.hl-fig--diamond .hl-rv-diamond-card').map(function (c) { return { h: t(c.querySelector('h3')), link: !!c.querySelector('a[href^="#"]'), quote: !!c.querySelector('blockquote') }; });
  var rl = document.querySelector('figure.hl-fig--rules .hl-fig-line');
  var rules = rl ? { text: t(rl), nums: (t(rl).match(/: (\d+) rules/g) || []).map(function (x) { return +x.match(/\d+/)[0]; }) } : null;
  var bars = hereTab('.hl-tbar').map(function (b) {
    var nxt = b.nextElementSibling, tb = nxt ? nxt.querySelector('table') : null, idx = tb ? src.indexOf(tb) : -1;
    return { tab: (b.closest('.hl-rv-panel') || {}).id || '', tbl: idx, chips: [].slice.call(b.querySelectorAll('.hl-tbar-chip')).map(function (c) { return { v: c.dataset.rvValue, n: +t(c.querySelector('strong')), pressed: c.getAttribute('aria-pressed') }; }),
      console: !!b.querySelector('.hl-rv-console'), copy: [].slice.call(b.querySelectorAll('button')).filter(function (x) { return /^Copy/.test(x.textContent); }).length, count: t(b.querySelector('.hl-tbar-count')) };
  });
  /* T-0637 (p4): does every row of the chronology hold a date the page can place? The page draws no timeline for a table that has a row with none ("Hours static since discovery | 80+"): an ISO date in every date cell, or, when the table names one year only, a month and day that Date.parse reads with that year. Same rule as the page, read here from the cells. */
  var chronParses = null;
  if (found.chron) {
    var ctb = src[found.chron.i], cbody = ctb && ctb.tBodies[0], chs = ctb ? [].slice.call((ctb.tHead || {}).rows ? ctb.tHead.rows[0].cells : ctb.rows[0].cells).map(t) : [], cdc = chs.findIndex(function (h) { return /^Date|^Time|^When/i.test(h); });
    var ccells = cbody && cdc >= 0 ? [].slice.call(cbody.rows).map(function (r) { return t(r.cells[cdc]); }) : null;
    if (ccells) { var cyears = {}; ccells.forEach(function (c) { (c.match(/\b20\d{2}\b/g) || []).forEach(function (y) { cyears[y] = 1; }); }); var cy = Object.keys(cyears);
      chronParses = ccells.every(function (c) { if (/\d{4}-\d{2}-\d{2}/.test(c)) return true; return cy.length === 1 && !isNaN(Date.parse(c.replace(/\s*\(.*?\)/g, '') + ' ' + cy[0])); }); }
  }
  return { kickers: kickers, chronParses: chronParses, outside: all.filter(function (x) { return !x.closest('.hl-rv-source'); }).length, inSource: src.length, tables: meta.map(function (m) { return { i: m.i, tab: m.tab, n: m.n, hs: m.hs.join('|').slice(0, 60), closed: m.closed }; }),
    found: { victims: found.victims && found.victims.i, stages: found.stages && found.stages.i, attack: found.attack && found.attack.i, chron: found.chron && found.chron.i, judg: found.judg && found.judg.i, indic: found.indic && found.indic.i, risks: found.risks.map(function (m) { return m.i; }) },
    rows: { victims: found.victims && found.victims.n, stages: found.stages && found.stages.n, attack: found.attack && found.attack.n, chron: found.chron && found.chron.n, judg: found.judg && found.judg.n, risks: found.risks.map(function (m) { return m.n; }), riskNames: found.risks.map(function (m) { return m.names; }) },
    rule: rule, detTable: detTable ? src.indexOf(detTable) : -1, detPara: detBlock ? (function () { var p = detBlock.querySelector('p'); return p ? t(p).slice(0, 80) : ''; })() : '',
    figs: figs, facts: facts, factsPrev: fbPrev ? fbPrev.className : null, factsBlock: !!fb, factsSrc: fb ? t(fb.querySelector('.hl-fig-src')) : '', tiles: document.querySelectorAll('.hl-rv-tile, .hl-rv-view').length,
    grade: grade, keyCounts: keyCounts, victimGrades: victimGrades, heat: heat, risk: risk, dist: dist, flow: flow, diamond: diamond, rules: rules, bars: bars,
    attribution: !!document.getElementById('tab-attribution') };
}
function inlineExprFor(role) { return '(' + inlineMeasure.toString() + ')(' + JSON.stringify(role) + ')'; }
var INLINE_EXPR = inlineExprFor(KIND_TABS.threat);
function inlineExpr() { return inlineExprFor(kindTabs()); }
/* The placement row: the set of figures the page draws is the set the report's tables support, each directly before its source table (or after the paragraph it is named after). */
/* T-1454.8: the view file's tile texts that no drawn tile reads. Spaces are ignored, since the value and the label are separate elements. */
function missingKeyTexts(want, drawn) {
  function bare(s) { return String(s).replace(/\s+/g, ''); }
  var got = (drawn || []).map(bare);
  return (want || []).filter(function (k) { return !got.some(function (d) { return d.indexOf(bare(k)) === 0; }); });
}
function inlinePlacementVerdict(m, shapes) {
  if (!m) return { notChecked: true, ok: false, detail: 'nothing was measured' };
  var bad = [], kinds = {}, listed = [];
  m.figs.forEach(function (f) { (kinds[f.kind] = kinds[f.kind] || []).push(f); });
  function expectOne(kind, srcIdx, label, tabCond) {
    var drawn = kinds[kind] || [];
    if (srcIdx === null || srcIdx === undefined || srcIdx < 0) { if (drawn.length) bad.push(drawn.length + ' ' + label + ' figure(s) drawn but the report has no table for it'); return; }
    if (drawn.length !== 1) { bad.push(label + ': ' + drawn.length + ' figure(s) drawn, 1 expected from its source table'); return; }
    listed.push(label);
    var f = drawn[0];
    if (kind === 'grades') {
      var ok = f.prevTag === 'P' && /\d+ ACCESS SHOWN.*\d+ COMPROMISED.*\d+ REACHED.*\d+ LISTED/.test(f.prevText) || (f.next === srcIdx && f.adj !== false);
      if (!ok) bad.push(label + ' is not after the tally paragraph or directly before the victim table (next table index ' + f.next + ', expected ' + srcIdx + ')');
    } else if (f.next !== srcIdx) bad.push(label + ' is not directly before its source table (the next table after it is #' + f.next + ', its table is #' + srcIdx + ')');
    else if (f.adj === false) bad.push(label + ' is not directly before its source table: something that is not page chrome sits between them');
  }
  var hidden = !!(shapes && shapes.overview && shapes.overview.hideVictimCounts);
  if (!hidden) expectOne('grades', m.found.victims, 'grade strip');
  else if ((kinds.grades || []).length) bad.push((kinds.grades || []).length + ' grade strip figure(s) drawn but the view file says hide_victim_counts');
  expectOne('chain', m.found.stages, 'stage ribbon and chain story');
  expectOne('heat', m.found.attack, 'technique heat map');
  if (m.found.chron !== null && m.found.chron !== undefined && m.found.chron >= 0 && m.chronParses === false) {
    /* the chronology has a row with no date the page can place: the page draws no timeline and the table is right there (the dashboard says "View unavailable" for the same table) */
    if ((kinds.timeline || []).length) bad.push((kinds.timeline || []).length + ' timeline figure(s) drawn from a chronology that has a row with no date the page can place');
    listed.push('timeline (a date does not parse: none drawn)');
  } else expectOne('timeline', m.found.chron, 'timeline');
  expectOne('dist', m.found.judg, 'confidence distribution');
  // risk: one figure per risk table, in order
  var rf = kinds.risk || [];
  if (rf.length !== m.found.risks.length) bad.push('risk bars: ' + rf.length + ' figure(s) drawn, ' + m.found.risks.length + ' risk table(s) in the report');
  else rf.forEach(function (f, i) { listed.push('risk bars ' + (i + 1)); if (f.next !== m.found.risks[i]) bad.push('risk bars ' + (i + 1) + ' is not directly before its risk table (next table #' + f.next + ', its table #' + m.found.risks[i] + ')'); else if (f.adj === false) bad.push('risk bars ' + (i + 1) + ' is not directly before its risk table: something that is not page chrome sits between them'); });
  // diamond: after the first statement of the attribution section; one when the tab exists
  var df = kinds.diamond || [];
  if (m.attribution) {
    if (df.length !== 1) bad.push('Diamond Model: ' + df.length + ' figure(s) drawn, 1 expected');
    else { listed.push('Diamond Model'); if (df[0].prevTag !== 'P' && df[0].prevTag !== 'H2') bad.push('Diamond Model does not follow a paragraph or the section heading (' + df[0].prevTag + ')'); }
  } else if (df.length) bad.push('a Diamond Model is drawn but the report has no attribution tab');
  // rules: only when the detection sentence reconciles
  var rl = kinds.rules || [];
  if (m.rule !== null) {
    if (rl.length !== 1) bad.push('rule counts: ' + rl.length + ' figure(s) drawn, 1 expected from the detection sentence');
    else { listed.push('rule counts'); if (m.detTable >= 0 ? (rl[0].next !== m.detTable || rl[0].adj === false) : rl[0].prevTag !== 'P') bad.push('rule counts are not before the detection section\'s first table or after its first paragraph'); }
  } else if (rl.length) bad.push('rule counts are drawn but the detection sentence does not reconcile');
  var known = { grades: 1, chain: 1, heat: 1, timeline: 1, dist: 1, risk: 1, diamond: 1, rules: 1 };
  m.figs.forEach(function (f) { if (!known[f.kind]) bad.push('an unknown figure kind "' + f.kind + '" is drawn'); if (f.inDetailsClosed) bad.push(f.kind + ' figure is inside a closed teardown'); });
  // the facts line
  var want = shapes && shapes.overview ? shapes.overview.tiles : null;
  if (!want || !want.length) { if (m.facts.length) bad.push(m.facts.length + ' fact(s) drawn but the report has no source for any'); }
  else {
    listed.push('facts line');
    var got = m.facts.map(function (f) { return f.value; });
    if (got.join('\u0001') !== want.join('\u0001')) bad.push('the facts line reads [' + got.join(' | ') + '], the report\'s tables give [' + want.join(' | ') + ']');
    missingKeyTexts(shapes.overview.keyTexts, m.facts.map(function (f) { return f.text; })).forEach(function (k) { bad.push('no fact reads "' + k + '", the text the view file sets'); });
    if (!m.factsBlock) bad.push('no facts block');
    else if (m.factsPrev !== 'hl-rv-panel-head') bad.push('the facts line does not open the Overview panel (it follows ' + m.factsPrev + ')');
    if (!m.factsSrc || !/Counted from/.test(m.factsSrc)) bad.push('the facts line has no source line');
    m.facts.forEach(function (f, i) { if (!/How counted: .* From /.test(f.title)) bad.push('fact ' + (i + 1) + ' says nothing of where it is counted from'); });
  }
  if (m.tiles) bad.push(m.tiles + ' generated tile(s) or view band(s) still on the page');
  if (!listed.length) return { notChecked: true, ok: false, detail: 'the report has no table any figure could be drawn from, so nothing was compared' };
  return { notChecked: false, ok: bad.length === 0, why: bad, detail: listed.length + ' figure kind(s) compared with the report\'s tables (' + listed.join(', ') + '); ' + m.figs.length + ' figure(s) drawn, ' + m.facts.length + ' fact(s)' + (bad.length ? '; ' + bad.join('; ') : '') };
}
/* Anatomy: a caption above the drawing, a source line under it, no box, one hairline above, sans text at or over the floor, generated chrome. */
function inlineAnatomyVerdict(m) {
  if (!m || !m.figs.length) return { notChecked: true, ok: false, detail: 'no figure is on this page, so nothing was measured' };
  var bad = [];
  m.figs.forEach(function (f) {
    var n = f.kind + ' figure';
    if (!f.capOk) bad.push(n + ' has no caption as its first child');
    if (!f.srcOk) bad.push(n + ' has no source line as its last child');
    if (!f.chrome) bad.push(n + ' is not marked data-rv-chrome and data-pagefind-ignore');
    var s = f.style;
    /* Joseph, 2026-11-15 (live previews): figures stand apart from the prose as a quiet panel: a 1px border on every side, a fill, a radius of at most 8px, no shadow. */
    if (!(s.bt === 1 && s.br === 1 && s.bb === 1 && s.bl === 1)) bad.push(n + ' is not a panel with a 1px border on every side (' + [s.bt, s.br, s.bb, s.bl].join('/') + ')');
    if (/rgba\(0, 0, 0, 0\)|transparent/.test(s.bg)) bad.push(n + ' has no fill, so it does not stand apart from the text');
    if (!/^\d+(\.\d+)?px$/.test(s.rad) || parseFloat(s.rad) > 8) bad.push(n + ' has a radius over 8px (' + s.rad + ')');
    if (s.shadow !== 'none') bad.push(n + ' has a shadow');
    if (f.capPx && f.capPx < 15) bad.push(n + ' caption is ' + f.capPx + 'px, under the 15px floor');
    if (f.srcPx && f.srcPx < 15) bad.push(n + ' source line is ' + f.srcPx + 'px, under the 15px floor');
    if (/mono|Consolas|Menlo|Courier/i.test(f.capFont + ' ' + f.srcFont)) bad.push(n + ' caption or source line is set in monospace');
    if (f.drawTop && f.capTop && f.capTop > f.drawTop) bad.push(n + ' caption is below the drawing');
    if (f.drawTop && f.srcTop && f.srcTop < f.drawTop) bad.push(n + ' source line is above the drawing');
    if (/^(Figure|Fig\.)\s*\d/i.test(f.cap)) bad.push(n + ' caption is numbered, which would collide with the author\'s numbering');
    /* T-0637 (p6, Joseph 2026-11-16): the caption is a TITLE naming the visual, with the old caption sentence under it as a smaller subtitle; no "FIGURE" label above it. */
    if (!f.title) bad.push(n + ' has no title (.hl-fig-title) in its caption');
    else if (/^(figure\b|fig\b\.?)/i.test(f.title)) bad.push(n + ' title reads "' + f.title + '", a label and not a title');
    if (f.title && f.titlePx && f.titlePx < 16) bad.push(n + ' title is ' + f.titlePx + 'px, under the 16px floor');
    if (f.sub && f.subPx && f.subPx < 15) bad.push(n + ' subtitle is ' + f.subPx + 'px, under the 15px floor');
    if (f.title && f.sub && f.titlePx && f.subPx && f.titlePx <= f.subPx) bad.push(n + ' title (' + f.titlePx + 'px) is not larger than its subtitle (' + f.subPx + 'px)');
  });
  (m.kickers || []).forEach(function (k) { bad.push('a caption draws the word FIGURE: ' + k); });
  /* review_8c4765abb77645e9: the caption, the drawing and the source line each need a box of their own before their order is read */
  var unmeasured = m.figs.filter(function (f) { return f.rendered === false || f.boxes === false; }).map(function (f) { return f.kind; });
  if (!bad.length && unmeasured.length) return { notChecked: true, ok: false, detail: unmeasured.length + ' of ' + m.figs.length + ' figure(s) drew no boxes even with their tab shown (' + unmeasured.join(', ') + '), so the caption, drawing and source order was not measured' };
  return { notChecked: false, ok: bad.length === 0, why: bad, detail: m.figs.length + ' figure(s): a title with its subtitle above the drawing and no FIGURE label (' + m.figs.map(function (f) { return f.title; }).join(' | ') + '), source line under, a panel (1px border all round, a fill, radius at most 8px, no shadow), sans at or over the floor' + (bad.length ? '; ' + bad.join('; ') : '') };
}
/* One table once: the article's tables (scripts off) are the page's tables, all inside the report's own sections, none re-drawn. */
function inlineOnceVerdict(m, article) {
  if (article === null || article === undefined) return { notChecked: true, ok: false, detail: 'the article was not counted with scripts off, so there is nothing to compare the built page with' };
  var bad = [];
  if (m.outside !== 0) bad.push(m.outside + ' table(s) outside the report\'s own sections');
  if (m.inSource !== article) bad.push('the built page has ' + m.inSource + ' table(s) in the report\'s sections, the article has ' + article);
  return { notChecked: false, ok: bad.length === 0, why: bad, detail: article + ' table(s) in the article (scripts off), ' + m.inSource + ' in the report\'s sections on the built page, ' + m.outside + ' outside them' + (bad.length ? '; ' + bad.join('; ') : '') };
}
function inlineCountsVerdicts(m, shapes) {
  var out = [];
  function add(name, v) { out.push({ name: name, v: v }); }
  if (m.found.victims !== null && m.found.victims !== undefined && m.found.victims >= 0 && (m.figs.some(function (f) { return f.kind === 'grades'; }))) {
    var bad = [], n = m.rows.victims, sq = Object.keys(m.grade).reduce(function (a, k) { return a + m.grade[k]; }, 0), ks = Object.keys(m.keyCounts).reduce(function (a, k) { return a + m.keyCounts[k]; }, 0);
    if (sq !== n) bad.push(sq + ' square(s), the victim table has ' + n + ' row(s)');
    if (ks !== n) bad.push('the keys add up to ' + ks + ', the table has ' + n + ' row(s)');
    Object.keys(m.victimGrades).forEach(function (g) { if ((m.grade[g] || 0) !== m.victimGrades[g]) bad.push(g + ': ' + (m.grade[g] || 0) + ' square(s), ' + m.victimGrades[g] + ' row(s) of that grade'); });
    add('the grade strip draws one square for every row of the victim table and its keys give the count of each grade', { ok: bad.length === 0, detail: sq + ' square(s) against ' + n + ' row(s); keys ' + JSON.stringify(m.keyCounts) + (bad.length ? '; ' + bad.join('; ') : '') });
  }
  if (m.figs.some(function (f) { return f.kind === 'heat'; })) {
    var bh = [], na = m.rows.attack;
    if (m.heat.cells !== na) bh.push(m.heat.cells + ' cell(s), the ATT&CK table has ' + na + ' row(s)');
    m.heat.cols.forEach(function (c, i) { if (c.n !== c.cells) bh.push('column ' + (i + 1) + ' says ' + c.n + ' and draws ' + c.cells); });
    add('the technique heat map draws one cell for every ATT&CK procedure row and each column states its own count', { ok: bh.length === 0, detail: m.heat.cells + ' cell(s) in ' + m.heat.cols.length + ' column(s) against ' + na + ' row(s)' + (bh.length ? '; ' + bh.join('; ') : '') });
  }
  if (m.risk.length) {
    var br = [];
    m.risk.forEach(function (f, i) {
      var names = m.rows.riskNames[i] || [];
      if (f.names.join('|') !== names.join('|')) br.push('figure ' + (i + 1) + ' draws [' + f.names.join(' | ') + '], the table has [' + names.join(' | ') + ']');
      if (f.bars !== names.length || f.fills !== names.length) br.push('figure ' + (i + 1) + ' has ' + f.bars + ' bar(s) and ' + f.fills + ' fill(s) for ' + names.length + ' row(s)');
      if (f.why) br.push('figure ' + (i + 1) + ' repeats the table\'s rationale text');
    });
    add('the risk bars draw one bar for every row of each risk table, in its order', { ok: br.length === 0, detail: m.risk.length + ' figure(s) over ' + m.rows.risks.reduce(function (a, b) { return a + b; }, 0) + ' row(s)' + (br.length ? '; ' + br.join('; ') : '') });
  }
  if (m.figs.some(function (f) { return f.kind === 'dist'; })) {
    var bd = [], nj = m.rows.judg, sum = m.dist.keys.reduce(function (a, b) { return a + b; }, 0);
    if (sum !== nj) bd.push('the keys add up to ' + sum + ', the judgments table has ' + nj + ' row(s)');
    if (m.dist.segs !== m.dist.keys.length) bd.push(m.dist.segs + ' segment(s) for ' + m.dist.keys.length + ' confidence word(s)');
    add('the confidence distribution has a segment for every printed confidence and its counts add up to the judgments table', { ok: bd.length === 0, detail: m.dist.segs + ' segment(s), keys ' + JSON.stringify(m.dist.keys) + ' against ' + nj + ' row(s)' + (bd.length ? '; ' + bd.join('; ') : '') });
  }
  if (m.figs.some(function (f) { return f.kind === 'diamond'; })) {
    var bm = [];
    if (m.diamond.length !== 4) bm.push(m.diamond.length + ' cell(s), 4 expected');
    m.diamond.forEach(function (c) { if (c.quote && !c.link) bm.push(c.h + ' quotes a section and gives no link to it'); });
    add('the Diamond Model has its four cells and each cell that quotes the report links to the section it quotes', { ok: bm.length === 0, detail: m.diamond.map(function (c) { return c.h + (c.link ? ' (linked)' : ''); }).join(', ') + (bm.length ? '; ' + bm.join('; ') : '') });
  }
  if (m.rules) {
    var bl = [], total = m.rules.nums.reduce(function (a, b) { return a + b; }, 0);
    if (m.rule !== null && total !== m.rule) bl.push('the line adds up to ' + total + ' rules, the detection sentence says ' + m.rule);
    add('the rule-count line adds up to the detection sentence it is read from', { ok: bl.length === 0, detail: m.rules.text.slice(0, 120) + (bl.length ? '; ' + bl.join('; ') : '') });
  }
  return out;
}
var INLINE_TOOLBAR_EXPR = '(function(){function t(e){return e?e.textContent.replace(/\\s+/g," ").trim():"";}' +
  'return [].slice.call(document.querySelectorAll(".hl-tbar")).map(function(b,bi){var nxt=b.nextElementSibling,tb=nxt?nxt.querySelector("table"):null;if(!tb||!tb.tBodies[0])return null;' +
  'var rows=[].slice.call(tb.tBodies[0].rows);return {bi:bi,tab:(b.closest(".hl-rv-panel")||{}).id,rows:rows.length,shown:rows.filter(function(r){return !r.hidden;}).length,count:t(b.querySelector(".hl-tbar-count")),' +
  'chips:[].slice.call(b.querySelectorAll(".hl-tbar-chip")).map(function(c){return {v:c.dataset.rvValue,n:+t(c.querySelector("strong")),p:c.getAttribute("aria-pressed")};})};}).filter(Boolean);})()';
function inlineToolbarVerdict(rows, pressed, cleared) {
  if (!rows || !rows.length) return { notChecked: true, ok: false, detail: 'the page has no table toolbar with filter chips, so nothing was measured' };
  var bad = [];
  rows.forEach(function (r) {
    var real = r.chips.filter(function (c) { return c.v !== ''; }), sum = real.reduce(function (a, c) { return a + c.n; }, 0), all = r.chips.filter(function (c) { return c.v === ''; })[0];
    if (!all || all.n !== r.rows) bad.push('toolbar ' + r.bi + ' (' + r.tab + '): the All chip says ' + (all ? all.n : 'nothing') + ', the table has ' + r.rows + ' row(s)');
    if (sum !== r.rows) bad.push('toolbar ' + r.bi + ': the chips add up to ' + sum + ', the table has ' + r.rows + ' row(s)');
    if (r.shown !== r.rows) bad.push('toolbar ' + r.bi + ': ' + (r.rows - r.shown) + ' row(s) hidden at rest');
    if (r.count !== '') bad.push('toolbar ' + r.bi + ': the count line reads ' + JSON.stringify(r.count) + ' at rest');
  });
  if (pressed) pressed.forEach(function (p) {
    if (p.shown !== p.want) bad.push('toolbar ' + p.bi + ': pressing ' + JSON.stringify(p.v) + ' shows ' + p.shown + ' row(s), its chip says ' + p.want);
    if (!new RegExp('^Showing ' + p.want + ' of ' + p.rows + ' ').test(p.count)) bad.push('toolbar ' + p.bi + ': the count line reads ' + JSON.stringify(p.count) + ' while filtered');
    if (p.pressedChips !== 1) bad.push('toolbar ' + p.bi + ': ' + p.pressedChips + ' chips are pressed after one press');
  });
  if (cleared) cleared.forEach(function (p) { if (p.shown !== p.rows || p.count !== '') bad.push('toolbar ' + p.bi + ': a second press leaves ' + p.shown + ' of ' + p.rows + ' row(s), count ' + JSON.stringify(p.count)); });
  return { notChecked: false, ok: bad.length === 0, why: bad, detail: rows.length + ' toolbar(s): ' + rows.map(function (r) { return r.tab.replace('tab-', '') + ' ' + r.chips.length + ' chip(s) over ' + r.rows + ' row(s)'; }).join(', ') + (bad.length ? '; ' + bad.join('; ') : '') };
}
async function inlineToolbarRun(page, tabs) {
  var all = [], pressed = [], cleared = [];
  function chipBars(tab) { return page.json(INLINE_TOOLBAR_EXPR).then(function (rows) { return rows.filter(function (r) { return r.tab === 'tab-' + tab && r.chips.length; }); }); }
  for (var i = 0; i < tabs.length; i++) {
    await page.evaluate('location.hash="#tab-' + tabs[i] + '"'); await CDP.sleep(250);
    var rows = await chipBars(tabs[i]);
    for (var k = 0; k < rows.length; k++) {
      var r = rows[k]; all.push(r);
      var first = r.chips.filter(function (c) { return c.v !== ''; })[0]; if (!first) continue;
      var js = function (tab, kk, v, act) { return '(function(){var bars=[].slice.call(document.querySelectorAll("#tab-' + tab + ' .hl-tbar")).filter(function(x){return x.querySelector(".hl-tbar-chip");});var b=bars[' + kk + '];var c=[].slice.call(b.querySelectorAll(".hl-tbar-chip")).filter(function(x){return x.dataset.rvValue===' + JSON.stringify(v) + ';})[0];' + act + '})()'; };
      await page.evaluate(js(tabs[i], k, first.v, 'c.scrollIntoView({block:"center"});c.click();')); await CDP.sleep(150);
      var st = (await chipBars(tabs[i]))[k];
      pressed.push({ bi: r.bi, v: first.v, want: first.n, rows: st.rows, shown: st.shown, count: st.count, pressedChips: st.chips.filter(function (c) { return c.p === 'true' && c.v !== ''; }).length });
      await page.evaluate(js(tabs[i], k, first.v, 'c.click();')); await CDP.sleep(150);
      var st2 = (await chipBars(tabs[i]))[k];
      cleared.push({ bi: r.bi, rows: st2.rows, shown: st2.shown, count: st2.count });
    }
  }
  return { all: all, pressed: pressed, cleared: cleared };
}
async function inlineArticleTables(page, url) {
  await page.send('Emulation.setScriptExecutionDisabled', { value: true });
  var n = null;
  try { await page.send('Page.navigate', { url: url }); await CDP.sleep(1200); n = await page.json('document.querySelectorAll(".hl-post-content table").length'); }
  finally { await page.send('Emulation.setScriptExecutionDisabled', { value: false }); }
  return n;
}
/* One-page mode and print restore the article order: the generated figures and the filters are not drawn, every row of a filtered table is back. */
/* press the first chip of the ATT&CK console that hides some rows of the report's table but not all; returns whether one was pressed */
var INLINE_CONSOLE_PRESS_EXPR = '(function(){var P=document.getElementById("tab-chain");var con=P&&P.querySelector(".hl-rv-console");if(!con)return false;var tb=con.closest(".hl-tbar"),nx=tb&&tb.nextElementSibling,t=nx&&nx.querySelector("table");var n=t&&t.tBodies[0]?t.tBodies[0].rows.length:0;' +
  'var c=[].slice.call(con.querySelectorAll(".hl-rv-facets .hl-rv-fchip")).filter(function(x){var k=+(x.querySelector("strong")||{}).textContent;return k>0&&k<n&&x.getAttribute("aria-pressed")!=="true";})[0];if(!c)return false;c.scrollIntoView({block:"center"});c.click();return true;})()';
var INLINE_ONEPAGE_EXPR = '(function(){var figs=[].slice.call(document.querySelectorAll("figure.hl-fig,.hl-facts-block,.hl-tbar-filters,.hl-rv-minibar-anchor"));var shown=figs.filter(function(f){var r=f.getBoundingClientRect();return r.width>0||r.height>0;});' +
  'var rows=[].slice.call(document.querySelectorAll(".hl-rv-source tbody tr")),hid=rows.filter(function(r){return r.hidden;}).length;return {figs:figs.length,shown:shown.length,shownNames:shown.slice(0,3).map(function(f){return f.className.split(" ")[0];}),rows:rows.length,hiddenRows:hid,one:document.documentElement.classList.contains("hl-onepage")};})()';
/* The first tab, in the report's order, whose toolbar has a chip to press (the Grade, Confidence and Type chips, or the ATT&CK console's chips are not toolbar chips): null when the report draws none. */
var INLINE_CHIP_TAB_EXPR = '(function(){var tabs=[].slice.call(document.querySelectorAll(".hl-rv-panel"));for(var i=0;i<tabs.length;i++){var c=[].slice.call(tabs[i].querySelectorAll(".hl-tbar-chip")).filter(function(x){return x.dataset.rvValue!=="";})[0];if(c)return tabs[i].id.replace("tab-","");}return null;})()';
async function inlineOnePageRows(page, url) {
  var nameFig = 'one-page mode and print hide the generated figures and filters, leaving the article as written';
  var nameRows = 'one-page mode and print bring every row of a filtered table back';
  await setViewport(page, 1280, 900);
  if (!(await gotoAndWait(page, url))) { check('NOT CHECKED: ' + nameFig, false, 'the tab controller never built, so nothing was measured'); check('NOT CHECKED: ' + nameRows, false, 'the tab controller never built, so nothing was measured'); return; }
  // filter something first so a row is hidden when the mode changes: the first tab with a toolbar chip, in the report's order
  var tab = await page.json(INLINE_CHIP_TAB_EXPR);
  var did = false, didCon = false;
  if (tab) {
    await page.evaluate('location.hash="#tab-' + tab + '"'); await CDP.sleep(250);
    did = await page.json('(function(){var c=[].slice.call(document.querySelectorAll("#tab-' + tab + ' .hl-tbar-chip")).filter(function(x){return x.dataset.rvValue!=="";})[0];if(!c)return false;c.scrollIntoView({block:"center"});c.click();return true;})()');
  }
  // the ATT&CK console filters the report's own table too: its chip (one that hides some rows but not all) is pressed as well
  if (hasTab('chain')) {
    await page.evaluate('location.hash="#tab-chain"'); await CDP.sleep(250);
    didCon = await page.json(INLINE_CONSOLE_PRESS_EXPR);
  }
  var before = await page.json(INLINE_ONEPAGE_EXPR);
  await page.evaluate('location.hash="#one-page"'); await CDP.sleep(350);
  var one = await page.json(INLINE_ONEPAGE_EXPR);
  // control (known positive): a stylesheet that draws the generated figures again in one-page mode must make the figures row FAIL
  /* T-0637: a report whose only generated element sits in a container one-page mode never shows (the 109.230.231.37 overview: a slim-bar anchor and no figure) gives the
     stylesheet nothing it can paint, so the control adds one generated figure of its own to the first report section first: the known positive is then on every page */
  await page.evaluate('(function(){if(document.querySelector(".hl-rv-source figure.hl-fig"))return;var src=document.querySelector(".hl-post-content .hl-rv-source");if(!src)return;var f=document.createElement("figure");f.className="hl-fig hl-gate-ctl-fig";f.textContent="gate control figure";src.insertBefore(f,src.firstChild);})()');
  await page.evaluate('(function(){var s=document.createElement("style");s.id="hl-gate-onepage-ctl";s.textContent="html.hl-onepage .hl-report-page.hl-figs-inline figure.hl-fig.hl-fig.hl-fig,html.hl-onepage .hl-report-page.hl-figs-inline .hl-facts-block.hl-facts-block.hl-facts-block,html.hl-onepage .hl-report-page.hl-figs-inline .hl-tbar-filters.hl-tbar-filters.hl-tbar-filters,html.hl-onepage .hl-report-page.hl-figs-inline .hl-rv-minibar-anchor.hl-rv-minibar-anchor.hl-rv-minibar-anchor{display:block !important;}";document.head.appendChild(s);})()'); await CDP.sleep(150);
  var oneCtl = await page.json(INLINE_ONEPAGE_EXPR);
  await page.evaluate('(function(){var s=document.getElementById("hl-gate-onepage-ctl");if(s)s.remove();[].slice.call(document.querySelectorAll(".hl-gate-ctl-fig")).forEach(function(f){f.remove();});})()'); await CDP.sleep(100);
  if (tab) {
    await page.evaluate('location.hash="#tab-' + tab + '"'); await CDP.sleep(250);
    await page.evaluate('(function(){var c=[].slice.call(document.querySelectorAll("#tab-' + tab + ' .hl-tbar-chip")).filter(function(x){return x.dataset.rvValue!=="";})[0];if(c){c.scrollIntoView({block:"center"});c.click();}})()');
  }
  if (didCon) { await page.evaluate('location.hash="#tab-chain"'); await CDP.sleep(250); await page.json(INLINE_CONSOLE_PRESS_EXPR); }
  await page.send('Emulation.setEmulatedMedia', { media: 'print' });
  await page.evaluate('window.dispatchEvent(new Event("beforeprint"))'); await CDP.sleep(300);
  var pr = await page.json(INLINE_ONEPAGE_EXPR);
  await page.send('Emulation.setEmulatedMedia', { media: 'screen' });
  await page.evaluate('window.dispatchEvent(new Event("afterprint"))'); await CDP.sleep(250);
  // row 1: the generated figures and filters are not drawn
  var bad = [];
  if (!one.one) bad.push('the page is not in one-page mode');
  if (one.shown) bad.push(one.shown + ' of ' + one.figs + ' generated figure or filter element(s) are drawn in one-page mode (' + one.shownNames.join(', ') + ')');
  if (pr.shown) bad.push(pr.shown + ' of ' + pr.figs + ' generated figure or filter element(s) are drawn in print (' + pr.shownNames.join(', ') + ')');
  var figDetail = 'one-page: ' + one.shown + ' of ' + one.figs + ' generated element(s) drawn; print: ' + pr.shown + ' of ' + pr.figs + ' drawn' + (bad.length ? '; ' + bad.join('; ') : '');
  if (!one.figs) check('NOT CHECKED: ' + nameFig, false, 'the page drew no generated figure, facts line or filter, so there was nothing to hide');
  else {
    check(nameFig, bad.length === 0, figDetail);
    check('control: a stylesheet that draws the generated figures again in one-page mode makes the figures row FAIL', oneCtl.shown > 0 && one.one, oneCtl.shown > 0 ? 'FAILS as designed: ' + oneCtl.shown + ' of ' + oneCtl.figs + ' generated element(s) drawn in one-page mode' : 'the control did NOT fire: ' + oneCtl.shown + ' of ' + oneCtl.figs + ' drawn');
  }
  // row 2: every row of a filtered table is back
  if (!did && !didCon) check('NOT CHECKED: ' + nameRows, false, 'this report draws no filter on any tab (no toolbar chip, and no console chip that hides some rows of its ATT&CK table), so no row could be hidden before the mode change');
  else {
    var bad2 = [], pressedWhat = (did ? 'toolbar chip on tab ' + tab : '') + (did && didCon ? ' and ' : '') + (didCon ? 'console chip on the chain tab' : '');
    if (!before.hiddenRows) bad2.push('pressing ' + pressedWhat + ' hid no row, so the reset was not exercised');
    if (one.hiddenRows) bad2.push(one.hiddenRows + ' row(s) still hidden in one-page mode');
    if (pr.hiddenRows) bad2.push(pr.hiddenRows + ' row(s) still hidden in print');
    check(nameRows, bad2.length === 0, pressedWhat + ': filtered state ' + before.hiddenRows + ' of ' + before.rows + ' row(s) hidden; one-page: ' + one.hiddenRows + ' hidden; print: ' + pr.hiddenRows + ' hidden' + (bad2.length ? '; ' + bad2.join('; ') : ''));
    if (before.hiddenRows) {
      // control (known positive): a row left hidden in one-page mode must make the same measure FAIL
      await page.evaluate('location.hash="#one-page"'); await CDP.sleep(350);
      await page.evaluate('(function(){var r=document.querySelector(".hl-rv-source tbody tr");if(r){r.hidden=true;r.setAttribute("data-gate-ctl","1");}})()');
      var rowCtl = await page.json(INLINE_ONEPAGE_EXPR);
      await page.evaluate('(function(){var r=document.querySelector("[data-gate-ctl]");if(r){r.hidden=false;r.removeAttribute("data-gate-ctl");}})()');
      check('control: a row left hidden in one-page mode makes the filtered-rows row FAIL', rowCtl.one && rowCtl.hiddenRows > 0, rowCtl.hiddenRows > 0 ? 'FAILS as designed: ' + rowCtl.hiddenRows + ' row(s) hidden in one-page mode' : 'the control did NOT fire: ' + rowCtl.hiddenRows + ' hidden');
    }
  }
  await page.evaluate('location.hash="#tab-' + firstTab() + '"'); await CDP.sleep(100);
}
var INLINE_FIT_EXPR = '(function(){var vw=document.documentElement.clientWidth,bad=[],n=0;[].slice.call(document.querySelectorAll(".hl-rv-panel:not([hidden]) figure.hl-fig, .hl-rv-panel:not([hidden]) .hl-facts-block")).forEach(function(f){n++;var r=f.getBoundingClientRect();if(r.right>vw+1||r.left<-1)bad.push(f.className.split(" ").pop()+" spans "+Math.round(r.left)+".."+Math.round(r.right)+" of "+vw);' +
  '[].slice.call(f.querySelectorAll("*")).forEach(function(e){var b=e.getBoundingClientRect();if(b.width>0&&(b.right>vw+1)){var sc=false;for(var a=e;a&&a!==f;a=a.parentElement){var o=getComputedStyle(a).overflowX;if((o==="auto"||o==="scroll")&&a.getBoundingClientRect().right<=vw+1){sc=true;break;}}if(!sc)bad.push((e.className||e.tagName).toString().split(" ")[0]+" ends at "+Math.round(b.right)+" of "+vw);}});});' +
  'var doc=document.documentElement;return {n:n,bad:bad.slice(0,6),badCount:bad.length,scrollW:doc.scrollWidth,client:doc.clientWidth};})()';
async function inlinePhoneRows(page, width) {
  var name = width + ' px: every figure fits the screen (a wide drawing scrolls in its own container) and the page does not scroll sideways';
  var total = 0, bad = [];
  for (var c = 0; c < liveTokens().length; c++) {
    await page.evaluate('location.hash=' + JSON.stringify('#tab-' + liveTokens()[c])); await CDP.sleep(250);
    var m = await page.json(INLINE_FIT_EXPR); total += m.n;
    if (m.badCount) bad.push(liveTokens()[c] + ': ' + m.bad.join('; '));
    if (m.scrollW > m.client + 1) bad.push(liveTokens()[c] + ': the page is ' + m.scrollW + ' px wide in a ' + m.client + ' px screen');
  }
  if (!total) { check('NOT CHECKED: ' + name, false, 'no figure was on any tab, so nothing was measured'); return; }
  check(name, bad.length === 0, total + ' figure(s) and facts line(s) measured across ' + liveTokens().length + ' tab(s)' + (bad.length ? '; ' + bad.join(' | ') : ''));
  await page.evaluate('location.hash="#tab-' + firstTab() + '"'); await CDP.sleep(100);
}
/* The inline counterpart of the collapsed-view fit rows: with a tab open, no visible element of a generated figure, facts line or table toolbar overlaps a painted sibling (the same test as the view rows,
   lib/box-fit.js viewFit, over the units that now exist). */
function inlineFigFit() {
  var root = document.querySelector('.hl-report-page');
  var o = { figs: 0, siblingPairs: 0, overlap: [] };
  if (!root) return { notChecked: 'no .hl-report-page on the page', figs: 0 };
  function px(v) { var n = parseFloat(v); return isNaN(n) ? 0 : n; }
  function sig(e) { var c = String(e.getAttribute('class') || '').split(/\s+/).filter(Boolean).slice(0, 2).join('.'); return e.tagName.toLowerCase() + (c ? '.' + c : ''); }
  var SKIP = { SCRIPT: 1, STYLE: 1, NOSCRIPT: 1, TEMPLATE: 1, LINK: 1, META: 1, BR: 1, WBR: 1 };
  function shown(e) { if (SKIP[e.tagName]) return null; var c = getComputedStyle(e); if (c.display === 'none' || c.display === 'contents' || c.visibility === 'hidden' || c.visibility === 'collapse') return null; var r = e.getBoundingClientRect(); return r.width >= 1 && r.height >= 1 ? { c: c, r: r } : null; }
  function paints(e, c) {
    if (/^(IMG|SVG|CANVAS|VIDEO|INPUT|SELECT|TEXTAREA|PICTURE|IFRAME)$/i.test(e.tagName)) return true;
    if (c.backgroundImage && c.backgroundImage !== 'none') return true;
    if (c.backgroundColor && c.backgroundColor !== 'transparent' && !/rgba\(.*,\s*0\)$/.test(c.backgroundColor)) return true;
    var S = ['Left', 'Right', 'Top', 'Bottom'];
    for (var k = 0; k < S.length; k++) if (px(c['border' + S[k] + 'Width']) > 0 && c['border' + S[k] + 'Style'] !== 'none' && !/rgba\(.*,\s*0\)$/.test(c['border' + S[k] + 'Color'] || '')) return true;
    if (c.boxShadow && c.boxShadow !== 'none') return true;
    for (var n = e.firstChild; n; n = n.nextSibling) if (n.nodeType === 3 && /\S/.test(n.nodeValue)) return true;
    return false;
  }
  function flow(c) { return c.position !== 'absolute' && c.position !== 'fixed'; }
  var units = root.querySelectorAll('.hl-rv-panel:not([hidden]) figure.hl-fig, .hl-rv-panel:not([hidden]) .hl-facts-block, .hl-rv-panel:not([hidden]) .hl-tbar');
  for (var i = 0; i < units.length; i++) {
    var v = units[i]; if (!shown(v)) continue;
    o.figs++;
    var all = [v].concat([].slice.call(v.querySelectorAll('*')));
    for (var a = 0; a < all.length; a++) {
      var A = shown(all[a]); if (!A || !flow(A.c) || A.c.display === 'inline') continue;
      for (var f = all[a].nextElementSibling; f; f = f.nextElementSibling) {
        var B = shown(f); if (!B || !flow(B.c) || B.c.display === 'inline') continue;
        o.siblingPairs++;
        var ox = Math.min(A.r.right, B.r.right) - Math.max(A.r.left, B.r.left), oy = Math.min(A.r.bottom, B.r.bottom) - Math.max(A.r.top, B.r.top);
        if (ox > 1 && oy > 1 && (paints(all[a], A.c) || paints(f, B.c))) o.overlap.push({ sig: sig(all[a]), other: sig(f), by: Math.round(oy * 10) / 10, wide: Math.round(ox * 10) / 10, unit: sig(v) });
      }
    }
  }
  return o;
}
var INLINE_FIT_EXPR2 = '(' + inlineFigFit.toString() + ')()';
async function inlineFitRows(page, url) {
  var name = 'no visible element of a generated figure, facts line or table toolbar overlaps a painted sibling, on every tab at 1280 and 390 px';
  var figs = 0, pairs = 0, found = [], bad = [];
  var vps = [[1280, 900], [390, 844]];
  for (var v = 0; v < vps.length; v++) {
    await setViewport(page, vps[v][0], vps[v][1]);
    if (!(await gotoAndWait(page, url))) { bad.push('the tab controller never built at ' + vps[v][0] + 'x' + vps[v][1]); continue; }
    for (var i = 0; i < liveTokens().length; i++) {
      await page.evaluate('location.hash="#tab-' + liveTokens()[i] + '"'); await CDP.sleep(250);
      var m = await page.json(INLINE_FIT_EXPR2);
      if (m.notChecked) { bad.push(m.notChecked); continue; }
      figs += m.figs; pairs += m.siblingPairs;
      m.overlap.forEach(function (x) { found.push(vps[v][0] + 'x' + vps[v][1] + ' ' + liveTokens()[i] + ': ' + x.sig + ' overlaps its sibling ' + x.other + ' by ' + x.by + 'px (' + x.wide + 'px wide) inside ' + x.unit); });
    }
  }
  if (!figs) check('NOT CHECKED: ' + name, false, 'no generated figure, facts line or toolbar was shown on any tab' + (bad.length ? ' (' + bad.join('; ') + ')' : ''));
  else check(name, !found.length && !bad.length, pairs + ' sibling pair(s) compared across ' + figs + ' figure, facts or toolbar unit(s)' + (found.length ? '; ' + found.length + ' fault(s): ' + found.slice(0, 4).join(' | ') : '') + (bad.length ? '; NOT MEASURED: ' + bad.join('; ') : ''));
  // control: the source line pulled up over the drawing, on the first tab that has a figure
  await setViewport(page, 1280, 900);
  if (!(await gotoAndWait(page, url))) { check('NOT CHECKED: control: a source line pulled up over its figure makes the fit row FAIL', false, 'the tab controller never built'); return; }
  var tab = await page.json('(function(){var f=document.querySelector("figure.hl-fig");var p=f&&f.closest(".hl-rv-panel");return p?p.id.replace("tab-",""):null;})()');
  if (!tab) { check('NOT CHECKED: control: a source line pulled up over its figure makes the fit row FAIL', false, 'no figure on the page to break'); return; }
  await page.evaluate('location.hash="#tab-' + tab + '"'); await CDP.sleep(250);
  await page.evaluate('(function(){var s=document.createElement("style");s.id="hl-gate-fit-ctl";s.textContent="figure.hl-fig > .hl-fig-src{margin-top:-60px !important}";document.head.appendChild(s);})()'); await CDP.sleep(200);
  var c = await page.json(INLINE_FIT_EXPR2);
  check('control: a source line pulled up over its figure makes the fit row FAIL', !c.notChecked && c.overlap.length > 0, c.overlap.length ? 'FAILS as designed: ' + c.overlap.length + ' fault(s), first: ' + c.overlap[0].sig + ' overlaps ' + c.overlap[0].other : 'the control did NOT fire');
  await restoreReportPage(page, url);
}

/* ---------- T-0637 (p6, Joseph 2026-11-16): chain-story evidence text and the colour of the inline figures ----------
   EVIDENCE. In the chain story each procedure row (ID, name and tactic on the left, status and confidence on the right) carries the row's own Evidence text, taken word for word from the
   report's ATT&CK table (its Evidence column), in the middle of the row on a desktop and under the name on a phone, wrapping, never cut off with an ellipsis. A table with no Evidence column
   draws nothing there. The expectation is read from the report's own table cell, never from the figure; the figure's words are generated chrome, so the completeness gate does not count
   them (they are on the page twice, here and in the table: that is the design). One row per viewport; controls change a word, remove one, push the text under the name on a desktop,
   clip it with an ellipsis, and (for a table with no Evidence column) invent one. */
function inlineEvidenceMeasure() {
  function t(e) { return e ? e.textContent.replace(/\s+/g, ' ').trim() : ''; }
  function box(e) { if (!e) return null; var r = e.getBoundingClientRect(); return { l: r.left, r: r.right, t: r.top, b: r.bottom, w: r.width, h: r.height }; }
  var chain = document.querySelector('figure.hl-fig--chain'), heat = document.querySelector('figure.hl-fig--heat');
  if (!chain) return { fig: false, why: 'no chain story is drawn on this page' };
  var chips = [].slice.call(chain.querySelectorAll('a.hl-rv-procedure'));
  if (!chips.length) return { fig: true, rows: [], why: 'the chain story lists no linked procedure row' };
  var table = heat ? [].slice.call(document.querySelectorAll('.hl-rv-source table')).filter(function (tb) { return (heat.compareDocumentPosition(tb) & 4) && !heat.contains(tb); })[0] : null;
  if (!table) return { fig: true, rows: [], why: 'the ATT&CK table could not be found (it is the table that follows the heat map)' };
  var hr = table.tHead ? table.tHead.rows[0] : table.rows[0], hs = [].slice.call(hr.cells).map(t);
  var evc = -1; hs.forEach(function (h, i) { if (evc < 0 && /Evidence/i.test(h)) evc = i; });
  var body = table.tBodies[0] ? [].slice.call(table.tBodies[0].rows) : [];
  var aligned = body.length > 0 && body.every(function (r) { return r.cells.length === hs.length; });
  var rows = chips.map(function (a) {
    var mm = (a.getAttribute('href') || '').match(/^#hl-rv-procedures-(\d+)$/), n = mm ? +mm[1] : 0, tr = body[n - 1] || null;
    var pev = a.querySelector('.hl-rv-pev'), pn = a.querySelector('.hl-rv-pname'), badge = a.querySelector('.hl-rv-badge'), cs = pev ? getComputedStyle(pev) : null;
    return { n: n, inTable: !!tr, cell: tr && evc >= 0 ? t(tr.cells[evc]) : null, pev: pev ? t(pev) : null, chip: box(a), pn: box(pn), pe: box(pev), badge: box(badge),
      over: cs ? cs.textOverflow : '', clamp: cs ? (cs.webkitLineClamp || 'none') : '', sw: pev ? pev.scrollWidth : 0, cw: pev ? pev.clientWidth : 0, sh: pev ? pev.scrollHeight : 0, ch: pev ? pev.clientHeight : 0, ws: cs ? cs.whiteSpace : '' };
  });
  return { fig: true, evc: evc, heads: hs, aligned: aligned, nBody: body.length, vw: window.innerWidth, rows: rows };
}
var INLINE_EVIDENCE_EXPR = '(' + inlineEvidenceMeasure.toString() + ')()';
function inlineEvidenceVerdict(m) {
  if (!m || !m.fig) return { notChecked: true, ok: false, detail: (m && m.why) || 'nothing was measured' };
  if (!m.rows.length) return { notChecked: true, ok: false, detail: m.why || 'the chain story lists no linked procedure row' };
  if (!m.aligned) return { notChecked: true, ok: false, detail: 'the ATT&CK table\'s rows do not line up cell for cell with its header (a spanned cell), so a row\'s Evidence cell could not be located' };
  var gone = m.rows.filter(function (r) { return !r.inTable; });
  if (gone.length) return { notChecked: true, ok: false, detail: gone.length + ' of ' + m.rows.length + ' linked row(s) point at a row the table does not have (' + m.nBody + ' body rows), so their cells were not read' };
  var bad = [], withText = 0, empty = 0, drawn = 0, phone = m.vw < 900, TOL = 1;
  m.rows.forEach(function (r) {
    var who = 'row ' + r.n;
    if (m.evc < 0) { if (r.pev !== null) bad.push(who + ' draws evidence text but the table has no Evidence column'); return; }
    if (r.cell === '') { empty++; if (r.pev !== null) bad.push(who + ' draws text for an empty Evidence cell'); return; }
    withText++;
    if (r.pev === null) { bad.push(who + ' has no evidence text; the table cell reads ' + JSON.stringify(String(r.cell).slice(0, 50))); return; }
    drawn++;
    if (r.pev !== r.cell) bad.push(who + ' evidence text differs from the table cell: ends ' + JSON.stringify(r.pev.slice(-40)) + ' against ' + JSON.stringify(String(r.cell).slice(-40)) + ' (' + r.pev.length + ' and ' + String(r.cell).length + ' characters)');
    if (r.over === 'ellipsis') bad.push(who + ' evidence text is cut off with an ellipsis');
    if (r.clamp && r.clamp !== 'none') bad.push(who + ' evidence text is clamped to ' + r.clamp + ' line(s)');
    if (r.sw > r.cw + TOL || r.sh > r.ch + TOL) bad.push(who + ' evidence text is wider or taller than its box (' + r.sw + 'x' + r.sh + ' in ' + r.cw + 'x' + r.ch + '), so it is clipped');
    if (r.pe && r.chip && (r.pe.r > r.chip.r + TOL || r.pe.l < r.chip.l - TOL)) bad.push(who + ' evidence text spills out of its row');
    if (r.pe && r.pn) {
      if (phone) { if (r.pe.t < r.pn.b - TOL) bad.push(who + ' evidence text is not under the name on a phone (text top ' + Math.round(r.pe.t) + ', name bottom ' + Math.round(r.pn.b) + ')'); }
      else {
        if (r.pe.l < r.pn.r - TOL) bad.push(who + ' evidence text is not to the right of the name on a desktop');
        if (!(r.pe.t < r.pn.b && r.pe.b > r.pn.t)) bad.push(who + ' evidence text is not on the same line as the name on a desktop, so it is not in the middle of the row');
        if (r.badge && r.badge.t < r.pe.b && r.badge.b > r.pe.t && r.pe.r > r.badge.l + TOL) bad.push(who + ' evidence text runs into the status badge');
      }
    }
  });
  var detail = m.rows.length + ' linked row(s) in the chain story at ' + m.vw + 'px against the ATT&CK table\'s ' + m.nBody + ' row(s): ' + (m.evc < 0 ? 'the table has no Evidence column and none is drawn' : withText + ' with an Evidence cell (' + drawn + ' drawn word for word), ' + empty + ' with an empty cell (nothing drawn)') + (bad.length ? '; ' + bad.slice(0, 4).join('; ') + (bad.length > 4 ? ' (+' + (bad.length - 4) + ' more)' : '') : '');
  return { notChecked: false, ok: bad.length === 0, why: bad, detail: detail };
}
/* COLOUR. Text a reader scans (a figure title, the facts line's numbers, the stage numbers, the technique IDs, the keys, the evidence text) is set in a brand colour, never a flat grey or white, and every
   such pair reads at 4.5:1 or better on the figure's own fill. Read from the computed colours of every element, hidden tabs included (a colour needs no box). A fact's number in white or grey is the
   known positive (the state before 2026-11-16). */
var INLINE_COLOUR_SPEC = [
  ['figure title', '.hl-fig > figcaption .hl-fig-title', 'fig'],
  ['figure subtitle', '.hl-fig > figcaption .hl-fig-sub', 'fig'],
  ['source-line label', '.hl-fig-src__k', 'any'],
  ['facts-line number', '.hl-facts .hl-fact strong', 'fact'],
  ['facts-line label', '.hl-facts .hl-fact .hl-fact-l', 'any'],
  ['stage number', '.hl-fig--chain .hl-rv-fnum', 'any'],
  ['stage link count', '.hl-fig--chain .hl-rv-fct', 'any'],
  ['story stage number', '.hl-fig--chain .hl-rv-stage-no', 'any'],
  ['story link count', '.hl-fig--chain .hl-rv-stage-count', 'any'],
  ['technique ID', '.hl-fig--chain a.hl-rv-procedure .hl-rv-tid', 'any'],
  ['evidence text', '.hl-fig--chain .hl-rv-pev', 'any'],
  ['heat-map column count', '.hl-fig--heat .hl-rv-heathead strong', 'any'],
  ['key number', '.hl-fig-key:not(.is-zero) strong', 'any'],
  ['risk score', '.hl-fig--risk .hl-rv-riskscore strong', 'any'],
  ['Diamond vertex name', '.hl-fig--diamond .hl-rv-diamond-card h3', 'any'],
  ['timeline lane name', '.hl-fig--timeline .hl-strip-lane h3', 'any']
];
function inlineColourMeasure() {
  var SPEC = JSON.parse(SPEC_JSON);
  function rgb(c) {
    var m = String(c).match(/^rgba?\(\s*([\d.]+)[,\s]+([\d.]+)[,\s]+([\d.]+)(?:[,\s/]+([\d.%]+))?\s*\)$/);
    if (m) return { r: +m[1], g: +m[2], b: +m[3], a: m[4] === undefined ? 1 : (/%$/.test(m[4]) ? parseFloat(m[4]) / 100 : +m[4]) };
    m = String(c).match(/^color\(srgb\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)(?:\s*\/\s*([\d.%]+))?\s*\)$/);
    if (m) return { r: +m[1] * 255, g: +m[2] * 255, b: +m[3] * 255, a: m[4] === undefined ? 1 : (/%$/.test(m[4]) ? parseFloat(m[4]) / 100 : +m[4]) };
    return null;
  }
  function lin(v) { v = v / 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); }
  function lum(c) { return 0.2126 * lin(c.r) + 0.7152 * lin(c.g) + 0.0722 * lin(c.b); }
  function fillOf(el) { var p = el.closest('.hl-fig, .hl-facts-block'), c = p ? rgb(getComputedStyle(p).backgroundColor) : null; return c && c.a > 0.99 ? c : null; }
  return SPEC.map(function (s) {
    var els = [].slice.call(document.querySelectorAll(s[1])), worst = null, neutral = 0, unread = 0, colours = {};
    els.forEach(function (el) {
      var fg = rgb(getComputedStyle(el).color), bg = fillOf(el);
      if (!fg || !bg) { unread++; return; }
      if (fg.a < 1) fg = { r: fg.r * fg.a + bg.r * (1 - fg.a), g: fg.g * fg.a + bg.g * (1 - fg.a), b: fg.b * fg.a + bg.b * (1 - fg.a), a: 1 };
      var l1 = lum(fg), l2 = lum(bg), ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
      var key = Math.round(fg.r) + ',' + Math.round(fg.g) + ',' + Math.round(fg.b); colours[key] = (colours[key] || 0) + 1;
      if (Math.max(fg.r, fg.g, fg.b) - Math.min(fg.r, fg.g, fg.b) < 24) neutral++;
      if (!worst || ratio < worst.ratio) worst = { ratio: ratio, colour: key, text: (el.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 30) };
    });
    return { name: s[0], kind: s[2], n: els.length, read: els.length - unread, worst: worst, neutral: neutral, colours: colours };
  });
}
var INLINE_COLOUR_EXPR = '(function(){var SPEC_JSON=' + JSON.stringify(JSON.stringify(INLINE_COLOUR_SPEC)) + ';return (' + inlineColourMeasure.toString() + ')();})()';
function inlineColourVerdict(rows) {
  if (!rows) return { notChecked: true, ok: false, detail: 'nothing was measured' };
  var bad = [], measured = 0, elements = 0, listed = [];
  rows.forEach(function (r) {
    if (!r.n) return;
    if (!r.read) { bad.push(r.name + ': ' + r.n + ' element(s), none with a readable colour and fill'); return; }
    if (r.read < r.n) bad.push(r.name + ': ' + r.read + ' of ' + r.n + ' element(s) had a readable colour and fill, so ' + (r.n - r.read) + ' went unmeasured');
    measured++; elements += r.read;
    listed.push(r.name + ' x' + r.read + ' min ' + r.worst.ratio.toFixed(1) + ':1');
    if (r.worst.ratio < 4.5) bad.push(r.name + ' reads ' + r.worst.ratio.toFixed(2) + ':1 (rgb ' + r.worst.colour + ', "' + r.worst.text + '"), under 4.5:1');
    if (r.kind === 'fact' && r.neutral) bad.push(r.neutral + ' of ' + r.n + ' fact number(s) are white or grey, not a brand colour');
  });
  if (!measured) return { notChecked: true, ok: false, detail: 'no coloured figure text is on this page, so nothing was measured' };
  return { notChecked: false, ok: bad.length === 0, why: bad, detail: measured + ' text kind(s), ' + elements + ' element(s): ' + listed.join(', ') + (bad.length ? '; ' + bad.join('; ') : '') };
}
/* T-0637 (p7, Joseph 2026-11-16: "1c"). THREAT COLOUR. The threat-level fact takes the colour of its level (low green #4ade80, medium or moderate yellow #facc15, high or critical red #f87171) and its label a
   tint of that colour; a level this table does not name keeps the impact red. Read from the computed colours of the number and its label; the level is the fact's own text, which the facts row has already compared with
   the report's Threat Level line. The known positive is the state before p7: a MEDIUM level drawn in the impact red. */
var THREAT_COLOURS = { LOW: [74, 222, 128], MEDIUM: [250, 204, 21], MODERATE: [250, 204, 21], HIGH: [248, 113, 113], CRITICAL: [248, 113, 113] };
var THREAT_DEFAULT = [248, 113, 113];
function inlineThreatMeasure() {
  return [].slice.call(document.querySelectorAll('.hl-facts .hl-fact[data-rv-tile="threat"]')).map(function (f) {
    var n = f.querySelector('strong'), l = f.querySelector('.hl-fact-l');
    return { level: (n.textContent || '').replace(/\s+/g, ' ').trim(), num: getComputedStyle(n).color, lab: l ? getComputedStyle(l).color : '' };
  });
}
var INLINE_THREAT_EXPR = '(' + inlineThreatMeasure.toString() + ')()';
function inlineThreatVerdict(rows) {
  var channels = function (c) { var x = cssRgb(c); return x && [x.r, x.g, x.b]; };
  if (!rows) return { notChecked: true, ok: false, detail: 'nothing was measured' };
  if (!rows.length) return { notChecked: true, ok: false, detail: 'this page draws no threat-level fact, so nothing was measured' };
  var bad = [], parts = [];
  rows.forEach(function (r) {
    var want = THREAT_COLOURS[r.level.toUpperCase()] || THREAT_DEFAULT, got = channels(r.num), lab = channels(r.lab);
    var named = THREAT_COLOURS[r.level.toUpperCase()] ? '' : ' (a level this row does not name: the impact red)';
    if (!got) { bad.push('threat level ' + r.level + ': its colour "' + r.num + '" could not be read'); return; }
    if (Math.max.apply(null, got.map(function (v, i) { return Math.abs(Math.round(v) - want[i]); })) > 1) bad.push('threat level ' + r.level + ' is drawn in rgb(' + got.map(Math.round).join(',') + '), the colour of that level is rgb(' + want.join(',') + ')' + named);
    var dist = function (a, b) { return Math.sqrt(a.reduce(function (n, v, i) { return n + (v - b[i]) * (v - b[i]); }, 0)); };
    if (!lab) bad.push('threat level ' + r.level + ': its label colour "' + r.lab + '" could not be read');
    else if (!(dist(lab, want) < dist([212, 212, 212], want))) bad.push('threat level ' + r.level + ': its label rgb(' + lab.map(Math.round).join(',') + ') is not a tint of the number\'s colour rgb(' + want.join(',') + ')');
    parts.push(r.level + ' rgb(' + got.map(Math.round).join(',') + ')');
  });
  return { notChecked: false, ok: bad.length === 0, why: bad, detail: rows.length + ' threat-level fact(s): ' + parts.join(', ') + (bad.length ? '; ' + bad.join('; ') : '') };
}
/* T-0637 (p7, Joseph 2026-11-16: "4c"). INFERRED HATCH. An inferred heat-map cell (and its legend swatch) is a soft yellow stripe on the panel: repeating-linear-gradient(135deg, rgba(250,204,21,0.75) 0 2px,
   rgba(250,204,21,0.22) 2px 6px). It must stay unlike an observed cell, which is one solid fill with no image. Read from the computed background of each. The known positives are the solid fill of an observed
   cell (an inferred cell drawn the same) and the hatch before p7 (a full-strength yellow with a dark stripe). */
function inlineHatchMeasure() {
  function pick(sel) { var e = document.querySelector(sel); if (!e) return null; var c = getComputedStyle(e); return { image: c.backgroundImage, colour: c.backgroundColor }; }
  var h = 'figure.hl-fig--heat ';
  return { cell: pick(h + '.hl-rv-heat .hl-rv-cell[data-rv-status="INFERRED"]'), swatch: pick(h + '.hl-rv-cell--sw[data-rv-status="INFERRED"]'),
    observed: pick(h + '.hl-rv-heat .hl-rv-cell[data-rv-status="OBSERVED"]'), observedSwatch: pick(h + '.hl-rv-cell--sw[data-rv-status="OBSERVED"]') };
}
var INLINE_HATCH_EXPR = '(' + inlineHatchMeasure.toString() + ')()';
var HATCH_WANT = [[0.75, 0, 2], [0.22, 2, 6]];
function hatchStops(image) {
  var g = String(image).match(/^repeating-linear-gradient\(\s*135deg\s*,(.*)\)$/);
  if (!g) return null;
  var out = {}, re = /rgba?\(\s*250\s*,\s*204\s*,\s*21\s*(?:,\s*([\d.]+))?\s*\)\s*(-?[\d.]+)px(?:\s+(-?[\d.]+)px)?/g, m, n = 0;
  while ((m = re.exec(g[1]))) { var a = m[1] === undefined ? 1 : +m[1], k = String(a), pos = [+m[2]].concat(m[3] === undefined ? [] : [+m[3]]); out[k] = out[k] ? out[k].concat(pos) : pos; n++; }
  return n ? out : null;
}
function inlineHatchVerdict(m) {
  if (!m) return { notChecked: true, ok: false, detail: 'nothing was measured' };
  if (!m.swatch) return { notChecked: true, ok: false, detail: 'the heat map has no legend swatch for an inferred cell, so nothing was measured' };
  var bad = [], seen = [];
  [['inferred legend swatch', m.swatch], ['inferred cell', m.cell]].forEach(function (e) {
    if (!e[1]) return;   /* a report with no inferred row draws no inferred cell; the swatch is always there when the heat map has a Status column */
    seen.push(e[0]);
    var st = hatchStops(e[1].image), ok = !!st;
    HATCH_WANT.forEach(function (w) { var pos = st && st[String(w[0])]; if (!pos || Math.min.apply(null, pos) !== w[1] || Math.max.apply(null, pos) !== w[2]) ok = false; });
    if (ok && Object.keys(st).length !== HATCH_WANT.length) ok = false;
    if (!ok) bad.push('the ' + e[0] + ' background is ' + JSON.stringify(String(e[1].image).slice(0, 160)) + ', not the soft hatch (a 135deg stripe of rgba(250,204,21) at 0.75 from 0 to 2px and 0.22 from 2px to 6px)');
    var obs = e[1] === m.swatch ? m.observedSwatch : m.observed;
    if (obs && obs.image !== 'none') bad.push('the observed ' + (e[1] === m.swatch ? 'swatch' : 'cell') + ' is not one solid fill (background-image ' + JSON.stringify(String(obs.image).slice(0, 80)) + ')');
    if (obs && e[1].image === obs.image) bad.push('the ' + e[0] + ' reads the same as an observed one (both background-image ' + JSON.stringify(String(obs.image).slice(0, 60)) + ')');
  });
  if (!m.observed && !m.observedSwatch) bad.push('no observed cell or swatch was found to compare the hatch with');
  return { notChecked: false, ok: bad.length === 0, why: bad, detail: seen.join(' and ') + ' read as the soft hatch and unlike the solid observed fill' + (bad.length ? '; ' + bad.join('; ') : '') };
}
/* T-0637 (p5): one control per predicate inlineCountsVerdicts emits. Each is [name, a script that breaks the figure and returns whether the page drew it, the row it must fail]; a page that draws no such figure has nothing to break, so the control is skipped. */
var INLINE_COUNT_CONTROLS = [
  ['with one grade square removed the grade-strip row FAILS', '(function(){var c=document.querySelector("figure.hl-fig--grades .hl-rv-sq");if(c)c.remove();return !!c;})()', function (mm) { return inlineCountsVerdicts(mm, SHAPES).filter(function (x) { return /grade strip/.test(x.name); })[0]; }],
  ['with one heat cell removed the heat-map row FAILS', '(function(){var c=document.querySelector("figure.hl-fig--heat .hl-rv-cell:not(.hl-rv-cell--sw)");if(c)c.remove();return !!c;})()', function (mm) { return inlineCountsVerdicts(mm, SHAPES).filter(function (x) { return /heat map/.test(x.name); })[0]; }],
  ['with one risk row removed the risk-bar row FAILS', '(function(){var c=document.querySelector("figure.hl-fig--risk .hl-rv-riskrow");if(c)c.remove();return !!c;})()', function (mm) { return inlineCountsVerdicts(mm, SHAPES).filter(function (x) { return /risk bars/.test(x.name); })[0]; }],
  ['with one confidence segment removed the distribution row FAILS', '(function(){var c=document.querySelector("figure.hl-fig--dist .hl-rv-distbar > span");if(c)c.remove();return !!c;})()', function (mm) { return inlineCountsVerdicts(mm, SHAPES).filter(function (x) { return /distribution/.test(x.name); })[0]; }],
  ['with one Diamond Model cell removed the Diamond row FAILS', '(function(){var c=document.querySelector("figure.hl-fig--diamond .hl-rv-diamond-card");if(c)c.remove();return !!c;})()', function (mm) { return inlineCountsVerdicts(mm, SHAPES).filter(function (x) { return /Diamond Model/.test(x.name); })[0]; }],
  ['with the link out of one quoting Diamond Model cell the Diamond row FAILS', '(function(){var c=[].slice.call(document.querySelectorAll("figure.hl-fig--diamond .hl-rv-diamond-card")).filter(function(x){return x.querySelector("blockquote")&&x.querySelector("a[href^=\\"#\\"]");})[0];if(!c)return false;c.querySelector("a[href^=\\"#\\"]").remove();return true;})()', function (mm) { return inlineCountsVerdicts(mm, SHAPES).filter(function (x) { return /Diamond Model/.test(x.name); })[0]; }],
  ['with the rule-count line corrupted (a total off by one) the rule-count row FAILS', '(function(){var l=document.querySelector("figure.hl-fig--rules .hl-fig-line");if(!l)return false;var n=l.textContent,r=n.replace(/: (\\d+) rules/,function(a,d){return ": "+(+d+1)+" rules";});if(r===n)return false;l.textContent=r;return true;})()', function (mm) { return inlineCountsVerdicts(mm, SHAPES).filter(function (x) { return /rule-count line/.test(x.name); })[0]; }]
];
/* T-0637 (p6): the evidence-text row and the colour row of the inline figures, at one viewport, each with controls that re-create the defect on the same page and must FAIL. */
async function inlineEvidenceColourRows(page, url, tag, si) {
  function row(name, v) { if (v.notChecked) check('NOT CHECKED: ' + tag + name, false, v.detail); else check(tag + name, v.ok, v.detail); }
  function ctl(name, v) { check('control: ' + tag + name, v.ok === false && !v.notChecked, v.ok === false ? 'FAILS as designed: ' + v.detail : 'the control did NOT fire: ' + v.detail); }
  async function showChain() {
    var id = await page.json('(function(){var f=document.querySelector("figure.hl-fig--chain");var p=f&&f.closest(".hl-rv-panel");return p?p.id:null;})()');
    if (id) { await page.evaluate('location.hash="#' + id + '"'); await CDP.sleep(300); }
    return id;
  }
  var ename = 'the chain story\'s procedure rows carry the report\'s own Evidence text, word for word as its ATT&CK table prints it, in the middle of the row on a desktop and under the name on a phone, never cut off';
  var cname = 'the inline figures\' coloured text (titles, facts numbers, stage numbers, technique IDs, keys, evidence) is a brand colour at 4.5:1 or better on its panel, and no fact number is white or grey';
  await gotoAndWait(page, url);
  var shown = await showChain();
  var m = shown ? await page.json(INLINE_EVIDENCE_EXPR) : { fig: false, why: 'no chain story is drawn on this page' };
  var v = inlineEvidenceVerdict(m);
  /* A page that draws no chain story has nothing for this row to measure, and says so in the placement row (a stage ribbon drawn from no stage table FAILS there): no row, as for the count controls of a figure the report has no table for. A chain story that IS drawn but cannot be read (no linked row, a table that does not line up) stays a NOT CHECKED row. */
  if (m.fig !== false) row(ename, v);
  if (!v.notChecked && v.ok) {
    var hasText = m.rows.some(function (r) { return r.pev !== null; });
    var mut = async function (script, name) {
      await gotoAndWait(page, url); await showChain();
      var did = await page.json(script);
      if (!did) { check('NOT CHECKED: control: ' + tag + name, false, 'the control found nothing on the page to break'); return; }
      await CDP.sleep(250);
      ctl(name, inlineEvidenceVerdict(await page.json(INLINE_EVIDENCE_EXPR)));
    };
    var STYLE = function (css) { return '(function(){var s=document.createElement("style");s.textContent=' + JSON.stringify(css) + ';document.head.appendChild(s);return true;})()'; };
    if (hasText) {
      await mut('(function(){var e=document.querySelector("figure.hl-fig--chain .hl-rv-pev");if(!e)return false;e.textContent=e.textContent+" (edited)";return true;})()', 'one evidence text with a word added makes the evidence row FAIL');
      await mut('(function(){var e=document.querySelector("figure.hl-fig--chain .hl-rv-pev");if(!e)return false;e.remove();return true;})()', 'one evidence text removed makes the evidence row FAIL');
      await mut(STYLE('.hl-fig--chain .hl-rv-pev{white-space:nowrap !important;overflow:hidden !important;text-overflow:ellipsis !important;max-width:3em !important}'), 'evidence text clipped with an ellipsis makes the evidence row FAIL');
      if (!(m.vw < 900)) await mut(STYLE('.hl-fig--chain .hl-rv-pev{flex:1 1 100% !important}'), 'evidence text pushed under the name on a desktop makes the evidence row FAIL');
      else await mut(STYLE('.hl-fig--chain .hl-rv-procedure .hl-rv-pev{position:absolute !important;top:0 !important;right:0 !important;width:30% !important}'), 'evidence text lifted out beside the row on a phone makes the evidence row FAIL');
    } else {
      await mut('(function(){var c=document.querySelector("figure.hl-fig--chain a.hl-rv-procedure");if(!c)return false;var s=document.createElement("span");s.className="hl-rv-pev";s.textContent="invented evidence";c.appendChild(s);return true;})()', 'evidence text drawn where the table has none makes the evidence row FAIL');
    }
  }
  await gotoAndWait(page, url);
  var cv = inlineColourVerdict(await page.json(INLINE_COLOUR_EXPR));
  row(cname, cv);
  if (!cv.notChecked && cv.ok && si === 0) {
    var cm = async function (css, name, sel) {
      await gotoAndWait(page, url);
      /* a page with nothing for the control to recolour has nothing to break: NOT CHECKED, never a control that "did not fire" */
      if (!(await page.json('!!document.querySelector(' + JSON.stringify(sel) + ')'))) { check('NOT CHECKED: control: ' + tag + name, false, 'the page draws no ' + sel + ' to recolour'); return; }
      await page.evaluate('(function(){var s=document.createElement("style");s.textContent=' + JSON.stringify(css) + ';document.head.appendChild(s);})()');
      await CDP.sleep(200);
      ctl(name, inlineColourVerdict(await page.json(INLINE_COLOUR_EXPR)));
    };
    await cm('.hl-fact strong{color:#ffffff !important}', 'every fact number back to white (the state before the colours) makes the colour row FAIL', '.hl-fact strong');
    await cm('.hl-fig > figcaption .hl-fig-title{color:#4a4a4a !important}', 'a figure title in dark grey (under 4.5:1) makes the colour row FAIL', '.hl-fig > figcaption .hl-fig-title');
  }
  /* T-0637 (p7, 1c): the threat-level fact is the colour of its level. A page with no threat-level fact (the rich shape, or a report with no Threat Level line) has nothing for this row to measure and gets no row, as for the count controls. */
  await gotoAndWait(page, url);
  var tm = await page.json(INLINE_THREAT_EXPR);
  if (tm && tm.length) {
    var tname = 'the threat-level fact takes the colour of its level (low green, medium yellow, high and critical red) and its label a tint of it';
    row(tname, inlineThreatVerdict(tm));
    if (si === 0 && inlineThreatVerdict(tm).ok) {
      var lvl = tm[0].level.toUpperCase(), wrong = THREAT_COLOURS[lvl] && THREAT_COLOURS[lvl][0] === 248 ? '#4ade80' : '#f87171';
      var tc = async function (css, name) {
        await gotoAndWait(page, url);
        await page.evaluate('(function(){var s=document.createElement("style");s.textContent=' + JSON.stringify(css) + ';document.head.appendChild(s);})()');
        await CDP.sleep(200);
        ctl(name, inlineThreatVerdict(await page.json(INLINE_THREAT_EXPR)));
      };
      await tc('.hl-fact[data-rv-tile="threat"] strong{color:' + wrong + ' !important}', 'a threat level ' + tm[0].level + ' drawn in ' + wrong + ', the colour of another level, makes the threat-colour row FAIL');
      await tc('.hl-fact[data-rv-tile="threat"] .hl-fact-l{color:#d4d4d4 !important}', 'a threat-level label left grey makes the threat-colour row FAIL');
    }
  }
  /* T-0637 (p7, 4c): the inferred hatch is the soft stripe and still unlike an observed cell. A page with no heat map or no Status legend has nothing to measure and gets no row. */
  await gotoAndWait(page, url);
  var hm = await page.json(INLINE_HATCH_EXPR);
  if (hm && hm.swatch) {
    var hname = 'the inferred hatch on the heat map (cells and legend swatch) is the soft 135-degree yellow stripe, and an observed cell stays one solid fill';
    row(hname, inlineHatchVerdict(hm));
    if (si === 0 && inlineHatchVerdict(hm).ok) {
      var hc = async function (css, name) {
        await gotoAndWait(page, url);
        await page.evaluate('(function(){var s=document.createElement("style");s.textContent=' + JSON.stringify(css) + ';document.head.appendChild(s);})()');
        await CDP.sleep(200);
        ctl(name, inlineHatchVerdict(await page.json(INLINE_HATCH_EXPR)));
      };
      await hc('figure.hl-fig--heat .hl-rv-cell[data-rv-status="INFERRED"]{background:var(--rv-ok) !important}', 'an inferred cell drawn as the solid green of an observed one makes the hatch row FAIL');
      await hc('figure.hl-fig--heat .hl-rv-cell[data-rv-status="INFERRED"]{background:repeating-linear-gradient(135deg,#facc15 0 3px,#2a2a10 3px 6px) !important}', 'the hatch as it was before p7 (full yellow over a dark stripe) makes the hatch row FAIL');
    }
  }
  await gotoAndWait(page, url);
}
async function inlineFigureRows(page, url) {
  function ctl(name, v) { check('control: ' + name, v.ok === false && !v.notChecked, v.ok === false ? 'FAILS as designed: ' + v.detail : 'the control did NOT fire: ' + v.detail); }
  var states = [[1280, 900], [390, 844]];
  var article = await inlineArticleTables(page, url);
  for (var si = 0; si < states.length; si++) {
    var w = states[si][0], h = states[si][1], tag = w + 'x' + h + ': ';
    await setViewport(page, w, h);
    if (!(await gotoAndWait(page, url))) { check('NOT CHECKED: ' + tag + 'inline figures', false, 'the tab controller never built, so nothing was measured'); continue; }
    // the measure reads every tab's figures at once: figures of a hidden tab are in the DOM, so no tab switch is needed except for the geometry rows
    var m = await page.json(inlineExpr());
    var vP = inlinePlacementVerdict(m, SHAPES), vA = inlineAnatomyVerdict(m), vO = inlineOnceVerdict(m, article);
    function row(name, v) { if (v.notChecked) check('NOT CHECKED: ' + tag + name, false, v.detail); else check(tag + name, v.ok, v.detail); }
    row('the figures drawn are the figures the report\'s tables support, each directly before its own source table or after the paragraph it is named after, and the facts line opens the Overview', vP);
    row('every figure has a title with its subtitle above its drawing (no FIGURE label anywhere) and a source line under it, a panel with a border, a fill, a radius of at most 8 px and no shadow, sans text at or over the 15 px floor', vA);
    row('no table is drawn twice: the article\'s tables are the page\'s tables, all in the report\'s own sections', vO);
    var counts = inlineCountsVerdicts(m, SHAPES);
    counts.forEach(function (c) { row(c.name, c.v); });
    await inlineEvidenceColourRows(page, url, tag, si);
    if (si === 0) {
      // controls on this same page: one square, one heat cell, one risk row, one segment removed; a figure moved away from its table; a table drawn a second time; a figure given a box
      var ctls = INLINE_COUNT_CONTROLS;
      for (var ci = 0; ci < ctls.length; ci++) {
        await gotoAndWait(page, url);
        var did = await page.json(ctls[ci][1]);
        if (!did) continue;   /* a kind of figure the report has no table for draws nothing, has no row, and so has no control; the placement row asserts that nothing is drawn for it */
        var mm = await page.json(inlineExpr()), x = ctls[ci][2](mm);
        ctl(ctls[ci][0], x ? x.v : { ok: true, detail: 'the row was not produced' });
      }
      await gotoAndWait(page, url);
      var moved = await page.json('(function(){var f=document.querySelector("figure.hl-fig--grades")||document.querySelector("figure.hl-fig--heat");if(!f)return false;document.body.appendChild(f);return true;})()');
      if (!moved && isVulnKind()) notApplicableRow('control: a figure moved away from its table makes the placement row FAIL', 'the grade strip and the technique heat map are threat-report figures (they read a victim grade table and an ATT&CK table), and a vulnerability research report has neither table, so there is no such figure to move');
      else if (!moved) check('NOT CHECKED: control: a figure moved away from its table makes the placement row FAIL', false, 'the report draws no grade or heat figure to move');
      else ctl('a figure moved away from its table makes the placement row FAIL', inlinePlacementVerdict(await page.json(inlineExpr()), SHAPES));
      await gotoAndWait(page, url);
      var copied = await page.json('(function(){var t=document.querySelector(".hl-rv-source table"),p=document.querySelector(".hl-rv-panel");if(!t||!p)return false;p.appendChild(t.cloneNode(true));return true;})()');
      if (!copied) check('NOT CHECKED: control: a table drawn a second time outside the report\'s sections makes the one-table-once row FAIL', false, 'the report has no table in a tab to copy');
      else ctl('a table drawn a second time outside the report\'s sections makes the one-table-once row FAIL', inlineOnceVerdict(await page.json(inlineExpr()), article));
      await gotoAndWait(page, url);
      /* T-0637: a report that draws no figure has nothing to strip (the 109.230.231.37 overview threw here) */
      var stripped = await page.json('(function(){var f=document.querySelector("figure.hl-fig");if(!f)return false;f.style.cssText="border:0;border-top:1px solid #888;border-radius:16px;background:transparent;box-shadow:0 2px 8px #000";return true;})()');
      var aname = 'a figure stripped of its panel (no side borders, no fill) and given a 16px radius and a shadow makes the anatomy row FAIL';
      if (!stripped) check('NOT CHECKED: control: ' + aname, false, 'the report draws no figure to strip');
      else ctl(aname, inlineAnatomyVerdict(await page.json(inlineExpr())));
      await gotoAndWait(page, url);
      /* T-0637 (p6): the two known positives of Joseph's 2026-11-16 point: a FIGURE label drawn above the caption (the old ::before) and a caption with no title */
      var kick = await page.json('(function(){if(!document.querySelector("figure.hl-fig"))return false;var s=document.createElement("style");s.textContent=' + JSON.stringify('.hl-fig > figcaption::before{content:"FIGURE" !important;display:block}') + ';document.head.appendChild(s);return true;})()');
      if (!kick) check('NOT CHECKED: control: ' + tag + 'a FIGURE label drawn above the captions makes the anatomy row FAIL', false, 'the report draws no figure');
      else ctl('a FIGURE label drawn above the captions makes the anatomy row FAIL', inlineAnatomyVerdict(await page.json(inlineExpr())));
      await gotoAndWait(page, url);
      var untitled = await page.json('(function(){var t=document.querySelector("figure.hl-fig > figcaption .hl-fig-title");if(!t)return false;t.remove();return true;})()');
      if (!untitled) check('NOT CHECKED: control: ' + tag + 'a caption with its title removed makes the anatomy row FAIL', false, 'the report draws no figure title to remove');
      else ctl('a caption with its title removed makes the anatomy row FAIL', inlineAnatomyVerdict(await page.json(inlineExpr())));
      await gotoAndWait(page, url);
    }
  }
  // toolbars (the chips that filter a report table's own rows), at both sizes, with a control
  for (var ti = 0; ti < states.length; ti++) {
    var tw = states[ti][0], th = states[ti][1], ttag = tw + 'x' + th + ': ';
    await setViewport(page, tw, th);
    if (!(await gotoAndWait(page, url))) { check('NOT CHECKED: ' + ttag + 'table toolbars', false, 'the tab controller never built, so nothing was measured'); continue; }
    var run = await inlineToolbarRun(page, liveTokens().filter(function (t) { return t !== 'chain'; }));
    var vT = inlineToolbarVerdict(run.all, run.pressed, run.cleared);
    var tname = 'each table toolbar sits directly above the report\'s own table: a chip for every value with its count, the counts add up to the table\'s rows, a press shows exactly that many rows, a second press brings them all back';
    if (vT.notChecked) check('NOT CHECKED: ' + ttag + tname, false, vT.detail); else check(ttag + tname, vT.ok, vT.detail);
    if (ti === 0 && !vT.notChecked) {
      await gotoAndWait(page, url);
      var tab0 = run.all[0].tab.replace('tab-', '');
      await page.evaluate('location.hash="#tab-' + tab0 + '"'); await CDP.sleep(250);
      await page.evaluate('(function(){var c=document.querySelector("#tab-' + tab0 + ' .hl-tbar-chip:not([data-rv-value=\\"\\"])");var n=c.cloneNode(true);c.replaceWith(n);})()');
      var run2 = await inlineToolbarRun(page, [tab0]);
      ctl('a chip whose handler is gone makes the toolbar row FAIL', inlineToolbarVerdict(run2.all, run2.pressed, run2.cleared));
    }
  }
  await inlineOnePageRows(page, url);
}

/* ---------- T-0721 P4e: proof media (video figures and before/after pairs) ----------
   A vulnerability research report carries a few screenshots or a short clip (report-screenshot-placement, "Proof media for a vulnerability research report").
   The figures come from _includes/video-figure.html and _includes/figure-pair.html. These rows run only when the page holds such a figure: a report with none gets no row from
   this family (so a threat report's rows are exactly what they were). The expectation is read from the markup the include is specified to emit and from what the page does,
   never from a count of its own: attributes, the poster decoding, the box inside its column at its own aspect ratio, focus, nothing fetched from a tab that was never opened,
   a played clip paused when its tab is left, the pair's two images side by side at 700px and wider and stacked (before first) under it, print swapping the clip for its poster.
   Each row has a control that breaks the page the way the row names and must FAIL. */
function mediaMeasure() {
  function t(e) { return e ? e.textContent.replace(/\s+/g, ' ').trim() : ''; }
  function box(e) { var b = e.getBoundingClientRect(); return { l: b.left, r: b.right, t: b.top, b: b.bottom, w: b.width, h: b.height }; }
  var out = { vw: window.innerWidth, docW: document.documentElement.scrollWidth, errors: document.querySelectorAll('.hl-vf-error').length, videos: [], pairs: [] };
  [].slice.call(document.querySelectorAll('figure.hl-vfig')).forEach(function (f) {
    var v = f.querySelector('video'), cap = f.querySelector('figcaption');
    if (!v) { out.videos.push({ id: f.id, noVideo: true }); return; }
    var d = v.getAttribute('aria-describedby'), de = d ? document.getElementById(d) : null, b = box(v), fb = box(f), p = f.closest('.hl-rv-panel');
    var pr = f.querySelector('img.hl-vfig__print'), pc = pr ? getComputedStyle(pr) : null, vc = getComputedStyle(v);
    var tg = f.querySelector('.hl-vfig__toggle'), tr = tg ? tg.getBoundingClientRect() : null, tcs = tg ? getComputedStyle(tg) : null;
    out.videos.push({ id: f.id, clip: f.classList.contains('hl-vfig--clip'), player: f.classList.contains('hl-vfig--player'), armed: v.hasAttribute('data-clip-armed'),
      toggle: tg ? { text: t(tg), label: tg.getAttribute('aria-label') || '', hidden: tg.hidden, shown: tr.width > 0 && tr.height > 0 && tcs.visibility !== 'hidden' && tcs.display !== 'none', w: tr.width, h: tr.height, tag: tg.tagName.toLowerCase(), tabindex: tg.getAttribute('tabindex') } : null,
      tab: p ? p.id.replace(/^tab-/, '') : null, shown: b.w > 0 && b.h > 0, controls: v.hasAttribute('controls'), muted: v.hasAttribute('muted'), playsinline: v.hasAttribute('playsinline'),
      autoplay: v.hasAttribute('autoplay'), loop: v.hasAttribute('loop'), preload: v.getAttribute('preload'), poster: v.getAttribute('poster'), wattr: +v.getAttribute('width'), hattr: +v.getAttribute('height'),
      types: [].slice.call(v.querySelectorAll('source')).map(function (s) { return s.getAttribute('type'); }), caption: t(cap), described: t(de), box: b, fig: fb,
      pad: (parseFloat(vc.paddingLeft) || 0) + (parseFloat(vc.paddingRight) || 0) + (parseFloat(vc.paddingTop) || 0) + (parseFloat(vc.paddingBottom) || 0), readyState: v.readyState, networkState: v.networkState, paused: v.paused, display: vc.display, printImg: pr ? { display: pc.display, w: pr.getBoundingClientRect().width } : null,
      canPlay: { mp4: v.canPlayType('video/mp4; codecs="avc1.42E01E"'), webm: v.canPlayType('video/webm; codecs="vp9"') } });
  });
  [].slice.call(document.querySelectorAll('figure.hl-fpair')).forEach(function (f) {
    var items = [].slice.call(f.querySelectorAll('.hl-fpair__item')), cap = f.querySelector('figcaption'), p = f.closest('.hl-rv-panel');
    out.pairs.push({ id: f.id, tab: p ? p.id.replace(/^tab-/, '') : null, label: f.getAttribute('aria-label'), caption: t(cap), fig: box(f),
      items: items.map(function (it) { var im = it.querySelector('img'), lb = it.querySelector('.hl-fpair__label'), lc = lb ? getComputedStyle(lb) : null;
        return { label: t(lb), labelShown: !!lb && lc.display !== 'none' && lc.visibility !== 'hidden' && lb.getBoundingClientRect().height > 0, alt: im ? im.getAttribute('alt') : null, decoded: !!im && im.complete && im.naturalWidth > 0, box: box(it), img: im ? box(im) : null }; }) });
  });
  return out;
}
var MEDIA_EXPR = '(' + mediaMeasure.toString() + ')()';
function wordCount(s) { return String(s || '').split(/\s+/).filter(function (w) { return /[A-Za-z0-9]/.test(w); }).length; }
/* The faults of the video figures in one measurement, by row. Pure: tested without a browser (test/media-gate.test.js). */
function mediaVideoFaults(m, opts) {
  opts = opts || {};
  var attr = [], fit = [], seen = 0;
  m.videos.forEach(function (v) {
    if (v.noVideo) { attr.push(v.id + ': the figure holds no <video>'); return; }
    if (opts.onlyShown && !v.shown) return;
    seen++;
    var bad = [];
    if (v.clip) {
      /* the inline clip (the default form): no player controls, muted and looping, started by hl-clips.js and never by an attribute; its Pause/Play button is text and is shown once the script has run */
      if (v.controls) bad.push('player controls on an inline clip'); if (!v.loop) bad.push('no loop');
      if (v.preload !== 'none' && !(v.armed && v.preload === 'auto')) bad.push('preload is ' + JSON.stringify(v.preload) + ', not none (a clip is armed by the script when it comes into view; until then it is none)');
      if (!v.toggle) bad.push('no Pause/Play button');
      else {
        if (v.toggle.tag !== 'button') bad.push('the Pause/Play control is a <' + v.toggle.tag + '>, not a button');
        if (v.toggle.hidden || !v.toggle.shown) bad.push('the Pause/Play button is not shown (hl-clips.js did not run)');
        else if (!/^(Play|Pause)$/.test(v.toggle.text) || !/^(Play|Pause) clip/.test(v.toggle.label)) bad.push('the Pause/Play button is not labelled by its text (' + JSON.stringify(v.toggle.text) + ', ' + JSON.stringify(v.toggle.label) + ')');
        if (v.toggle.tabindex === '-1') bad.push('the Pause/Play button is out of the tab order');
      }
    } else {
      if (!v.controls) bad.push('no controls'); if (v.loop) bad.push('loop');
      if (v.preload !== 'none' && v.preload !== 'metadata') bad.push('preload is ' + JSON.stringify(v.preload) + ', not none or metadata');
    }
    if (!v.muted) bad.push('not muted'); if (!v.playsinline) bad.push('no playsinline');
    if (v.autoplay) bad.push('autoplay');
    if (!v.poster) bad.push('no poster');
    if (!(v.wattr > 0 && v.hattr > 0)) bad.push('no width and height');
    if (v.types.indexOf('video/mp4') < 0) bad.push('no MP4 source');
    if (!v.caption || !/^Figure \d+: /.test(v.caption)) bad.push('no "Figure N:" caption');
    if (wordCount(v.described) < 5) bad.push('no text alternative that aria-describedby reaches');
    if (bad.length) attr.push(v.id + ': ' + bad.join(', '));
    if (v.shown) {
      var col = v.fig.w, ratio = v.box.h ? v.box.w / v.box.h : 0, want = v.hattr ? v.wattr / v.hattr : 0, f = [];
      if (v.pad > 0) f.push('the theme pads the video by ' + Math.round(v.pad) + 'px in all, so the picture is smaller than its box');
      if (v.box.w > col + 0.5) f.push('the video is ' + Math.round(v.box.w) + 'px wide in a ' + Math.round(col) + 'px figure');
      if (want && Math.abs(ratio / want - 1) > 0.01) f.push('aspect ' + ratio.toFixed(3) + ' against the ' + want.toFixed(3) + ' it declares');
      if (m.docW > m.vw + 1) f.push('the page scrolls sideways (' + m.docW + 'px in a ' + m.vw + 'px window)');
      if (f.length) fit.push(v.id + ': ' + f.join('; '));
    }
  });
  return { attr: attr, fit: fit, seen: seen };
}
/* The faults of the pairs: both images decoded with an alt, visible text labels that differ, two columns (before left) at 700px and wider, one column (before above) under it. */
function mediaPairFaults(m) {
  var bad = [], seen = 0;
  m.pairs.forEach(function (p) {
    if (!p.fig.w) return;
    seen++;
    if (p.items.length !== 2) { bad.push(p.id + ': ' + p.items.length + ' item(s), not 2'); return; }
    var a = p.items[0], b = p.items[1];
    [a, b].forEach(function (it, i) { var n = i ? 'after' : 'before'; if (!it.decoded) bad.push(p.id + ': the ' + n + ' image did not decode'); if (wordCount(it.alt) < 10) bad.push(p.id + ': the ' + n + ' alt text is ' + wordCount(it.alt) + ' words'); if (!it.label || !it.labelShown) bad.push(p.id + ': the ' + n + ' label is not visible text'); });
    if (a.label && a.label === b.label) bad.push(p.id + ': both labels read ' + JSON.stringify(a.label));
    if (!/^Figure \d+: /.test(p.caption)) bad.push(p.id + ': no "Figure N:" caption');
    var wide = a.box.w > 0 && m.vw >= 700, sideBySide = Math.abs(a.box.t - b.box.t) < 4 && b.box.l >= a.box.r - 1;
    var stacked = b.box.t >= a.box.b - 1 && Math.abs(a.box.l - b.box.l) < 4;
    if (m.vw >= 700 && !sideBySide) bad.push(p.id + ': at ' + m.vw + 'px the two images are not side by side');
    if (m.vw < 700 && !stacked) bad.push(p.id + ': at ' + m.vw + 'px the two images are not stacked, before above after');
    if (a.box.r > p.fig.r + 0.5 || b.box.r > p.fig.r + 0.5) bad.push(p.id + ': an image runs out of its figure');
    if (m.docW > m.vw + 1) bad.push(p.id + ': the page scrolls sideways (' + m.docW + 'px in a ' + m.vw + 'px window)');
  });
  return { bad: bad, seen: seen };
}
function mediaTabsExpr() {
  return '[].slice.call(document.querySelectorAll("figure.hl-vfig, figure.hl-fpair")).map(function(f){var p=f.closest(".hl-rv-panel");return {id:f.id,kind:f.classList.contains("hl-vfig")?"video":"pair",form:f.classList.contains("hl-vfig--clip")?"clip":f.classList.contains("hl-vfig--player")?"player":null,tab:p?p.id.replace(/^tab-/,""):null};})';
}
async function mediaRows(page, url, html) {
  var figs = await page.json(mediaTabsExpr());
  if (!figs.length) return;   // no proof media on this page: this family prints nothing
  var nv = figs.filter(function (f) { return f.kind === 'video'; }).length, np = figs.length - nv;
  var nclip = figs.filter(function (f) { return f.form === 'clip'; }).length, nplayer = figs.filter(function (f) { return f.form === 'player'; }).length;
  var firstPlayerTab = (figs.filter(function (f) { return f.form === 'player' && f.tab; })[0] || {}).tab, firstClipTab = (figs.filter(function (f) { return f.form === 'clip' && f.tab; })[0] || {}).tab;
  var tabs = [];
  figs.forEach(function (f) { if (f.tab && tabs.indexOf(f.tab) < 0) tabs.push(f.tab); });
  var den = nv + ' video figure(s) (' + nclip + ' inline clip, ' + nplayer + ' full player), ' + np + ' pair(s) in tab(s) ' + (tabs.join(', ') || 'none');
  var vps = [[1280, 900], [390, 844]];
  var attrRow = 'every video figure carries its form\'s attributes (an inline clip: muted, loop, playsinline, no controls, no autoplay, preload none, a shown Pause/Play button labelled by its text; a full player: controls, muted, playsinline, no autoplay, no loop, preload none or metadata), a poster, its size, an MP4 source, a "Figure N:" caption and a text alternative';
  var fitRow = 'every video box stays inside its figure at its own aspect ratio, and the page does not scroll sideways';
  var pairRow = 'every before/after pair has two decoded images with alt text, two different visible labels, side by side from 700px and stacked (before above after) under it';
  var firstVideoTab = null;
  for (var v = 0; v < vps.length; v++) {
    var vp = vps[v][0] + 'x' + vps[v][1] + ': ';
    await setViewport(page, vps[v][0], vps[v][1]);
    if (!(await gotoAndWait(page, url))) { check('NOT CHECKED: ' + vp + attrRow, false, 'the tab controller never built'); continue; }
    var attrs = [], fits = [], pairs = [], seenV = 0, seenP = 0, errs = 0;
    for (var t = 0; t < tabs.length; t++) {
      await page.evaluate('location.hash="#tab-' + tabs[t] + '"'); await CDP.sleep(300);
      /* a pair's images are loading="lazy": bring each pair into view so its images can decode before they are judged (they would otherwise be read before the browser fetched them) */
      if (np) { await page.evaluate('(async function(){var fs=[].slice.call(document.querySelectorAll("figure.hl-fpair"));for(var i=0;i<fs.length;i++){if(fs[i].getBoundingClientRect().width>0){fs[i].scrollIntoView({block:"center"});await new Promise(function(r){setTimeout(r,350);});}}window.scrollTo(0,0);})()'); await CDP.sleep(150); }
      var m = await page.json(MEDIA_EXPR);
      var vf = mediaVideoFaults(m, { onlyShown: true }), pf = mediaPairFaults(m);
      attrs = attrs.concat(vf.attr); fits = fits.concat(vf.fit); pairs = pairs.concat(pf.bad); seenV += vf.seen; seenP += pf.seen; errs += m.errors;
      if (nv && vf.seen && !firstVideoTab) firstVideoTab = tabs[t];
    }
    if (nv) {
      if (!seenV) check('NOT CHECKED: ' + vp + attrRow, false, 'no video figure was shown in any tab (' + den + ')');
      else {
        check(vp + attrRow, !attrs.length && !errs, seenV + ' of ' + nv + ' video figure(s) read' + (attrs.length ? '; ' + attrs.slice(0, 3).join(' | ') : '') + (errs ? '; ' + errs + ' build error(s) on the page' : ''));
        check(vp + fitRow, !fits.length, seenV + ' of ' + nv + ' video figure(s) measured' + (fits.length ? '; ' + fits.slice(0, 3).join(' | ') : ''));
      }
    }
    if (np) {
      if (!seenP) check('NOT CHECKED: ' + vp + pairRow, false, 'no pair was shown in any tab (' + den + ')');
      else check(vp + pairRow, !pairs.length && !errs, seenP + ' of ' + np + ' pair(s) measured' + (pairs.length ? '; ' + pairs.slice(0, 3).join(' | ') : ''));
    }
  }
  await setViewport(page, 1280, 900);
  if (!(await gotoAndWait(page, url))) { check('NOT CHECKED: the clip rows', false, 'the tab controller never built'); return; }

  /* controls for the three rows above: break the page the way each row names, and the row must FAIL */
  if (nv && firstVideoTab) {
    await page.evaluate('location.hash="#tab-' + firstVideoTab + '"'); await CDP.sleep(300);
    await page.evaluate('(function(){var v=document.querySelector("figure.hl-vfig video");v.setAttribute("autoplay","");v.removeAttribute("muted");v.removeAttribute("poster");})()');
    var c1 = mediaVideoFaults(await page.json(MEDIA_EXPR), { onlyShown: true });
    check('control: a clip with autoplay, no muted and no poster makes the attribute row FAIL', c1.attr.length > 0, c1.attr.length ? 'FAILS as designed: ' + c1.attr[0] : 'the control did NOT fire');
    await page.evaluate('(function(){var v=document.querySelector("figure.hl-vfig video");v.style.width="4000px";v.style.maxWidth="none";})()'); await CDP.sleep(150);
    var c2 = mediaVideoFaults(await page.json(MEDIA_EXPR), { onlyShown: true });
    check('control: a clip forced wider than its column makes the fit row FAIL', c2.fit.length > 0, c2.fit.length ? 'FAILS as designed: ' + c2.fit[0] : 'the control did NOT fire');
    await gotoAndWait(page, url);
  }
  var pairTab = (figs.filter(function (f) { return f.kind === 'pair' && f.tab; })[0] || {}).tab;
  if (np && pairTab) {
    await page.evaluate('location.hash="#tab-' + pairTab + '"'); await CDP.sleep(300);
    await page.evaluate('(function(){var c=document.querySelector("figure.hl-fpair .hl-fpair__cols");c.style.gridTemplateColumns="minmax(0,1fr)";var l=document.querySelector("figure.hl-fpair .hl-fpair__label");l.style.display="none";})()'); await CDP.sleep(150);
    var c3 = mediaPairFaults(await page.json(MEDIA_EXPR));
    check('control: a pair forced into one column with a hidden label makes the pair row FAIL', c3.bad.length > 0, c3.bad.length ? 'FAILS as designed: ' + c3.bad[0] : 'the control did NOT fire');
    await gotoAndWait(page, url);
  }
  if (!nv) { await restoreReportPage(page, url); return; }

  /* the full-player rows: the exception form (player="true"), measured as P4e measured the only form there was */
  if (nplayer) {
  /* the full player is reachable from the keyboard: a real Tab key from the focusable element before it lands on the video (its own controls then take the keys) */
  var tabName = 'every video is reached by the Tab key from the element before it, and shows a focus ring';
  async function tabReach(pg, pageUrl, tokenTab) {
    if (!(await gotoAndWait(pg, pageUrl))) return { notChecked: 'the tab controller never built' };
    await pg.evaluate('location.hash="#tab-' + tokenTab + '"'); await CDP.sleep(300);
    var prep = await pg.json('(function(){var v=document.querySelector("figure.hl-vfig--player video");if(!v)return {none:true};v.scrollIntoView({block:"center"});' +
      'var sel="a[href],button:not([disabled]),input:not([disabled]),select,textarea,summary,[tabindex]:not([tabindex=\\"-1\\"]),video[controls]";' +
      'var all=[].slice.call(document.querySelectorAll(sel)).filter(function(e){var r=e.getBoundingClientRect();return r.width>0&&r.height>0&&getComputedStyle(e).visibility!=="hidden";});' +
      'var i=all.indexOf(v);if(i<1)return {prev:false,index:i};all[i-1].focus();return {prev:true,index:i,from:all[i-1].tagName.toLowerCase()};})()');
    if (prep.none) return { notChecked: 'no video in that tab' };
    if (!prep.prev) return { notChecked: 'no focusable element sits before the video to Tab from (index ' + prep.index + ')' };
    await pressKey(pg, 'Tab', 'Tab', 9);
    return await pg.json('(function(){var v=document.querySelector("figure.hl-vfig--player video"),a=document.activeElement;var c=getComputedStyle(v);return {onVideo:a===v,outline:c.outlineStyle,outlineW:c.outlineWidth,from:' + JSON.stringify(prep.from) + '};})()');
  }
  var tr = await tabReach(page, url, firstPlayerTab);
  if (tr.notChecked) check('NOT CHECKED: ' + tabName, false, tr.notChecked);
  else {
    check(tabName, tr.onVideo === true && tr.outline !== 'none', 'Tab from a <' + tr.from + '> focused the video: ' + tr.onVideo + '; outline ' + tr.outline + ' ' + tr.outlineW);
    await page.evaluate('document.querySelector("figure.hl-vfig--player video").setAttribute("tabindex","-1")');
    await page.evaluate('document.activeElement && document.activeElement.blur()');
    var sent = await page.json('(function(){var v=document.querySelector("figure.hl-vfig--player video");var sel="a[href],button:not([disabled]),input:not([disabled]),select,textarea,summary,[tabindex]:not([tabindex=\\"-1\\"])";var all=[].slice.call(document.querySelectorAll(sel)).filter(function(e){var r=e.getBoundingClientRect();return r.width>0&&r.height>0&&(e.compareDocumentPosition(v)&4);});var p=all[all.length-1];if(!p)return false;p.focus();return true;})()');
    if (!sent) check('NOT CHECKED: control: a video taken out of the tab order is not reached by the Tab key, so the keyboard row can FAIL', false, 'no focusable element before the video');
    else {
      await pressKey(page, 'Tab', 'Tab', 9);
      var ctl = await page.evaluate('document.activeElement===document.querySelector("figure.hl-vfig--player video")');
      check('control: a video with tabindex -1 is not reached by the Tab key, so the keyboard row can FAIL', ctl === false, ctl === false ? 'FAILS as designed: the Tab key passed over it' : 'the control did NOT fire: the video still took focus');
    }
  }

  /* a full player in a tab that was never opened fetches nothing and plays nothing */
  var hidName = 'a video in a tab that was never opened has fetched no video bytes, has readyState 0 and is not playing';
  var other = liveTokens().filter(function (x) { return x !== firstPlayerTab; })[0];
  await gotoAndWait(page, url);
  if (!other || !firstPlayerTab) check('NOT CHECKED: ' + hidName, false, 'the page has a single tab, so no tab is hidden');
  else {
    await page.evaluate('location.hash="#tab-' + other + '"'); await CDP.sleep(500);
    var hid = await page.json('(function(){var out=[].slice.call(document.querySelectorAll("figure.hl-vfig--player video")).filter(function(v){return !!v.closest("[hidden]");}).map(function(v){return {ready:v.readyState,net:v.networkState,paused:v.paused};});' +
      'var res=performance.getEntriesByType("resource").map(function(e){return e.name;}).filter(function(n){return /\\.(mp4|webm)(\\?|$)/i.test(n);});return {videos:out,fetched:res};})()');
    if (!hid.videos.length) check('NOT CHECKED: ' + hidName, false, 'no video figure was in a hidden panel');
    else check(hidName, hid.fetched.length === 0 && hid.videos.every(function (x) { return x.ready === 0 && x.net !== 2 && x.paused; }),
      hid.videos.length + ' hidden video(s): readyState ' + hid.videos.map(function (x) { return x.ready; }).join('/') + ', ' + hid.fetched.length + ' video request(s) in the resource timeline' + (hid.fetched.length ? ' (' + hid.fetched.join(', ') + ')' : ''));
  }

  /* press play, then leave the tab: the clip stops (control: the same page with the pause hook removed keeps playing) */
  var playName = 'a clip that is playing is paused when its tab is left';
  async function playThenLeave(pg, pageUrl) {
    if (!(await gotoAndWait(pg, pageUrl))) return { notChecked: 'the tab controller never built' };
    await pg.evaluate('location.hash="#tab-' + firstPlayerTab + '"'); await CDP.sleep(300);
    var can = await pg.json('(function(){var v=document.querySelector("figure.hl-vfig--player video");return {mp4:v.canPlayType("video/mp4; codecs=\\"avc1.42E01E\\""),webm:v.canPlayType("video/webm; codecs=\\"vp9\\"")};})()');
    if (!can.mp4 && !can.webm) return { notChecked: 'this browser can play neither the MP4 (H.264) nor the WebM source' };
    var started = await pg.evaluate('(async function(){var v=document.querySelector("figure.hl-vfig--player video");try{await v.play();}catch(e){return "play() refused: "+e.name;}' +
      'for(var i=0;i<30&&v.currentTime<0.3&&!v.error;i++)await new Promise(function(r){setTimeout(r,100);});return v.error?"media error "+v.error.code:(v.currentTime>=0.3&&!v.paused?"playing":"not advancing, currentTime "+v.currentTime);})()');
    if (started !== 'playing') return { notChecked: 'the clip did not start in this browser: ' + started };
    await pg.evaluate('location.hash="#tab-' + (liveTokens().filter(function (x) { return x !== firstPlayerTab; })[0]) + '"'); await CDP.sleep(400);
    return { paused: await pg.evaluate('document.querySelector("figure.hl-vfig--player video").paused') };
  }
  var pl = await playThenLeave(page, url);
  if (pl.notChecked) check('NOT CHECKED: ' + playName, false, pl.notChecked);
  else {
    check(playName, pl.paused === true, 'played from tab ' + firstPlayerTab + ', left it, paused=' + pl.paused);
    var nopause = mutatedTabsScript([MUT_NO_PAUSE]);
    if (!nopause) check('NOT CHECKED: control: ' + playName + ' (the page without the pause hook keeps playing)', false, 'hl-report-tabs.js no longer contains the text the control changes');
    else {
      var npath = new URL(url).pathname + '__no-pause-control/';
      var nsrv = await SERVER.start({ [npath]: html }, { root: ROOT, base: BASE, files: { [TABS_SCRIPT_PATH]: nopause } });
      try {
        var pl2 = await playThenLeave(page, nsrv.origin + npath);
        if (pl2.notChecked) check('NOT CHECKED: control: ' + playName + ' (the page without the pause hook keeps playing)', false, pl2.notChecked);
        else check('control: with the pause hook removed the clip keeps playing after its tab is left, so the row above can FAIL', pl2.paused === false, pl2.paused === false ? 'FAILS as designed: still playing in a hidden tab' : 'the control did NOT fire: paused=' + pl2.paused);
      } finally { nsrv.close(); }
    }
  }

  }
  /* the poster decodes, and print swaps the clip for it */
  await setViewport(page, 1280, 900);
  await gotoAndWait(page, url);
  var posterName = 'every video poster decodes as an image';
  var posters = await page.evaluate('(async function(){var r=[];var vs=[].slice.call(document.querySelectorAll("figure.hl-vfig video"));for(var i=0;i<vs.length;i++){var u=vs[i].getAttribute("poster");var ok=await new Promise(function(res){var im=new Image();im.onload=function(){res(im.naturalWidth>0?im.naturalWidth+"x"+im.naturalHeight:"0");};im.onerror=function(){res("error");};im.src=u;setTimeout(function(){res("timeout");},4000);});r.push(ok);}return JSON.stringify(r);})()');
  var pr = JSON.parse(posters);
  check(posterName, pr.length === nv && pr.every(function (x) { return /^\d+x\d+$/.test(x); }), pr.length + ' poster(s) loaded: ' + pr.join(', '));
  var printName = 'print shows the poster in place of the video box (and no Pause/Play button), with the caption and the text alternative';
  await page.send('Emulation.setEmulatedMedia', { media: 'print' });
  await page.evaluate('window.dispatchEvent(new Event("beforeprint"))'); await CDP.sleep(350);
  var pm = await page.json('(function(){return [].slice.call(document.querySelectorAll("figure.hl-vfig")).map(function(f){var v=f.querySelector("video"),i=f.querySelector("img.hl-vfig__print"),c=f.querySelector("figcaption"),t=f.querySelector(".hl-vfig__text");function h(e){return e?e.getBoundingClientRect().height:0;}' +
    'var g=f.querySelector(".hl-vfig__toggle");return {id:f.id,video:getComputedStyle(v).display,img:i?getComputedStyle(i).display:null,imgW:i?i.getBoundingClientRect().width:0,cap:h(c),text:h(t),toggle:g?getComputedStyle(g).display:null};});})()');
  await page.send('Emulation.setEmulatedMedia', { media: 'screen' });
  await page.evaluate('window.dispatchEvent(new Event("afterprint"))'); await CDP.sleep(250);
  var pbad = pm.filter(function (x) { return x.video !== 'none' || x.img !== 'block' || !(x.imgW > 0) || !(x.cap > 0) || !(x.text > 0) || (x.toggle !== null && x.toggle !== 'none'); });
  check(printName, pm.length === nv && !pbad.length, pm.length + ' of ' + nv + ' video figure(s) measured in print' + (pbad.length ? '; ' + pbad.map(function (x) { return x.id + ': video ' + x.video + ', poster ' + x.img + ' ' + Math.round(x.imgW) + 'px, caption ' + Math.round(x.cap) + 'px, text ' + Math.round(x.text) + 'px'; }).join(' | ') : ''));
  if (nclip) await clipRows(page, url, html, figs, firstClipTab, nclip, nplayer, firstPlayerTab);
  await restoreReportPage(page, url);
}
var MUT_NO_PAUSE = ['\n    pauseHiddenVideos();\n', '\n'];

/* ---------- T-0721 P4f: the inline clip (the default video form) ----------
   A clip is started and stopped by assets/js/hl-clips.js, so what it does is only known by watching a real page: it plays while it is scrolled into view and stops when it is not,
   it is fetched when it first comes near the viewport and not before, a clip in a tab that is not shown is never fetched and never played, a reader who asked for reduced motion gets the
   poster and a Play button instead of autoplay, a reader who pauses a clip keeps it paused, and a full player (the exception form) is never started by scrolling. Each row has a control: the same
   page served with hl-clips.js (or the tab script) changed to be wrong in the way the row names, and the row must FAIL. The verdicts are pure functions of what the page reports (tested in
   test/media-gate.test.js); the runs below drive one headless browser, one page at a time. */
var CLIPS_SCRIPT_PATH = '/assets/js/hl-clips.js';
var CLIP_SEL = 'figure.hl-vfig--clip video';
var MUT_CLIP_NEVER = [["if (half && !document.hidden && c.f.getAttribute('data-clip-user') !== 'paused') start(c.v); else stop(c.v);", 'stop(c.v);']];
var MUT_CLIP_NO_STOP = [["if (!e.isIntersecting) { stop(c.v); return; }", 'if (!e.isIntersecting) { return; }'], ['start(c.v); else stop(c.v);', 'start(c.v);']];
var MUT_CLIP_PLAY_ALL = [['    if (io) io.observe(v);\n  });', '    if (io) io.observe(v);\n    start(v);\n  });']];
var MUT_CLIP_NO_RM = [['function reduced() { return !io || !!(mq && mq.matches); }', 'function reduced() { return !io; }']];
var MUT_CLIP_FORGETS = [["c.f.getAttribute('data-clip-user') !== 'paused'", 'true']];
var MUT_CLIP_ALL_VIDEOS = [["document.querySelectorAll('figure.hl-vfig--clip')", "document.querySelectorAll('figure.hl-vfig')"], ['if (!v || !b) return;', "if (!v) return; if (!b) b = document.createElement('button');"]];
/* in-page helpers, prepended to each expression: the clips shown, scrolling one to a place, what a clip has fetched and what state it is in */
var CLIP_HELP = 'function shown(){return [].slice.call(document.querySelectorAll("' + CLIP_SEL + '")).filter(function(v){var r=v.getBoundingClientRect();return r.width>0&&r.height>0;});}' +
  'function place(v,mode){var r=v.getBoundingClientRect(),y=window.scrollY,vh=window.innerHeight;' +
  'if(mode==="center"){window.scrollTo(0,Math.max(0,y+r.top-(vh-r.height)/2));return true;}' +
  'if(mode==="edge"){window.scrollTo(0,Math.max(0,y+r.top-(vh-24)));return true;}' +
  'if(y+r.top>vh+60){window.scrollTo(0,0);return true;}window.scrollTo(0,document.documentElement.scrollHeight);var r2=v.getBoundingClientRect();return r2.bottom<0||r2.top>vh;}' +
  'function reqs(v){var names=[].slice.call(v.querySelectorAll("source")).map(function(s){return (s.getAttribute("src")||"").split("/").pop();});' +
  'return performance.getEntriesByType("resource").map(function(e){return e.name;}).filter(function(n){return /\\.(mp4|webm)(\\?|$)/i.test(n)&&names.some(function(b){return b&&n.indexOf(b)>=0;});});}' +
  'function state(v){return {paused:v.paused,t:v.currentTime,ready:v.readyState,net:v.networkState,err:!!v.error,reqs:reqs(v).length};}';
function clipExpr(body) { return '(function(){' + CLIP_HELP + body + '})()'; }
async function clipWait(pg, body, ms) {
  var t0 = Date.now(), last = null;
  while (Date.now() - t0 < ms) { last = await pg.json(clipExpr(body)); if (last && last.ok) return last; await CDP.sleep(150); }
  return last;
}
var CLIP_PLAYING = 'var v=%Q%,s=state(v);s.ok=!v.paused&&v.currentTime>0.25;return s;';
function clipQ(id) { return 'document.querySelector("#' + id + ' video")'; }
function playingExpr(q) { return CLIP_PLAYING.replace('%Q%', q); }

/* Verdicts: pure. */
function clipPlayVerdict(r) {
  var bad = [], seen = 0, skipped = 0;
  r.clips.forEach(function (c) {
    if (c.cannotLeave) { skipped++; return; }
    seen++;
    var f = [];
    if (!c.s0.paused) f.push('playing before it was scrolled into view');
    if (!c.s1 || !c.s1.ok) f.push('did not play when scrolled into view (paused ' + (c.s1 && c.s1.paused) + ', currentTime ' + (c.s1 ? c.s1.t.toFixed(2) : '?') + ', readyState ' + (c.s1 && c.s1.ready) + (c.s1 && c.s1.err ? ', media error' : '') + ')');
    if (!c.s2.paused) f.push('still playing after it was scrolled out of view');
    if (f.length) bad.push(c.id + ': ' + f.join('; '));
  });
  return { bad: bad, seen: seen, skipped: skipped };
}
function clipLazyVerdict(r) {
  var bad = [], seen = 0;
  r.clips.forEach(function (c) {
    seen++;
    var f = [];
    if (c.before.ready !== 0 || c.before.net === 2 || c.before.reqs > 0 || !c.before.paused) f.push('before it came near the viewport it had readyState ' + c.before.ready + ', networkState ' + c.before.net + ', ' + c.before.reqs + ' video request(s)');
    if (!(c.after.ready >= 1 || c.after.net === 2 || c.after.reqs > 0)) f.push('with its first pixel in view it was still not fetched (readyState ' + c.after.ready + ', networkState ' + c.after.net + ')');
    if (!c.after.paused) f.push('it played with only its first pixel in view (it should wait for half)');
    if (f.length) bad.push(c.id + ': ' + f.join('; '));
  });
  return { bad: bad, seen: seen };
}
function clipHiddenVerdict(r) {
  var bad = r.hidden.filter(function (h) { return h.s.ready !== 0 || h.s.net === 2 || !h.s.paused || h.s.reqs > 0; }).map(function (h) { return h.id + ': readyState ' + h.s.ready + ', networkState ' + h.s.net + ', paused ' + h.s.paused + ', ' + h.s.reqs + ' video request(s)'; });
  return { bad: bad, seen: r.hidden.length };
}
function clipTabVerdict(r) {
  var f = [];
  if (!r.opened || !r.opened.ok) f.push('did not play once its tab was opened and the clip was in view (paused ' + (r.opened && r.opened.paused) + ', currentTime ' + (r.opened ? r.opened.t.toFixed(2) : '?') + ')');
  if (!r.left.paused) f.push('still playing after its tab was left');
  return f;
}
function clipReducedVerdict(r) {
  var f = [];
  if (!r.matched) { f.push('the browser did not report prefers-reduced-motion: reduce'); return f; }
  if (!r.st.paused || r.st.ready !== 0 || r.st.net === 2 || r.st.reqs > 0) f.push('with reduced motion the clip was fetched or played without being asked (paused ' + r.st.paused + ', readyState ' + r.st.ready + ', ' + r.st.reqs + ' video request(s))');
  if (!r.fig) f.push('the figure is not marked data-clip-reduced');
  if (!r.btn || !r.btn.shown || !(r.btn.w > 0 && r.btn.h > 0)) f.push('no visible Play button');
  else if (r.btn.text !== 'Play') f.push('the button reads ' + JSON.stringify(r.btn.text) + ', not Play');
  if (!r.poster) f.push('no poster to show');
  if (!r.reach || !r.reach.onBtn || r.reach.outline === 'none') f.push('the Tab key did not reach the Play button with a focus ring (' + JSON.stringify(r.reach) + ')');
  if (!r.after || !r.after.ok) f.push('pressing Enter on the Play button did not start the clip');
  else if (r.afterText !== 'Pause') f.push('after Play the button reads ' + JSON.stringify(r.afterText) + ', not Pause');
  return f;
}
function clipToggleVerdict(r) {
  var f = [];
  if (!r.playing || !r.playing.ok) f.push('the clip was not playing in view to begin with');
  if (!r.reach || !r.reach.onBtn || r.reach.outline === 'none') f.push('the Tab key did not reach the button with a focus ring (' + JSON.stringify(r.reach) + ')');
  if (!r.pausedByKey || !r.pausedByKey.paused) f.push('pressing Enter on the Pause button did not pause the clip');
  else if (r.pausedText !== 'Play') f.push('after Pause the button reads ' + JSON.stringify(r.pausedText) + ', not Play');
  if (!r.afterReturn || !r.afterReturn.paused) f.push('a clip the reader paused played again when it was scrolled out of view and back');
  if (!r.resumed || !r.resumed.ok) f.push('pressing Play did not start the clip again');
  return f;
}
function clipPlayerVerdict(r) { return (r.st.paused && r.st.ready === 0 && r.st.reqs === 0) ? [] : ['a full player in view was started or fetched by scrolling (paused ' + r.st.paused + ', readyState ' + r.st.ready + ', ' + r.st.reqs + ' video request(s))']; }

/* Runs: each drives the page and returns what it saw. */
async function clipPlayRun(pg, pageUrl, tab, limit) {
  if (!(await gotoAndWait(pg, pageUrl))) return { notChecked: 'the tab controller never built' };
  await pg.evaluate('location.hash="#tab-' + tab + '"'); await CDP.sleep(500);
  var ids = await pg.json(clipExpr('return shown().map(function(v){return v.closest("figure").id;});'));
  if (!ids.length) return { notChecked: 'no inline clip is shown in tab ' + tab };
  var can = await pg.json(clipExpr('var v=shown()[0];return {mp4:v.canPlayType("video/mp4; codecs=\\"avc1.42E01E\\""),webm:v.canPlayType("video/webm; codecs=\\"vp9\\"")};'));
  if (!can.mp4 && !can.webm) return { notChecked: 'this browser can play neither the MP4 (H.264) nor the WebM source' };
  var out = [];
  ids = ids.slice(0, limit || ids.length);
  for (var i = 0; i < ids.length; i++) {
    var q = clipQ(ids[i]);
    var o1 = await pg.json(clipExpr('return {ok:place(' + q + ',"out")};'));
    if (!o1.ok) { out.push({ id: ids[i], cannotLeave: true }); continue; }
    await CDP.sleep(500);
    var s0 = await pg.json(clipExpr('return state(' + q + ');'));
    await pg.json(clipExpr('place(' + q + ',"center");return 1;'));
    var s1 = await clipWait(pg, playingExpr(q), 4500);
    await pg.json(clipExpr('place(' + q + ',"out");return 1;')); await CDP.sleep(700);
    var s2 = await pg.json(clipExpr('return state(' + q + ');'));
    out.push({ id: ids[i], s0: s0, s1: s1, s2: s2 });
  }
  return { clips: out };
}
/* T-1454.8: the page scrolls smoothly (html { scroll-behavior: smooth }), so scrollTo() only starts the move: a clip 9,000 px down is reached after about 1.4 s, and a fixed wait shorter than that
   reads a clip nobody has seen yet. This waits until the clip's first pixels (at most 48 px, under half of the clip) are in view and the page has stopped moving, within a bound.
   ok: false means the clip was never brought there, so what it did in view is unknown. */
var CLIP_EDGE_MS = 6000;
async function clipEdgeArrive(pg, id, ms) {
  var t0 = Date.now(), prev = null, p = null;
  do {
    p = await pg.json(clipExpr('var r=' + clipQ(id) + '.getBoundingClientRect();return {y:window.scrollY,top:r.top,h:r.height,vh:window.innerHeight};'));
    var inView = p.vh - p.top;
    if (prev !== null && p.y === prev && inView > 0 && inView <= 48 && inView < p.h / 2) return { ok: true, ms: Date.now() - t0, at: p };
    prev = p.y;
    await CDP.sleep(100);
  } while (Date.now() - t0 < ms);
  return { ok: false, ms: Date.now() - t0, at: p };
}
async function clipLazyRun(pg, pageUrl, tab, edgeMs) {
  if (!(await gotoAndWait(pg, pageUrl))) return { notChecked: 'the tab controller never built' };
  await pg.evaluate('location.hash="#tab-' + tab + '"'); await CDP.sleep(1200);   // the reader's arrival: no scrolling of our own, so nothing is brought near the viewport that the reader would not see
  var below = await pg.json(clipExpr('var vh=window.innerHeight;return shown().filter(function(v){return v.getBoundingClientRect().top>vh+100;}).map(function(v){return v.closest("figure").id;});'));
  if (!below.length) return { notChecked: 'no inline clip sits below the first screen of tab ' + tab + ' on arrival, so none can be shown unfetched' };
  var before = {};
  for (var i = 0; i < below.length; i++) before[below[i]] = await pg.json(clipExpr('return state(' + clipQ(below[i]) + ');'));
  var out = [];
  for (var j = 0; j < below.length; j++) {
    await pg.json(clipExpr('place(' + clipQ(below[j]) + ',"edge");return 1;'));
    var arr = await clipEdgeArrive(pg, below[j], edgeMs || CLIP_EDGE_MS);
    if (!arr.ok) return { notChecked: below[j] + ': the scroll did not bring its first pixel into view and stop there within ' + arr.ms + ' ms (scrollY ' + Math.round(arr.at.y) + ', clip top ' + Math.round(arr.at.top) + ', viewport ' + arr.at.vh + ')' };
    await CDP.sleep(1100);   // counted from the arrival: time to be fetched, and to be caught playing too early
    var after = await pg.json(clipExpr('return state(' + clipQ(below[j]) + ');'));
    out.push({ id: below[j], before: before[below[j]], after: after });
    await pg.evaluate('window.scrollTo(0,0)'); await CDP.sleep(300);
  }
  return { clips: out };
}
async function clipHiddenRun(pg, pageUrl, clipTab, otherTab) {
  if (!(await gotoAndWait(pg, pageUrl))) return { notChecked: 'the tab controller never built' };
  await pg.evaluate('location.hash="#tab-' + otherTab + '"'); await CDP.sleep(1600);
  var hid = await pg.json('(function(){' + CLIP_HELP + 'return [].slice.call(document.querySelectorAll("' + CLIP_SEL + '")).filter(function(v){return !!v.closest("[hidden]");}).map(function(v){return {id:v.closest("figure").id,s:state(v)};});})()');
  if (!hid.length) return { notChecked: 'no inline clip was in a hidden panel' };
  await pg.evaluate('location.hash="#tab-' + clipTab + '"'); await CDP.sleep(500);
  var id = await pg.json(clipExpr('var v=shown()[0];return v?v.closest("figure").id:null;'));
  if (!id) return { notChecked: 'no inline clip was shown when its tab was opened' };
  var q = clipQ(id);
  await pg.json(clipExpr('place(' + q + ',"center");return 1;'));
  var opened = await clipWait(pg, playingExpr(q), 4500);
  await pg.evaluate('location.hash="#tab-' + otherTab + '"'); await CDP.sleep(900);
  var left = await pg.json(clipExpr('return state(' + q + ');'));
  return { hidden: hid, opened: opened, left: left };
}
async function clipFocusFrom(pg, targetExpr) {   // focus the focusable element before the target, press Tab, report where focus landed
  var prep = await pg.json('(function(){var t=' + targetExpr + ';if(!t)return {none:true};t.scrollIntoView({block:"center"});' +
    'var sel="a[href],button:not([disabled]),input:not([disabled]),select,textarea,summary,[tabindex]:not([tabindex=\\"-1\\"]),video[controls]";' +
    'var all=[].slice.call(document.querySelectorAll(sel)).filter(function(e){var r=e.getBoundingClientRect();return r.width>0&&r.height>0&&getComputedStyle(e).visibility!=="hidden";});' +
    'var i=all.indexOf(t);if(i<1)return {prev:false,index:i};all[i-1].focus();return {prev:true};})()');
  if (prep.none || !prep.prev) return { onBtn: false, why: prep.none ? 'no target' : 'no focusable element before it', outline: 'none' };
  await pressKey(pg, 'Tab', 'Tab', 9);
  return await pg.json('(function(){var t=' + targetExpr + ',a=document.activeElement;var c=getComputedStyle(t);return {onBtn:a===t,outline:c.outlineStyle};})()');
}
async function clipReducedRun(pg, pageUrl, tab) {
  await pg.send('Emulation.setEmulatedMedia', { media: '', features: [{ name: 'prefers-reduced-motion', value: 'reduce' }] });
  try {
    if (!(await gotoAndWait(pg, pageUrl))) return { notChecked: 'the tab controller never built' };
    await pg.evaluate('location.hash="#tab-' + tab + '"'); await CDP.sleep(500);
    var matched = await pg.json('matchMedia("(prefers-reduced-motion: reduce)").matches');
    var id = await pg.json(clipExpr('var v=shown()[0];return v?v.closest("figure").id:null;'));
    if (!id) return { notChecked: 'no inline clip is shown in tab ' + tab };
    var q = clipQ(id), btn = 'document.querySelector("#' + id + ' .hl-vfig__toggle")';
    await pg.json(clipExpr('place(' + q + ',"center");return 1;')); await CDP.sleep(1500);
    var st = await pg.json(clipExpr('return state(' + q + ');'));
    var info = await pg.json('(function(){var f=document.querySelector("#' + id + '"),b=' + btn + ',v=' + q + ';if(!b)return {btn:null};var r=b.getBoundingClientRect(),c=getComputedStyle(b);return {fig:f.hasAttribute("data-clip-reduced"),poster:!!v.getAttribute("poster"),btn:{shown:!b.hidden&&c.display!=="none"&&c.visibility!=="hidden",w:r.width,h:r.height,text:b.textContent.trim()}};})()');
    var reach = await clipFocusFrom(pg, btn);
    await pressEnter(pg);
    var after = await clipWait(pg, playingExpr(q), 4500);
    var afterText = await pg.json('document.querySelector("#' + id + ' .hl-vfig__toggle").textContent.trim()');
    return { matched: matched, st: st, fig: info.fig, poster: info.poster, btn: info.btn, reach: reach, after: after, afterText: afterText };
  } finally { await pg.send('Emulation.setEmulatedMedia', { media: '', features: [{ name: 'prefers-reduced-motion', value: 'no-preference' }] }); }
}
async function clipToggleRun(pg, pageUrl, tab) {
  if (!(await gotoAndWait(pg, pageUrl))) return { notChecked: 'the tab controller never built' };
  await pg.evaluate('location.hash="#tab-' + tab + '"'); await CDP.sleep(500);
  var id = await pg.json(clipExpr('var v=shown()[0];return v?v.closest("figure").id:null;'));
  if (!id) return { notChecked: 'no inline clip is shown in tab ' + tab };
  var q = clipQ(id), btn = 'document.querySelector("#' + id + ' .hl-vfig__toggle")';
  var can = await pg.json(clipExpr('var v=' + q + ';return {mp4:v.canPlayType("video/mp4; codecs=\\"avc1.42E01E\\""),webm:v.canPlayType("video/webm; codecs=\\"vp9\\"")};'));
  if (!can.mp4 && !can.webm) return { notChecked: 'this browser can play neither the MP4 (H.264) nor the WebM source' };
  await pg.json(clipExpr('place(' + q + ',"center");return 1;'));
  var playing = await clipWait(pg, playingExpr(q), 4500);
  var reach = await clipFocusFrom(pg, btn);
  await pressEnter(pg); await CDP.sleep(300);
  var pausedByKey = await pg.json(clipExpr('return state(' + q + ');'));
  var pausedText = await pg.json(btn + '.textContent.trim()');
  await pg.json(clipExpr('place(' + q + ',"out");return 1;')); await CDP.sleep(600);
  await pg.json(clipExpr('place(' + q + ',"center");return 1;')); await CDP.sleep(1500);
  var afterReturn = await pg.json(clipExpr('return state(' + q + ');'));
  await pg.evaluate(btn + '.click()');
  var resumed = await clipWait(pg, playingExpr(q), 4500);
  return { playing: playing, reach: reach, pausedByKey: pausedByKey, pausedText: pausedText, afterReturn: afterReturn, resumed: resumed };
}
async function clipPlayerRun(pg, pageUrl, tab) {
  if (!(await gotoAndWait(pg, pageUrl))) return { notChecked: 'the tab controller never built' };
  await pg.evaluate('location.hash="#tab-' + tab + '"'); await CDP.sleep(500);
  var q = 'document.querySelector("figure.hl-vfig--player video")';
  if (!(await pg.json('!!' + q))) return { notChecked: 'no full player in tab ' + tab };
  await pg.json(clipExpr('place(' + q + ',"center");return 1;')); await CDP.sleep(1500);
  return { st: await pg.json(clipExpr('return state(' + q + ');')) };
}

async function clipRows(page, url, html, figs, clipTab, nclip, nplayer, playerTab) {
  var den = nclip + ' inline clip(s), ' + nplayer + ' full player(s)';
  var tokens = liveTokens(), otherTab = tokens.filter(function (x) { return x !== clipTab; })[0];
  var ctlN = 0;
  /* the same page, served with one script changed (the clips script, the tab script, or both) */
  async function mutated(files, fn) {
    var spath = new URL(url).pathname + '__clip-control-' + (++ctlN) + '/';
    var srv = await SERVER.start({ [spath]: html }, { root: ROOT, base: BASE, files: files });
    try { return await fn(srv.origin + spath); } finally { srv.close(); }
  }
  function clipsMut(muts) { return mutatedTabsScript(muts, 'hl-clips.js'); }
  async function control(name, muts, extraFiles, run, fires, why) {
    var js = clipsMut(muts);
    if (!js) { check('NOT CHECKED: control: ' + name, false, 'hl-clips.js no longer contains the text the control changes'); return; }
    var files = Object.assign({ [CLIPS_SCRIPT_PATH]: js }, extraFiles || {});
    var r = await mutated(files, run);
    if (r.notChecked) { check('NOT CHECKED: control: ' + name, false, r.notChecked); return; }
    var f = fires(r);
    check('control: ' + name, f.length > 0, f.length ? 'FAILS as designed: ' + f[0] : 'the control did NOT fire (' + why + ')');
  }

  /* 1 plays in view, pauses out of view, at both widths; the controls once, at the wide one */
  var playName = 'an inline clip is paused out of view, plays when scrolled into view and is paused again when scrolled out';
  var vps = [[1280, 900], [390, 844]];
  for (var v = 0; v < vps.length; v++) {
    await setViewport(page, vps[v][0], vps[v][1]);
    var pr = await clipPlayRun(page, url, clipTab, 0);
    var vp = vps[v][0] + 'x' + vps[v][1] + ': ';
    if (pr.notChecked) { check('NOT CHECKED: ' + vp + playName, false, pr.notChecked); continue; }
    var pv = clipPlayVerdict(pr);
    if (!pv.seen) check('NOT CHECKED: ' + vp + playName, false, 'no clip could be scrolled out of view (' + pv.skipped + ' skipped, the page is too short)');
    else check(vp + playName, !pv.bad.length, pv.seen + ' of ' + nclip + ' inline clip(s) in tab ' + clipTab + ' watched' + (pv.skipped ? ', ' + pv.skipped + ' could not be scrolled out' : '') + (pv.bad.length ? '; ' + pv.bad.slice(0, 3).join(' | ') : '; paused before, playing in view, paused after'));
  }
  await setViewport(page, 1280, 900);
  await control('a page whose clips script never starts a clip makes the play row FAIL', MUT_CLIP_NEVER, null, function (u) { return clipPlayRun(page, u, clipTab, 1); }, function (r) { return clipPlayVerdict(r).bad; }, 'it played');
  await control('a page whose clips script never stops a clip makes the pause row FAIL', MUT_CLIP_NO_STOP, null, function (u) { return clipPlayRun(page, u, clipTab, 1); }, function (r) { return clipPlayVerdict(r).bad; }, 'it paused');

  /* 2 lazy: nothing fetched until the clip is near, then fetched but not played at its first pixel */
  var lazyName = 'an inline clip below the first screen has fetched nothing (readyState 0, no video request) and is fetched, but not played, when its first pixel comes into view';
  var lz = await clipLazyRun(page, url, clipTab);
  if (lz.notChecked) check('NOT CHECKED: ' + lazyName, false, lz.notChecked);
  else {
    var lv = clipLazyVerdict(lz);
    check(lazyName, !lv.bad.length, lv.seen + ' of ' + nclip + ' inline clip(s) below the fold' + (lv.bad.length ? '; ' + lv.bad.slice(0, 3).join(' | ') : ''));
    await control('a page whose clips script starts every clip at load makes the lazy row FAIL', MUT_CLIP_PLAY_ALL, null, function (u) { return clipLazyRun(page, u, clipTab); }, function (r) { return clipLazyVerdict(r).bad; }, 'nothing was fetched early');
  }

  /* 3 tab-aware: a clip in a tab that is not shown is never fetched or played; opening the tab plays it in view, leaving it pauses it */
  var hidName = 'an inline clip in a tab that is not shown is never fetched and never played, even after the page has settled', tabName = 'an inline clip plays when its tab is opened and it is in view, and is paused when the tab is left';
  if (!otherTab || !clipTab) { check('NOT CHECKED: ' + hidName, false, 'the page has a single tab, so no tab is hidden'); }
  else {
    var hr = await clipHiddenRun(page, url, clipTab, otherTab);
    if (hr.notChecked) check('NOT CHECKED: ' + hidName, false, hr.notChecked);
    else {
      var hv = clipHiddenVerdict(hr);
      check(hidName, !hv.bad.length, hv.seen + ' clip(s) in hidden panels' + (hv.bad.length ? '; ' + hv.bad.slice(0, 3).join(' | ') : '; readyState 0, no video request, paused'));
      var tv = clipTabVerdict(hr);
      check(tabName, !tv.length, 'tab ' + clipTab + ' opened from ' + otherTab + (tv.length ? '; ' + tv.join('; ') : '; played in view, paused after the tab was left'));
      await control('a page whose clips script starts every clip at load makes the hidden-tab row FAIL', MUT_CLIP_PLAY_ALL, null, function (u) { return clipHiddenRun(page, u, clipTab, otherTab); }, function (r) { return clipHiddenVerdict(r).bad; }, 'the hidden clip stayed unfetched');
      var nopause = mutatedTabsScript([MUT_NO_PAUSE]);
      if (!nopause) check('NOT CHECKED: control: ' + tabName, false, 'hl-report-tabs.js no longer contains the text the control changes');
      else await control('a page with neither the clips script\'s stop nor the tab script\'s pause keeps playing after its tab is left, so the tab row can FAIL', MUT_CLIP_NO_STOP, { [TABS_SCRIPT_PATH]: nopause }, function (u) { return clipHiddenRun(page, u, clipTab, otherTab); }, function (r) { return clipTabVerdict(r); }, 'it paused');
    }
  }

  /* 4 the pause button: reachable, stops a clip and keeps it stopped */
  var togName = 'an inline clip\'s Pause button is reached by the Tab key with a focus ring, stops the clip, keeps it stopped when it scrolls out and back, and Play restarts it';
  var tg = await clipToggleRun(page, url, clipTab);
  if (tg.notChecked) check('NOT CHECKED: ' + togName, false, tg.notChecked);
  else {
    var gv = clipToggleVerdict(tg);
    check(togName, !gv.length, gv.length ? gv.slice(0, 3).join(' | ') : 'paused with Enter, stayed paused after scrolling out and back, restarted with Play');
    await control('a page that forgets the reader paused the clip restarts it on re-entry, so the Pause row can FAIL', MUT_CLIP_FORGETS, null, function (u) { return clipToggleRun(page, u, clipTab); }, function (r) { return clipToggleVerdict(r); }, 'the clip stayed paused');
  }

  /* 5 reduced motion at both widths: poster, Play button, no autoplay, no fetch; the control is the same page that ignores the preference */
  var rmName = 'with prefers-reduced-motion: reduce an inline clip is neither fetched nor played, shows its poster and a visible Play button that the Tab key reaches, and Enter starts it';
  for (var w = 0; w < vps.length; w++) {
    await setViewport(page, vps[w][0], vps[w][1]);
    var rm = await clipReducedRun(page, url, clipTab);
    var rvp = vps[w][0] + 'x' + vps[w][1] + ': ';
    if (rm.notChecked) { check('NOT CHECKED: ' + rvp + rmName, false, rm.notChecked); continue; }
    var rf = clipReducedVerdict(rm);
    check(rvp + rmName, !rf.length, rf.length ? rf.slice(0, 3).join(' | ') : 'first clip of tab ' + clipTab + ': readyState 0, paused, button "Play" ' + Math.round(rm.btn.w) + 'x' + Math.round(rm.btn.h) + 'px, Tab reached it, Enter played it');
  }
  await setViewport(page, 1280, 900);
  await control('a page whose clips script ignores prefers-reduced-motion autoplays the clip, so the reduced-motion row can FAIL', MUT_CLIP_NO_RM, null, function (u) { return clipReducedRun(page, u, clipTab); }, function (r) { return clipReducedVerdict(r); }, 'the clip stayed still');

  /* 6 the exception form: a full player is never started by scrolling */
  if (nplayer && playerTab) {
    var plName = 'a full player (player="true") in view is not started or fetched by scrolling';
    var pp = await clipPlayerRun(page, url, playerTab);
    if (pp.notChecked) check('NOT CHECKED: ' + plName, false, pp.notChecked);
    else {
      var pf = clipPlayerVerdict(pp);
      check(plName, !pf.length, pf.length ? pf[0] : 'in view for 1.5 s: paused, readyState 0, no video request');
      await control('a page whose clips script takes every video figure for a clip starts the full player, so the exception row can FAIL', MUT_CLIP_ALL_VIDEOS, null, function (u) { return clipPlayerRun(page, u, playerTab); }, function (r) { return clipPlayerVerdict(r); }, 'the player stayed still');
    }
  }
}


async function tabbedChecks(page, opts) {
  var url = opts.url;

  if (!(await page.waitFor('.hl-rv-ready', 8000))) {
    check('the tab controller built its tabs at all', false,
      'no .hl-rv-ready after 8s: the fetched page carries hl-tab- classes but ' +
      'hl-report-tabs.js did not finish, so nothing below could be measured');
    return;
  }
  /* The tabs THIS page built (T-0500.1.9): every row below loops over these, not over a fixed seven. */
  var pageTabs = await page.json(TAB_SECTIONS_EXPR);
  var built = orderedTokens(ALL_TAB_TOKENS.filter(function (t) { return pageTabs.some(function (x) { return x.token === t; }); }));
  LIVE_TOKENS = built.length ? built : null;
  SHAPES = await page.json(shapesExpr());
  INLINE = await page.json('!!document.querySelector(".hl-report-page.hl-figs-inline")');

  /* ---- the authored report is the expectation (fix rounds 1 and 2) -------
     Read once, before any tab state changes: which sections exist, in what
     order, every heading id and text, which panel each heading was put in, and
     which section each h3 sits in. A section deleted from the source or two
     sections swapped in the source leave the page perfectly self-consistent,
     which is exactly why the page's own order cannot be the expectation. */
  var pageHeads = await page.json('(function(){' +
    'function headText(h){var t="";' +
    '[].slice.call(h.childNodes).forEach(function(n){' +
    'if(n.nodeType===3){t+=n.nodeValue;return;}' +
    'if(n.nodeType!==1)return;' +
    'if(n.matches(".hl-rv-permalink,[data-rv-chrome]"))return;' +
    't+=n.textContent;});return t.replace(/\\s+/g," ").trim();}' +
    'var hs=[].slice.call(document.querySelectorAll(".hl-rv-source h2"));' +
    'var ids=[].slice.call(document.querySelectorAll(".hl-rv-source [id]"));' +
    'var text={},section={},panel={},heads=[];' +
    '[].slice.call(document.querySelectorAll(".hl-rv-source h2[id],.hl-rv-source h3[id]"))' +
    '.forEach(function(h){heads.push(h.id);' +
    'text[h.id]=headText(h);' +
    'var b=h.closest(".hl-rv-source");var bh=b?b.querySelector("h2"):null;' +
    'section[h.id]=bh?bh.id:null;' +
    'var p=h.closest(".hl-rv-panel");panel[h.id]=p?p.id.replace(/^tab-/,""):null;});' +
    'return {h2:hs.map(function(h){return h.id||null;}),' +
    'h2text:hs.map(function(h){return (h.textContent||"").trim().slice(0,70);}),' +
    'allIds:ids.map(function(e){return e.id;}),heads:heads,text:text,section:section,' +
    'panel:panel,sources:document.querySelectorAll(".hl-rv-source").length};})()');
  var authored = opts.authored;
  var noAuthoredReason = (authored && authored.error) || 'no markdown path resolved for this slug';

  /* D3: when the vault copy is the expectation, the site copy must match it. A
     page built from a copy that already lost a section agrees with itself. */
  if (authored && authored.compare && authored.compare.readable === false) {
    check('NOT CHECKED: the site copy of the report matches the vault copy line for line', false,
      'the site copy ' + authored.compare.sitePath + ' exists but could not be read: ' +
      authored.compare.error + ', so the two copies were not compared');
  } else if (authored && authored.compare) {
    var cmp = authored.compare;
    check('the site copy of the report matches the vault copy line for line', !cmp.diff,
      cmp.diff
        ? 'the site copy ' + cmp.sitePath + ' differs from the vault copy ' + cmp.vaultPath +
          ' at body line ' + cmp.diff.bodyLine + ' (site line ' + cmp.diff.siteLine +
          ', vault line ' + cmp.diff.vaultLine + '): site says ' +
          JSON.stringify(cmp.diff.site === undefined ? '(nothing)' : cmp.diff.site) +
          ', the vault says ' + JSON.stringify(cmp.diff.vault === undefined ? '(nothing)' : cmp.diff.vault)
        : 'both copies agree line for line: ' + cmp.sitePath + ' and ' + cmp.vaultPath +
          ', front matter and hl-tab lines stripped');
  }

  if (authored && authored.h2 && authored.h2.length) {
    var missH2 = authored.h2.filter(function (id) { return pageHeads.h2.indexOf(id) === -1; });
    var dupH2 = authored.h2.filter(function (id) { return countOf(pageHeads.h2, id) > 1; });
    var extraH2 = pageHeads.h2.map(function (id, i) {
      return { id: id, text: pageHeads.h2text[i] };
    }).filter(function (x) { return !x.id || authored.h2.indexOf(x.id) === -1; });
    check('the page shows every section of the authored report',
      missH2.length === 0 && dupH2.length === 0 && pageHeads.h2.length === authored.h2.length,
      (missH2.length ? missH2.length + ' authored section(s) missing from the page: ' +
          missH2.map(function (id) { return '"' + id + '"'; }).join(', ') + '. ' : '') +
      (dupH2.length ? 'repeated section(s): ' + dupH2.join(', ') + '. ' : '') +
      (extraH2.length ? 'headings the report does not have: ' +
          extraH2.map(function (x) {
            return x.id ? '"' + x.id + '"' : '(no id) "' + x.text + '"';
          }).join(', ') +
          '. ' : '') +
      pageHeads.h2.length + ' of ' + authored.h2.length + ' authored sections in the DOM');

    var missHeads = authored.ids.filter(function (id) { return pageHeads.allIds.indexOf(id) === -1; });
    var dupHeads = authored.ids.filter(function (id) { return countOf(pageHeads.allIds, id) > 1; });
    check('every authored h2 and h3 heading id is on the page exactly once',
      missHeads.length === 0 && dupHeads.length === 0,
      (missHeads.length ? missHeads.length + ' authored heading id(s) absent from the page: ' +
          missHeads.map(function (id) { return '#' + id; }).join(', ') +
          ' (an old link to it is dead). ' : '') +
      (dupHeads.length ? 'repeated id(s): ' + dupHeads.join(', ') + '. ' : '') +
      authored.ids.length + ' authored h2/h3 ids, ' + pageHeads.allIds.length + ' ids in the article');

    /* D7: the heading with an id must still SAY what the report says. A renamed
       heading keeps its anchor and reads as a de-identified or re-scoped section
       (round-2 probe x6 changed "17. Notification" to "17. Alerts"). */
    var textChecked = 0, textBad = [];
    authored.ids.forEach(function (id) {
      if (pageHeads.text[id] === undefined) return; // the id row above already names the absence
      textChecked++;
      var want = normaliseHeadingText(authored.text[id]);
      var got = normaliseHeadingText(pageHeads.text[id]);
      if (want !== got) {
        textBad.push('#' + id + ': the report says ' + JSON.stringify(authored.text[id]) +
          ', the page says ' + JSON.stringify(pageHeads.text[id]));
      }
    });
    check('every authored heading reads the same as the page heading with that id',
      textBad.length === 0,
      textChecked + ' of ' + authored.ids.length + ' authored h2/h3 headings read' +
      (textBad.length ? ': ' + textBad.length + ' renamed: ' + textBad.join(' | ') : ''));

    /* D8: an h3 belongs to the h2 above it. Round-2 probe x8 moved "Where to
       look first" into section 17 and the page still passed, because presence
       was all that was asked. */
    var parentChecked = 0, parentBad = [];
    Object.keys(authored.parents).forEach(function (id) {
      if (pageHeads.section[id] === undefined) {
        parentBad.push('#' + id + ': not on the page at all');
        return;
      }
      parentChecked++;
      if (pageHeads.section[id] !== authored.parents[id]) {
        parentBad.push('#' + id + ': the report puts it under "' + authored.parents[id] +
          '", the page puts it under "' + (pageHeads.section[id] || '(no section)') + '"');
      }
    });
    check('every authored h3 sits under its own section on the page',
      parentBad.length === 0,
      parentChecked + ' of ' + Object.keys(authored.parents).length + ' authored h3 parents read' +
      (parentBad.length ? ': ' + parentBad.join(' | ') : ''));

    /* D6: the `{: .hl-tab-<token>}` line under each h2 names the panel its
       heading must be in. Round-2 probe x5 swapped one section's tab class and
       the page PASSed: presence and order were asked, membership was not. */
    if (authored.tabs) {
      var tagged = authored.h2.filter(function (id) { return !!authored.tabs[id]; });
      var untagged = authored.h2.filter(function (id) { return !authored.tabs[id]; });
      var tabBad = [];
      tagged.forEach(function (id) {
        if (pageHeads.panel[id] === undefined) {
          tabBad.push('#' + id + ': not on the page at all');
          return;
        }
        if (pageHeads.panel[id] !== authored.tabs[id]) {
          tabBad.push('#' + id + ': the report puts it in the ' + authored.tabs[id] +
            ' tab, the page puts it in ' +
            (pageHeads.panel[id] ? 'the ' + pageHeads.panel[id] + ' tab' : 'no panel'));
        }
      });
      check('every section sits in the tab its report line names', tabBad.length === 0,
        tagged.length + ' of ' + authored.h2.length + ' authored tab assignments read' +
        (untagged.length ? '; ' + untagged.length + ' section(s) carry no tab line: ' +
          untagged.join(', ') : '') +
        (tabBad.length ? ': ' + tabBad.length + ' in the wrong tab: ' + tabBad.join(' | ') : ''));
    } else {
      check('NOT CHECKED: every section sits in the tab its report line names', false,
        'this markdown carries no hl-tab line under its h2s (or the tab scan and the ' +
        'heading list do not line up), so no section\'s tab could be compared with the page');
    }
  } else {
    check('NOT CHECKED: the page shows every section of the authored report', false,
      noAuthoredReason + ', so the section list was not compared with the report; ' +
      pageHeads.h2.length + ' h2 headings in the article');
    check('NOT CHECKED: every authored h2 and h3 heading id is on the page exactly once', false,
      noAuthoredReason + ', so the heading ids were not compared with the report; ' +
      pageHeads.allIds.length + ' ids in the article');
    check('NOT CHECKED: every authored heading reads the same as the page heading with that id', false,
      noAuthoredReason + ', so the heading text was not compared with the report');
    check('NOT CHECKED: every authored h3 sits under its own section on the page', false,
      noAuthoredReason + ', so the section each h3 belongs to is not known');
    check('NOT CHECKED: every section sits in the tab its report line names', false,
      noAuthoredReason + ', so which tab each section belongs to is not known');
  }

  /* ---- the tab set: no tab without a section, and the tabs the report tags (T-0500.1.9) ---- */
  var emptyV = emptyTabsVerdict(pageTabs);
  if (emptyV.notChecked) check('NOT CHECKED: no tab is built without a section', false, emptyV.detail);
  else check('no tab is built without a section', emptyV.ok, emptyV.detail);
  var authoredTokens = opts.authoredKnown && opts.authored.tabs
    ? orderedTokens(ALL_TAB_TOKENS.filter(function (t) { return Object.keys(opts.authored.tabs).some(function (id) { return opts.authored.tabs[id] === t; }); }))
    : null;
  var setV = tabSetVsReportVerdict(pageTabs, authoredTokens);
  if (setV.notChecked) check('NOT CHECKED: the page builds the tabs the report tags', false, setV.detail);
  else check('the page builds the tabs the report tags', setV.ok, setV.detail);

  /* ---- ARIA, once: viewport-independent by design ------------------------ */
  var aria = await page.json('(function(){' +
    'var tabs=[].slice.call(document.querySelectorAll("[role=tab]"));' +
    'var panels=[].slice.call(document.querySelectorAll("[role=tabpanel]"));' +
    'var sel=tabs.filter(function(t){return t.getAttribute("aria-selected")==="true";});' +
    'var unlinked=tabs.filter(function(t){var p=document.getElementById(t.getAttribute("aria-controls")||"");' +
    'return !p||p.getAttribute("role")!=="tabpanel"||p.getAttribute("aria-labelledby")!==t.id;});' +
    // An orphan panel matters as much as an orphan tab: the panel exists, holds
    // the report's sections, and no control can reach it.
    'var orphan=panels.filter(function(p){var t=document.getElementById(p.getAttribute("aria-labelledby")||"");' +
    'return !t||t.getAttribute("role")!=="tab"||t.getAttribute("aria-controls")!==p.id;});' +
    'var roving=tabs.filter(function(t){return (t.getAttribute("aria-selected")==="true")!==(t.getAttribute("tabindex")==="0");});' +
    'var shown=panels.filter(function(p){return !p.hidden;});' +
    'return {tablist:!!document.querySelector("[role=tablist]"),' +
    'tabs:tabs.map(function(t){return t.id;}),panels:panels.map(function(p){return p.id;}),' +
    'selected:sel.map(function(t){return t.id;}),unlinked:unlinked.map(function(t){return t.id;}),' +
    'roving:roving.length,orphan:orphan.map(function(p){return p.id;}),' +
    'shown:shown.map(function(p){return p.id;})};})()');
  var expectTabs = liveTokens().map(function (t) { return 'tabbtn-' + t; });
  var expectPanels = liveTokens().map(function (t) { return 'tab-' + t; });
  check('the tablist is built with one tab and one panel per token',
    aria.tablist && aria.tabs.length === expectTabs.length && aria.panels.length === expectPanels.length &&
    expectTabs.every(function (id, i) { return aria.tabs[i] === id; }) &&
    expectPanels.every(function (id, i) { return aria.panels[i] === id; }),
    aria.tabs.length + ' tabs, ' + aria.panels.length + ' panels: ' +
      (aria.tabs.join(' ') || 'none'));
  check('every tab controls its own panel and every panel is labelled by its tab',
    aria.unlinked.length === 0 && aria.orphan.length === 0 && aria.roving === 0,
    (aria.unlinked.length ? 'unreachable tab(s): ' + aria.unlinked.join(', ') + '. ' : '') +
    (aria.orphan.length ? 'orphan panel(s) no tab reaches: ' + aria.orphan.join(', ') + '. ' : '') +
    (!aria.unlinked.length && !aria.orphan.length
      ? expectTabs.length + ' of ' + expectTabs.length + ' aria-controls/aria-labelledby pairs resolve; roving tabindex matches selection'
      : 'roving tabindex mismatches: ' + aria.roving));
  check('exactly one tab is selected and exactly its panel is shown',
    aria.selected.length === 1 && aria.shown.length === 1 &&
    aria.shown[0] === aria.selected[0].replace('tabbtn-', 'tab-'),
    'selected ' + (aria.selected[0] || 'none') + ', shown ' + (aria.shown[0] || 'none'));

  /* ---- keyboard, with real key events ----------------------------------- */
  var keyTabs = liveTokens(), keyN = keyTabs.length;
  var keys = [
    ['ArrowRight', 'ArrowRight', 39, keyTabs[1 % keyN]],
    ['End', 'End', 35, keyTabs[keyN - 1]],
    ['Home', 'Home', 36, keyTabs[0]],
    ['ArrowLeft', 'ArrowLeft', 37, keyTabs[keyN - 1]]
  ];
  await page.evaluate('document.getElementById("tabbtn-' + keyTabs[0] + '").focus()');
  await CDP.sleep(100);
  var keyRows = [];
  var keyOk = true;
  for (var k = 0; k < keys.length; k++) {
    await pressKey(page, keys[k][0], keys[k][1], keys[k][2]);
    var now = await page.json(selectedTabExpr());
    var ok = now.id === 'tabbtn-' + keys[k][3] && now.focus === now.id;
    keyOk = keyOk && ok;
    keyRows.push(keys[k][0] + ' -> ' + (now.id || 'none') +
      (now.focus === now.id ? ', focused' : ', FOCUS ' + (now.focus || 'none')));
  }
  check('keyboard arrows, Home and End select and focus the right tab',
    keyOk, keyRows.join(' | '));

  /* ---- old links keep working (design-v4 section 4 and check 5.3) --------

     Every heading id is unchanged, so a URL with any heading id must open that
     section's tab, open any teardown around it and scroll to it. Cold load and
     an in-session hashchange are both real entry points (a social post opens
     cold; an in-report cross-link fires hashchange). A sample of three ids was
     the design's floor; this walks the FIRST heading of every tab, plus one id
     inside a collapsed teardown, and prints the denominator. */
  await setViewport(page, 1280, 900);
  await gotoAndWait(page, url);
  /* The first heading of each tab. The panel's own first h2 is read WITHOUT an
     `[id]` filter, because filtering on `[id]` silently skipped past a heading
     whose id was removed and sampled the next one (round-1 mutant 5a: the
     deep-link check PASSed 7 of 7 while the first heading of the chain tab had no
     id at all). When the authored markdown carries tab tags, the expected id is
     the report's own first heading for that tab and a page that starts elsewhere
     is a failure, not a different sample. */
  var deepPage = await page.json('(function(){var out=[];' +
    liveTokens().map(function (t) {
      return 'var p=document.getElementById("tab-' + t + '");' +
        'var h=p?p.querySelector(".hl-rv-source h2"):null;' +
        'out.push({token:' + JSON.stringify(t) + ',id:h?(h.id||null):null,' +
        'text:h?(h.textContent||"").trim().slice(0,60):null});';
    }).join('') +
    'return out;})()');
  var deep = [];
  var deepBad = [];
  if (!opts.authoredKnown || !opts.authored.tabs) {
    /* D2: with no authored expectation this row cannot be satisfied, and it used
       to PASS by sampling 7 of 7 headings the page had chosen itself (round-2
       review, A7). The page's own first headings are printed as a diagnostic and
       are not accepted as the expectation. */
    check('NOT CHECKED: a cold link to a heading id opens that section\'s tab and scrolls to it', false,
      (!opts.authoredKnown
        ? 'the authored report could not be read, so which heading each tab must start with ' +
          'is not known'
        : 'the markdown carries no hl-tab line under its h2s, so which heading opens each ' +
          'tab is not authored') +
      '; the page\'s own tab-first headings (printed, not compared) are ' +
      deepPage.map(function (r) {
        return r.token + ': ' + (r.id ? '#' + r.id : '(no id)');
      }).join(', '));
  } else {
    deepPage.forEach(function (row) {
      var expected = firstAuthoredIdForTab(opts.authored, row.token);
      if (!row.id) {
        deepBad.push('#' + (expected || 'tab-' + row.token) + ': the first heading of the ' +
          row.token + ' tab has no id (' + (row.text || 'no heading') +
          '), so an old link to that section cannot be followed; the sampler will not ' +
          'skip to a later heading');
        return;
      }
      if (expected && row.id !== expected) {
        deepBad.push('#' + expected + ': the report\'s first ' + row.token +
          ' heading is missing from the page; the tab starts at #' + row.id + ' instead');
        return;
      }
      deep.push({ token: row.token, id: expected || row.id });
    });
    var deepRows = [];
    for (var d = 0; d < deep.length; d++) {
      await gotoAndWait(page, url + '#' + deep[d].id);
      var hit = await waitForReveal(page, deep[d].id);
      deepRows.push('#' + deep[d].id + ' -> ' + (hit.panel || 'none'));
      if (!(hit.found && hit.panel && hit.hidden === false && hit.top !== null &&
            hit.top >= -2 && hit.top < 900)) {
        deepBad.push('#' + deep[d].id + ': panel ' + (hit.panel || 'none') +
          ', hidden ' + hit.hidden + ', top ' + hit.top);
      }
    }
    check('a cold link to a heading id opens that section\'s tab and scrolls to it',
      deep.length === liveTokens().length && deepBad.length === 0,
      deep.length + ' of ' + liveTokens().length + ' tab-first heading ids sampled' +
      (deepBad.length ? '; ' + deepBad.length + ' failing: ' + deepBad.join(' | ') :
        ': ' + deepRows.join(', ')));
  }

  /* One id inside a collapsed teardown. A report may carry no id inside its own
     teardowns (the pilot has 14 closed teardowns and none with an id), in which
     case the first closed <details> that does hold one is used and named, and a
     synthetic id inside a source teardown is exercised as a hashchange, the same
     route part 1 used for this case. */
  var teardown = await page.evaluate(TEARDOWN_PICK_EXPR);
  var ownIdsAll = (await page.json(TEARDOWN_OWN_IDS_EXPR)) || [];
  if (!teardown) {
    /* T-0721 P7b: NOT APPLICABLE only when no teardown of the report holds an id at all; one that does but could not be exercised stays NOT CHECKED. */
    verdictRow('an id inside a collapsed teardown', teardownIdRowVerdict(await page.json(TEARDOWN_IDS_EXPR)));
  } else {
    await gotoAndWait(page, url + '#' + teardown.id);
    var td = await waitForReveal(page, teardown.id);
    check('a cold link to an id inside a collapsed teardown opens the tab and the teardown',
      td.panel === 'tab-' + teardown.token && td.hidden === false && td.open === true &&
      td.top !== null && td.top < 1280,
      '#' + teardown.id + ' (' + (teardown.cls || 'details') + ') -> ' + td.panel +
        ', details ' + (td.open ? 'open' : 'STILL CLOSED') + ', top ' + td.top);
    /* T-0721 P7c: a closed details with its own id is exercised like a descendant id: each one, cold, must open its tab and itself. */
    var ownIds = ownIdsAll.filter(function (o) { return o.id !== teardown.id; });
    /* A PASS row that exercised nothing is not printed: the first pick's row above already covers a lone own-id details. */
    if (ownIds.length) {
      var ownBad = [], ownRows = [];
      for (var oi = 0; oi < ownIds.length; oi++) {
        await gotoAndWait(page, url + '#' + ownIds[oi].id);
        var oh = await waitForReveal(page, ownIds[oi].id);
        ownRows.push('#' + ownIds[oi].id + ' -> ' + (oh.panel || 'none'));
        if (!(oh.panel === 'tab-' + ownIds[oi].token && oh.hidden === false && oh.open === true && oh.top !== null && oh.top < 1280)) {
          ownBad.push('#' + ownIds[oi].id + ' (' + (ownIds[oi].cls || 'details') + '): panel ' + (oh.panel || 'none') + ', details ' + (oh.open ? 'open' : 'STILL CLOSED') + ', top ' + oh.top);
        }
      }
      check('a cold link to the id of each closed details that carries its own id opens the tab and the details',
        ownBad.length === 0,
        ownIdsAll.length + ' closed details with their own id (' + (ownIdsAll.length - ownIds.length) + ' by the row above, ' + ownIds.length + ' here)' + (ownBad.length ? '; ' + ownBad.length + ' failing: ' + ownBad.join(' | ') : ': ' + ownRows.join(', ')));
    }
    if (!teardown.source) {
      /* Name the synthetic round trip, rather than letting a dashboard fold
         stand in silently for a report teardown. */
      var synth = await page.evaluate('(function(){' +
        'var d=document.querySelector(".hl-rv-source details:not([open])");if(!d)return null;' +
        'var e=d.querySelector("p,li,tr,td")||d;e.id="p3-fixture-teardown-id";' +
        'var p=d.closest(".hl-rv-panel");return {id:e.id,token:p?p.id.replace(/^tab-/,""):null};})()');
      if (!synth) {
        check('NOT CHECKED: a synthetic id inside a report teardown', false,
          'no closed source teardown to place one in');
      } else {
        await page.evaluate('location.hash=' + JSON.stringify('#' + synth.id));
        var sd = await waitForReveal(page, synth.id);
        check('a synthetic id inside a report teardown reveals tab, teardown and position on hashchange',
          sd.panel === 'tab-' + synth.token && sd.hidden === false && sd.open === true &&
          sd.top !== null && sd.top >= 0 && sd.top < 1280,
          'synthetic #' + synth.id + ' -> ' + sd.panel + ', details ' +
            (sd.open ? 'open' : 'STILL CLOSED') + ', top ' + sd.top +
            ' (the report has no id of its own inside a teardown)');
      }
    }
  }

  /* ---- per viewport: selection, overflow, targets ----------------------- */
  var states = [];
  var overflowBad = [];
  var selectBad = [];
  var targetTotal = 0, targetSmall = 0, targetStates = 0;
  var textTotal = 0, textPseudo = 0, textSmallList = [], textStates = 0;

  for (var v = 0; v < TAB_VIEWPORTS.length; v++) {
    var width = TAB_VIEWPORTS[v][0], height = TAB_VIEWPORTS[v][1], vlabel = TAB_VIEWPORTS[v][2];
    await setViewport(page, width, height);
    if (!(await gotoAndWait(page, url))) {
      check('the tab controller builds at ' + width + 'x' + height, false,
        'no .hl-rv-ready at ' + vlabel);
      continue;
    }
    for (var t = 0; t < liveTokens().length; t++) {
      var token = liveTokens()[t];
      await page.evaluate('location.hash=' + JSON.stringify('#tab-' + token));
      await CDP.sleep(90);
      var sel = await page.json(selectedTabExpr());
      var of = await page.json(OVERFLOW_EXPR);
      states.push({
        width: width, height: height, token: token,
        selected: sel.id, scrollW: of.scrollW, client: of.client, scrollX: of.scrollX,
        escaped: of.escaped, first: of.first
      });
      if (sel.id !== 'tabbtn-' + token) {
        selectBad.push(width + 'x' + height + ' #tab-' + token + ' -> ' +
          (sel.id || 'nothing selected'));
      }
      if (of.scrollX !== 0 || of.escaped !== 0 || of.scrollW > of.client + 1) {
        overflowBad.push(width + 'x' + height + ' ' + token + ': ' + of.escaped +
          ' escaped element(s), scrollX ' + of.scrollX + ', scrollWidth ' +
          of.scrollW + ' of ' + of.client +
          (of.first.length ? ' [' + of.first.map(function (e) {
            return e.tag + '.' + (e.cls || '-') + ' ' + e.left + '..' + e.right;
          }).join('; ') + ']' : ''));
      }
      /* On a phone the view body starts collapsed, so its controls would not be
         measured at all. Open the card with its own control, measure, close it
         again: 4a asks for the dashboard views' targets, and a control that only
         appears after one tap is still a tap target. */
      var tgOpened = false;
      if (width < 700) {
        tgOpened = await clickToggle(page, token);
        await CDP.sleep(80);
      }
      var tg = await page.json(targetsExpr(token));
      if (tg) {
        targetStates++;
        targetTotal += tg.count;
        targetSmall += tg.smallCount;
        if (tg.smallCount) {
          check(width + ' ' + token + ': every chrome target is at least 44 by 44',
            false, tg.smallCount + ' of ' + tg.count + ' under 44: ' +
            tg.small.map(function (e) {
              return e.tag + '.' + (e.cls || '-') + ' "' + e.text + '" ' + e.w + 'x' + e.h;
            }).join('; '));
        }
      }
      var tx = await page.json(chromeTextExpr(token));
      if (tx) {
        textStates++;
        textTotal += tx.count;
        textPseudo += tx.pseudo;
        tx.small.forEach(function (e) {
          textSmallList.push(width + ' ' + token + ': ' + e.px + 'px "' + e.what + '" (' + e.cls + ')');
        });
        if (tx.smallCount > tx.small.length) textSmallList.push(width + ' ' + token + ': ' + (tx.smallCount - tx.small.length) + ' more');
      }
      if (tgOpened) {
        await clickToggle(page, token);
        await CDP.sleep(60);
      }
    }

    /* One-page mode: every section, in the AUTHORED report's order, no sideways
       scroll. Comparing the page's one-page order with the page's own --rv-order
       (the shape before fix round 1) passed a source where two sections had been
       swapped, because the controller assigns --rv-order from that same DOM. */
    await page.evaluate('location.hash="#one-page"');
    await CDP.sleep(120);
    var one = await page.json('(function(){' +
      'var ids=[].slice.call(document.querySelectorAll(".hl-rv-source h2")).map(function(h){return h.id;});' +
      'var shown=[].slice.call(document.querySelectorAll(".hl-rv-source h2")).filter(function(h){' +
      'var r=h.getBoundingClientRect();return r.width>0||r.height>0;}).length;' +
      'return {onepage:document.documentElement.classList.contains("hl-onepage"),' +
      'ids:ids,shown:shown};})()');
    var oneOf = await page.json(OVERFLOW_EXPR);
    states.push({ width: width, height: height, token: 'one-page', selected: 'one-page',
      scrollW: oneOf.scrollW, client: oneOf.client, scrollX: oneOf.scrollX,
      escaped: oneOf.escaped, first: oneOf.first });
    if (!opts.authoredKnown) {
      check('NOT CHECKED: ' + width + ' one-page section order', false,
        'the authored report could not be read, so the page\'s order was not compared with ' +
        'the report\'s; ' + one.shown + ' of ' + one.ids.length + ' sections painted');
    } else {
      var orderDiff = firstOrderDifference(opts.reportOrder, one.ids);
      check(width + ' one-page shows every section in the report\'s order',
        one.onepage && one.ids.length === opts.sectionCount &&
        orderDiff === null && one.shown === opts.sectionCount,
        one.shown + ' of ' + opts.sectionCount + ' sections painted, ' + one.ids.length +
          ' in the DOM' + (one.onepage ? '' : ', NOT in one-page mode') +
          (orderDiff ? '; OUT OF REPORT ORDER: ' + orderDiff : ''));
    }
    if (oneOf.scrollX !== 0 || oneOf.escaped !== 0 || oneOf.scrollW > oneOf.client + 1) {
      overflowBad.push(width + 'x' + height + ' one-page: ' + oneOf.escaped +
        ' escaped element(s), scrollWidth ' + oneOf.scrollW + ' of ' + oneOf.client);
    }

    /* D5: one-page mode is where the written report lives, so every section and
       every block up to the next h2 must be PAINTED there -- not merely present
       in the DOM. The four round-2 hiding probes all passed a rect count over
       headings alone; this measures the blocks themselves. */
    var render = await page.json(SECTION_RENDER_EXPR);
    if (!opts.authoredKnown) {
      check('NOT CHECKED: ' + width + ' one-page renders every authored section and block', false,
        'the authored report could not be read, so the section list is not known; ' +
        render.count + ' section blocks were examined');
    } else {
      var noBlock = opts.authored.h2.filter(function (id) { return !render.sections[id]; });
      var notShown = [];
      opts.authored.h2.forEach(function (id) {
        var sec = render.sections[id];
        if (sec && sec.bad.length) notShown.push('"' + id + '": ' + sec.bad.join('; '));
      });
      check(width + ' one-page renders every authored section and every block in it',
        noBlock.length === 0 && notShown.length === 0,
        (noBlock.length ? noBlock.length + ' authored section(s) have no section element on the ' +
            'page: ' + noBlock.map(function (id) { return '"' + id + '"'; }).join(', ') + '. ' : '') +
        (notShown.length ? notShown.length + ' of ' + opts.authored.h2.length +
            ' section(s) not rendered: ' + notShown.join(' | ')
          : opts.authored.h2.length + ' of ' + opts.authored.h2.length +
            ' sections rendered, heading and every block, at this width'));
      if (INLINE && width === 1280) {
        /* T-0637 (p4): this row leaves out the generated elements one-page mode hides on purpose (the figures, the facts line, the filters, the slim-bar anchor); the control puts a hidden AUTHORED paragraph in the same place and the row must FAIL */
        await page.evaluate('(function(){var b=[].slice.call(document.querySelectorAll(".hl-rv-source")).filter(function(x){var h=x.querySelector("h2");return h&&h.id&&x.querySelector(":scope > p");})[0];var p=b&&b.querySelector(":scope > p");if(p){p.setAttribute("data-gate-ctl","1");p.style.setProperty("display","none","important");}})()');
        var cRender = await page.json(SECTION_RENDER_EXPR), cBad = Object.keys(cRender.sections).filter(function (k) { return cRender.sections[k].bad.length; });
        await page.evaluate('(function(){var p=document.querySelector("[data-gate-ctl]");if(p){p.style.removeProperty("display");p.removeAttribute("data-gate-ctl");}})()');
        check('control: an authored paragraph hidden in one-page mode makes the every-block row FAIL', cBad.length > 0, cBad.length ? 'FAILS as designed: ' + cBad.length + ' section(s) with a block not rendered, first "' + cBad[0] + '": ' + cRender.sections[cBad[0]].bad[0] : 'the control did NOT fire: ' + Object.keys(cRender.sections).length + ' section(s) measured, none with a hidden block');
      }
    }
    await page.evaluate('location.hash="#tab-' + firstTab() + '"');
    await CDP.sleep(80);

    /* ---- phone-only gates (4a) ----------------------------------------- */
    if (width >= 700) continue;

    /* T-0637: an inline-figures page has no view cards; its phone rows are the figure rows (inlineFigureRows) and the row below. */
    if (INLINE) {
      await inlinePhoneRows(page, width);
    } else {
      /* Views open as a compact card: collapsed body, a figure line, and a
         control that expands the same view in place. The first integer in the
         line is reconciled against the count of the elements it summarises. */
      var cards = [];
      var cardProblems = [];
      for (var c = 0; c < liveTokens().length; c++) {
        var ct = liveTokens()[c];
        await page.evaluate('location.hash=' + JSON.stringify('#tab-' + ct));
        await CDP.sleep(80);
        var before = await page.json('(function(t){var panel=document.getElementById("tab-"+t);' +
          'var sum=panel.querySelector(".hl-rv-view-summary p");' +
          'var body=panel.querySelector(".hl-rv-view-body");' +
          'var toggle=document.getElementById("hl-rv-toggle-"+t);' +
          'var tables=[].slice.call(panel.querySelectorAll(".hl-rv-table"));' +
          'return {line:sum?sum.textContent.trim():"",hidden:body?body.hidden:null,' +
          'expanded:toggle?toggle.getAttribute("aria-expanded"):null,' +
          'controls:toggle?toggle.getAttribute("aria-controls"):null,' +
          'bodyId:body?body.id:null,' +
          'wideTables:tables.filter(function(x){return x.getBoundingClientRect().width>panel.clientWidth+1;}).length,' +
          'tables:tables.length};})(' + JSON.stringify(ct) + ')');
        var panelWidth = await page.json('(function(){var panel=document.getElementById("tab-' +
          ct + '");return panel.clientWidth;})()');
        var hadToggle = await clickToggle(page, ct);
        await CDP.sleep(120);
        var after = await page.json('(function(t){var panel=document.getElementById("tab-"+t);' +
          'var sum=panel.querySelector(".hl-rv-view-summary p");' +
          'var body=panel.querySelector(".hl-rv-view-body");' +
          'var toggle=document.getElementById("hl-rv-toggle-"+t);' +
          'return {line:sum?sum.textContent.trim():"",hidden:body?body.hidden:null,' +
          'h:body?Math.round(body.getBoundingClientRect().height):0,' +
          'expanded:toggle?toggle.getAttribute("aria-expanded"):null};})(' +
          JSON.stringify(ct) + ')');
        var primary = await page.json('(function(sel){var n=0;' +
          'try{n=document.querySelectorAll("#tab-' + ct + ' " + sel).length;}catch(e){n=-1;}' +
          'return n;})(' + JSON.stringify(TAB_PRIMARY[ct]) + ')');
        var m = before.line.match(/\d+/);
        var primaryCount = primary;
        cards.push({ token: ct, line: before.line, count: primaryCount,
          wide: before.wideTables, tables: before.tables, panelW: panelWidth });
        if (before.hidden !== true || before.expanded !== 'false' ||
            before.controls !== before.bodyId || !before.line) {
          cardProblems.push(ct + ': hidden=' + before.hidden + ' aria-expanded=' +
            before.expanded + ' line="' + before.line.slice(0, 40) + '"');
        }
        /* T-0500.1.9 (J5): what the card must show depends on what the REPORT has. A table or sentence shape the report lacks
           gives the documented "View unavailable" notice, and that PASSES; a shape the report has whose view is wrong FAILS. The shape
           is read from the report's own source tables, not from the view. */
        var shapeInfo = SHAPES && SHAPES[ct];
        if (!shapeInfo) {
          check('NOT CHECKED: the ' + width + ' px ' + ct + ' card states a headline figure', false,
            'the report\'s table shapes could not be read from the page, so what this view should show is not known');
        } else {
          var fact = (await page.json(viewFactsExpr([ct])))[0];
          fact.line = before.line; fact.count = primaryCount;
          var sv = cardVerdict(shapeInfo, fact);
          var opened = after.hidden === false && after.h > 0 && after.expanded === 'true' && after.line === before.line;
          var cardName = width + ' px ' + ct + (sv.irregular ? ': the report has this view\'s table with irregular rows' : sv.absent ? (sv.attackChecked ? ': the report lacks this view\'s Stage table, the expanded card says so, and it draws the ATT&CK table\'s rows' : ': the report lacks this view\'s table, and the expanded card says so')
              : ': the expanded card shows the figure the source table has');
          var cardDetail = sv.detail + '; collapsed h=' + (before.hidden ? 0 : 'shown') + ', expanded h=' + after.h +
              ', line unchanged=' + (after.line === before.line);
          if (sv.notChecked) check('NOT CHECKED: ' + cardName, false, sv.detail);
          else check(cardName, sv.ok && opened, cardDetail);
        }
        if (before.wideTables) {
          cardProblems.push(ct + ': ' + before.wideTables + ' of ' + before.tables +
            ' dashboard tables wider than the ' + panelWidth + ' px panel');
        }
        if (hadToggle) await clickToggle(page, ct);
        await CDP.sleep(60);
      }
      check(width + ' px: every view opens as a compact card',
        cardProblems.length === 0, cardProblems.join('; ') ||
        liveTokens().length + ' of ' + liveTokens().length + ' views collapsed with a figure line and an aria-controls toggle');
      check(width + ' px: no dashboard table is wider than the screen',
        cards.every(function (x) { return x.wide === 0; }),
        cards.map(function (x) { return x.token + ' ' + (x.tables - x.wide) + '/' + x.tables; }).join(', ') +
        ' dashboard tables fit');
    }

    /* Sections menu: every tab one tap away, nothing off-screen. Scroll to the
       top first so the sticky bar and its menu are in their resting position;
       after a tall view has been expanded and collapsed the page can sit tens
       of thousands of px down, and the menu then opens over a moving layout.
       Start on a tab that is NOT the one the menu click must select, so a
       selection that never moved cannot pass. A report with ONE tab has no
       other tab to start on (T-0500.1.10): it starts in one-page mode, where
       no tab is selected, so the click still has to move the selection. */
    var startHash = menuStartHash(firstTab(), otherTab());
    await page.evaluate('location.hash=' + JSON.stringify(startHash));
    await CDP.sleep(100);
    await page.evaluate('window.scrollTo(0,0)');
    await CDP.sleep(150);
    await page.click('.hl-rv-mobile-line button');
    await CDP.sleep(150);
    /* The bar is in normal flow until the page scrolls past it, and the menu is
       anchored under the bar. At the very top the menu can start halfway down
       the first screen and run past the fold, which is not the state a reader
       taps in (the bar is sticky and the reader is always scrolled). Bring the
       bar to its stuck position first, then the whole menu is on screen. */
    await page.evaluate('(function(){var b=document.querySelector(".hl-rv-bar");' +
      'window.scrollTo(0, Math.round(b.getBoundingClientRect().top + window.scrollY) + 1);})()');
    await CDP.sleep(200);
    var menu = await page.json('(function(){var m=document.querySelector(".hl-rv-menu");' +
      'if(!m)return null;var items=[].slice.call(m.querySelectorAll("a"));' +
      'var r=m.getBoundingClientRect();' +
      'return {hidden:m.hidden,items:items.map(function(a){return a.getAttribute("href");}),' +
      'h:Math.round(r.height),top:Math.round(r.top),bottom:Math.round(r.bottom),' +
      'viewport:innerHeight};})()');
    var wantMenu = liveTokens().map(function (t) { return '#tab-' + t; }).concat(['#one-page']);
    check(width + ' px: the Sections menu lists every tab and one-page, all on screen',
      !!menu && menu.hidden === false && menu.h > 0 && menu.bottom <= menu.viewport + 1 &&
      wantMenu.every(function (h) { return menu.items.indexOf(h) !== -1; }),
      menu ? menu.items.length + ' entries, ' + menu.top + '..' + menu.bottom + ' of ' +
        menu.viewport + ' px: ' + menu.items.join(' ') : 'no menu built');
    /* The first menu entry, which is at the top of the list and therefore on
       screen in every state, and a different tab from the one selected above. */
    var beforeMenu = await page.json(selectedTabExpr());
    var picked = await clickMenuLink(page, '#tab-' + firstTab());
    if (!picked || !picked.ok) {
      // One named fallback, so a geometry quirk in the sticky bar cannot make
      // the gate silent about whether the menu works.
      try { await page.click('.hl-rv-menu a[href="#tab-' + firstTab() + '"]'); } catch (e) { /* reported below */ }
      await CDP.sleep(150);
    }
    var viaMenu = await page.json(selectedTabExpr());
    check(width + ' px: a tab chosen from the Sections menu becomes the selected tab',
      menuSelectVerdict(beforeMenu.id, viaMenu.id, firstTab(), otherTab()),
      (startHash === '#one-page' ? '(one tab: started in one-page mode) ' : '') +
      'selected ' + (beforeMenu.id || 'nothing') + ' before, ' +
      (viaMenu.id || 'nothing') + ' after; pointer ' +
      (picked && picked.ok ? 'at ' + Math.round(picked.x) + ',' + Math.round(picked.y)
        : 'geometry fallback (' + JSON.stringify(picked) + ')'));
    await page.evaluate('location.hash="#tab-' + firstTab() + '"');
    await CDP.sleep(80);
  }

  check('every tab is selected by its own URL fragment at all five viewports',
    selectBad.length === 0,
    (liveTokens().length * TAB_VIEWPORTS.length) + ' fragment selections across ' +
    TAB_VIEWPORTS.map(function (x) { return x[0] + 'x' + x[1]; }).join(', ') +
    (selectBad.length
      ? ': ' + selectBad.length + ' of ' + (liveTokens().length * TAB_VIEWPORTS.length) +
        ' failing: ' + selectBad.join(' | ')
      : ''));
  check('no page-level horizontal scroll on any tab or in one-page mode',
    overflowBad.length === 0,
    states.length + ' tab/viewport states at ' + TAB_VIEWPORTS.map(function (x) {
      return x[0] + 'x' + x[1];
    }).join(', ') + (overflowBad.length
      ? ': ' + overflowBad.length + ' of ' + states.length + ' states escape: ' +
        overflowBad.join(' | ')
      : ''));
  var targetFloor = chromeTargetFloorVerdict(targetStates, targetTotal, targetSmall);
  if (targetFloor.notChecked) {
    check('NOT CHECKED: every chrome target is at least 44 by 44 px', false, targetFloor.detail);
  } else {
    check('every chrome target is at least 44 by 44 px', targetFloor.ok, targetFloor.detail);
  }
  var textFloor = chromeTextFloorVerdict(textStates, textTotal, textPseudo, textSmallList);
  if (textFloor.notChecked) {
    check('NOT CHECKED: no chrome text is under 13 px on any tab at any viewport', false, textFloor.detail);
  } else {
    check('no chrome text is under 13 px on any tab at any viewport', textFloor.ok, textFloor.detail);
  }
  await tabLookRows(page, url);
  await landmarkRows(page, url);
  await panelRows(page, url);
  await featuredSponsorRows(page, url);
  await sponsorRailRows(page, url);
  await stickyFeaturedCardRows(page, url);
  await numeralRows(page, url);
  /* T-0556 w6a: the buttons are built from the PUBLISHED copy's front matter (it carries stix_bundle and thumbnail, added at publication); the vault copy that mdText reads lacks stix_bundle, which is why this row failed at baseline */
  await plateRows(page, url, opts.siteMdText || opts.mdText);
  await infoRows(page, url);
  await textHiddenRows(page, url);
  await overviewScanRows(page, url);
  await chainRows(page, url);
  await shareRows(page, url);
  await mispRows(page, url);
  await timelineRows(page, url, opts.html);
  await attackStripRows(page, url, opts.html);
  await tabControlRows(page, url, opts.html);
  await boxFitRows(page, url, opts.html);
  await viewFitRows(page, url, opts.html);
  await mediaRows(page, url, opts.html);   /* T-0721 P4e: prints nothing on a page with no video figure or pair */

  /* ---- 4a: the bar at 768/812x375, and the targets 4a names (p7) -------- */
  await tabBarRows(page, url);
  await tabTargetRows(page, url);

  /* ---- JavaScript off and print ---------------------------------------- */
  await setViewport(page, 1280, 900);
  await page.send('Emulation.setScriptExecutionDisabled', { value: true });
  await page.send('Page.navigate', { url: url });
  await CDP.sleep(1200);
  var noJs = await page.json('(function(){' +
    'var hs=[].slice.call(document.querySelectorAll(".hl-post-content h2"));' +
    'return {ids:hs.map(function(h){return h.id;}),' +
    'shown:hs.filter(function(h){var r=h.getBoundingClientRect();return r.width>0||r.height>0;}).length,' +
    'panels:document.querySelectorAll(".hl-rv-panel").length};})()');
  var noJsOf = await page.json(OVERFLOW_EXPR);
  if (!opts.authoredKnown) {
    check('NOT CHECKED: with JavaScript off, every section in the report\'s order', false,
      'the authored report could not be read, so the no-JS page was not compared with it; ' +
      noJs.shown + ' of ' + noJs.ids.length + ' sections painted');
  } else {
    var noJsDiff = firstOrderDifference(opts.reportOrder, noJs.ids);
    check('with JavaScript off every section is present and in the report\'s order',
      noJs.panels === 0 && noJs.ids.length === opts.sectionCount &&
      noJsDiff === null && noJs.shown === opts.sectionCount,
      noJs.shown + ' of ' + opts.sectionCount + ' sections painted, ' + noJs.panels +
        ' tab panels built' + (noJsDiff ? '; OUT OF REPORT ORDER: ' + noJsDiff : '') +
        (noJsOf.escaped ? ', ' + noJsOf.escaped + ' escaped element(s)' : ''));
  }
  await page.send('Emulation.setScriptExecutionDisabled', { value: false });

  await setViewport(page, 1280, 900);
  await gotoAndWait(page, url);
  await page.evaluate('location.hash="#tab-' + otherTab() + '"');
  await CDP.sleep(120);
  await page.send('Emulation.setEmulatedMedia', { media: 'print' });
  await page.evaluate('window.dispatchEvent(new Event("beforeprint"))');
  await CDP.sleep(250);
  var printed = await page.json('(function(){' +
    'var hs=[].slice.call(document.querySelectorAll(".hl-rv-source h2"));' +
    'return {shown:hs.filter(function(h){var r=h.getBoundingClientRect();return r.width>0||r.height>0;}).length,' +
    'closed:[].slice.call(document.querySelectorAll(".hl-rv-source details")).filter(function(d){return !d.open;}).length};})()');
  await page.send('Emulation.setEmulatedMedia', { media: 'screen' });
  await page.evaluate('window.dispatchEvent(new Event("afterprint"))');
  await CDP.sleep(250);
  var restored = await page.json(selectedTabExpr());
  if (!opts.authoredKnown) {
    /* D2: "every section" is only defined by the report. The page's own count
       (19 of 19) used to satisfy this row with no authored expectation at all. */
    check('NOT CHECKED: print shows every section with every teardown open, then restores the tab', false,
      'the authored report could not be read, so "every section" was not defined; the page ' +
      'printed ' + printed.shown + ' painted h2 heading(s) with ' + printed.closed +
      ' teardown(s) closed, and after print selected ' + (restored.id || 'nothing'));
  } else {
    check('print shows every section with every teardown open, then restores the tab',
      printed.shown === opts.sectionCount && printed.closed === 0 &&
      restored.id === 'tabbtn-' + otherTab(),
      printed.shown + ' of ' + opts.sectionCount + ' sections painted, ' +
        printed.closed + ' teardowns left closed; after print selected ' +
        (restored.id || 'nothing'));
  }

  /* ---- the 25-date timeline fixture (5.4) ------------------------------- */
  var CT = chronTab(), CN = kindTabs().chronName;   /* T-0721 P4d: Timeline on a threat report, Disclosure on a vulnerability research report */
  var plan = timelineFixturePlan(opts.html, SHAPES, hasTab(CT), CT);
  var fixture = plan.html;
  var fx = plan.kind === 'injected' ? ' (a chronology the gate injected: ' + (hasTab(CT) ? 'the report has none' : 'the page builds no ' + CN + ' tab') + ')' : '';
  if (!fixture) {
    check('NOT CHECKED: the 25-date timeline fixture', false, plan.reason);
    await restoreReportPage(page, url);
    return;
  }
  var fixturePath = new URL(url).pathname + '__timeline-fixture/';
  var fsrv = await SERVER.start({ [fixturePath]: fixture }, { root: ROOT, base: BASE });
  try {
    var thin = [];
    var vertical = null, inlineFx = [];
    for (var f = 0; f < 3; f++) {
      var fw = [1280, 768, 390][f];
      await setViewport(page, fw, 900);
      var ok = await gotoAndWait(page, fsrv.origin + fixturePath + '#tab-' + CT);
      if (!ok) {
        thin.push({ width: fw, error: 'tab controller did not build on the fixture' });
        continue;
      }
      if (INLINE) { await CDP.sleep(300); inlineFx.push({ w: fw, m: await page.json(inlineTimelineExpr()) }); continue; }   /* T-0637 (p1b): an inline page has one strip at every width: it is measured, not thinned or turned vertical */
      if (fw < 480) {
        if (!(await clickToggle(page, CT)) && !INLINE) { vertical = { count: 0, shown: 0, noToggle: true }; continue; }   /* an inline page has no view to open: its chart is in the text */
        await CDP.sleep(200);
        vertical = await page.json('(function(){' +
          'var ls=[].slice.call(document.querySelectorAll("#tab-' + CT + ' .hl-rv-vertical-timeline li"));' +
          'return {count:ls.length,shown:ls.filter(function(x){' +
          'var r=x.getBoundingClientRect();return r.width>0||r.height>0;}).length};})()');
      } else {
        await CDP.sleep(250);
        thin.push(await page.json(thinExpr(fw)));
      }
    }
    var horiz = thin.filter(function (x) { return !x.missing && !x.error; });
    if (INLINE) {
      /* T-0637 (p1b): the fixture's 25 dated rows on an inline page: one row of 25 markers at each width, in order, none overlapping, labels clear of the markers, the figure bounded.
         The control is the same fixture served with a layout whose slots are 20 px and never widen: the same verdict must FAIL. */
      var fxName = 'the 25-date fixture draws one row of 25 markers in report order, none overlapping, every gap label clear of the markers, within the height bound' + fx;
      var fxv = inlineFx.map(function (x) { return { w: x.w, v: inlineTimelineVerdict(x.m), n: x.m && x.m.markers ? x.m.markers.length : 0 }; });
      if (!fxv.length || fxv.some(function (x) { return x.v.notChecked; })) check('NOT CHECKED: ' + fxName, false, fxv.length ? fxv.filter(function (x) { return x.v.notChecked; }).map(function (x) { return x.w + 'px: ' + x.v.detail; }).join('; ') : 'the fixture never built at any width');
      else check(fxName, fxv.every(function (x) { return x.v.ok && x.n === 25; }), fxv.map(function (x) { return x.w + 'px: ' + x.n + ' of 25 markers; ' + x.v.detail; }).join(' | '));
      var fcname = 'control: the 25-date strip row FAILS on a copy of the fixture whose layout packs the markers at 20 px with no widening';
      var tight = mutatedTabsScript([MUT_TIGHT_STRIP]);
      if (!tight) check('NOT CHECKED: ' + fcname, false, 'hl-report-tabs.js no longer contains the text the control changes (' + MUT_TIGHT_STRIP[0].slice(0, 50) + '...), so no copy could be built');
      else {
        var tsrv2 = await SERVER.start({ [fixturePath]: fixture }, { root: ROOT, base: BASE, files: { [TABS_SCRIPT_PATH]: tight } });
        try {
          await setViewport(page, 1280, 900);
          if (!(await gotoAndWait(page, tsrv2.origin + fixturePath + '#tab-' + CT))) check('NOT CHECKED: ' + fcname, false, 'the tab controller never built on the control copy');
          else { await CDP.sleep(300); var tv2 = inlineTimelineVerdict(await page.json(inlineTimelineExpr())); if (tv2.notChecked) check('NOT CHECKED: ' + fcname, false, tv2.detail); else check(fcname, tv2.ok === false, tv2.ok === false ? 'FAILS as designed: ' + (tv2.why || [tv2.detail]).slice(0, 2).join('; ') : 'the control did NOT fire: ' + tv2.detail); }
        } finally { tsrv2.close(); }
      }
    } else if (!horiz.length) {
      check('NOT CHECKED: the 25-date timeline fixture' + fx, false,
        'no .hl-rv-axis on the fixture (the page builds no dated chronology view): ' +
        JSON.stringify(thin));
    } else {
      check('the 25-date fixture thins its labels and none of the kept labels overlap' + fx,
        horiz.every(thinOk),
        horiz.map(function (x) {
          return x.width + 'px: ' + x.drawn + ' of ' + x.candidates +
            ' drawn, ' + x.overlaps + ' overlapping';
        }).join('; '));
      check('below 480 px the 25-date fixture turns vertical with every event' + fx,
        !!vertical && vertical.shown === 25,
        vertical ? vertical.shown + ' of 25 events painted vertically' + (vertical.noToggle ? ' (the fixture has no #hl-rv-toggle-' + CT + ' to open)' : '') : 'no vertical list built');
      /* The control (review F4): the same fixture on a layout that does not thin. The thinning row must FAIL on it, so a PASS above is
         a measured one and not a row that cannot see an unthinned axis. */
      var cname = 'control: the thinning row FAILS on a copy of the fixture whose layout never thins its labels';
      var nothin = mutatedTabsScript([MUT_NO_THIN]);
      if (!nothin) check('NOT CHECKED: ' + cname, false, 'hl-report-tabs.js no longer contains the text the control changes (' + MUT_NO_THIN[0].slice(0, 50) + '...), so no copy could be built');
      else {
        var nsrv = await SERVER.start({ [fixturePath]: fixture }, { root: ROOT, base: BASE, files: { [TABS_SCRIPT_PATH]: nothin } });
        try {
          await setViewport(page, 1280, 900);
          if (!(await gotoAndWait(page, nsrv.origin + fixturePath + '#tab-' + CT))) check('NOT CHECKED: ' + cname, false, 'the tab controller never built on the control copy');
          else {
            await CDP.sleep(250);
            var nt = await page.json(thinExpr(1280));
            check(cname, !nt.missing && !thinOk(nt), nt.missing ? 'no axis on the control copy' : 'the row said: ' + (thinOk(nt) ? 'PASS (it cannot see an unthinned axis)' : nt.drawn + ' of ' + nt.candidates + ' drawn, ' + nt.overlaps + ' overlapping'));
          }
        } finally { nsrv.close(); }
      }
    }
  } finally {
    fsrv.close();
  }
  await restoreReportPage(page, url);
}

/* The figure-nav and glossary checks below run on the live page after this
   branch, and this branch navigates to fixtures at five viewports. Hand it back
   at the size the gate opened it, on the report itself, on its first tab. */
async function restoreReportPage(page, url) {
  await setViewport(page, 1280, 900);
  await gotoAndWait(page, url);
  await page.evaluate('location.hash="#tab-' + firstTab() + '"');
  await CDP.sleep(120);
  /* The figure-nav chips are report content and live in whichever tab their
     section belongs to, so the shared chip checks below would measure a 0 px
     element inside a hidden panel. A reader reaches them by opening that tab;
     the gate does the same. On the pilot this is the chain tab. */
  await revealPanelContaining(page, '.hl-fignav');
}

/* Open every closed <details> around the first figure-nav chip row and scroll it into view, naming what was opened. The click that follows
   needs a painted chip; the teardown is the reader's to open and a closed one is not a defect of the report. */
async function openFirstChipRow(page) {
  var r = await page.json('(function(){var r=document.querySelector(".hl-fignav");if(!r)return null;var opened=[];' +
    'for(var d=r.closest("details");d;d=d.parentElement&&d.parentElement.closest("details")){if(!d.open){d.open=true;' +
    'opened.push((d.querySelector("summary")||d).textContent.trim().replace(/\\s+/g," ").slice(0,50));}}' +
    'r.scrollIntoView({block:"center",behavior:"instant"});return {opened:opened,painted:r.getClientRects().length>0};})()');
  await CDP.sleep(300);
  return r || { opened: [], painted: false };
}

/* Where an id ended up: which panel, whether that panel is shown, whether an
   enclosing teardown is open, and how far from the viewport top. */
function revealStateExpr(id) {
  return '(function(id){var e=document.getElementById(id);' +
    'var p=e?e.closest(".hl-rv-panel"):null;var d=e?e.closest("details"):null;' +
    'var r=e?e.getBoundingClientRect():null;' +
    'return {panel:p?p.id:null,hidden:p?p.hidden:null,open:d?d.open:null,' +
    'top:r?Math.round(r.top):null,found:!!e};})(' + JSON.stringify(id) + ')';
}

/* The tab switch, the panel move and the scroll run on a hashchange handler and
   a requestAnimationFrame, and the chain panel is tens of thousands of px tall,
   so a fixed sleep can read the DOM before the scroll has happened. Poll for the
   settled state instead, bounded, and return the last read honestly if it never
   settles. */
async function waitForReveal(page, id, timeoutMs) {
  var deadline = Date.now() + (timeoutMs || 5000);
  var last = null;
  for (;;) {
    last = await page.json(revealStateExpr(id));
    if (last && last.found && last.hidden === false && last.open !== false &&
        last.top !== null && last.top >= -2 && last.top < 600) return last;
    if (Date.now() > deadline) return last;
    await CDP.sleep(120);
  }
}

/* Open the tab that holds the first match, so a later check measures a painted
   element rather than a hidden one. Returns the token, or null when the match is
   already in the shown panel or does not exist. */
async function revealPanelContaining(page, selector) {
  var token = await page.evaluate('(function(){var e=document.querySelector(' +
    JSON.stringify(selector) + ');if(!e)return null;' +
    'var p=e.closest(".hl-rv-panel");' +
    'if(!p||!p.hidden)return null;return p.id.replace(/^tab-/,"");})()');
  if (!token) return null;
  await page.evaluate('location.hash=' + JSON.stringify('#tab-' + token));
  await CDP.sleep(150);
  return token;
}



/* Everything this file measures on first read of the page -- the register
   switch, the figure-nav chips, the TOC -- is BUILT BY JAVASCRIPT after load,
   and `CDP.open()` only waits a FIXED settle (opts.settle, default 2500ms)
   before handing back a page handle. That is a guess, not a measurement, and
   on a cold HTTP cache it is sometimes wrong.

   Measured 2026-09-22, the SAME report run twice back to back with nothing
   else changed:

     run 1  14 H2 sections on load, 0 of 43 TOC items hidden by the brief
            register  -> both register-switch checks FAIL
     run 2  13 H2 sections on load, 11 of 64 TOC items hidden by the brief
            register  -> both PASS

   The H2 count differs, the TOC link count differs, and even the register's
   own computed reading time differs between runs. That is not flakiness in
   the check, it is the page still assembling itself at read time: run 1
   measured a DOM that had not finished building.

   The fix is not a longer fixed sleep -- that only narrows the window, it
   does not close it, and it makes every run slower whether or not the page
   needed the extra time. Instead, poll `inputs` (the same five counts
   already printed below) until two CONSECUTIVE reads agree, bounded by a
   deadline. Two matching reads in a row is the cheapest signal available
   that the mutations driving these numbers (tier markers, figures,
   teardowns, headings, TOC links) have stopped, without asserting anything
   further about what "finished" means for a page this file does not own.

   This must not turn into a check that can no longer FAIL. A report that
   genuinely never builds the machinery (wrong slug, a broken bundle) holds
   at zero for every count, and zero agrees with zero on the very next read
   -- it settles almost immediately and still reports zero, so the existing
   "carries none of the machinery" branch below fires exactly as before.
   Waiting only changes the answer for a page that is still CHANGING; it
   never invents a value for one that is genuinely, permanently absent. */
var INPUTS_EXPR = '(function(){return {' +
  'tiers: document.querySelectorAll("[class*=hl-tier-]").length,' +
  'figures: document.querySelectorAll(".hl-post-content figure").length,' +
  'teardowns: document.querySelectorAll("details.hl-teardown").length,' +
  'headings: document.querySelectorAll(".hl-post-content h2").length,' +
  'tocLinks: document.querySelectorAll("#hl-toc-list a").length};})()';

async function waitForStableInputs(page) {
  var pollMs = 250;
  var deadlineMs = 8000; // matches CDP.waitFor's own default deadline
  var start = Date.now();
  var prevStr = null;
  var reads = 0;
  var cur;
  for (;;) {
    cur = await page.json(INPUTS_EXPR);
    reads++;
    var curStr = JSON.stringify(cur);
    var elapsed = Date.now() - start;
    if (curStr === prevStr) {
      return { inputs: cur, settled: true, waitedMs: elapsed, reads: reads };
    }
    prevStr = curStr;
    if (elapsed >= deadlineMs) {
      // Report what was last seen, honestly labelled as unsettled, rather
      // than silently treating a deadline hit as a clean read.
      return { inputs: cur, settled: false, waitedMs: elapsed, reads: reads };
    }
    await CDP.sleep(pollMs);
  }
}

/* PURE (T-0842 R6-02): the class of the console-triage row. waitForStableInputs
   bounds the read only by DOM-count stability, which is not script or network
   quiescence, so a page that hit the deadline may not have delivered a late
   module's error yet, and a clean triage read there was a PASS that measured
   "errors so far", not a quiet page. The row is NOT CHECKED in exactly that
   case. An error that WAS read still FAILs whatever the settle did, because it
   was observed; the NOT CHECKED never hides a finding. */
function consoleErrorRowVerdict(settled, failingCount, waitedMs, reads) {
  if (!settled && !failingCount) {
    return { notChecked: true, ok: false,
      detail: 'the page never reached two agreeing input reads in ' + waitedMs + 'ms (' + reads +
        ' reads), so a late script error may not have arrived yet; 0 failing error(s) were read, ' +
        'but this read was bounded by DOM stability, not by a quiet page' };
  }
  return { notChecked: false, ok: failingCount === 0 };
}

/* Defect 2, mine, from wiring this an hour ago: one blocked request yields
   TWO console-triage records (a network failure and a console log entry),
   so the same excluded URL printed its full multi-sentence reason twice in
   a row. That is not a counting bug -- `triaged.total` and the three bucket
   lengths must keep counting every record, exactly as before -- it is a
   PRINTING bug: the same fact stated twice, at full length, is unreadable.

   Grouping happens HERE, not in lib/console-triage.js: the module's counts
   stay one-record-per-event (that is what the summary line's three numbers
   mean), and only this on-screen listing collapses duplicates by URL. */
function groupExcludedForDisplay(rows) {
  var order = [];
  var byKey = {};
  (rows || []).forEach(function (row) {
    var key = row.url || '(no url)';
    if (!byKey[key]) {
      byKey[key] = { url: row.url, why: row.why, count: 0 };
      order.push(key);
    }
    byKey[key].count++;
  });
  return order.map(function (key) { return byKey[key]; });
}

var EXCLUDED_REASON_MAX = 140;
function renderExcludedGroup(g) {
  var reason = g.why.length > EXCLUDED_REASON_MAX
    ? g.why.slice(0, EXCLUDED_REASON_MAX - 3) + '...'
    : g.why;
  return (g.url || '(no url)') + (g.count > 1 ? '  (x' + g.count + ')' : '') +
    '  -- ' + reason;
}

async function main() {
  var s = pickSlug();
  if (!s) notChecked('no report slug given and none could be picked from _data/catalog.yml');

  var html;
  try {
    html = await fetchText(BASE + '/reports/' + s + '/');
  } catch (e) {
    notChecked('could not fetch /reports/' + s + '/ (' + e.message + '), so nothing ' +
      'was verified in a browser.');
  }

  var srv = await SERVER.start({ ['/reports/' + s + '/']: html }, { root: ROOT, base: BASE });
  var page;
  try {
    page = await CDP.open(srv.origin + '/reports/' + s + '/', { height: 1600 });
  } catch (e) {
    srv.close();
    if (e.notChecked) notChecked(e.message);
    throw e;
  }

  /* Name the BROWSER, by brand, not only the engine string it reports over
     CDP. Brave identifies itself as `Chrome/153.x` because it is Chromium
     based, so every run of this gate printed `Chrome/...` and looked like it
     had run Chrome. A run that silently used a different browser than the
     checks were written against is the failure underneath every other one
     here, and it is invisible unless the harness says so out loud. */
  console.log('browser: ' + page.label);
  console.log('report:  ' + s);
  console.log('site:    ' + BASE + '  (' + (/^http:/i.test(BASE) ? 'a local build' : 'the live site') + ')');

  try {
    /* Everything below is built at runtime, so first prove the INPUTS exist.
       A report carrying no tier markers and no figures would let every check
       below pass by finding nothing, which is the shape of failure this whole
       convention exists to stop. */
    var settleResult = await waitForStableInputs(page);
    var inputs = settleResult.inputs;
    console.log('inputs:  ' + JSON.stringify(inputs));
    console.log('settle:  ' + (settleResult.settled
      ? 'stable after ' + settleResult.waitedMs + 'ms (' + settleResult.reads + ' reads)'
      : 'DEADLINE HIT after ' + settleResult.waitedMs + 'ms (' + settleResult.reads +
        ' reads); the page may still have been changing when this measured it'));
    console.log('');

    if (!inputs.tiers && !inputs.figures) {
      check('NOT CHECKED: this report carries none of the machinery', false,
        'no tier markers and no figures, so nothing here could be verified. ' +
        'Pass a slug that has them.');
      throw new Error('__notchecked__');
    }

    /* A published report embeds third-party resources a reader's browser
       fetches from someone else's origin: a Cloudflare analytics beacon and a
       newsletter form. Neither is a report module, and a privacy browser
       refuses the beacon by design.

       WHY THIS MOVED OUT OF A TEXT MATCH, measured 2026-09-22. The old list
       tested the console message TEXT, and a blocked subresource's text is
       exactly `Failed to load resource: net::ERR_CONNECTION_REFUSED` with no
       URL in it at all. So the URL-shaped entries in that list (eocampaign1,
       and the rest) could never match anything, and this check failed on all 43
       reports. The URL was available the whole time; cdp.js was discarding it.

       The decision now runs on ORIGIN first and NAME second, in
       lib/console-triage.js. A failure on the page's own origin can never be
       excluded by any naming rule, which is the property that lets a genuinely
       refused first-party module still fail loudly while a named third-party
       beacon is excluded. Adding /ERR_CONNECTION_REFUSED/ to a tolerance list
       instead would have blinded this check to exactly the failure it exists
       for, because Brave spells a blocked request with that same string.

       ALL THREE BUCKETS ARE PRINTED, INCLUDING ZEROS, so an empty bucket is
       distinguishable from one nobody measured, and every exclusion is named
       on screen rather than inferred from a count.
       See homelab-soc/docs/gate-honesty-contract.md. */
    var triaged = TRIAGE.triage(page.consoleErrorDetails(), srv.origin);
    console.log('   console  ' + triaged.total + ' error(s) on ' + srv.origin + ': ' +
      triaged.firstParty.length + ' first-party, ' + triaged.excluded.length +
      ' excluded by name, ' + triaged.unexplained.length + ' unexplained');
    groupExcludedForDisplay(triaged.excluded).forEach(function (g) {
      console.log('   note     excluded  ' + renderExcludedGroup(g));
    });
    /* Both buckets fail. An unexplained THIRD-PARTY error is not waved through:
       exclusion is by name, so an origin nobody has named is a thing to look at
       rather than a thing to assume is someone else's problem. T-0842 R6-02: the
       row's class comes from consoleErrorRowVerdict, so a page that never settled
       records NOT CHECKED instead of a clean pass (the DEADLINE HIT flag printed
       above is consumed here, not only displayed). */
    var failing = triaged.firstParty.concat(triaged.unexplained);
    var cev = consoleErrorRowVerdict(settleResult.settled, failing.length,
      settleResult.waitedMs, settleResult.reads);
    if (cev.notChecked) {
      check('NOT CHECKED: no script error blocked the report modules', false, cev.detail);
    } else {
      check('no script error blocked the report modules', cev.ok,
        failing.length ? failing.length + ' failing error(s), first 3: ' +
          TRIAGE.renderFailing(failing).slice(0, 3).join(' | ') +
          (srv.misses.length ? '  [assets not served: ' + srv.misses.join(', ') + ']' : '')
          : 'clean: 0 first-party, 0 unexplained, ' + triaged.excluded.length +
            ' third-party error(s) excluded by name');
    }

    // ---------- the register switch, or the tabs that replace it ----------
    var tabbed = isTabbedHtml(html);
    if (tabbed) {
      /* Report order read from the page is a DIAGNOSTIC only now: the expected
         sections and order come from the authored markdown (see readAuthored). */
      var pageOrder = await page.evaluate('(function(){' +
        'var blocks=[].slice.call(document.querySelectorAll(".hl-rv-source"));' +
        'blocks.sort(function(a,b){return parseFloat(a.style.getPropertyValue("--rv-order"))-' +
        'parseFloat(b.style.getPropertyValue("--rv-order"));});' +
        'return blocks.map(function(b){var h=b.querySelector("h2");return h&&h.id;})' +
        '.filter(Boolean);})()');
      var authored = readAuthored(s);
      if (authored.error) {
        console.log('authored: NOT READ  ' + authored.error);
      } else {
        console.log('authored: ' + authored.path + '  (' + authored.h2.length + ' h2, ' +
          authored.ids.length + ' h2/h3 heading ids' +
          (authored.tabs ? ', tab tags read' : ', no tab tags in the markdown') + ')');
        console.log('expectation: ' + authored.note);
      }
      var authoredKnown = !!(authored && !authored.error && authored.h2.length);
      console.log('page:    tabbed; the register switch is not built here, so its ' +
        'assertions are replaced by the tab assertions (design-v4 5.4)');
      console.log('page:    ' + pageOrder.length + ' section blocks in the page\'s own order ' +
        '(diagnostic only; the expected sections and their order come from the authored report)');
      await tabbedChecks(page, {
        url: srv.origin + '/reports/' + s + '/',
        html: html,
        authored: authoredKnown ? authored : null,
        authoredKnown: authoredKnown,
        siteMdText: (function () { try { return fs.readFileSync(path.join(__dirname, '..', '..', 'reports', s, 'index.md'), 'utf8'); } catch (e) { return null; } })(),
        mdText: (function () { try { return authored && authored.path ? fs.readFileSync(authored.path, 'utf8') : null; } catch (e) { return null; } })(),
        pageOrder: pageOrder,
        /* D2: no fallback. With no authored report the count and order are NOT
           KNOWN, and every row that needs them records NOT CHECKED rather than
           comparing the page with itself. */
        sectionCount: authoredKnown ? authored.h2.length : 0,
        reportOrder: authoredKnown ? authored.h2 : []
      });
    } else {
      // ---------- the register switch ----------
      /* T-0842 R6-06: measured 2026-12-01, 66 of 66 published reports carry an
         hl-tab line, so this branch runs only for a report authored without tab
         lines. It is the documented fallback for one, and deleting it would leave
         a future untabbed report with no register-switch gate, so it stays. */
      var vs = await page.computed('.hl-viewswitch', ['display']);
      check('the register switch is BUILT and painted, not just declared',
        vs && vs._present && vs.display !== 'none' && vs._w > 50,
        vs && vs._present ? 'rendered ' + vs._w + 'x' + vs._h + ' from ' + inputs.tiers +
          ' tier markers' : 'ABSENT: the control never got built from ' + inputs.tiers + ' markers');

      var btns = await page.json('[].slice.call(document.querySelectorAll(".hl-viewswitch__btn"))' +
        '.map(function(b){return b.textContent.trim();})');
      check('it offers all three registers', btns.length === 3, btns.join(' | ') || 'none');

      var openH2 = await page.visibleCount('.hl-post-content h2');
      // Click the FIRST (most restrictive) register with a real pointer.
      await page.click('.hl-viewswitch__btn');
      await CDP.sleep(350);
      var briefH2 = await page.visibleCount('.hl-post-content h2');
      check('picking the briefest register actually hides sections',
        briefH2 < openH2 && briefH2 > 0,
        openH2 + ' H2 sections visible on load, ' + briefH2 + ' after picking "' +
          (btns[0] || '?') + '"');

      if (inputs.tocLinks) {
        /* Measured by the `hidden` ATTRIBUTE that register-switch.js actually sets
           on each `<li>`, not by rendered area.

           Two wrong measures were tried first and both gave confident wrong
           answers. Counting visible `<a>` reported 53 of 53 visible however many
           items were hidden, because computed `display` is the element's own value
           and does not inherit `none` from an ancestor. Counting rendered `<li>`
           then reported 0 of 53, because the TOC panel is collapsed by default, so
           every item has zero area whatever the register. The attribute is the
           mechanism and it is unambiguous in both states. */
        var toc = await page.json('(function(){var li=document.querySelectorAll("#hl-toc-list li");' +
          'var h=0;[].forEach.call(li,function(e){if(e.hasAttribute("hidden"))h++;});' +
          'return {total:li.length,hidden:h};})()');
        check('the TOC narrows with the page rather than pointing at hidden sections',
          toc.hidden > 0 && toc.hidden < toc.total,
          toc.hidden + ' of ' + toc.total + ' TOC items hidden in the brief register');
      } else {
        check('NOT CHECKED: this report renders no TOC to narrow', false,
          'the TOC needs 3+ H2s; this report has ' + inputs.headings);
      }

      // Restore the fullest register for the checks below.
      await page.evaluate('(function(){var b=document.querySelectorAll(".hl-viewswitch__btn");' +
        'if(b.length)b[b.length-1].click();})()');
      await CDP.sleep(350);
      var restored = await page.visibleCount('.hl-post-content h2');
      check('returning to the full register restores every section',
        restored === openH2, restored + ' of ' + openH2 + ' sections back');
    }

    // ---------- figure-nav chips ----------
    /* T-0500.1.9 (dry-run F3): a figure inside a closed teardown carries its chip row inside that teardown, and a click on a chip nobody
       can see cannot land (lib/cdp.js:684 threw and ended the run). A reader opens the teardown first; so does the gate, and says so. */
    var sourceDecl = readSourceDeclarations(s);
    var chipOpened = tabbed ? await openFirstChipRow(page) : null;
    var chipNote = chipOpened && chipOpened.opened.length
      ? '; the first chip row sat inside a closed teardown (' + chipOpened.opened.map(function (t) { return JSON.stringify(t); }).join(', ') + '), which the gate opened first, as a reader does'
      : '';
    var fignav = await page.json('(function(){var r=document.querySelector(".hl-fignav");' +
      'if(!r)return null;var c=getComputedStyle(r);var b=r.getBoundingClientRect();' +
      'var chips=[].slice.call(r.querySelectorAll("a"));' +
      'return {display:c.display,w:Math.round(b.width),chips:chips.length,' +
      'colors:chips.slice(0,3).map(function(a){return getComputedStyle(a).color;}),' +
      'targets:chips.map(function(a){return a.getAttribute("href");})};})()');
    if (!fignav) {
      /* T-0721 P7b: NOT APPLICABLE only when the source front matter declares no figure_nav; a declared one with no chip row stays NOT CHECKED. */
      verdictRow('this report declares no figure-nav chips', figureNavRowVerdict(sourceDecl, inputs.figures), 'the figure-nav chips are built and painted');
    } else {
      check('the figure-nav chips are built and painted',
        fignav.display !== 'none' && fignav.w > 50 && fignav.chips > 0,
        fignav.chips + ' chips, ' + fignav.w + 'px wide' + chipNote);

      /* The chips once shipped in the theme's link colour because
         `.hl-post-content a` is marked important and no test read CSS. */
      var themeLink = await page.evaluate(
        'getComputedStyle(document.querySelector(".hl-post-content a")).color');
      check('a chip is not painted in the theme link colour',
        fignav.colors.length > 0 && fignav.colors.some(function (c) { return c !== themeLink; }),
        'chips ' + fignav.colors.join(', ') + ' vs body links ' + themeLink);

      /* A real click must move the page to the chip's own target and, if that
         target sits inside a collapsed teardown, open it.

         The target is read from the chip's href, NOT from location.hash. The
         chips are ordinary anchors, but the smooth-scroll animation means the
         hash and the final scroll position both arrive late, and an earlier
         version of this check read an empty hash and called a working feature
         broken. The href is known before the click and cannot race. */
      var targetId = decodeURIComponent(String(fignav.targets[0] || '').slice(1));
      var before = await page.evaluate('Math.round(scrollY)');
      await page.click('.hl-fignav a');
      // Smooth scrolling is on, so the journey takes real time.
      await CDP.sleep(1200);
      var after = await page.json('(function(){var t=document.getElementById(' +
        JSON.stringify(targetId) + ');if(!t)return {found:false,y:Math.round(scrollY)};' +
        'var d=t.closest("details");var r=t.getBoundingClientRect();' +
        'return {found:true,y:Math.round(scrollY),top:Math.round(r.top),' +
        'inView:r.top>-120&&r.top<innerHeight,' +
        'inDetails:!!d,detailsOpen:d?d.open:null};})()');
      var chipV = chipScrollVerdict(before, after, targetId);
      check('a real click on a chip scrolls to its target', chipV.ok, chipV.detail);
      check('and the target lands in view, its teardown opened if it was collapsed',
        after.inView === true && after.detailsOpen !== false,
        'target ' + after.top + 'px from the viewport top; enclosing teardown: ' +
          (after.inDetails ? (after.detailsOpen ? 'open' : 'STILL CLOSED') : 'none'));
    }

    // ---------- the glossary ----------
    /* Same reason as the chips above: measure a mark in a shown tab. And a mark a reader can reach: the first
       .hl-gloss in the DOM can sit in a closed <details> (the revisions note), which paints nothing, so a forced
       :hover turns `visibility` on and the opacity transition never runs (lib/gloss-target.js). */
    var pick = await page.json(GLOSS.PICK_EXPR);
    if (tabbed && pick.marks) await revealPanelContaining(page, GLOSS.SELECTOR);
    var gloss = pick.marks ? await page.json('(function(){var e=document.querySelector(' + JSON.stringify(GLOSS.SELECTOR) + ');' +
      'var r=e.getBoundingClientRect();' +
      'return {marks:document.querySelectorAll(".hl-gloss").length,term:e.textContent.trim(),' +
      'title:e.getAttribute("data-hl-gloss")||e.getAttribute("title")||"",' +
      'w:Math.round(r.width),borderBottom:getComputedStyle(e).borderBottomStyle};})()') : { marks: 0 };
    if (!gloss.marks) {
      /* T-0721 P7b: NOT APPLICABLE only when no glossary term occurs anywhere in the source; a source that holds one stays NOT CHECKED. */
      verdictRow('this report carries no glossary marks', glossaryRowVerdict(sourceDecl));
    } else {
      check('glossary terms are marked in the rendered page',
        gloss.marks > 0 && gloss.w > 0,
        gloss.marks + ' marks, measured: ' + GLOSS.describe(pick));
      check('a mark is visually distinguished, not silently inert',
        gloss.borderBottom !== 'none' || !!gloss.title,
        'border-bottom: ' + gloss.borderBottom + ', tooltip text: ' +
          (gloss.title ? 'present' : 'ABSENT'));

      /* The tooltip lives in `.hl-gloss::after`, hidden at opacity 0 and
         visibility hidden until :hover or :focus. Read BOTH: an earlier version
         of this check also consulted `::before`, which has no rule at all and so
         computes to opacity 1 always, and that made the check pass on a page
         where the tooltip never opened. A gate that cannot fail is not a gate. */
      var tipState = function () {
        return page.json('(function(){var a=getComputedStyle(' +
          'document.querySelector(' + JSON.stringify(GLOSS.SELECTOR) + '),"::after");' +
          'return {opacity:a.opacity,visibility:a.visibility,' +
          'hasText:(a.content||"none").length>8};})()');
      };
      var closed = await tipState();
      check('the definition is hidden until asked for',
        parseFloat(closed.opacity) === 0 || closed.visibility === 'hidden',
        'at rest: opacity ' + closed.opacity + ', visibility ' + closed.visibility);

      await page.forcePseudo(GLOSS.SELECTOR, ['hover']);
      await CDP.sleep(250);
      var open = await tipState();
      check('hovering a term reveals its definition',
        GLOSS.revealed(open),
        'hovered: opacity ' + open.opacity + ', visibility ' + open.visibility +
          ', definition text ' + (open.hasText ? 'present' : 'MISSING') + '; ' + GLOSS.describe(pick));

      // The CSS binds :focus as well, which is what a keyboard reader gets.
      await page.forcePseudo(GLOSS.SELECTOR, []);
      await CDP.sleep(150);
      await page.forcePseudo(GLOSS.SELECTOR, ['focus']);
      await CDP.sleep(250);
      var focused = await tipState();
      check('and focusing it does the same, so it is reachable without a mouse',
        parseFloat(focused.opacity) > 0 && focused.visibility === 'visible',
        'focused: opacity ' + focused.opacity + ', visibility ' + focused.visibility);
      await page.forcePseudo(GLOSS.SELECTOR, []);

      /* Control, on a copy of this page (a style element the gate adds and removes) whose hover and focus rules show nothing:
         the definition is genuinely never shown. The same two measurements, judged by the same predicate the rows use, must
         read "not revealed", or the rows above could not tell a hidden definition from a shown one. It runs on the mark the
         rows chose. */
      var ctlName = 'control: on a copy whose hover and focus rules show nothing, the definition is not revealed, so the hover and focus rows would FAIL';
      await page.evaluate('(function(){var s=document.createElement("style");s.id="hl-gate-gloss-ctl";' +
        's.textContent=".hl-gloss:hover::after,.hl-gloss:focus::after{opacity:0 !important}";document.head.appendChild(s);})()');
      await page.forcePseudo(GLOSS.SELECTOR, ['hover']);
      await CDP.sleep(250);
      var ctlHover = await tipState();
      await page.forcePseudo(GLOSS.SELECTOR, []);
      await CDP.sleep(150);
      await page.forcePseudo(GLOSS.SELECTOR, ['focus']);
      await CDP.sleep(250);
      var ctlFocus = await tipState();
      await page.forcePseudo(GLOSS.SELECTOR, []);
      await page.evaluate('(function(){var s=document.getElementById("hl-gate-gloss-ctl");if(s)s.remove();})()');
      check(ctlName,
        GLOSS.revealed(open) && !GLOSS.revealed(ctlHover) && !(parseFloat(ctlFocus.opacity) > 0 && ctlFocus.visibility === 'visible'),
        'shipped CSS, hovered: opacity ' + open.opacity + '; copy with no reveal, hovered: opacity ' + ctlHover.opacity +
          ', visibility ' + ctlHover.visibility + '; focused: opacity ' + ctlFocus.opacity + ', visibility ' + ctlFocus.visibility);
    }

    if (shotsDir) {
      fs.mkdirSync(shotsDir, { recursive: true });
      await page.evaluate('window.scrollTo(0,0)');
      await CDP.sleep(400);
      console.log('   shot  ' + await page.screenshot(path.join(shotsDir, 'report-top.png')));
    }
  } catch (e) {
    if (e.message !== '__notchecked__') throw e;
  } finally {
    page.close();
    srv.close();
  }

  var end = summarise(results);
  console.log('\n' + end.label + '  /reports/' + s + '/ in a real browser at ' + BASE + '  (' + end.pass + '/' + end.total + ' checks' +
    (end.fail ? '; ' + end.fail + ' failed' : '') + (end.notChecked ? '; ' + end.notChecked + ' not checked' : '') + (end.notApplicable ? '; ' + end.notApplicable + ' not applicable' : '') + ')');
  process.exit(end.exit);
}

/* Defect: a crash here used to erase a FAIL that `results` already recorded.
   Example measured directly: a first-party module (register-switch.js) made
   genuinely unreachable correctly fails "no script error blocked the report
   modules", but the missing module then leaves `.hl-viewswitch__btn` never
   built, so the later `page.click('.hl-viewswitch__btn')` throws. That
   exception is not the `__notchecked__` sentinel, so it escapes the try/catch
   inside main() (see the rethrow there) and lands here -- and this handler
   used to call `notChecked(...)` unconditionally, reporting exit 2 for a run
   that had already found a real defect. Per
   homelab-soc/docs/gate-honesty-contract.md the three states (PASS/FAIL/NOT
   CHECKED) must stay distinguishable; a recorded FAIL must never be
   relabelled NOT CHECKED just because something else broke afterward.

   The fix reads `results` -- the same array `check()` has been pushing into
   all along -- for any row that is a genuine failure (not one of the
   'NOT CHECKED: ...'-named rows check() also uses to record an early,
   legitimate NOT CHECKED branch). If one exists, the run already failed
   before it crashed: print every recorded failure, print the crash message
   too (the reason the run aborted early is still information and must not
   be suppressed), and exit 1. Only when NOTHING has failed yet does the cause of the crash decide:
   a notChecked error from lib/cdp.js or lib/page-server.js is NOT CHECKED (exit 2), and anything
   else is a crash and FAILs (T-0678) -- so the sentinel path (which never reaches this handler at
   all; it is caught and handled inside main() itself) and a crash after a real failure are both
   unchanged. */
/* Everything above is reachable from `node --test` as pure functions: the CLI
   entry point runs only when this file is the program, so a test can require it
   and exercise the authored-report resolution, the body comparison and the
   heading-text normaliser without opening a browser. */
if (require.main === module) {
  main().catch(function (e) {
    var recordedFailures = results.filter(function (r) {
      return !r.pass && !/^NOT CHECKED/.test(r.name) && !/^NOT APPLICABLE/.test(r.name);
    });
    /* T-0678, T-1073: the two causes are told apart by the one shared mapping, lib/gate-ledger.js uncaught(). An error lib/cdp.js
       or lib/page-server.js marked notChecked is the instrument failing: NOT CHECKED (exit 2), unless checks had already failed,
       when that finding outranks it (FAIL, exit 1). Any other error is this gate crashing: FAIL (exit 1). */
    if (recordedFailures.length) {
      console.log('\nFAIL  the run aborted early: ' + recordedFailures.length +
        ' check(s) had already failed before the error below.');
      recordedFailures.forEach(function (r) { console.log('   FAIL  ' + r.name); });
    }
    var r = require('./lib/gate-ledger.js').uncaught('the report gate', e, recordedFailures.length);
    console.log(r.line);
    process.exit(r.code);
  });
} else {
  module.exports = {
    readAuthored: readAuthored,
    sourceDeclarations: sourceDeclarations,
    figureNavRowVerdict: figureNavRowVerdict,
    glossaryRowVerdict: glossaryRowVerdict,
    teardownIdRowVerdict: teardownIdRowVerdict,
    TEARDOWN_IDS_EXPR: TEARDOWN_IDS_EXPR,
    TEARDOWN_PICK_EXPR: TEARDOWN_PICK_EXPR,
    TEARDOWN_OWN_IDS_EXPR: TEARDOWN_OWN_IDS_EXPR,
    verdictRow: verdictRow,
    reportPaths: reportPaths,
    bodyLines: bodyLines,
    firstBodyDifference: firstBodyDifference,
    normaliseHeadingText: normaliseHeadingText,
    isTabbedHtml: isTabbedHtml,
    TAB_TOKENS: TAB_TOKENS,
    VULN_TAB_TOKENS: VULN_TAB_TOKENS,
    orderedTokens: orderedTokens,
    summarise: summarise,
    KIND_TABS: KIND_TABS,
    kindOfTokens: kindOfTokens,
    kindTabs: kindTabs,
    isVulnKind: isVulnKind,
    shapesExprFor: shapesExprFor,
    inlineExprFor: inlineExprFor,
    inlineTimelineExprFor: inlineTimelineExprFor,
    check: check,
    results: results,
    timelineFixtureHtml: timelineFixtureHtml,
    timelineInjectedFixtureHtml: timelineInjectedFixtureHtml,
    timelineFixturePlan: timelineFixturePlan,
    cardVerdict: cardVerdict,
    unparsedTimelineRows: unparsedTimelineRows,
    controlFixtureHtml: controlFixtureHtml,
    mutatedTabsScript: mutatedTabsScript,
    MUT_DROP_SOURCE_ROW: MUT_DROP_SOURCE_ROW,
    MUT_DROP_LAST_STRIP: MUT_DROP_LAST_STRIP,
    lastStripLossOk: lastStripLossOk,
    MUT_NO_THIN: MUT_NO_THIN,
    MUT_NO_PAUSE: MUT_NO_PAUSE,
    mediaMeasure: mediaMeasure,
    mediaRows: mediaRows,
    clipPlayVerdict: clipPlayVerdict, clipLazyVerdict: clipLazyVerdict, clipLazyRun: clipLazyRun, clipHiddenVerdict: clipHiddenVerdict, clipTabVerdict: clipTabVerdict, clipReducedVerdict: clipReducedVerdict, clipToggleVerdict: clipToggleVerdict, clipPlayerVerdict: clipPlayerVerdict,
    MEDIA_EXPR: MEDIA_EXPR,
    mediaVideoFaults: mediaVideoFaults,
    mediaPairFaults: mediaPairFaults,
    irregularTableCandidates: irregularTableCandidates,
    irregularTableHtml: irregularTableHtml,
    viewFactsExpr: viewFactsExpr,
    shapesInPage: shapesInPage,
    ATTACK_TACTICS: ATTACK_TACTICS,
    attackTablesInPage: attackTablesInPage,
    viewNoticeExpr: viewNoticeExpr,
    viewShapeVerdict: viewShapeVerdict,
    emptyTabsVerdict: emptyTabsVerdict,
    tabSetVsReportVerdict: tabSetVsReportVerdict,
    SHAPES_EXPR: SHAPES_EXPR,
    TAB_SECTIONS_EXPR: TAB_SECTIONS_EXPR,
    SHAPE_SPECS: SHAPE_SPECS,
    TAB_VIEWPORTS: TAB_VIEWPORTS,
    /* p7: the 4a rows the pilot review found missing, and the pure
       verdicts behind them, so a test can prove each row can fail. */
    MIN_TARGET_PX: MIN_TARGET_PX,
    TAB_BAR_VIEWPORTS: TAB_BAR_VIEWPORTS,
    tabLookVerdict: tabLookVerdict, tabUnderline: tabUnderline, TAB_LOOK_EXPR: TAB_LOOK_EXPR,
    emptyLandmarkVerdict: emptyLandmarkVerdict,
    LANDMARK_EXPR: LANDMARK_EXPR,
    menuSelectVerdict: menuSelectVerdict,
    menuStartHash: menuStartHash,
    hasTab: hasTab,
    clickToggle: clickToggle,
    setLiveTokens: function (t) { LIVE_TOKENS = t; },
    results: results,
    BOX_INJECT_CARD_EXPR: BOX_INJECT_CARD_EXPR,
    panelStackVerdict: panelStackVerdict,
    featuredSponsorVerdict: featuredSponsorVerdict,
    FEATURED_EXPR: FEATURED_EXPR,
    railVerdict: railVerdict,
    stickyOverlapVerdict: stickyOverlapVerdict,
    numeralVerdict: numeralVerdict,
    plateColumnVerdict: plateColumnVerdict,
    expectedPlateLabels: expectedPlateLabels,
    frontMatterLinks: frontMatterLinks,
    infoVerdict: infoVerdict, infoFits: infoFits,
    textHiddenVerdict: textHiddenVerdict,
    TEXT_HIDDEN_EXPR: TEXT_HIDDEN_EXPR, SECTION_RENDER_EXPR: SECTION_RENDER_EXPR,
    riskBarVerdict: riskBarVerdict,
    heatVerdict: heatVerdict,
    squaresVerdict: squaresVerdict,
    judgmentsVerdict: judgmentsVerdict,
    consoleVerdict: consoleVerdict, miniVerdict: miniVerdict, flowVerdict: flowVerdict, lightVerdict: lightVerdict, chainTableVerdict: chainTableVerdict, stripVerdict: stripVerdict, plateEdgeVerdict: plateEdgeVerdict,
    CHAIN_EXPR: CHAIN_EXPR, CHAINSTATE_EXPR: CHAINSTATE_EXPR, CHAINMINI_EXPR: CHAINMINI_EXPR, CHAINLIGHT_EXPR: CHAINLIGHT_EXPR, STRIP_EXPR: STRIP_EXPR, PLATEEDGE_EXPR: PLATEEDGE_EXPR,
    tileSourceVerdict: tileSourceVerdict,
    linkVerdict: linkVerdict,
    RISK_EXPR: RISK_EXPR,
    HEAT_EXPR: HEAT_EXPR,
    SQUARES_EXPR: SQUARES_EXPR,
    JUDG_EXPR: JUDG_EXPR,
    TILESRC_EXPR: TILESRC_EXPR,
    LINKPROBE_EXPR: LINKPROBE_EXPR,
    LINKSTATE_EXPR: LINKSTATE_EXPR,
    STICKY_CONTROL_CSS: STICKY_CONTROL_CSS,
    STICKY_STATES: STICKY_STATES,
    RAIL_EXPR: RAIL_EXPR,
    RAIL_STATES: RAIL_STATES,
    shareGeometryVerdict: shareGeometryVerdict,
    shareBehaviourVerdict: shareBehaviourVerdict,
    SHARE_EXPR: SHARE_EXPR,
    mispVerdict: mispVerdict,
    mispEventFor: mispEventFor,
    pressEnter: pressEnter, cssRgb: cssRgb, rgbaOf: rgbaOf,
    MISP_EXPR: MISP_EXPR,
    timelineVerdict: timelineVerdict,
    legendVerdict: legendVerdict,
    TIMELINE_EXPR: TIMELINE_EXPR,
    timelineExprFor: timelineExprFor,
    typeScaleVerdict: typeScaleVerdict,
    requiredTypeRows: requiredTypeRows,
    TYPE_PHONE_ABSENT: TYPE_PHONE_ABSENT,
    TYPE_SPEC: TYPE_SPEC,
    PANEL_EXPR: PANEL_EXPR,
    TYPE_EXPR: TYPE_EXPR,
    chromeTextExpr: chromeTextExpr,
    CHROME_FLOOR_PX: CHROME_FLOOR_PX,
    TAB_TARGET_VIEWPORTS: TAB_TARGET_VIEWPORTS,
    tabGeomExpr: tabGeomExpr,
    tabHitExpr: tabHitExpr,
    tabTargetExpr: tabTargetExpr,
    tabReachVerdict: tabReachVerdict,
    targetRowVerdict: targetRowVerdict,
    chromeTargetFloorVerdict: chromeTargetFloorVerdict,
    chromeTextFloorVerdict: chromeTextFloorVerdict,
    consoleErrorRowVerdict: consoleErrorRowVerdict,
    chipScrollVerdict: chipScrollVerdict,
    attackStripVerdict: attackStripVerdict,
    attackStripControlHtml: attackStripControlHtml,
    attackStripRows: attackStripRows,
    ATTACK_STRIP_EXPR: ATTACK_STRIP_EXPR,
    BOX_CONTROLS: BOX_CONTROLS,
    boxFitRows: boxFitRows,
    viewFitRows: viewFitRows,
    VIEW_CONTROLS: VIEW_CONTROLS,
    INLINE_EXPR: INLINE_EXPR,
    INLINE_TOOLBAR_EXPR: INLINE_TOOLBAR_EXPR,
    inlinePlacementVerdict: inlinePlacementVerdict,
    inlineAnatomyVerdict: inlineAnatomyVerdict,
    inlineOnceVerdict: inlineOnceVerdict,
    inlineCountsVerdicts: inlineCountsVerdicts,
    INLINE_EVIDENCE_EXPR: INLINE_EVIDENCE_EXPR,
    inlineEvidenceVerdict: inlineEvidenceVerdict,
    INLINE_COLOUR_SPEC: INLINE_COLOUR_SPEC,
    INLINE_COLOUR_EXPR: INLINE_COLOUR_EXPR,
    inlineColourVerdict: inlineColourVerdict,
    INLINE_THREAT_EXPR: INLINE_THREAT_EXPR,
    inlineThreatVerdict: inlineThreatVerdict,
    INLINE_HATCH_EXPR: INLINE_HATCH_EXPR,
    inlineHatchVerdict: inlineHatchVerdict,
    INLINE_COUNT_CONTROLS: INLINE_COUNT_CONTROLS,
    inlineToolbarVerdict: inlineToolbarVerdict,
    inlineChainTableVerdict: inlineChainTableVerdict,
    INLINE_TIMELINE_EXPR: INLINE_TIMELINE_EXPR,
    inlineTimelineVerdict: inlineTimelineVerdict,
    inlineGapWords: inlineGapWords
  };
}

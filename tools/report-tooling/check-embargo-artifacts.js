'use strict';
/* Refuses to let an embargoed campaign's IOC feed exist in this repo.

   Why this exists. On 2026-09-08 the IOC feed for a campaign held pending a CERT reply, with 130
   victims behind that channel, was found committed and served from this PUBLIC repository, and
   had been since 2026-08-12. The report page carried `unlisted: true` and four guards; the JSON
   had none of them, because a static file has no front matter and no HTML head, so noindex is
   impossible on GitHub Pages. The publish docs described it as private "purely by withholding
   the catalog ioc_url plus having no public link", which is obscurity, and obscurity is not a
   control on a repository anyone can browse.

   The distinction this gate turns on, and it is the whole design. A PREVIEW is unlisted and on
   its way public within days, and a sponsor is explicitly entitled to see it: early access to the
   report, its detection rules and its IOC feed is a sold benefit on both tier cards. An EMBARGO
   is held indefinitely because a disclosure channel is still open. Both looked identical to the
   machinery before this, which is the root cause. `embargo: true` is the new signal, and this
   gate is the enforcement.

   Scope is deliberately narrow. It fires only on `embargo: true`, so ordinary previews and
   sponsor early access are untouched.

   Exit codes match the sibling gates in this directory:
     0  PASS         no embargoed report has an IOC feed or STIX bundle in the repo
     1  FAIL         at least one does
     2  NOT CHECKED  something could not be determined; never folded into PASS
*/
var fs = require('node:fs');
var path = require('node:path');
var cp = require('node:child_process');

var REPO = path.resolve(__dirname, '..', '..');
var REPORTS = path.join(REPO, 'reports');
var FEEDS = path.join(REPO, 'ioc-feeds');

function frontMatter(file) {
  var text;
  try { text = fs.readFileSync(file, 'utf8'); } catch (e) { return null; }
  var m = /^---\r?\n([\s\S]*?)\r?\n---/.exec(text);
  if (!m) return null;
  var out = {};
  m[1].split(/\r?\n/).forEach(function (line) {
    var kv = /^([A-Za-z_][A-Za-z0-9_]*):\s*(.*)$/.exec(line);
    if (kv) out[kv[1]] = kv[2].trim();
  });
  return out;
}

/* Slug from the report's own permalink, the same derivation catalog-status.js uses for the
   ioc_url basename. Deriving it from the directory name instead would drift the day a permalink
   and a directory disagree, and a silent drift here leaks an embargoed campaign. */
function slugFromPermalink(fm) {
  if (!fm || !fm.permalink) return null;
  var p = String(fm.permalink).replace(/^["']|["']$/g, '').replace(/\/+$/, '');
  var parts = p.split('/').filter(Boolean);
  return parts.length ? parts[parts.length - 1] : null;
}

function isTracked(rel) {
  try {
    cp.execFileSync('git', ['-C', REPO, 'ls-files', '--error-unmatch', rel],
      { stdio: 'ignore' });
    return true;
  } catch (e) { return false; }
}

var dirs = [];
try {
  dirs = fs.readdirSync(REPORTS, { withFileTypes: true })
    .filter(function (d) { return d.isDirectory(); })
    .map(function (d) { return d.name; });
} catch (e) {
  console.log('NOT CHECKED  cannot read ' + path.relative(REPO, REPORTS) + ': ' + e.message);
  process.exit(2);
}

var notChecked = [];
var problems = [];
var embargoed = 0;
var scanned = 0;

dirs.forEach(function (dir) {
  var idx = path.join(REPORTS, dir, 'index.md');
  if (!fs.existsSync(idx)) return;
  scanned++;

  var fm = frontMatter(idx);
  if (fm === null) {
    notChecked.push(dir + ': front matter could not be parsed');
    return;
  }
  if (!Object.prototype.hasOwnProperty.call(fm, 'embargo')) return;

  var raw = String(fm.embargo).replace(/^["']|["']$/g, '').toLowerCase();
  if (raw !== 'true' && raw !== 'false') {
    /* A date someone meant as an auto-release, or free text. Guessing what it means is exactly
       how an embargoed campaign leaks, so this is NOT CHECKED rather than a pass. */
    notChecked.push(dir + ': embargo is "' + fm.embargo + '", not a boolean');
    return;
  }
  if (raw === 'false') return;

  embargoed++;
  var slug = slugFromPermalink(fm);
  if (!slug) {
    notChecked.push(dir + ': embargo is true but no permalink, so no IOC filename can be derived');
    return;
  }

  var rel = 'ioc-feeds/' + slug + '-iocs.json';
  var abs = path.join(FEEDS, slug + '-iocs.json');
  if (fs.existsSync(abs) || isTracked(rel)) {
    problems.push(rel + '  (report ' + dir + ' is embargo: true)');
  }
  /* The campaign's STIX bundle is exactly the same shape of exposure: a static JSON in this
     PUBLIC repo, browsable whatever the site serves, carrying the campaign's indicators.
     A campaign flipped to embargo while its bundle stayed in place passed every gate before
     this; the FAIL text below argues from the file's nature, and that argument covers the
     bundle verbatim. Checked exists-or-tracked, same as the feed, so a git-rm'd but
     working-tree-present bundle is still caught. */
  var srel = 'stix/' + slug + '.json';
  var sabs = path.join(REPO, 'stix', slug + '.json');
  if (fs.existsSync(sabs) || isTracked(srel)) {
    problems.push(srel + '  (report ' + dir + ' is embargo: true)');
  }
});

/* Second pass (T-0913 A3). The loop above only reaches a feed through a report directory that
   carries embargo: true, so a feed with NO reports/ directory and NO catalog entry is invisible
   to it: nobody can say whether its campaign is embargoed. That is NOT CHECKED, never a pass. It runs after the FAIL branch so a real FAIL is never masked
   by it.
   Slug = the feed filename without ".json" and a trailing "-iocs". A feed is accounted for when
   reports/<slug>/ exists or the catalog's ioc_url names that file. */
var feedFiles = [];
var feedsError = null;
try {
  feedFiles = fs.readdirSync(FEEDS, { withFileTypes: true })
    .filter(function (d) { return d.isFile() && /\.json$/.test(d.name); })
    .map(function (d) { return d.name; });
} catch (e) {
  /* Only ENOENT means there is no ioc-feeds directory. Any other error (EACCES, ENOTDIR, EIO)
     means the directory could not be listed, so its feeds were not looked at: NOT CHECKED below,
     never a pass with 0 feeds. */
  if (!e || e.code !== 'ENOENT') feedsError = (e && e.code ? e.code : 'error') + ': ' + (e && e.message ? e.message : String(e));
}
var feedsScanned = feedFiles.length;
var orphans = [];
if (feedFiles.length) {
  var catalogText = null;
  try { catalogText = fs.readFileSync(path.join(REPO, '_data', 'catalog.yml'), 'utf8'); } catch (e) { /* below */ }
  {
    var catalogFeeds = {};
    (catalogText || '').split(/\r?\n/).forEach(function (line) {
      var m = /^\s*ioc_url:\s*["']?([^"'\s#]+)/.exec(line);
      if (m) catalogFeeds[path.basename(m[1])] = true;
    });
    var dirSet = {};
    dirs.forEach(function (d) { dirSet[d] = true; });
    feedFiles.forEach(function (f) {
      var slug = f.replace(/\.json$/, '').replace(/-iocs$/, '');
      if (!dirSet[slug] && !catalogFeeds[f]) orphans.push(slug);
    });
    orphans = orphans.map(function (slug) {
      return 'ioc-feeds/' + slug + ': feed has no reports/' + slug + '/ directory and no catalog entry' +
        (catalogText === null ? ' (_data/catalog.yml unreadable)' : '') + ', so its embargo state cannot be read';
    });
  }
}

if (notChecked.length) {
  console.log('NOT CHECKED  ' + notChecked.length + ' report(s) could not be evaluated');
  notChecked.forEach(function (n) { console.log('   NOT CHECKED  ' + n); });
  console.log('');
  console.log('Resolve each before committing. An unreadable embargo flag is not a pass.');
  process.exit(2);
}

if (problems.length) {
  console.log('FAIL  ' + problems.length + ' embargoed campaign(s) have an IOC feed or STIX bundle in this repo');
  problems.forEach(function (p) { console.log('   FAIL  ' + p); });
  console.log('');
  console.log('This repository is PUBLIC. An IOC feed and a STIX bundle are static files:');
  console.log('they cannot be unlisted, cannot be noindexed, and are browsable in the repo');
  console.log('whatever the site serves.');
  console.log('Keep them in the vault until go-live, then stage them when the embargo lifts:');
  console.log('   git rm --cached <path>   and remove the local copy from this repo');
  process.exit(1);
}

if (feedsError) {
  console.log('NOT CHECKED  the ioc-feeds directory could not be listed (' + feedsError + '), so no feed was matched to a campaign');
  console.log('');
  console.log('An unreadable feed directory is not a pass: its feeds, and their embargo state, were not read.');
  process.exit(2);
}

if (orphans.length) {
  console.log('NOT CHECKED  ' + orphans.length + ' IOC feed(s) have no report directory and no catalog entry');
  orphans.forEach(function (n) { console.log('   NOT CHECKED  ' + n); });
  console.log('');
  console.log('Name the campaign (a reports/ directory or a catalog ioc_url) or remove the feed. An');
  console.log('unmatched feed is not a pass: its embargo state cannot be read.');
  process.exit(2);
}

/* Floor: a gate that read no report index measured nothing. Zero embargoed is a real answer;
   zero scanned is not. REPO and the reports directory can be set by a cwd or checkout that
   holds no reports at all. */
if (scanned === 0) {
  console.log('NOT CHECKED  0 report index.md files read under ' + path.relative(REPO, REPORTS) +
    ' (' + dirs.length + ' directories listed), so no embargo flag was evaluated');
  process.exit(2);
}

console.log('PASS  ' + scanned + ' report(s) scanned, ' + embargoed +
  ' embargoed, none with an IOC feed or STIX bundle in the repo (' + feedsScanned +
  ' feed file(s) matched to a campaign)');
process.exit(0);

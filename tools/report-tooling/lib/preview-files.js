'use strict';

/* The authoring preconditions of a report PREVIEW, as checks a machine can make (T-0838 P2).

   hunters-ledger-publish leaves the writing of the report, its detection file and its catalog entry
   to a person. What a machine can still verify is that the person left the shape the preview needs:
   the files exist, the report and BOTH copies of the detection file carry `unlisted: true` and
   `sitemap: false`, and the campaign's catalog entry is parked as a commented block (present but
   not live). Two signals must agree (`references/post-publish-steps.md`, "Preview mode: what it is
   and why"): a live catalog entry on an unlisted report is a FAIL, not a resolution.

   `check()` returns { status: PASS | FAIL | NOT CHECKED, rows: [{status, text}] } and never throws.
   A missing vault is NOT CHECKED for the vault half, never a pass over it. */

var fs = require('node:fs');
var path = require('node:path');
var cp = require('node:child_process');

function readText(p) {
  try { return fs.readFileSync(p, 'utf8'); } catch (e) { return null; }
}

/* The first `---` ... `---` block, as raw text. Only top-level `key: value` lines are read. */
function frontMatter(text) {
  if (text == null) return null;
  var m = /^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/.exec(text);
  return m ? m[1] : null;
}

function fmValue(fm, key) {
  if (fm == null) return null;
  var re = new RegExp('^' + key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\s*:\\s*(.*?)\\s*$', 'm');
  var m = re.exec(fm);
  if (!m) return null;
  var v = m[1].replace(/\s+#.*$/, '').trim();
  return v.replace(/^["']|["']$/g, '');
}

/* `sitemap: false` for a file: in its own front matter, or a `defaults:` scope in _config.yml whose
   path is a prefix of the file's repo-relative path and whose values set sitemap: false. The scope
   is read as text (no YAML dependency): a `- scope:` block with `path: "<p>"` and, before the next
   `- scope:`, a `sitemap: false` line. Comment lines are skipped, since the config keeps a commented
   example of exactly this block. */
function configSitemapFalse(configText, relPath) {
  if (configText == null) return false;
  var lines = configText.split(/\r?\n/).filter(function (l) { return !/^\s*#/.test(l); });
  var blocks = [], cur = null;
  lines.forEach(function (l) {
    if (/^\s*-\s*scope\s*:/.test(l)) { cur = { lines: [] }; blocks.push(cur); }
    else if (cur) cur.lines.push(l);
  });
  return blocks.some(function (b) {
    var pm = /path\s*:\s*["']?([^"'\s#]*)["']?/.exec(b.lines.join('\n'));
    if (!pm) return false;
    var scope = pm[1].replace(/\/+$/, '');
    var inScope = scope === '' || relPath === scope || relPath.indexOf(scope + '/') === 0 ||
      relPath.replace(/\.md$/, '') === scope;
    return inScope && /sitemap\s*:\s*false\b/.test(b.lines.join('\n'));
  });
}

/* _config.yml as the commit will carry it: the content at HEAD, not the working tree. publish.sh commits explicit paths and
   leaves _config.yml out, so an exclusion that exists only on disk (or only in the index) stays behind when the report is
   pushed (T-0838 F1, review r1 finding B2). Returns { committed, working, git }: committed is the HEAD text or null, working
   the on-disk text or null, git false when `repo` is not a git work tree (then nothing can be said about what a commit carries). */
function readConfig(repo) {
  var working = readText(path.join(repo, '_config.yml'));
  var inTree = cp.spawnSync('git', ['rev-parse', '--is-inside-work-tree'], { cwd: repo, encoding: 'utf8' });
  if (inTree.status !== 0) return { committed: null, working: working, git: false };
  var show = cp.spawnSync('git', ['show', 'HEAD:_config.yml'], { cwd: repo, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
  return { committed: show.status === 0 ? show.stdout : null, working: working, git: true };
}

/* `config` is readConfig()'s result, or null for a file whose only sitemap signal is its own front matter (the vault copy). */
function flagRows(label, relPath, text, config) {
  var rows = [];
  var fm = frontMatter(text);
  if (fm == null) { rows.push({ status: 'FAIL', text: label + ': no front matter in ' + relPath }); return rows; }
  var un = fmValue(fm, 'unlisted');
  rows.push(un === 'true'
    ? { status: 'PASS', text: label + ': unlisted: true' }
    : { status: 'FAIL', text: label + ': `unlisted: true` missing in ' + relPath + ' (found ' + (un == null ? 'no unlisted key' : 'unlisted: ' + un) + ')' });
  var sm = fmValue(fm, 'sitemap');
  if (sm === 'false') rows.push({ status: 'PASS', text: label + ': sitemap: false (front matter)' });
  else if (sm == null && config && configSitemapFalse(config.committed, relPath)) rows.push({ status: 'PASS', text: label + ': sitemap: false (_config.yml defaults scope, in the committed _config.yml)' });
  else if (sm == null && config && configSitemapFalse(config.working, relPath)) {
    rows.push(config.git
      ? { status: 'FAIL', text: label + ': the sitemap exclusion for ' + relPath + ' exists only in the working-tree _config.yml (not committed at HEAD); publish.sh does not commit _config.yml, so it would stay behind when the report is pushed: commit _config.yml first, or put `sitemap: false` in the front matter' }
      : { status: 'NOT CHECKED', text: label + ': the sitemap exclusion for ' + relPath + ' is in _config.yml on disk, but ' + 'the repo is not a git work tree, so what a commit carries was not read' });
  }
  else rows.push({ status: 'FAIL', text: label + ': `sitemap: false` missing in ' + relPath + ' (jekyll-sitemap ignores unlisted:; front matter or a _config.yml defaults scope)' });
  return rows;
}

/* The campaign's catalog entry: lines mentioning /reports/<slug>/ must all be comments, and at
   least one must be. A parked block is the comment lines; a live entry is a `report_url:` line that
   is not commented. */
function catalogRows(catalogText, slug) {
  if (catalogText == null) return [{ status: 'NOT CHECKED', text: 'catalog: _data/catalog.yml unreadable' }];
  var needle = '/reports/' + slug + '/';
  var parked = 0, live = 0;
  catalogText.split(/\r?\n/).forEach(function (l) {
    if (l.indexOf(needle) === -1) return;
    if (/^\s*#/.test(l)) parked++;
    else if (/report_url\s*:/.test(l)) live++;
  });
  if (live > 0) return [{ status: 'FAIL', text: 'catalog: a LIVE entry for ' + needle + ' (' + live + ' uncommented report_url line(s)); a preview parks it as a commented block' }];
  if (parked === 0) return [{ status: 'FAIL', text: 'catalog: no parked (commented) entry names ' + needle + '; an omitted entry reads as an undefined state (check-ioc-index.js fails it)' }];
  return [{ status: 'PASS', text: 'catalog: parked as a commented block (' + parked + ' commented line(s) name ' + needle + ', 0 live)' }];
}

/* The one reading of a parked block, shared by the preview check and the go-live flip (golive-flip.js catalog): the block
   around the first commented `report_url` line naming the report, uncommented, with its PENDING GO-LIVE banner dropped.
   Returns { error } or { block, banner, text } where text is the catalog as the flip would write it. */
function uncommentParked(catalogText, slug) {
  var lines = catalogText.split('\n'), needle = '/reports/' + slug + '/';
  var hit = -1;
  lines.forEach(function (l, i) { if (hit === -1 && /^\s*#/.test(l) && /report_url\s*:/.test(l) && l.indexOf(needle) !== -1) hit = i; });
  if (hit === -1) return { error: 'no parked entry names ' + needle };
  var start = hit, end = hit;
  while (start > 0 && /^\s*#\s{2,}\S/.test(lines[start - 1])) start--;
  while (end + 1 < lines.length && /^\s*#\s{2,}\S/.test(lines[end + 1])) end++;
  if (!/^\s*#\s{2}-\s/.test(lines[start])) return { error: 'the parked block around line ' + (hit + 1) + ' does not open on a `#  - title:` line (found: ' + lines[start].trim().slice(0, 80) + ')' };
  var block = lines.slice(start, end + 1).map(function (l) { return l.replace(/^(\s*)#  /, '$1'); });
  // the banner: from a `# ===== PENDING GO-LIVE` line above the block to the `# =====` closer below it
  var bs = start, be = end;
  var up = start - 1;
  while (up >= 0 && /^\s*#/.test(lines[up]) && !/PENDING GO-LIVE/.test(lines[up])) up--;
  var down = end + 1;
  if (up >= 0 && /^\s*#\s*=+.*PENDING GO-LIVE/.test(lines[up]) && down < lines.length && /^\s*#\s*={10,}\s*$/.test(lines[down])) { bs = up; be = down; }
  return { block: block, banner: bs < start ? start - bs + be - end : 0, text: lines.slice(0, bs).concat(block, lines.slice(be + 1)).join('\n') };
}

/* The parked block must uncomment to a catalog that parses and holds the entry: the go-live would otherwise stop on it. */
function parkedYamlRows(catalogText, slug) {
  var u = uncommentParked(catalogText, slug);
  if (u.error) return [{ status: 'FAIL', text: 'catalog: ' + u.error }];
  var yaml;
  try { yaml = require('js-yaml'); } catch (e) { return [{ status: 'NOT CHECKED', text: 'catalog: js-yaml is not installed (run `npm ci` in tools/report-tooling), so the parked block was not parsed' }]; }
  var doc;
  try { doc = yaml.load(u.text); } catch (e) { return [{ status: 'FAIL', text: 'catalog: the parked block does not uncomment to valid YAML: ' + String(e.reason || e.message) + (e.mark ? ' (line ' + (e.mark.line + 1) + ')' : '') }]; }
  var url = '/reports/' + slug + '/';
  var found = ((doc && doc.entries) || []).some(function (x) { return x && x.report_url === url; });
  return [found ? { status: 'PASS', text: 'catalog: the parked block uncomments to valid YAML with its entry under `entries:`' }
    : { status: 'FAIL', text: 'catalog: the parked block does not uncomment to valid YAML holding an entry under `entries:` with report_url ' + url }];
}

function overall(rows) {
  if (rows.some(function (r) { return r.status === 'FAIL'; })) return 'FAIL';
  if (rows.some(function (r) { return r.status === 'NOT CHECKED'; })) return 'NOT CHECKED';
  return 'PASS';
}

/* opts: { repo, slug, vaultRoot (threat-intel-vault, or null) } */
function check(opts) {
  var repo = opts.repo, slug = opts.slug, rows = [];
  var rel = 'reports/' + slug + '/index.md';
  var text = readText(path.join(repo, rel));
  if (text == null) return { status: 'FAIL', rows: [{ status: 'FAIL', text: 'report: ' + rel + ' does not exist in ' + repo }] };
  rows.push({ status: 'PASS', text: 'report: ' + rel + ' exists' });
  var config = readConfig(repo);
  rows = rows.concat(flagRows('report', rel, text, config));

  var fm = frontMatter(text);
  var dp = fmValue(fm, 'detection_page');
  if (!dp) {
    rows.push({ status: 'PASS', text: 'detection file: the report names no detection_page, so none is required (0 detection files checked)' });
  } else {
    var name = dp.replace(/\/+$/, '').split('/').pop().replace(/\.md$/, '');
    var drel = 'hunting-detections/' + name + '.md';
    var dtext = readText(path.join(repo, drel));
    if (dtext == null) rows.push({ status: 'FAIL', text: 'detection file (site): ' + drel + ' named by detection_page does not exist' });
    else rows = rows.concat(flagRows('detection file (site)', drel, dtext, config));
    if (!opts.vaultRoot || !fs.existsSync(opts.vaultRoot)) {
      rows.push({ status: 'NOT CHECKED', text: 'detection file (vault): the vault is not at ' + opts.vaultRoot + ', so its copy of ' + name + '.md was not read' });
    } else {
      var vrel = path.join('hunting-detections', name + '.md');
      var vtext = readText(path.join(opts.vaultRoot, vrel));
      if (vtext == null) rows.push({ status: 'FAIL', text: 'detection file (vault): ' + path.join(opts.vaultRoot, vrel) + ' does not exist (a feed regenerated from the vault publishes whatever the vault copy lacks a flag on)' });
      else rows = rows.concat(flagRows('detection file (vault)', vrel, vtext, null));
    }
  }
  var catalogText = readText(path.join(repo, '_data', 'catalog.yml'));
  var parked = catalogRows(catalogText, slug);
  rows = rows.concat(parked);
  if (parked[0].status === 'PASS') rows = rows.concat(parkedYamlRows(catalogText, slug));
  return { status: overall(rows), rows: rows };
}

/* Step 5's UTA precondition: every UTA-YYYY-NNN the report cites has a row in its vault activity log
   recording this publication. A machine can see the slug in the file; whether the row says the right
   thing is the person's. `slugs` are the names the row may use (site folder and vault folder). */
function checkUtaLog(opts) {
  var rel = 'reports/' + opts.slug + '/index.md';
  var text = readText(path.join(opts.repo, rel));
  if (text == null) return { status: 'FAIL', rows: [{ status: 'FAIL', text: 'report: ' + rel + ' does not exist' }] };
  var cited = {};
  (text.match(/UTA-\d{4}-\d{3}/g) || []).forEach(function (u) { cited[u] = true; });
  var ids = Object.keys(cited).sort();
  if (!ids.length) return { status: 'PASS', rows: [{ status: 'PASS', text: 'UTA activity logs: 0 UTA designation(s) cited in ' + rel + ', nothing to check' }] };
  if (!opts.vaultRoot || !fs.existsSync(opts.vaultRoot)) {
    return { status: 'NOT CHECKED', rows: [{ status: 'NOT CHECKED', text: 'UTA activity logs: ' + ids.length + ' UTA(s) cited, but the vault is not at ' + opts.vaultRoot }] };
  }
  var rows = ids.map(function (u) {
    var f = path.join(opts.vaultRoot, 'threat-actors', u + '.md');
    var t = readText(f);
    if (t == null) return { status: 'NOT CHECKED', text: u + ': ' + f + ' not found' };
    var names = (opts.slugs || [opts.slug]);
    var hit = names.some(function (s) { return s && t.indexOf(s) !== -1; });
    return hit ? { status: 'PASS', text: u + ': its activity log names this publication' }
               : { status: 'FAIL', text: u + ': ' + f + ' never names ' + names.join(' or ') + '; append the Activity Log row for this publication' };
  });
  return { status: overall(rows), rows: rows };
}

module.exports = {
  check: check, checkUtaLog: checkUtaLog, frontMatter: frontMatter, fmValue: fmValue,
  configSitemapFalse: configSitemapFalse, catalogRows: catalogRows, uncommentParked: uncommentParked
};

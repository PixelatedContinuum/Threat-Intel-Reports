#!/usr/bin/env node
'use strict';

/* The mechanical edits of the go-live flip (T-0945 P1), driven by `publish.sh golive`. Each subcommand is one step: it
   edits the files it names, prints one line per decision, and exits 0 PASS, 1 FAIL, 2 NOT CHECKED. It never runs git.

     node lib/golive-flip.js catalog  --repo DIR --slug S
         Uncomment the report's parked catalog block (and drop the PENDING GO-LIVE banner lines that bracket it), after
         reading it against the report front matter: a title that differs is a FAIL (preview-and-go-live.md, "Two things the
         flip list above misses", item 1: the parked block goes stale while the report is edited). Date, severity and cover
         label differences are printed as WARN and left for the person's re-read.
     node lib/golive-flip.js strip    --repo DIR --slug S [--vault-root DIR] [--vault-slug V]
         Remove `unlisted:` and `sitemap: false` from the report and from BOTH copies of the detection file (site and vault),
         and `preview_cover_label` and `preview_severity` from the report (the catalog cover_label takes over). Also from the
         vault copy of the report when it carries them. A missing vault is NOT CHECKED for the vault half.
     node lib/golive-flip.js tlp      --repo DIR --slug S [--vault-root DIR] [--vault-slug V]
         The IOC feed's TLP must read CLEAR (site and vault copy). A metadata.tlp that does not is rewritten to CLEAR
         (preview-and-go-live.md, go-live step 1: "not a question for Joseph"); any other tlp marking in the feed (a
         per-indicator marking) that is not CLEAR is a FAIL, because taking an indicator out is a judgment.
     node lib/golive-flip.js repoint  --repo DIR --slug S [--vault-root DIR] [--vault-slug V]
         Point the report's `ioc_feed:` at the indicator page /ioc-feeds/<slug>/ that generate-ioc-tables.js wrote into
         _data/ioc_tables.yml for the feed (run after generate-ioc-tables.js). The report body's own links are not touched. */

var fs = require('node:fs');
var path = require('node:path');
var PF = require('./preview-files.js');

function arg(name, dflt) { var i = process.argv.indexOf(name); return i === -1 ? dflt : process.argv[i + 1]; }
function read(p) { try { return fs.readFileSync(p, 'utf8'); } catch (e) { return null; } }
function unq(v) { return String(v == null ? '' : v).replace(/\s+#.*$/, '').trim().replace(/^["']|["']$/g, ''); }
function esc(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

var rows = [];
function row(status, text) { rows.push({ status: status, text: text }); console.log(status.padEnd(12) + text); }
function finish(what) {
  var f = rows.filter(function (r) { return r.status === 'FAIL'; }).length;
  var n = rows.filter(function (r) { return r.status === 'NOT CHECKED'; }).length;
  var verdict = f ? 'FAIL' : n ? 'NOT CHECKED' : 'PASS';
  console.log(verdict + '  ' + what + ': ' + rows.length + ' row(s), ' + f + ' FAIL, ' + n + ' NOT CHECKED');
  process.exit(f ? 1 : n ? 2 : 0);
}

/* The front matter block of `text` as { start, end } line indexes (the lines strictly between the two `---`), or null. */
function fmRange(lines) {
  if (!lines.length || lines[0].trim() !== '---') return null;
  for (var i = 1; i < lines.length; i++) if (lines[i].trim() === '---') return { start: 1, end: i };
  return null;
}

/* Remove top-level front matter keys. `onlyFalse` keys are removed only when their value reads false. Returns the removed
   key names, or null when the file has no front matter. */
function stripKeys(text, keys, onlyFalse) {
  var lines = text.split('\n'), r = fmRange(lines);
  if (!r) return null;
  var removed = [], out = [];
  lines.forEach(function (l, i) {
    if (i >= r.start && i < r.end) {
      var m = /^([A-Za-z0-9_]+)\s*:\s*(.*?)\s*$/.exec(l);
      if (m && keys.indexOf(m[1]) !== -1 && (onlyFalse.indexOf(m[1]) === -1 || unq(m[2]) === 'false')) { removed.push(m[1]); return; }
    }
    out.push(l);
  });
  return { text: out.join('\n'), removed: removed };
}

function detectionStem(reportText) {
  var dp = PF.fmValue(PF.frontMatter(reportText), 'detection_page');
  return dp ? dp.replace(/\/+$/, '').split('/').pop().replace(/\.md$/, '') : null;
}

function stripFile(label, file, keys, onlyFalse, required) {
  var t = read(file);
  if (t == null) { row('FAIL', label + ': ' + file + ' does not exist'); return; }
  var r = stripKeys(t, keys, onlyFalse);
  if (!r) { row('FAIL', label + ': no front matter in ' + file); return; }
  if (r.removed.length) fs.writeFileSync(file, r.text);
  var fm = PF.frontMatter(r.text);
  var still = PF.fmValue(fm, 'unlisted') != null || PF.fmValue(fm, 'sitemap') === 'false';
  if (still) row('FAIL', label + ': unlisted or sitemap: false still present in ' + file + ' after the edit');
  else if (required && r.removed.indexOf('unlisted') === -1) row('FAIL', label + ': ' + file + ' carried no `unlisted:` line, so it was not a preview copy');
  else row('PASS', label + ': removed [' + (r.removed.join(', ') || 'nothing') + '] from ' + file);
}

function cmdStrip(repo, slug, vaultRoot, vslug) {
  var rp = path.join(repo, 'reports', slug, 'index.md');
  var rt = read(rp);
  if (rt == null) { row('FAIL', 'report: ' + rp + ' does not exist'); return finish('strip'); }
  var stem = detectionStem(rt);
  stripFile('report (site)', rp, ['unlisted', 'sitemap', 'preview_cover_label', 'preview_severity'], ['sitemap'], true);
  if (stem) stripFile('detection file (site)', path.join(repo, 'hunting-detections', stem + '.md'), ['unlisted', 'sitemap'], ['sitemap'], true);
  else row('PASS', 'detection file (site): the report names no detection_page; 0 detection files to edit');
  if (!vaultRoot || !fs.existsSync(vaultRoot)) {
    row('NOT CHECKED', 'vault: ' + vaultRoot + ' does not exist, so the vault copy of the detection file keeps its flags');
  } else {
    if (stem) stripFile('detection file (vault)', path.join(vaultRoot, 'hunting-detections', stem + '.md'), ['unlisted', 'sitemap'], ['sitemap'], true);
    var vr = path.join(vaultRoot, 'reports', vslug, 'index.md'), vt = read(vr);
    if (vt != null && /^(unlisted|preview_cover_label|preview_severity)\s*:/m.test(PF.frontMatter(vt) || '')) {
      stripFile('report (vault)', vr, ['unlisted', 'sitemap', 'preview_cover_label', 'preview_severity'], ['sitemap'], false);
    }
  }
  finish('strip');
}

/* ---- catalog ---- */
function cmdCatalog(repo, slug) {
  var cp = path.join(repo, '_data', 'catalog.yml');
  var text = read(cp);
  if (text == null) { row('NOT CHECKED', 'catalog: ' + cp + ' unreadable'); return finish('catalog'); }
  var lines = text.split('\n'), needle = '/reports/' + slug + '/';
  var hit = -1;
  lines.forEach(function (l, i) { if (hit === -1 && /^\s*#/.test(l) && /report_url\s*:/.test(l) && l.indexOf(needle) !== -1) hit = i; });
  var live = lines.some(function (l) { return !/^\s*#/.test(l) && /report_url\s*:/.test(l) && l.indexOf(needle) !== -1; });
  if (live) { row('FAIL', 'catalog: a LIVE entry for ' + needle + ' already exists; the report is not a preview'); return finish('catalog'); }
  if (hit === -1) { row('FAIL', 'catalog: no parked entry names ' + needle); return finish('catalog'); }
  var start = hit, end = hit;
  while (start > 0 && /^\s*#\s{2,}\S/.test(lines[start - 1])) start--;
  while (end + 1 < lines.length && /^\s*#\s{2,}\S/.test(lines[end + 1])) end++;
  if (!/^\s*#\s{2}-\s/.test(lines[start])) { row('FAIL', 'catalog: the parked block around line ' + (hit + 1) + ' does not open on a `#  - title:` line (found: ' + lines[start].trim().slice(0, 80) + ')'); return finish('catalog'); }
  var block = lines.slice(start, end + 1).map(function (l) { return l.replace(/^(\s*)#  /, '$1'); });
  var field = function (k) { var m = new RegExp('^\\s*(?:-\\s+)?' + k + '\\s*:\\s*(.*?)\\s*$').exec(block.filter(function (l) { return new RegExp('^\\s*(?:-\\s+)?' + k + '\\s*:').test(l); })[0] || ''); return m ? unq(m[1]) : null; };
  var rrt = read(path.join(repo, 'reports', slug, 'index.md')), fm = PF.frontMatter(rrt);
  var cmp = function (what, cat, rep, hard) {
    if (cat == null) { row(hard ? 'FAIL' : 'WARN', 'catalog ' + what + ': the parked block has no ' + what + ' line'); return; }
    if (rep == null) { row('WARN', 'catalog ' + what + ': the report front matter has no comparable ' + what + ' (catalog reads ' + JSON.stringify(cat) + ')'); return; }
    if (cat === rep) row('PASS', 'catalog ' + what + ' equals the report front matter (' + JSON.stringify(cat) + ')');
    else row(hard ? 'FAIL' : 'WARN', 'catalog ' + what + ' ' + JSON.stringify(cat) + ' differs from the report ' + JSON.stringify(rep) + (hard ? ': the parked block is stale (the card would disagree with its own page); fix the block, then re-run' : ': for the person to re-read'));
  };
  cmp('title', field('title'), unq(PF.fmValue(fm, 'title')), true);
  cmp('date', field('date'), unq(PF.fmValue(fm, 'date')), false);
  cmp('severity', field('severity'), PF.fmValue(fm, 'preview_severity'), false);
  cmp('cover_label', field('cover_label'), PF.fmValue(fm, 'preview_cover_label'), false);
  if (rows.some(function (r) { return r.status === 'FAIL'; })) return finish('catalog');
  // the banner: from a `# ===== PENDING GO-LIVE` line above the block to the `# =====` closer below it
  var bs = start, be = end;
  var up = start - 1;
  while (up >= 0 && /^\s*#/.test(lines[up]) && !/PENDING GO-LIVE/.test(lines[up])) up--;
  var down = end + 1;
  if (up >= 0 && /^\s*#\s*=+.*PENDING GO-LIVE/.test(lines[up]) && down < lines.length && /^\s*#\s*={10,}\s*$/.test(lines[down])) { bs = up; be = down; }
  var out = lines.slice(0, bs).concat(bs < start ? [] : [], block, lines.slice(be + 1));
  fs.writeFileSync(cp, out.join('\n'));
  row('PASS', 'catalog: uncommented ' + block.length + ' line(s) of the parked block' + (bs < start ? ' and removed the ' + (start - bs + be - end) + ' banner line(s) around it' : ' (no PENDING GO-LIVE banner found around it: left as is)') + ' in ' + cp);
  // confirm it now reads as a live entry
  var again = PF.catalogRows(out.join('\n'), slug);
  if (again[0].status === 'FAIL' && /LIVE entry/.test(again[0].text)) row('PASS', 'catalog: the entry is now live (1 uncommented report_url line)');
  else row('FAIL', 'catalog: after the edit the entry does not read as live: ' + again[0].text);
  finish('catalog');
}

/* ---- tlp ---- */
function tlpName(v) { return String(v).replace(/^TLP:/i, '').trim().toUpperCase(); }
function feedPath(repo, slug) {
  var ioc = PF.fmValue(PF.frontMatter(read(path.join(repo, 'reports', slug, 'index.md'))), 'ioc_feed');
  if (!ioc || !/\.json$/.test(ioc)) return null;
  return ioc.split('/').pop();
}
function tlpFile(label, file, want) {
  var t = read(file);
  if (t == null) { row('FAIL', label + ': ' + file + ' does not exist'); return; }
  var all = [], re = /"tlp"\s*:\s*"([^"]*)"/gi, m;
  while ((m = re.exec(t))) all.push({ idx: m.index, val: m[1], full: m[0] });
  if (!all.length) { row('NOT CHECKED', label + ': ' + file + ' carries no "tlp" marking at all, so there is nothing to confirm reads CLEAR'); return; }
  var meta = null; try { meta = JSON.parse(t).metadata; } catch (e) { row('FAIL', label + ': ' + file + ' is not valid JSON (' + e.message + ')'); return; }
  var others = all.filter(function (a, i) { return i > 0 || !(meta && typeof meta.tlp === 'string' && a.val === meta.tlp); });
  var badOthers = others.filter(function (a) { return tlpName(a.val) !== 'CLEAR'; });
  if (badOthers.length) { row('FAIL', label + ': ' + badOthers.length + ' tlp marking(s) other than metadata.tlp do not read CLEAR (' + badOthers.map(function (a) { return a.val; }).join(', ') + ') in ' + file + '; a per-indicator marking is a judgment: take the indicator out or fix it by hand (go-live step 1)'); return; }
  if (!meta || typeof meta.tlp !== 'string') { row('NOT CHECKED', label + ': ' + file + ' has tlp markings but no metadata.tlp string to read'); return; }
  if (tlpName(meta.tlp) === 'CLEAR') { row('PASS', label + ': metadata.tlp reads ' + meta.tlp + ' (' + all.length + ' tlp marking(s) in the file, all CLEAR)'); return; }
  var first = all[0];
  fs.writeFileSync(file, t.slice(0, first.idx) + '"tlp": "' + want + '"' + t.slice(first.idx + first.full.length));
  row('PASS', label + ': metadata.tlp read ' + JSON.stringify(meta.tlp) + ', set to ' + JSON.stringify(want) + ' in ' + file + ' (a public page is CLEAR by definition: go-live step 1)');
}
function cmdTlp(repo, slug, vaultRoot, vslug) {
  var f = feedPath(repo, slug);
  if (!f) { row('NOT CHECKED', 'ioc feed: the report names no ioc_feed .json path (it may already point at an indicator page), so the TLP was not read'); return finish('tlp'); }
  var vf = vaultRoot ? read(path.join(vaultRoot, 'ioc-feeds', f)) : null;
  var want = 'CLEAR';
  if (vf) { var vm = /"tlp"\s*:\s*"((?:TLP:)?CLEAR)"/i.exec(vf); if (vm) want = vm[1]; }
  tlpFile('IOC feed (site)', path.join(repo, 'ioc-feeds', f), want);
  if (!vaultRoot || !fs.existsSync(path.join(vaultRoot, 'ioc-feeds', f))) row('NOT CHECKED', 'IOC feed (vault): ' + (vaultRoot || '(no vault)') + '/ioc-feeds/' + f + ' not found, so its TLP was not read');
  else tlpFile('IOC feed (vault)', path.join(vaultRoot, 'ioc-feeds', f), want);
  finish('tlp');
}

/* ---- repoint ---- */
/* mirror a front matter value onto the vault copy of the report (T-1017): the vault gates read the buttons the site copy has.
   Same convention as strip and tlp: a vault that is absent, or a vault report that is absent, is a NOT CHECKED row for the vault half. */
function mirrorVault(label, vaultRoot, vslug, key, value) {
  var vr = vaultRoot ? path.join(vaultRoot, 'reports', vslug, 'index.md') : null;
  if (!vaultRoot || !fs.existsSync(vaultRoot)) { row('NOT CHECKED', label + ' (vault): ' + vaultRoot + ' does not exist, so the vault copy of the report keeps its ' + key); return; }
  var vt = read(vr);
  if (vt == null) { row('NOT CHECKED', label + ' (vault): ' + vr + ' does not exist, so the vault copy of the report was not given ' + key + ': ' + value); return; }
  var lines = vt.split('\n'), r = fmRange(lines);
  if (!r) { row('FAIL', label + ' (vault): no front matter in ' + vr); return; }
  var done = false;
  for (var i = r.start; i < r.end; i++) {
    var mm = new RegExp('^(' + key + '\\s*:\\s*)(\\S+)(.*)$').exec(lines[i]);
    if (mm) { lines[i] = mm[1] + value + mm[3]; done = true; break; }
  }
  if (!done) lines.splice(r.end, 0, key + ': ' + value);
  fs.writeFileSync(vr, lines.join('\n'));
  row('PASS', label + ' (vault): ' + key + ' ' + (done ? 'set' : 'added') + ' to ' + value + ' in ' + vr);
}

function cmdRepoint(repo, slug, vaultRoot, vslug) {
  var rp = path.join(repo, 'reports', slug, 'index.md'), t = read(rp);
  if (t == null) { row('FAIL', 'report: ' + rp + ' does not exist'); return finish('repoint'); }
  var cur = PF.fmValue(PF.frontMatter(t), 'ioc_feed');
  if (!cur) { row('PASS', 'ioc_feed: the report names none (a vulnerability research report has no feed); nothing to repoint'); return finish('repoint'); }
  if (!/\.json$/.test(cur)) { row('PASS', 'ioc_feed already points at ' + cur + ' (not a raw .json path): nothing to repoint'); mirrorVault('ioc_feed', vaultRoot, vslug, 'ioc_feed', cur); return finish('repoint'); }
  var key = cur.split('/').pop();
  var tables = read(path.join(repo, '_data', 'ioc_tables.yml'));
  if (tables == null) { row('NOT CHECKED', 'ioc_feed: _data/ioc_tables.yml unreadable, so the indicator page was not looked up'); return finish('repoint'); }
  // an entry's key is the feed name with or without .json (both exist in the file), so find the entry by its feed_url line,
  // falling back to the key; its page_url is the next page_url line inside the entry
  var chunks = tables.split(/^(?=")/m), m = null;
  chunks.forEach(function (c) {
    if (m) return;
    var byUrl = c.indexOf('feed_url: "' + cur + '"') !== -1, byKey = c.indexOf('"' + key + '":') === 0;
    var pm = /^\s+page_url:\s*"([^"]+)"/m.exec(c);
    if ((byUrl || byKey) && pm) m = pm;
  });
  if (!m) { row('FAIL', 'ioc_feed: _data/ioc_tables.yml has no entry with feed_url ' + cur + ' (generate-ioc-tables.js skips an unpublished feed: is the catalog entry live?)'); return finish('repoint'); }
  var re = /^(ioc_feed\s*:\s*)(.*)$/m;
  var lines = t.split('\n'), r = fmRange(lines), done = false;
  for (var i = r.start; i < r.end; i++) {
    var mm = /^(ioc_feed\s*:\s*)(\S+)(.*)$/.exec(lines[i]);
    if (mm) { lines[i] = mm[1] + m[1] + mm[3]; done = true; break; }
  }
  if (!done) { row('FAIL', 'ioc_feed: no ioc_feed line to edit in ' + rp); return finish('repoint'); }
  fs.writeFileSync(rp, lines.join('\n'));
  row('PASS', 'ioc_feed: ' + cur + ' -> ' + m[1] + ' in ' + rp);
  void re;
  mirrorVault('ioc_feed', vaultRoot, vslug, 'ioc_feed', m[1]);
  finish('repoint');
}

var cmd = process.argv[2];
var repo = arg('--repo', null), slug = arg('--slug', null);
if (!cmd || !repo || !slug || ['catalog', 'strip', 'tlp', 'repoint'].indexOf(cmd) === -1) {
  console.log('NOT CHECKED  usage: node lib/golive-flip.js catalog|strip|tlp|repoint --repo DIR --slug S [--vault-root DIR] [--vault-slug V]');
  process.exit(2);
}
repo = path.resolve(repo);
var vroot = arg('--vault-root', null), vslug = arg('--vault-slug', slug);
if (cmd === 'catalog') cmdCatalog(repo, slug);
else if (cmd === 'strip') cmdStrip(repo, slug, vroot, vslug);
else if (cmd === 'tlp') cmdTlp(repo, slug, vroot, vslug);
else cmdRepoint(repo, slug, vroot, vslug);

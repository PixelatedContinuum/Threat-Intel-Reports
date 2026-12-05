#!/usr/bin/env node
'use strict';

/* Writes the go-live request of `publish.sh golive` (T-0945 P1): the file of preview-and-go-live.md, "The go-live request is a
   file", filled in from the run. It reads steps.tsv, the two repos (local refs only: no fetch, no network) and the vault, and
   writes <out>/go-live-request.md and <out>/golive.json (the receipt's `golive` block).

   It writes NO `Approved:` line: that line is Joseph's go, added by the lead as the last line when he gives it
   (check_golive_approval.py reads it). It writes the `Repo: <name>  branch: <b>  sha: <hex>` lines only when the run is READY
   (every step PASS or an informational NOT CHECKED, both repos on main, the commits made); a run that stopped writes the
   request marked NOT READY with no Repo line, so a late `Approved:` line on it still fails the gate.

     node lib/golive-request.js --out DIR --slug S --vault-slug V --repo DIR --stix DIR --wf DIR --vault-root DIR --steps TSV
         --overall N --site-base SHA --stix-base SHA --site-url URL --run-dir DIR [--site-changed FILE] [--wf-changed FILE]
   Exit 0 written, 2 could not be written. */

var fs = require('node:fs');
var path = require('node:path');
var cp = require('node:child_process');
var PF = require('./preview-files.js');

var A = {};
process.argv.slice(2).forEach(function (a, i, all) { if (/^--/.test(a)) A[a.slice(2)] = all[i + 1]; });
function need(k) { if (!A[k]) { console.error('NOT CHECKED  golive-request: missing --' + k); process.exit(2); } return A[k]; }
var OUT = need('out'), SLUG = need('slug'), VSLUG = A['vault-slug'] || SLUG, REPO = need('repo'), STIX = need('stix'), WF = need('wf');
var VROOT = need('vault-root'), STEPS = need('steps'), OVERALL = Number(A.overall || 0), SITE_URL = (A['site-url'] || '').replace(/\/+$/, '');

function read(p) { try { return fs.readFileSync(p, 'utf8'); } catch (e) { return null; } }
function git(dir, args) { var r = cp.spawnSync('git', ['-C', dir].concat(args), { encoding: 'utf8' }); return r.status === 0 ? r.stdout.trim() : null; }
function lines(p) { var t = read(p); return t ? t.split('\n').filter(Boolean) : []; }

var steps = lines(STEPS).map(function (l) { var f = l.split('\t'); return { id: f[0], verdict: f[1], exit: f[2], last: f[3] || '', changed: f[4] || '', info: f[5] === '1' }; });
var blocking = steps.filter(function (s) { return (s.verdict === 'FAIL' || s.verdict === 'NOT CHECKED') && !s.info; });
var siteHead = git(REPO, ['rev-parse', 'HEAD']), stixHead = git(STIX, ['rev-parse', 'HEAD']);
var siteBranch = git(REPO, ['rev-parse', '--abbrev-ref', 'HEAD']), stixBranch = git(STIX, ['rev-parse', '--abbrev-ref', 'HEAD']);
var siteCommitStep = steps.filter(function (s) { return s.id === '7-site-commit'; })[0];
var stixCommitStep = steps.filter(function (s) { return s.id === '7-stix-commit'; })[0];
var stixNA = !!stixCommitStep && stixCommitStep.verdict === 'NOT APPLICABLE';
/* ---- the outgoing range: everything a push would send, not only this run's commits ---- */
/* The range is counted against the push DESTINATION, never against whatever `@{u}` is configured (T-1034): the go-live push
   sends `main` to <remote>/main (HL_PUSH_REMOTE, default origin; preview-and-go-live.md flip step 7). A branch tracking anything
   else (local `main`, another remote) would list a range that is empty or wrong while the request reads READY. A configured
   upstream that differs is named in the request; a missing <remote>/main ref leaves the range NOT CHECKED (NOT READY). */
var PUSH_REMOTE = process.env.HL_PUSH_REMOTE || 'origin', PUSH_BRANCH = 'main';
function upstreamOf(dir) { // the short name for the request; ranges use the full ref, so a tag or branch named origin/main cannot shadow it
  var dest = PUSH_REMOTE + '/' + PUSH_BRANCH;
  return git(dir, ['rev-parse', '--verify', '-q', 'refs/remotes/' + dest + '^{commit}']) ? dest : null;
}
function configuredUpstream(dir) { return git(dir, ['rev-parse', '--abbrev-ref', '--symbolic-full-name', '@{u}']); }
function commitInfo(dir, sha) {
  return { sha: sha, subject: git(dir, ['log', '-1', '--format=%s', sha]),
    files: (git(dir, ['show', '--name-status', '--format=', sha]) || '').split('\n').filter(Boolean) };
}
function outgoing(dir, branch, base) {
  var up = upstreamOf(dir), conf = configuredUpstream(dir);
  if (!up) return { ok: false, upstream: null, configured: conf, all: [], before: [], union: [] };
  var revs = git(dir, ['rev-list', '--reverse', 'refs/remotes/' + up + '..HEAD']);
  if (revs == null) return { ok: false, upstream: up, configured: conf, all: [], before: [], union: [] };
  var all = revs.split('\n').filter(Boolean).map(function (sha) { return commitInfo(dir, sha); });
  var mine = {};
  (base ? (git(dir, ['rev-list', base + '..HEAD']) || '').split('\n').filter(Boolean) : []).forEach(function (x) { mine[x] = true; });
  var before = all.filter(function (c) { return !mine[c.sha]; });
  var seen = {}, union = [];
  all.forEach(function (c) { c.files.forEach(function (f) { var q = f.split('\t').pop(); if (!seen[q]) { seen[q] = true; union.push(q); } }); });
  return { ok: true, upstream: up, configured: conf, all: all, before: before, union: union.sort() };
}
var siteOut = outgoing(REPO, siteBranch, A['site-base']), stixOut = outgoing(STIX, stixBranch, A['stix-base']);
var READY = OVERALL === 0 && !blocking.length && !!siteCommitStep && siteCommitStep.verdict === 'PASS' && !!stixCommitStep &&
  (stixCommitStep.verdict === 'PASS' || stixNA) && siteBranch === 'main' && (stixNA || stixBranch === 'main') && !!siteHead && (stixNA || !!stixHead) &&
  siteOut.ok && (stixNA || stixOut.ok);

/* ---- the vault record: review verdict, Stage 6.8 ---- */
var rdir = path.join(VROOT, 'research', VSLUG);
var review = (function () {
  var j = read(path.join(rdir, 'review-result.json'));
  if (j == null) {
    var fb = path.join(VROOT, 'reports', VSLUG, 'review-feedback.md');
    return 'NOT CHECKED: no ' + path.join(rdir, 'review-result.json') + ' (the reviewer\'s verdict file)' +
      (fs.existsSync(fb) ? '; the reviewer\'s notes exist at ' + fb + ' but carry no machine-read verdict, so the verdict was not read' : '; no review-feedback.md either');
  }
  try { var o = JSON.parse(j); return 'decision ' + (o.decision || o.verdict || '(none)') + ', quality_score ' + (o.quality_score == null ? '(none)' : o.quality_score) + '  [' + path.join(rdir, 'review-result.json') + ']'; }
  catch (e) { return 'NOT CHECKED: ' + path.join(rdir, 'review-result.json') + ' is not readable JSON (' + e.message + ')'; }
})();
/* What an approving last verdict is: ported from .claude/skills/investigation-conductor/exits.toml, unit.publish item U7 (`final` and
   `final_ok`, read by .claude/scripts/exitcheck.py: the LAST `final` match's group 1, stripped of " *_\t", must match `final_ok`
   from its start). Keep the two in step with U7 (T-0957 D2). Python's (?mi) is the m and i flags here; the numbered groups and
   backreferences (\1 review_<hex>, \2 run-log path) keep their numbers. */
var ADV_FINAL = /^(?:#{1,4}[ \t]*(?:final |report |overall )?(?:verdict|resolution)[ \t]*\n+|[ \t>*#_-]*(?:final |report |overall )?(?:verdict|resolution)[ \t]*:)[ \t*_]*([^\n]*)/gmi;
var ADV_FINAL_OK = /^(?:(?:PASS|APPROVED?|RESOLVED|READY)\b|SETTLED BY LEAD after (review_[0-9a-f]{16}) and (?!\1\b)review_[0-9a-f]{16}\b|SETTLED BY LEAD after (tasks\/runs\/[^\s*`]+\/review\/[^\s*`\/]+\.run\.log)(?![\w.\/-]) and (?!\2(?![\w.\/-]))tasks\/runs\/[^\s*`]+\/review\/[^\s*`\/]+\.run\.log(?![\w.\/-]))/i;
var ADV_TODO = 'Run report-workflow Stage 6.8 (references/stage6.8-adversarial-pass.md) on the report as it will go live, including a report previewed before Stage 6.8 existed (T-0957 D1), so that research/' + VSLUG + '/stage6.8-adversarial-pass*.md ends in an approving Verdict (PASS, approved, resolved, ready, or SETTLED BY LEAD after two different review run logs); then re-run the driver.';
var adv = (function () {
  var files = [];
  try { files = fs.readdirSync(rdir).filter(function (f) { return /^stage6\.8-adversarial-pass.*\.md$/.test(f); }).sort(); } catch (e) { files = []; }
  if (!files.length) return { path: 'NOT CHECKED: no ' + path.join(rdir, 'stage6.8-adversarial-pass*.md') + ' exists', verdict: 'NOT CHECKED (no record to read)', approved: false,
    reason: 'no stage6.8-adversarial-pass*.md record exists in ' + rdir + ' (the pre-send adversarial pass has not run). ' + ADV_TODO };
  // the newest record as U7 chooses it (exitcheck.py `latest`: mtime, then name), never the last by name alone:
  // `-pass.md` sorts after `-pass-r2.md`, so by name an older unsuffixed round would outrank round 2
  files = files.map(function (f) { var t = 0; try { t = fs.statSync(path.join(rdir, f)).mtimeMs; } catch (e) {} return { f: f, t: t }; })
    .sort(function (a, b) { return a.t - b.t || (a.f < b.f ? -1 : a.f > b.f ? 1 : 0); }).map(function (x) { return x.f; });
  var rel = path.join(rdir, files[files.length - 1]);
  var text = read(rel) || '';
  var v = text.split('\n').filter(function (l) { return /^\**\s*Verdict\s*:/i.test(l.trim()); });
  var fin = []; text.replace(ADV_FINAL, function (m, g1) { fin.push(g1.replace(/^[ *_\t]+|[ *_\t]+$/g, '')); return m; });
  var approved = fin.length > 0 && ADV_FINAL_OK.test(fin[fin.length - 1]);
  var reason = approved ? null : (fin.length
    ? 'the newest Stage 6.8 record ' + rel + ' has a last Verdict line that does not approve (' + JSON.stringify(fin[fin.length - 1].slice(0, 80)) + '); an earlier approval does not stand. ' + ADV_TODO
    : 'the newest Stage 6.8 record ' + rel + ' has no Verdict line. ' + ADV_TODO);
  return { path: rel + (files.length > 1 ? '  (' + files.length + ' records; the newest by mtime, then name, as U7 reads them)' : ''),
    verdict: v.length ? v.map(function (l) { return l.trim(); }).join('  |  ') : 'NOT CHECKED: the record has no `Verdict:` line', approved: approved, reason: reason };
})();

/* D2 (T-0957): no approving Stage 6.8 record makes the request NOT READY, like any other blocker (U7 would only refuse the ledger line after the push). */
var READY_BASE = READY;
if (!adv.approved) READY = false;
if (!adv.approved) console.error('NOT CHECKED  golive-request: Stage 6.8: ' + adv.reason);

/* ---- commits and files ---- */
function commitsOf(dir, base) {
  if (!base) return [];
  var revs = git(dir, ['rev-list', '--reverse', base + '..HEAD']);
  return (revs ? revs.split('\n').filter(Boolean) : []).map(function (sha) {
    var subj = git(dir, ['log', '-1', '--format=%s', sha]);
    var files = (git(dir, ['show', '--name-status', '--format=', sha]) || '').split('\n').filter(Boolean);
    return { sha: sha, subject: subj, files: files };
  });
}
var siteCommits = commitsOf(REPO, A['site-base']), stixCommits = commitsOf(STIX, A['stix-base']);

/* ---- URLs ---- */
function urlFor(p) {
  var m;
  if ((m = /^reports\/([^/]+)\/index\.md$/.exec(p))) return '/reports/' + m[1] + '/';
  if ((m = /^(techniques|families|actors|ioc-feeds)\/([^/]+)\/index\.md$/.exec(p))) return '/' + m[1] + '/' + m[2] + '/';
  if ((m = /^hunting-detections\/(.+)\.md$/.exec(p))) return '/hunting-detections/' + m[1] + '/ (the permalink in its front matter decides)';
  if (/^(stix|feeds|assets)\//.test(p)) return '/' + p;
  return null;
}
var urls = {};
siteOut.union.forEach(function (p) { var u = urlFor(p); if (u) urls[u] = true; });
siteCommits.forEach(function (c) { c.files.forEach(function (f) { var p = f.split('\t').pop(); var u = urlFor(p); if (u) urls[u] = true; }); });
var reachable = Object.keys(urls).sort();
var listings = ['/reports/', '/hunting-detections/', '/ioc-feeds/', '/feed.xml (Atom)', '/ (home "Latest")', '/stix/ (the public bundle listing)'];

/* ---- catalog re-read table ---- */
var rep = read(path.join(REPO, 'reports', SLUG, 'index.md')) || '';
var fm = PF.frontMatter(rep);
var catalog = read(path.join(REPO, '_data', 'catalog.yml')) || '';
function catEntry() {
  var L = catalog.split('\n'), i = L.findIndex(function (l) { return !/^\s*#/.test(l) && l.indexOf('/reports/' + SLUG + '/') !== -1; });
  if (i === -1) return null;
  var s = i; while (s > 0 && !/^\s*-\s/.test(L[s])) s--;
  var e = i + 1; while (e < L.length && /^\s{4}\S/.test(L[e])) e++;
  return L.slice(s, e).join('\n');
}
var entry = catEntry();

var o = [];
function p(s) { o.push(s === undefined ? '' : s); }
p('# Go-live request: ' + SLUG);
p();
p(READY
  ? 'Status: READY FOR HIS GO. Both commits exist locally; nothing was pushed by the driver. The go is Joseph\'s, recorded by the lead as the last line of this file.'
  : READY_BASE ? 'Status: NOT READY. Every step passed and both commits exist locally, but the Stage 6.8 adversarial pass does not approve: ' + adv.reason + ' There is no `Repo:` line below on purpose: a request without one cannot be approved.'
  : 'Status: NOT READY. The run did not reach both local commits with every step passing (' +
    (blocking.length ? 'stopped or incomplete at: ' + blocking.map(function (s) { return s.id + ' ' + s.verdict; }).join(', ') : 'overall exit ' + OVERALL) +
    (!blocking.length && OVERALL === 0 && (!siteOut.ok || (!stixNA && !stixOut.ok)) ? '; the push destination ref ' + PUSH_REMOTE + '/' + PUSH_BRANCH + ' does not resolve for ' + [!siteOut.ok ? 'Threat-Intel-Reports' : '', (!stixNA && !stixOut.ok) ? 'hunters-ledger-stix' : ''].filter(Boolean).join(' and ') + ', so what a push would send is NOT CHECKED' : '') +
    ')' + (adv.approved ? '' : '; also, Stage 6.8: ' + adv.reason) + '. There is no `Repo:` line below on purpose: a request without one cannot be approved.');
p();
p('- **Mode:** go-live (the flip of an unlisted preview into the listings); local commits only, produced by `publish.sh golive`. The public `/stix/` copy is part of this go.');
p('- **Slug:** ' + SLUG + '  (vault slug ' + VSLUG + ')');
p('- **Run folder:** ' + OUT + '  (steps.log, steps/<id>.txt, receipt.json, golive.json)');
p('- **Generated:** ' + new Date().toISOString());
p();
p('## Review verdict and the Stage 6.8 record');
p();
p('- Review verdict: ' + review);
p('- Stage 6.8 adversarial-pass record: ' + adv.path);
p('- Its Verdict line: ' + adv.verdict);
p();
p('## Repositories, branches and the local SHAs to be pushed');
p();
p('The line format below is read by `.claude/scripts/check_golive_approval.py`. Before pushing, check that each branch head still equals the SHA written here; if it does not, this approval does not cover it.');
p();
if (READY) {
  p('Repo: Threat-Intel-Reports  branch: ' + siteBranch + '  sha: ' + siteHead);
  if (!stixNA) p('Repo: hunters-ledger-stix  branch: ' + stixBranch + '  sha: ' + stixHead);
} else {
  p('(no Repo line: the run is not ready)');
}
p();
function rangeLine(name, dir, out, mine, extra) {
  if (!out.ok) {
    p('- Outgoing range (' + name + '): NOT CHECKED: the push destination ref `' + PUSH_REMOTE + '/' + PUSH_BRANCH + '` does not resolve in ' + dir + ', so what a push would send cannot be listed (a configured `@{u}` is never used in its place). The request is NOT READY until the ref exists (no fetch was made by the driver).');
    if (out.configured && out.configured !== PUSH_REMOTE + '/' + PUSH_BRANCH) p('  - The configured upstream `' + out.configured + '` is not the push destination `' + PUSH_REMOTE + '/' + PUSH_BRANCH + '`, and was not used.');
    return;
  }
  p('- Outgoing range (' + name + '), ' + out.upstream + '..HEAD: ' + out.all.length + ' commit(s), ' + out.union.length + ' file(s) changed in all, of which ' + mine.length + ' commit(s) made by this run and ' + out.before.length + ' made before it (' + dir + '; the local ' + out.upstream + ' ref, no fetch was made).' + (extra || ''));
  if (out.configured && out.configured !== out.upstream) p('  - The configured upstream `' + out.configured + '` is not the push destination `' + out.upstream + '`; the range above is counted against the destination, which is what the push sends to.');
}
rangeLine('Threat-Intel-Reports', REPO, siteOut, siteCommits);
rangeLine('hunters-ledger-stix', STIX, stixOut, stixCommits,
  stixCommits.length === 0 ? ' The regenerated bundle was byte-identical to the one already committed, so this run added no STIX commit; the SHA above is the existing head.' : '');
p();
p('## Files in each commit');
p();
[['Threat-Intel-Reports', siteCommits], ['hunters-ledger-stix', stixCommits]].forEach(function (pair) {
  p('### ' + pair[0]);
  if (!pair[1].length) p('(no commit by this run)');
  pair[1].forEach(function (c) { p('- ' + c.sha.slice(0, 12) + ' "' + c.subject + '": ' + c.files.length + ' file(s)'); c.files.forEach(function (f) { p('  - ' + f.replace('\t', ' ')); }); });
  p();
});
p('## Also goes out with this push: commits made before this run');
p();
[['Threat-Intel-Reports', siteOut], ['hunters-ledger-stix', stixOut]].forEach(function (pair) {
  var out = pair[1];
  if (pair[0] === 'hunters-ledger-stix' && stixNA) { p('### ' + pair[0]); p('(not applicable: no STIX repo is written for this report)'); p(); return; }
  p('### ' + pair[0]);
  if (!out.ok) { p('NOT CHECKED: the push destination ref ' + PUSH_REMOTE + '/' + PUSH_BRANCH + ' does not resolve, so the commits a push would send are unknown.'); p(); return; }
  p('Also goes out with this push: ' + out.before.length + ' commit(s) made before this run (' + pair[0] + ').');
  out.before.forEach(function (c) { p('- ' + c.sha.slice(0, 12) + ' "' + c.subject + '": ' + c.files.length + ' file(s)'); c.files.forEach(function (f) { p('  - ' + f.replace('\t', ' ')); }); });
  p('Union of files changed over the whole outgoing range (' + out.upstream + '..HEAD, ' + out.union.length + ' file(s)):');
  out.union.forEach(function (f) { p('  - ' + f); });
  p();
});
var wfc = lines(A['wf-changed'] || '/nonexistent');
p('### Edited in the workflow repo and NOT committed by the driver');
if (wfc.length) { wfc.forEach(function (f) { p('- ' + f); }); p('Commit these by path under the go-live task (`git commit --only <path>`); the vault detection copy and the vault IOC feed are the flip\'s edits to the authored record, and `sid-map.json` is what the Suricata generator assigned.'); }
else p('(none seen, or the workflow root is not a git tree: NOT CHECKED)');
p();
p('## Gates and their results (this run)');
p();
p('| step | verdict | exit | last line |');
p('|---|---|---|---|');
steps.forEach(function (s) { p('| ' + s.id + ' | ' + s.verdict + (s.info ? ' (informational: does not stop the run)' : '') + ' | ' + s.exit + ' | ' + s.last.replace(/\|/g, '/').slice(0, 160) + ' |'); });
p();
var cnt = function (v) { return steps.filter(function (s) { return s.verdict === v; }).length; };
p('Denominator: ' + steps.length + ' step(s) recorded: ' + cnt('PASS') + ' PASS, ' + cnt('FAIL') + ' FAIL, ' + cnt('NOT CHECKED') + ' NOT CHECKED, ' + cnt('NOT APPLICABLE') + ' NOT APPLICABLE.');
p();
p('## What becomes reachable, and at which URLs (once pushed and built)');
p();
reachable.forEach(function (u) { p('- ' + SITE_URL + u); });
if (!reachable.length) p('- (none derived: no committed path maps to a URL; NOT CHECKED)');
p('- and the listings that read the catalog entry: ' + listings.join('; '));
p();
p('## Rollback');
p();
p('- **Before any push:** nothing left this machine. In each repo, `git -C <repo> reset --hard <base>` returns it to its state before the run (site base ' + (A['site-base'] || '?') + ', STIX base ' + (A['stix-base'] || '?') + '). Never on a tree that holds other uncommitted work: check `git status` first.');
p('- **After a push:** `git revert <sha>` in each repo and a push of the revert; then re-check that the report is unlisted again (noindex, absent from the feed, listing and sitemap) and that `/stix/' + SLUG + '.json` answers 404 (preview-and-go-live.md, "Verify the preview is unlisted").');
p('- The workflow-repo edits above: `git checkout -- <path>` each one.');
p();
p('## NOT CHECKED (the driver does not claim these)');
p();
var nc = steps.filter(function (s) { return s.verdict === 'NOT CHECKED'; });
nc.forEach(function (s) { p('- ' + s.id + ': ' + s.last); });
[
  'SOC groups of `verify_detection_alignment.py` (the driver runs `--offline`; the Elastic and Velociraptor alignment was not run)',
  '`npm test` for the site (not a driver step)',
  'every post-push check: Pages build, the unlisted/listed live check, `check-tabs.js` against the live URL, `verify:browser:report` (these need the push)',
  'the wire and downloads browser surfaces (`verify-surfaces.md`)',
  'Step 5a `case_ledger.py append --event published --approval <this file>` (after the push)',
  'sponsor-gated items and the announcement (`sponsor-deployment`, `report-announcements`): not run',
  'whether anything in the report should stay hidden for a reason no script reads (victim handling beyond `check_victim_naming.py`)'
].forEach(function (t) { p('- ' + t); });
p();
p('## A person must judge (no script can)');
p();
p('- [ ] **Catalog entry, re-read against the report front matter** (preview-and-go-live.md, "Two things the flip list above misses", 1). The driver compares title mechanically and stops on a difference; the rest is yours:');
p('  - report title: ' + JSON.stringify((PF.fmValue(fm, 'title') || '').replace(/^["']|["']$/g, '')) + '; date: ' + (PF.fmValue(fm, 'date') || '(none)') + '; category: ' + (PF.fmValue(fm, 'category') || '(none)'));
p('  - the live catalog entry now reads:');
(entry ? entry.split('\n') : ['(not found live in _data/catalog.yml)']).forEach(function (l) { p('    ' + l); });
p('- [ ] **Social card**: open `assets/images/cards/' + SLUG + '.png` and look at it (title fits, severity colour right, no clipped text). The driver generated it and cannot see it.');
p('- [ ] **The actor entry**: a UTA this report assigns or references needs its `_data/actors.yml` entry written from the published report (Step 4f); `check-actors.js` passed or stopped the run, but whether the summary says what the report says is a read.');
p('- [ ] **The family vocabulary**: labels listed under `unmapped` in `_data/family_index.yml` are a deliberate decision (Step 4g), not a failure.');
p('- [ ] **The TLP**: if the driver rewrote a feed\'s `metadata.tlp` to CLEAR (see the 2-tlp-clear row), read that nothing in the feed should stay stricter; if it should not be public, it comes out of the feed (go-live step 1).');
p('- [ ] **The Suricata lint report** (`Projects/detection-feeds/out/lint-report.txt`), if the 4d step printed one: an excluded flood-risk rule is a decision.');
p('- [ ] **Sponsors**: run `check_sponsor_interests.py --slug ' + SLUG + '` again once the page is public and write to any matching sponsor (post-publish-steps.md, Step 5c).');
p('- [ ] **His go** and the date and his words as the `Approved:` line, last line of this file, nothing after it. Then push only the SHAs above, each branch head equal to its SHA.');
var textOut = o.join('\n') + '\n';
if (/^Approved:/m.test(textOut)) { console.error('NOT CHECKED  golive-request: the generated text contains an Approved line; refusing to write'); process.exit(2); }
try {
  fs.mkdirSync(OUT, { recursive: true });
  fs.writeFileSync(path.join(OUT, 'go-live-request.md'), textOut);
  fs.writeFileSync(path.join(OUT, 'golive.json'), JSON.stringify({
    ready: READY, request: path.join(OUT, 'go-live-request.md'),
    site: { path: REPO, branch: siteBranch, base: A['site-base'] || null, head: siteHead, upstream: siteOut.upstream, configured_upstream: siteOut.configured || null, outgoing: siteOut.ok ? siteOut.all.length : null, before_run: siteOut.before.map(function (c) { return { sha: c.sha, subject: c.subject, files: c.files.length }; }), commits: siteCommits.map(function (c) { return { sha: c.sha, subject: c.subject, files: c.files.length }; }) },
    stix: { path: STIX, branch: stixBranch, base: A['stix-base'] || null, head: stixHead, upstream: stixOut.upstream, configured_upstream: stixOut.configured || null, outgoing: stixOut.ok ? stixOut.all.length : null, before_run: stixOut.before.map(function (c) { return { sha: c.sha, subject: c.subject, files: c.files.length }; }), commits: stixCommits.map(function (c) { return { sha: c.sha, subject: c.subject, files: c.files.length }; }) },
    review: review, stage_6_8: adv, urls: reachable, workflow_repo_uncommitted: wfc
  }, null, 2) + '\n');
} catch (e) { console.error('NOT CHECKED  golive-request: ' + e.message); process.exit(2); }
console.log((READY ? 'READY' : 'NOT READY') + '  go-live-request.md written (' + o.length + ' lines, ' + (READY ? (stixNA ? '1 Repo line' : '2 Repo lines') : '0 Repo lines') + ', no Approved line): ' + path.join(OUT, 'go-live-request.md') + (adv.approved ? '' : '  [Stage 6.8: ' + adv.reason + ']'));
process.exit(0);

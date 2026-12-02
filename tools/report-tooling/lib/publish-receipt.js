'use strict';

/* The receipt of a report preview run (T-0838 P2): what `publish.sh preview` leaves behind, and
   what tools/git-hooks/prepush.js reads.

   One JSON file with the slug, the sha256 of the bytes that would be pushed (the site copy of the
   report, and of the detection file and IOC feed when they exist), every step's verdict and exit, the
   overall exit, the UTC time and the site HEAD. It is written ONLY at the end of a run, also when the
   run stopped on a FAIL or a NOT CHECKED (overall exit then 1 or 2), so a stop leaves a receipt that
   says why and that the hook refuses.

   Two copies: <out>/receipt.json (the run folder, the record) and
   <git-common-dir>/hl-receipts/<slug>.json (the copy the pre-push hook reads). The second lives
   inside .git, never in the tracked tree: a receipt in a public repo would be a public claim.

   buildReceipt() is pure over its inputs and tested without git; writeReceipt() does the file work. */

var fs = require('node:fs');
var path = require('node:path');
var crypto = require('node:crypto');
var cp = require('node:child_process');

function sha256File(p) {
  try { return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex'); } catch (e) { return null; }
}

function git(repo, args) {
  var r = cp.spawnSync('git', args, { cwd: repo, encoding: 'utf8' });
  return r.status === 0 ? (r.stdout || '').trim() : null;
}

/* `steps.tsv`: one line per step, tab separated: id, verdict, exit, last line, changed files joined
   by a space, and 1 when the step is a NOT CHECKED the person accepted (--accept-victim-not-checked). The driver
   writes it as it goes. A verdict is PASS, FAIL, NOT CHECKED or NOT APPLICABLE (a step that does not apply to the
   report's kind: not counted in steps_run, never a PASS). */
function parseSteps(tsv) {
  return String(tsv || '').split('\n').filter(function (l) { return l.trim(); }).map(function (l) {
    var f = l.split('\t');
    return {
      id: f[0], verdict: f[1], exit: Number(f[2]), last_line: f[3] || '',
      changed_files: (f[4] || '').split(' ').filter(Boolean),
      accepted: f[5] === '1'
    };
  });
}

function frontValue(text, key) {
  var m = /^---\r?\n([\s\S]*?)\r?\n---/.exec(text || '');
  if (!m) return null;
  var re = new RegExp('^' + key + '\\s*:\\s*(.*?)\\s*$', 'm');
  var v = re.exec(m[1]);
  return v ? v[1].replace(/\s+#.*$/, '').replace(/^["']|["']$/g, '') : null;
}

function buildReceipt(o) {
  var steps = o.steps || [];
  var count = function (v) { return steps.filter(function (s) { return s.verdict === v; }).length; };
  var accepted = steps.filter(function (s) { return s.verdict === 'NOT CHECKED' && s.accepted; }).map(function (s) { return s.id; });
  return {
    schema: 1,
    kind: o.kind || 'preview',
    slug: o.slug,
    vault_slug: o.vaultSlug || o.slug,
    report_path: 'reports/' + o.slug + '/index.md',
    report_sha256: o.reportSha || null,
    detection_path: o.detectionPath || null,
    detection_sha256: o.detectionSha || null,
    ioc_feed_path: o.iocPath || null,
    ioc_feed_sha256: o.iocSha || null,
    steps: steps,
    denominator: {
      steps_run: steps.length - count('NOT APPLICABLE'), pass: count('PASS'), fail: count('FAIL'),
      not_checked: count('NOT CHECKED'), not_applicable: count('NOT APPLICABLE')
    },
    accepted_not_checked: accepted,
    keep_going: !!o.keepGoing,
    overall_exit: o.overallExit,
    overall_verdict: o.overallExit === 0 ? (accepted.length ? 'PASS WITH ACCEPTED NOT CHECKED' : 'PASS') : (o.overallExit === 1 ? 'FAIL' : 'NOT CHECKED'),
    utc: o.utc || new Date().toISOString(),
    site_head: o.siteHead || null,
    golive: o.golive || undefined
  };
}

function writeReceipt(o) {
  var repo = o.repo, slug = o.slug;
  var repIdx = path.join(repo, 'reports', slug, 'index.md');
  var text = null;
  try { text = fs.readFileSync(repIdx, 'utf8'); } catch (e) { text = null; }
  var dp = frontValue(text, 'detection_page');
  var ioc = frontValue(text, 'ioc_feed');
  var detRel = dp ? 'hunting-detections/' + dp.replace(/\/+$/, '').split('/').pop().replace(/\.md$/, '') + '.md' : null;
  var iocRel = ioc && /\.json$/.test(ioc) ? 'ioc-feeds/' + ioc.split('/').pop() : null;
  var r = buildReceipt({
    slug: slug, vaultSlug: o.vaultSlug, steps: parseSteps(o.stepsTsv), overallExit: o.overallExit,
    keepGoing: o.keepGoing, kind: o.kind, golive: o.golive, reportSha: sha256File(repIdx),
    detectionPath: detRel && fs.existsSync(path.join(repo, detRel)) ? detRel : null,
    detectionSha: detRel ? sha256File(path.join(repo, detRel)) : null,
    iocPath: iocRel && fs.existsSync(path.join(repo, iocRel)) ? iocRel : null,
    iocSha: iocRel ? sha256File(path.join(repo, iocRel)) : null,
    siteHead: git(repo, ['rev-parse', 'HEAD'])
  });
  var body = JSON.stringify(r, null, 2) + '\n';
  fs.mkdirSync(o.out, { recursive: true });
  fs.writeFileSync(path.join(o.out, 'receipt.json'), body);
  // Only a preview receipt feeds the pre-push hook (a push that ADDS a report). A go-live receipt is the run folder's record
  // alone: a copy under hl-receipts/<slug>.json would overwrite the preview receipt the hook may still need.
  if (o.kind && o.kind !== 'preview') return { receipt: r, copy: null, error: null };
  var common = git(repo, ['rev-parse', '--git-common-dir']);
  if (common == null) return { receipt: r, copy: null, error: 'git rev-parse --git-common-dir failed in ' + repo };
  var dir = path.join(path.resolve(repo, common), 'hl-receipts');
  fs.mkdirSync(dir, { recursive: true });
  var copy = path.join(dir, slug + '.json');
  fs.writeFileSync(copy, body);
  return { receipt: r, copy: copy, error: null };
}

module.exports = { buildReceipt: buildReceipt, writeReceipt: writeReceipt, parseSteps: parseSteps, sha256File: sha256File };

if (require.main === module) {
  var a = process.argv.slice(2), opt = {};
  for (var i = 0; i < a.length; i += 2) opt[a[i].replace(/^--/, '')] = a[i + 1];
  if (!opt.repo || !opt.slug || !opt.out || opt['overall-exit'] == null) {
    console.error('usage: node publish-receipt.js --repo DIR --slug S --out DIR --steps TSV --overall-exit N [--vault-slug V] [--keep-going 0|1] [--kind preview|golive] [--golive JSON]');
    process.exit(2);
  }
  var tsv = '';
  try { tsv = fs.readFileSync(opt.steps, 'utf8'); } catch (e) { tsv = ''; }
  var res = writeReceipt({
    repo: path.resolve(opt.repo), slug: opt.slug, out: path.resolve(opt.out), stepsTsv: tsv,
    overallExit: Number(opt['overall-exit']), vaultSlug: opt['vault-slug'], keepGoing: opt['keep-going'] === '1',
    kind: opt.kind, golive: opt.golive ? JSON.parse(fs.readFileSync(opt.golive, 'utf8')) : undefined
  });
  console.log('receipt: ' + path.join(path.resolve(opt.out), 'receipt.json'));
  if (res.error) { console.error('NOT CHECKED  ' + res.error); process.exit(3); }
  console.log('copy:    ' + (res.copy || '(none: a go-live receipt is the run folder record only)'));
}

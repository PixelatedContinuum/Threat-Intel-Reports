#!/usr/bin/env node
'use strict';

/* The pre-push receipt gate (T-0838 P2, card S8-16(2)).

   A preview is a PUBLIC push: every byte of it is in a public repository from the push on. The
   gate script (new-report-gates.sh) and the other preview checks were run by nothing but the
   person, so a report could be pushed with its gates unrun. This hook makes the push itself ask
   for the proof: for each pushed branch, if the range ADDS a reports/<slug>/index.md, a receipt
   written by `publish.sh preview` must exist in the git common dir (never in the tracked tree),
   name that slug, say overall_exit 0, and carry the sha256 of the blob being pushed. A report
   edited after its checks ran therefore has no receipt for its bytes and is refused.

   A push that adds no report passes untouched (a change to an already-published report is the
   go-live skill's own row, not this gate's). Tags and branch deletions are not looked at.

   The second gate (T-0900, card R9-04): when a pushed range changes ANY path under
   tools/report-tooling/ (a change of any kind, a deletion included), the hook runs the site test
   suite, `npm test` in tools/report-tooling of the repository being pushed, and refuses the push on
   a non-zero exit. Until now nothing on a workstation ran the suite and pages.yml was its only
   runner, so a regression in a deploy-gating checker first showed as a blocked deploy. The suite
   runs after the receipt check passes (a refused receipt stops the push first), against the
   WORKING TREE, so push from a checkout of what is being pushed. A range that touches nothing
   under tools/report-tooling/ runs no suite. HL_PREPUSH_SUITE_CMD replaces the command (a shell
   command run in tools/report-tooling; the tests use it with a tiny fixture command, never the real
   suite) and HL_PREPUSH_SUITE_TIMEOUT_MS bounds it (default 30 minutes; a suite that does not finish
   is refused). A suite that cannot RUN is NOT CHECKED and REFUSES for the reason below: with the
   default command that means no tools/report-tooling/node_modules (run `npm ci` there), and for
   either command a spawn error or a timeout.

   Anything the hook cannot determine, a git failure or an unreadable receipt, is NOT CHECKED, and
   here NOT CHECKED REFUSES: the pre-commit hook allows on NOT CHECKED so an absent node_modules
   does not become a permanent --no-verify habit, but this hook guards the one irreversible step
   (a public push), and its question is cheap to answer. It says so in the message.

   Git calls it as `pre-push <remote name> <remote url>` with one line per pushed ref on stdin:
   `<local ref> <local sha> <remote ref> <remote sha>`. */

var fs = require('node:fs');
var path = require('node:path');
var crypto = require('node:crypto');
var cp = require('node:child_process');

var ZERO = /^0+$/;
var REPORT = /^reports\/([^/]+)\/index\.md$/;

function git(repo, args, opts) {
  var r = cp.spawnSync('git', args, Object.assign({ cwd: repo, maxBuffer: 256 * 1024 * 1024 }, opts || {}));
  if (r.error) throw new Error('git ' + args.join(' ') + ': ' + r.error.message);
  return r;
}

function gitText(repo, args) {
  var r = git(repo, args, { encoding: 'utf8' });
  if (r.status !== 0) throw new Error('git ' + args.join(' ') + ' exited ' + r.status + ': ' + String(r.stderr || '').trim());
  return r.stdout;
}

function nulList(s) { return String(s).split('\0').filter(Boolean); }

function hasCommit(repo, sha) {
  return git(repo, ['cat-file', '-e', sha + '^{commit}'], { encoding: 'utf8' }).status === 0;
}

/* The report index paths this push adds. With a known remote tip the answer is the net diff from
   the tip to the pushed commit. With a new branch, or a tip this clone does not have, every
   commit not reachable from a remote-tracking ref of this remote is walked and the files it adds are
   collected: conservative (a file added and removed inside the range still counts), never lenient.
   A path counts only if it exists at the pushed commit. */
function addedReports(repo, localSha, remoteSha, remoteName) {
  if (ZERO.test(localSha)) return [];
  var names;
  if (!ZERO.test(remoteSha) && hasCommit(repo, remoteSha)) {
    names = nulList(gitText(repo, ['diff', '--name-only', '-z', '--no-renames', '--diff-filter=A', remoteSha, localSha]));
  } else {
    var args = ['log', '--no-renames', '--diff-filter=A', '--name-only', '-z', '--format=', localSha, '--not'];
    args.push(remoteName && !/[:/]/.test(remoteName) ? '--remotes=' + remoteName : '--remotes');
    names = nulList(gitText(repo, args));
  }
  var seen = {}, out = [];
  names.forEach(function (n) {
    if (!REPORT.test(n) || seen[n]) return;
    seen[n] = true;
    if (git(repo, ['cat-file', '-e', localSha + ':' + n], { encoding: 'utf8' }).status === 0) out.push(n);
  });
  return out.sort();
}

var TOOLING = /^tools\/report-tooling\//;

/* The paths under tools/report-tooling/ this push changes, in any way (added, modified, deleted,
   renamed). The range is the same as addedReports(): the net diff from a known remote tip, else every
   commit not reachable from a remote-tracking ref of this remote (-m so a merge commit lists its
   files). Conservative: a file changed and reverted inside the range still counts. */
function toolingChanges(repo, localSha, remoteSha, remoteName) {
  if (ZERO.test(localSha)) return [];
  var names;
  if (!ZERO.test(remoteSha) && hasCommit(repo, remoteSha)) {
    names = nulList(gitText(repo, ['diff', '--name-only', '-z', '--no-renames', remoteSha, localSha, '--', 'tools/report-tooling']));
  } else {
    var args = ['log', '-m', '--no-renames', '--name-only', '-z', '--format=', localSha, '--not'];
    args.push(remoteName && !/[:/]/.test(remoteName) ? '--remotes=' + remoteName : '--remotes');
    args.push('--', 'tools/report-tooling');
    names = nulList(gitText(repo, args));
  }
  var seen = {}, out = [];
  names.forEach(function (n) { if (TOOLING.test(n) && !seen[n]) { seen[n] = true; out.push(n); } });
  return out.sort();
}

/* Runs the site suite. Returns { ok: true } or { ok: false, notChecked: bool, why }.
   notChecked is true when the suite could not be run at all (nothing was measured), false when it ran
   and failed; both refuse. */
/* T-0913 (site-review-pushes, 2026-12-05): git runs this hook with its own GIT_* variables set (GIT_DIR
   at least, from a linked worktree), and the suite inherited them: every test that builds a scratch repo
   then ran its git commands against the pushing repo ("fatal: this operation must be run in a work tree"),
   191 tests failed and the push was refused with the suite green outside the hook. The suite runs with
   every GIT_* variable removed, as it runs in pages.yml and by hand. */
function suiteEnv() {
  var env = {};
  Object.keys(process.env).forEach(function (k) { if (!/^GIT_/.test(k)) env[k] = process.env[k]; });
  return env;
}

function runSuite(repo) {
  var dir = path.join(repo, 'tools', 'report-tooling');
  var custom = process.env.HL_PREPUSH_SUITE_CMD;
  var timeout = Number(process.env.HL_PREPUSH_SUITE_TIMEOUT_MS) || 30 * 60 * 1000;
  var env = suiteEnv();
  var r;
  if (custom) {
    r = cp.spawnSync('sh', ['-c', custom], { cwd: dir, env: env, stdio: ['ignore', 2, 2], timeout: timeout });
  } else {
    if (!fs.existsSync(path.join(dir, 'node_modules'))) {
      return { ok: false, notChecked: true, why: dir + '/node_modules is absent, so the suite cannot run. Run `npm ci` in tools/report-tooling' };
    }
    r = cp.spawnSync('npm', ['test'], { cwd: dir, env: env, stdio: ['ignore', 2, 2], timeout: timeout });
  }
  if (r.error) {
    return { ok: false, notChecked: true, why: (r.error.code === 'ETIMEDOUT' ? 'the suite did not finish within ' + timeout + ' ms' : 'the suite could not be started: ' + r.error.message) };
  }
  if (r.signal) return { ok: false, notChecked: true, why: 'the suite was stopped by ' + r.signal + ' before it finished' };
  if (r.status !== 0) return { ok: false, notChecked: false, why: 'the suite exited ' + r.status };
  return { ok: true };
}

function blobSha256(repo, commit, p) {
  var r = git(repo, ['cat-file', 'blob', commit + ':' + p]);
  if (r.status !== 0) throw new Error('git cat-file blob ' + commit + ':' + p + ' exited ' + r.status);
  return crypto.createHash('sha256').update(r.stdout).digest('hex');
}

/* { ok: true } or { ok: false, why }: the receipt for this slug covers these bytes. */
function receiptVerdict(commonDir, slug, sha) {
  var file = path.join(commonDir, 'hl-receipts', slug + '.json');
  var text;
  try { text = fs.readFileSync(file, 'utf8'); }
  catch (e) { return { ok: false, file: file, why: 'no receipt at ' + file }; }
  var rcpt;
  try { rcpt = JSON.parse(text); }
  catch (e) { return { ok: false, file: file, why: 'the receipt at ' + file + ' is not readable JSON (' + e.message + ')' }; }
  if (rcpt.slug !== slug) return { ok: false, file: file, why: 'the receipt names slug ' + JSON.stringify(rcpt.slug) + ', not ' + slug };
  if (rcpt.overall_exit !== 0) {
    return { ok: false, file: file, why: 'the receipt records overall exit ' + rcpt.overall_exit + ' (' + (rcpt.overall_verdict || 'not PASS') + '), so the preview checks did not all pass' };
  }
  if (!rcpt.report_sha256) return { ok: false, file: file, why: 'the receipt carries no report_sha256' };
  if (rcpt.report_sha256 !== sha) {
    return { ok: false, file: file, why: 'the receipt covers sha256 ' + String(rcpt.report_sha256).slice(0, 12) +
      '..., the blob being pushed is ' + sha.slice(0, 12) + '...: the report changed after its checks ran' };
  }
  return { ok: true, file: file };
}

/* Everything the hook decides, over a list of pushed refs. Returns { refuse: [lines], allowed: n }. */
function evaluate(repo, commonDir, remoteName, refs) {
  var refuse = [], checked = 0, tooling = [], toolingShas = [];
  refs.forEach(function (ref) {
    if (!/^refs\/heads\//.test(ref.remoteRef) && !/^refs\/heads\//.test(ref.localRef)) return;
    var tc = toolingChanges(repo, ref.localSha, ref.remoteSha, remoteName);
    if (tc.length && toolingShas.indexOf(ref.localSha) < 0) toolingShas.push(ref.localSha);
    tc.forEach(function (p) {
      if (tooling.indexOf(p) < 0) tooling.push(p);
    });
    addedReports(repo, ref.localSha, ref.remoteSha, remoteName).forEach(function (p) {
      checked++;
      var slug = REPORT.exec(p)[1];
      var v = receiptVerdict(commonDir, slug, blobSha256(repo, ref.localSha, p));
      if (!v.ok) refuse.push({ slug: slug, path: p, why: v.why, ref: ref.remoteRef });
    });
  });
  return { refuse: refuse, checked: checked, tooling: tooling.sort(), toolingShas: toolingShas };
}

/* T-0900 (lead): the suite runs in the working tree, so it measures the pushed commit only when that commit is
   checked out and the tree's tracked files (all of them, not only the tooling: the suite reads assets/js and the corpus) are unmodified. Otherwise it would test other bytes than the ones
   going out: NOT CHECKED, which refuses here. Returns null when the tree is the pushed commit, else the reason. */
function treeMismatch(repo, shas) {
  var head = gitText(repo, ['rev-parse', 'HEAD']).trim();
  var other = shas.filter(function (s) { return s !== head; });
  if (other.length) {
    return 'the pushed commit ' + other[0].slice(0, 12) + ' is not the checked-out HEAD ' + head.slice(0, 12) +
      ', so the suite would test another tree. Check the branch out (or push from its worktree) and push again';
  }
  var dirty = gitText(repo, ['status', '--porcelain', '--untracked-files=no']).trim();
  if (dirty) return 'tracked files have uncommitted changes (the suite reads assets/js and the corpus as well as tools/report-tooling/; first: ' + dirty.split('\n')[0].trim() + '), so the suite would test other bytes than the pushed commit. Commit or set them aside and push again';
  return null;
}

function parseRefs(text) {
  return String(text).split('\n').filter(function (l) { return l.trim(); }).map(function (l) {
    var f = l.trim().split(/\s+/);
    return { localRef: f[0], localSha: f[1], remoteRef: f[2], remoteSha: f[3] };
  });
}

module.exports = { addedReports: addedReports, toolingChanges: toolingChanges, runSuite: runSuite, receiptVerdict: receiptVerdict, evaluate: evaluate, parseRefs: parseRefs, blobSha256: blobSha256 };

if (require.main === module) {
  var remoteName = process.argv[2] || '';
  var repo, common, refs;
  try {
    repo = gitText(process.cwd(), ['rev-parse', '--show-toplevel']).trim();
    common = path.resolve(repo, gitText(repo, ['rev-parse', '--git-common-dir']).trim());
    refs = parseRefs(fs.readFileSync(0, 'utf8'));
  } catch (e) {
    process.stderr.write('pre-push  NOT CHECKED  ' + e.message + '\n' +
      '          REFUSED: whether this push adds a report could not be determined, and an unanswered question is not a pass here.\n');
    process.exit(1);
  }
  var res;
  try { res = evaluate(repo, common, remoteName, refs); }
  catch (e) {
    process.stderr.write('pre-push  NOT CHECKED  ' + e.message + '\n' +
      '          REFUSED: the pushed range could not be read, so whether it adds a report is unknown.\n');
    process.exit(1);
  }
  if (res.refuse.length) {
    res.refuse.forEach(function (r) {
      process.stderr.write('pre-push  REFUSED  this push adds ' + r.path + ' with no receipt for its bytes: ' + r.why + '\n' +
        '          Run the preview checks, which leave the receipt:  bash tools/report-tooling/publish.sh preview ' + r.slug +
        ' --out <run folder> [--vault-dir <vault report folder>]\n');
    });
    process.stderr.write('          ' + res.refuse.length + ' new report(s) lack a receipt. `git push --no-verify` is never part of a publish.\n');
    process.exit(1);
  }
  if (res.tooling.length) {
    process.stderr.write('pre-push  this push changes ' + res.tooling.length + ' path(s) under tools/report-tooling/ (first: ' + res.tooling[0] +
      '); running the site suite before it goes out\n');
    var mismatch = treeMismatch(repo, res.toolingShas);
    var suite = mismatch ? { ok: false, notChecked: true, why: mismatch } : runSuite(repo);
    if (!suite.ok) {
      process.stderr.write('pre-push  ' + (suite.notChecked ? 'NOT CHECKED  ' : 'FAILED  ') + suite.why + '\n' +
        '          REFUSED: ' + (suite.notChecked
          ? 'a push that changes the tooling needs its suite run, and a suite that could not run is not a pass here (a red suite blocks the deploy in pages.yml).'
          : 'a push that fails the site suite would block the deploy in pages.yml. Fix the failing tests, then push.') +
        ' `git push --no-verify` is never part of a publish.\n');
      process.exit(1);
    }
    process.stderr.write('pre-push  the site suite passed\n');
  }
  process.stdout.write('pre-push  ' + (res.checked ? res.checked + ' new report(s) in this push, each with a receipt for its bytes' :
    'no new report in this push (' + refs.length + ' ref(s) looked at); nothing to check') + '\n');
  process.exit(0);
}

'use strict';

/* T-0838 P2 (C4, card S8-16(2)): the pre-push receipt gate, run as git runs it. A throwaway work repo
   pushes to a throwaway BARE remote (never a real one), with the real tools/git-hooks/pre-push and
   prepush.js copied in and core.hooksPath pointed at them.

   Cases: a push adding reports/<slug>/index.md is REFUSED with no receipt, with a receipt for other
   bytes (the report was edited after its checks), with a receipt whose overall exit is not 0, and from
   a new branch; it is ALLOWED with a receipt for exactly the blob pushed. A push that adds no report,
   and one that only edits an already-published report, pass with no receipt. A missing node and an
   unreadable range are NOT CHECKED and REFUSE (the decision is in prepush.js and pre-push).

   THE CONTROL: refusalHolds() is the assertion the refusal tests rest on. The control test runs it
   against the real hook (must hold) and against a hook that always exits 0 (must NOT hold), so a hook
   that allows everything cannot satisfy these tests. HL_PREPUSH_MUTANT=1 swaps the real hook for the
   always-allow one in the whole file: the refusal tests then fail, which is the proof.

   Scratch lives under HL_TEST_SCRATCH (default: the OS temp dir). */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');

const HOOKS = path.join(__dirname, '..', '..', 'git-hooks');
const MUTANT = process.env.HL_PREPUSH_MUTANT === '1';
const ALLOW_ALL = '#!/bin/sh\nexit 0\n';

function sh(cwd, cmd, args, env) {
  return spawnSync(cmd, args, { cwd, encoding: 'utf8', env: Object.assign({}, process.env, env || {}) });
}
function git(cwd, args, env) {
  const r = sh(cwd, 'git', args, env);
  return r;
}
function must(cwd, args) {
  const r = git(cwd, args);
  assert.strictEqual(r.status, 0, 'git ' + args.join(' ') + ': ' + r.stderr);
  return r.stdout.trim();
}
function sha256(s) { return crypto.createHash('sha256').update(s).digest('hex'); }

/* hookKind: 'real' | 'allow-all'. Returns { work, remote, root } with main pushed once (no report in it). */
function mkRepos(hookKind) {
  const base = process.env.HL_TEST_SCRATCH || os.tmpdir();
  fs.mkdirSync(base, { recursive: true });
  const root = fs.mkdtempSync(path.join(base, 'hl-prepush-'));
  const remote = path.join(root, 'remote.git');
  const work = path.join(root, 'work');
  fs.mkdirSync(work);
  must(root, ['init', '-q', '--bare', remote]);
  must(work, ['init', '-q', '-b', 'main']);
  must(work, ['config', 'user.email', 't@example.invalid']);
  must(work, ['config', 'user.name', 't']);
  must(work, ['remote', 'add', 'origin', remote]);
  const hd = path.join(work, 'tools', 'git-hooks');
  fs.mkdirSync(hd, { recursive: true });
  if (hookKind === 'allow-all' || MUTANT) {
    fs.writeFileSync(path.join(hd, 'pre-push'), ALLOW_ALL, { mode: 0o755 });
  } else {
    fs.copyFileSync(path.join(HOOKS, 'pre-push'), path.join(hd, 'pre-push'));
    fs.copyFileSync(path.join(HOOKS, 'prepush.js'), path.join(hd, 'prepush.js'));
    fs.chmodSync(path.join(hd, 'pre-push'), 0o755);
  }
  must(work, ['config', 'core.hooksPath', 'tools/git-hooks']);
  fs.writeFileSync(path.join(work, 'README.md'), 'one\n');
  must(work, ['add', '-A']);
  must(work, ['commit', '-q', '-m', 'base']);
  const first = git(work, ['push', '-q', 'origin', 'main']);
  assert.strictEqual(first.status, 0, 'seed push: ' + first.stderr);
  return { root, work, remote };
}

function addReport(work, slug, body) {
  const p = path.join(work, 'reports', slug);
  fs.mkdirSync(p, { recursive: true });
  fs.writeFileSync(path.join(p, 'index.md'), body);
  must(work, ['add', '-A']);
  must(work, ['commit', '-q', '-m', 'Add report: ' + slug]);
}

function writeReceipt(work, slug, fields) {
  const common = path.resolve(work, must(work, ['rev-parse', '--git-common-dir']));
  fs.mkdirSync(path.join(common, 'hl-receipts'), { recursive: true });
  fs.writeFileSync(path.join(common, 'hl-receipts', slug + '.json'),
    JSON.stringify(Object.assign({ slug: slug, overall_exit: 0 }, fields)));
}

const BODY = '---\ntitle: T\n---\nbody one\n';

/* The assertion the refusal tests rest on: with NO receipt, pushing a new report is refused, the push
   did not reach the remote, and the message names the slug and the publish.sh command. */
function refusalHolds(hookKind) {
  const r = mkRepos(hookKind);
  try {
    addReport(r.work, 'foo', BODY);
    const p = git(r.work, ['push', 'origin', 'main']);
    const reached = git(r.root, ['--git-dir', r.remote, 'rev-parse', '--verify', 'main']).stdout.trim() === must(r.work, ['rev-parse', 'HEAD']);
    return p.status !== 0 && !reached && /foo/.test(p.stderr) && /publish\.sh preview foo/.test(p.stderr);
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
}

test('control: the refusal assertion holds for the real hook and does NOT hold for a hook that always exits 0', () => {
  assert.strictEqual(refusalHolds('real'), !MUTANT, 'the real hook (or its mutant under HL_PREPUSH_MUTANT=1)');
  assert.strictEqual(refusalHolds('allow-all'), false, 'an always-allow hook must not satisfy the refusal assertion');
});

test('a new report with no receipt is refused, names the slug and the publish.sh command, and does not reach the remote', () => {
  const r = mkRepos('real');
  try {
    addReport(r.work, 'foo', BODY);
    const p = git(r.work, ['push', 'origin', 'main']);
    assert.notStrictEqual(p.status, 0, p.stdout + p.stderr);
    assert.match(p.stderr, /REFUSED/, p.stderr);
    assert.match(p.stderr, /reports\/foo\/index\.md/, p.stderr);
    assert.match(p.stderr, /publish\.sh preview foo --out/, p.stderr);
    const remoteTip = git(r.root, ['--git-dir', r.remote, 'rev-parse', 'main']).stdout.trim();
    assert.notStrictEqual(remoteTip, must(r.work, ['rev-parse', 'HEAD']), 'the refused push must not have moved the remote');
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test('a receipt for the exact bytes pushed, overall exit 0, allows the push', () => {
  const r = mkRepos('real');
  try {
    addReport(r.work, 'foo', BODY);
    writeReceipt(r.work, 'foo', { report_sha256: sha256(BODY) });
    const p = git(r.work, ['push', 'origin', 'main']);
    assert.strictEqual(p.status, 0, p.stderr);
    assert.match(p.stdout + p.stderr, /1 new report\(s\) in this push, each with a receipt/, p.stdout + p.stderr);
    assert.strictEqual(git(r.root, ['--git-dir', r.remote, 'rev-parse', 'main']).stdout.trim(), must(r.work, ['rev-parse', 'HEAD']));
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test('a receipt for DIFFERENT bytes (the report was edited after its checks) refuses and says so', () => {
  const r = mkRepos('real');
  try {
    addReport(r.work, 'foo', BODY);
    writeReceipt(r.work, 'foo', { report_sha256: sha256(BODY) });
    fs.writeFileSync(path.join(r.work, 'reports', 'foo', 'index.md'), BODY + 'a late edit\n');
    must(r.work, ['commit', '-q', '-am', 'edit after the checks']);
    const p = git(r.work, ['push', 'origin', 'main']);
    assert.notStrictEqual(p.status, 0, p.stdout + p.stderr);
    assert.match(p.stderr, /changed after its checks ran/, p.stderr);
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test('a receipt whose overall exit is not 0 (a stop) refuses, even with the right bytes', () => {
  for (const code of [1, 2]) {
    const r = mkRepos('real');
    try {
      addReport(r.work, 'foo', BODY);
      writeReceipt(r.work, 'foo', { report_sha256: sha256(BODY), overall_exit: code, overall_verdict: code === 1 ? 'FAIL' : 'NOT CHECKED' });
      const p = git(r.work, ['push', 'origin', 'main']);
      assert.notStrictEqual(p.status, 0, 'overall exit ' + code + ': ' + p.stdout + p.stderr);
      assert.match(p.stderr, new RegExp('overall exit ' + code), p.stderr);
    } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
  }
});

test('an unreadable receipt and a receipt for another slug refuse', () => {
  const r = mkRepos('real');
  try {
    addReport(r.work, 'foo', BODY);
    const common = path.resolve(r.work, must(r.work, ['rev-parse', '--git-common-dir']));
    fs.mkdirSync(path.join(common, 'hl-receipts'), { recursive: true });
    fs.writeFileSync(path.join(common, 'hl-receipts', 'foo.json'), '{not json');
    let p = git(r.work, ['push', 'origin', 'main']);
    assert.notStrictEqual(p.status, 0);
    assert.match(p.stderr, /not readable JSON/, p.stderr);
    writeReceipt(r.work, 'foo', { slug: 'bar', report_sha256: sha256(BODY) });
    p = git(r.work, ['push', 'origin', 'main']);
    assert.notStrictEqual(p.status, 0);
    assert.match(p.stderr, /names slug "bar"/, p.stderr);
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test('a push that adds no report passes with no receipt (control for the refusals)', () => {
  const r = mkRepos('real');
  try {
    fs.writeFileSync(path.join(r.work, 'README.md'), 'two\n');
    must(r.work, ['commit', '-q', '-am', 'docs']);
    const p = git(r.work, ['push', 'origin', 'main']);
    assert.strictEqual(p.status, 0, p.stderr);
    assert.match(p.stdout + p.stderr, /no new report in this push/, p.stdout + p.stderr);
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test('editing an already-published report adds nothing and passes without a receipt; so does a figure beside a new report', () => {
  const r = mkRepos('real');
  try {
    addReport(r.work, 'foo', BODY);
    writeReceipt(r.work, 'foo', { report_sha256: sha256(BODY) });
    assert.strictEqual(git(r.work, ['push', 'origin', 'main']).status, 0);
    fs.writeFileSync(path.join(r.work, 'reports', 'foo', 'index.md'), BODY + 'edit\n');
    fs.writeFileSync(path.join(r.work, 'reports', 'foo', 'fig.svg'), '<svg/>');
    must(r.work, ['add', '-A']);
    must(r.work, ['commit', '-q', '-m', 'edit and figure']);
    const p = git(r.work, ['push', 'origin', 'main']);
    assert.strictEqual(p.status, 0, p.stderr);
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test('a RENAME of a pushed draft into reports/<slug>/index.md is an addition: refused with no receipt (review r1 finding A1)', () => {
  const r = mkRepos('real');
  try {
    const BIG = '---\ntitle: T\n---\n' + 'a long enough line so rename detection pairs these files\n'.repeat(12);
    fs.mkdirSync(path.join(r.work, 'drafts'));
    fs.writeFileSync(path.join(r.work, 'drafts', 'foo.md'), BIG);
    must(r.work, ['add', '-A']);
    must(r.work, ['commit', '-q', '-m', 'draft']);
    assert.strictEqual(git(r.work, ['push', 'origin', 'main']).status, 0, 'seed push of the draft (no report yet)');
    fs.mkdirSync(path.join(r.work, 'reports', 'foo'), { recursive: true });
    must(r.work, ['mv', 'drafts/foo.md', 'reports/foo/index.md']);
    must(r.work, ['commit', '-q', '-m', 'rename into reports']);
    // control: git itself sees this as a rename, so --diff-filter=A alone would have missed it
    assert.match(must(r.work, ['diff', '--name-status', 'HEAD~1', 'HEAD']), /^R\d+\s+drafts\/foo\.md\s+reports\/foo\/index\.md/m);
    const p = git(r.work, ['push', 'origin', 'main']);
    assert.notStrictEqual(p.status, 0, 'a rename into reports/ must be refused with no receipt: ' + p.stdout + p.stderr);
    assert.match(p.stderr, /reports\/foo\/index\.md/, p.stderr);
    writeReceipt(r.work, 'foo', { report_sha256: sha256(BIG) });
    assert.strictEqual(git(r.work, ['push', 'origin', 'main']).status, 0, 'control: the same push passes with a matching receipt');
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test('a NEW BRANCH carrying an unreceipted report is refused (the remote tip is all zeros)', () => {
  const r = mkRepos('real');
  try {
    must(r.work, ['checkout', '-q', '-b', 'preview']);
    addReport(r.work, 'foo', BODY);
    const p = git(r.work, ['push', 'origin', 'preview']);
    assert.notStrictEqual(p.status, 0, p.stdout + p.stderr);
    assert.match(p.stderr, /reports\/foo\/index\.md/, p.stderr);
    writeReceipt(r.work, 'foo', { report_sha256: sha256(BODY) });
    assert.strictEqual(git(r.work, ['push', 'origin', 'preview']).status, 0);
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test('a receipt in a LINKED WORKTREE is read from the common dir, not the worktree', () => {
  const r = mkRepos('real');
  try {
    const wt = path.join(r.root, 'wt');
    must(r.work, ['worktree', 'add', '-q', '-b', 'pub', wt]);
    addReport(wt, 'foo', BODY);
    let p = git(wt, ['push', 'origin', 'pub:main']);
    assert.notStrictEqual(p.status, 0, 'no receipt yet: ' + p.stdout + p.stderr);
    writeReceipt(r.work, 'foo', { report_sha256: sha256(BODY) });   // written beside the MAIN checkout's .git
    p = git(wt, ['push', 'origin', 'pub:main']);
    assert.strictEqual(p.status, 0, p.stderr);
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test('node missing: NOT CHECKED and the push is REFUSED (the decision: a gate that fails open on a missing interpreter is bypassed by it)', () => {
  if (MUTANT) return;
  const r = mkRepos('real');
  try {
    // a PATH holding git and nothing else: no node, so the shim cannot run prepush.js
    const bin = path.join(r.root, 'bin');
    fs.mkdirSync(bin);
    const gitPath = spawnSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).stdout.trim();
    fs.symlinkSync(gitPath, path.join(bin, 'git'));
    fs.writeFileSync(path.join(r.work, 'README.md'), 'three\n');
    must(r.work, ['commit', '-q', '-am', 'docs']);
    const p = git(r.work, ['push', 'origin', 'main'], { PATH: bin });
    assert.notStrictEqual(p.status, 0, p.stdout + p.stderr);
    assert.match(p.stderr, /NOT CHECKED\s+node is not on PATH/, p.stderr);
    assert.match(p.stderr, /REFUSED/, p.stderr);
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test('a pushed range that cannot be read (a sha git does not have) is NOT CHECKED and REFUSED, never allowed', () => {
  if (MUTANT) return;
  const r = mkRepos('real');
  try {
    const bogus = 'deadbeef'.repeat(5);
    const p = spawnSync(process.execPath, [path.join(r.work, 'tools', 'git-hooks', 'prepush.js'), 'origin'], {
      cwd: r.work, encoding: 'utf8', input: 'refs/heads/main ' + bogus + ' refs/heads/main ' + '0'.repeat(40) + '\n'
    });
    assert.strictEqual(p.status, 1, p.stdout + p.stderr);
    assert.match(p.stderr, /NOT CHECKED/, p.stderr);
    assert.match(p.stderr, /REFUSED/, p.stderr);
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test('deleting a branch and pushing a tag are not looked at', () => {
  if (MUTANT) return;
  const r = mkRepos('real');
  try {
    must(r.work, ['tag', 'v1']);
    assert.strictEqual(git(r.work, ['push', 'origin', 'v1']).status, 0);
    must(r.work, ['branch', 'tmp']);
    assert.strictEqual(git(r.work, ['push', 'origin', 'tmp']).status, 0);
    assert.strictEqual(git(r.work, ['push', 'origin', '--delete', 'tmp']).status, 0);
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

/* T-0900 C4 (card R9-04): a pushed range that changes anything under tools/report-tooling/ runs the
   site suite and is refused when it fails or cannot run. HL_PREPUSH_SUITE_CMD swaps `npm test` for a
   tiny fixture command that runs in tools/report-tooling of the work repo, so these tests never run
   the real suite. The marker file shows whether the fixture command ran at all. */
function addTooling(work, name, body) {
  const d = path.join(work, 'tools', 'report-tooling');
  fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(d, name), body);
  must(work, ['add', '-A']);
  must(work, ['commit', '-q', '-m', 'tooling: ' + name]);
}
const MARK = 'echo ran >> ../../suite-ran.marker';
function ranCount(work) {
  const f = path.join(work, 'suite-ran.marker');
  return fs.existsSync(f) ? fs.readFileSync(f, 'utf8').trim().split('\n').length : 0;
}
function reached(r) {
  return git(r.root, ['--git-dir', r.remote, 'rev-parse', '--verify', 'main']).stdout.trim() === must(r.work, ['rev-parse', 'HEAD']);
}

test('C4: a range that changes tools/report-tooling/ with a FAILING suite is refused and does not reach the remote', () => {
  const r = mkRepos('real');
  try {
    addTooling(r.work, 'check-x.js', '// one\n');
    const p = git(r.work, ['push', 'origin', 'main'], { HL_PREPUSH_SUITE_CMD: MARK + '; exit 1' });
    assert.notStrictEqual(p.status, 0, 'a failing suite must refuse: ' + p.stderr);
    assert.strictEqual(ranCount(r.work), 1, 'the fixture suite ran once');
    assert.match(p.stderr, /pre-push {2}FAILED {2}the suite exited 1/);
    assert.match(p.stderr, /REFUSED/);
    assert.ok(!reached(r), 'the refused push must not reach the remote');
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test('C4 control: the same change with a GREEN suite passes, the suite ran, and the push reaches the remote', () => {
  const r = mkRepos('real');
  try {
    addTooling(r.work, 'check-x.js', '// one\n');
    const p = git(r.work, ['push', 'origin', 'main'], { HL_PREPUSH_SUITE_CMD: MARK });
    assert.strictEqual(p.status, 0, p.stderr);
    assert.strictEqual(ranCount(r.work), 1, 'the fixture suite ran once');
    assert.match(p.stderr, /the site suite passed/);
    assert.ok(reached(r));
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test('C4: a range that touches nothing under tools/report-tooling/ runs no suite, even with a suite that would fail', () => {
  const r = mkRepos('real');
  try {
    fs.writeFileSync(path.join(r.work, 'README.md'), 'two\n');
    must(r.work, ['commit', '-q', '-am', 'readme']);
    const p = git(r.work, ['push', 'origin', 'main'], { HL_PREPUSH_SUITE_CMD: MARK + '; exit 1' });
    assert.strictEqual(p.status, 0, p.stderr);
    assert.strictEqual(ranCount(r.work), 0, 'no suite for a range with no tooling change');
    assert.ok(reached(r));
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test('C4: a tooling file DELETED in the range, and a NEW branch carrying a tooling change, each run the suite', () => {
  const r = mkRepos('real');
  try {
    addTooling(r.work, 'check-x.js', '// one\n');
    assert.strictEqual(git(r.work, ['push', 'origin', 'main'], { HL_PREPUSH_SUITE_CMD: 'true' }).status, 0);
    must(r.work, ['rm', '-q', 'tools/report-tooling/check-x.js']);
    must(r.work, ['commit', '-q', '-m', 'drop it']);
    // the directory is gone with its only file, so give the suite a cwd that exists
    fs.mkdirSync(path.join(r.work, 'tools', 'report-tooling'), { recursive: true });
    const d = git(r.work, ['push', 'origin', 'main'], { HL_PREPUSH_SUITE_CMD: MARK + '; exit 1' });
    assert.notStrictEqual(d.status, 0, 'a deletion is a tooling change: ' + d.stderr);
    assert.strictEqual(ranCount(r.work), 1);

    must(r.work, ['checkout', '-q', '-b', 'feature']);
    addTooling(r.work, 'check-y.js', '// y\n');
    const b = git(r.work, ['push', 'origin', 'feature'], { HL_PREPUSH_SUITE_CMD: MARK + '; exit 1' });
    assert.notStrictEqual(b.status, 0, 'a new branch with a tooling change runs the suite: ' + b.stderr);
    assert.strictEqual(ranCount(r.work), 2);
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test('C4: a suite that cannot run is NOT CHECKED and REFUSES: no node_modules for the default command, and a suite that times out', () => {
  const r = mkRepos('real');
  try {
    addTooling(r.work, 'check-x.js', '// one\n');
    const nm = git(r.work, ['push', 'origin', 'main'], { HL_PREPUSH_SUITE_CMD: '' });
    assert.notStrictEqual(nm.status, 0, nm.stderr);
    assert.match(nm.stderr, /pre-push {2}NOT CHECKED {2}.*node_modules is absent/);
    assert.match(nm.stderr, /REFUSED/);
    assert.ok(!reached(r));

    const t = git(r.work, ['push', 'origin', 'main'],
      { HL_PREPUSH_SUITE_CMD: 'sleep 5', HL_PREPUSH_SUITE_TIMEOUT_MS: '300' });
    assert.notStrictEqual(t.status, 0, t.stderr);
    assert.match(t.stderr, /pre-push {2}NOT CHECKED {2}the suite did not finish within 300 ms/);
    assert.ok(!reached(r));
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

/* T-0900 (lead): the suite runs in the working tree, so a push whose commit is not the checked-out HEAD, or a tree whose
   tracked tooling files are modified, would test other bytes than the pushed ones: NOT CHECKED, refused, suite not run. */
test('C4: pushing a commit that is not the checked-out HEAD is NOT CHECKED and refused without running the suite', () => {
  const r = mkRepos('real');
  try {
    addTooling(r.work, 'check-x.js', '// one\n');
    must(r.work, ['branch', 'side']);
    must(r.work, ['reset', '-q', '--hard', 'HEAD~1']);
    const p = git(r.work, ['push', 'origin', 'side:main'], { HL_PREPUSH_SUITE_CMD: MARK });
    assert.notStrictEqual(p.status, 0, p.stderr);
    assert.strictEqual(ranCount(r.work), 0, 'the suite must not run against the wrong tree');
    assert.match(p.stderr, /NOT CHECKED {2}the pushed commit [0-9a-f]{12} is not the checked-out HEAD/);
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test('C4: uncommitted changes to tracked tooling files are NOT CHECKED and refused; the clean tree control passes', () => {
  const r = mkRepos('real');
  try {
    addTooling(r.work, 'check-x.js', '// one\n');
    fs.writeFileSync(path.join(r.work, 'tools', 'report-tooling', 'check-x.js'), '// edited, not committed\n');
    const p = git(r.work, ['push', 'origin', 'main'], { HL_PREPUSH_SUITE_CMD: MARK });
    assert.notStrictEqual(p.status, 0, p.stderr);
    assert.strictEqual(ranCount(r.work), 0);
    assert.match(p.stderr, /NOT CHECKED {2}tracked files have uncommitted changes/);
    must(r.work, ['checkout', '--', 'tools/report-tooling/check-x.js']);
    const q = git(r.work, ['push', 'origin', 'main'], { HL_PREPUSH_SUITE_CMD: MARK });
    assert.strictEqual(q.status, 0, q.stderr);
    assert.strictEqual(ranCount(r.work), 1);
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

/* T-0900 sol r1 finding 3: the suite also reads assets/js and the corpus, so a dirty tracked file ANYWHERE
   (not only under tools/report-tooling/) means the working tree is not the pushed commit. */
test('C4: a dirty tracked file OUTSIDE tools/report-tooling/ is NOT CHECKED and refused; the clean control passes', () => {
  const r = mkRepos('real');
  try {
    fs.mkdirSync(path.join(r.work, 'assets', 'js'), { recursive: true });
    fs.writeFileSync(path.join(r.work, 'assets', 'js', 'a.js'), '// one\n');
    must(r.work, ['add', '-A']);
    must(r.work, ['commit', '-q', '-m', 'asset']);
    addTooling(r.work, 'check-x.js', '// one\n');
    fs.writeFileSync(path.join(r.work, 'assets', 'js', 'a.js'), '// edited, not committed\n');
    const p = git(r.work, ['push', 'origin', 'main'], { HL_PREPUSH_SUITE_CMD: MARK });
    assert.notStrictEqual(p.status, 0, p.stderr);
    assert.strictEqual(ranCount(r.work), 0, 'the suite must not run against a dirty tree');
    assert.match(p.stderr, /NOT CHECKED {2}tracked files have uncommitted changes.*assets\/js\/a\.js/);
    assert.ok(!reached(r));
    must(r.work, ['checkout', '--', 'assets/js/a.js']);
    const q = git(r.work, ['push', 'origin', 'main'], { HL_PREPUSH_SUITE_CMD: MARK });
    assert.strictEqual(q.status, 0, q.stderr);
    assert.strictEqual(ranCount(r.work), 1);
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

/* T-0913 (site-review-pushes, 2026-12-05): git runs the hook with GIT_* variables set (GIT_DIR from a
   linked worktree), and the suite inherited them, so every scratch-repo test in it ran its git commands
   against the pushing repo and the real push was refused with a green suite. The suite must run with no
   GIT_* variable. The fixture command records the GIT_* variables it sees; pushing from a linked worktree
   is the case seen live. Control: the fixture really records what it is given (an exported variable
   reaches the file when the hook is bypassed by running the command directly). */
test('C4: the suite runs with no GIT_* variable, also when pushed from a linked worktree', () => {
  const r = mkRepos('real');
  try {
    addTooling(r.work, 'check-x.js', '// one\n');
    const wt = path.join(r.root, 'wt');
    must(r.work, ['worktree', 'add', '-q', '-b', 'side', wt]);
    const rec = 'env | grep "^GIT_" > ../../gitenv.txt; true';
    const p = git(wt, ['push', 'origin', 'side'], { HL_PREPUSH_SUITE_CMD: rec });
    assert.strictEqual(p.status, 0, p.stderr);
    const seen = fs.readFileSync(path.join(wt, 'gitenv.txt'), 'utf8');
    assert.strictEqual(seen, '', 'the suite saw GIT_* variables: ' + seen);
    // control: the same command run with a GIT_* variable in its environment records it
    const c = sh(path.join(wt, 'tools', 'report-tooling'), 'sh', ['-c', rec], { GIT_DIR: '/x' });
    assert.strictEqual(c.status, 0);
    assert.match(fs.readFileSync(path.join(wt, 'gitenv.txt'), 'utf8'), /^GIT_DIR=\/x$/m);
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

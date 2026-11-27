'use strict';

/* T-0838 P2 (C3): publish.sh preview, with stubbed tools (test/lib/publish-harness.js: the real publish.sh,
   receipt writer and preview-file preconditions; every other gate a stub that logs its call and exits
   with the code the test sets). Nothing real is run: no Jekyll, no browser, no network.

   Proved here: the steps run in the documented order; EVERY step is wired, so a FAIL (exit 1) at it
   stops the run with exit 1 and a NOT CHECKED (exit 2) with exit 2, and no later step runs; the receipt
   is written when the run stops; a generator that rewrites a file is named; the receipt has the shape
   the pre-push hook reads; --push stages the explicit file set only, commits, and pushes to the
   throwaway remote through the REAL pre-push hook, which accepts it on the driver's own receipt. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const H = require('./lib/publish-harness.js');

const ORDER = ['0a-check-record', '0-preview-files', '1a-check-report', '1b-generate-manifests', '1b-check-manifest', '1c-figure-nav',
  '1d-tiers', '1d-tabs-site', '1d-tabs-vault', '1e-wire-pull', '1e-check-wire', '1h-ioc-feeds', '1h5-generate-attack', '1h5-check-attack',
  'align-offline', '6-stix-generate', '6-bundle-safety', '6-bundle-staleness', '1i-victim-naming', '5-victim-publish', '5-uta-log',
  '5-gates-vault', '5-gates-site', '5-companions', '5-catalog-kind', '5-defang'];

const sha = (p) => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const lastLine = (s) => s.trim().split('\n').pop();
function withVault(h) { return ['preview', h.slug, '--out', h.out, '--vault-dir', path.join(h.vault, 'reports', h.slug), '--keys', 'a,b']; }

test('every step runs, in the documented order, and the last line is one verdict line; exit 0', () => {
  const h = H.mk();
  try {
    const r = h.run(withVault(h));
    assert.strictEqual(r.status, 0, r.stdout + r.stderr);
    assert.deepStrictEqual(h.stepIds(), ORDER);
    assert.match(lastLine(r.stdout), /^publish preview demo-campaign: PASS  \(26 steps run: 26 PASS, 0 FAIL, 0 NOT CHECKED/, r.stdout);
    // each step's verdict, exit and last line are in steps.log
    const log = fs.readFileSync(path.join(h.out, 'steps.log'), 'utf8');
    assert.match(log, /PASS\s+exit=0\s+1a-check-report\s+stub check-report exit 0/, log);
    // the real argument lists: 0a carries the keys, the gate script gets --out and the vault copy as baseline
    const calls = h.log().join('\n');
    assert.match(calls, /case_ledger check-record demo-campaign --keys=a,b/);
    assert.match(calls, /new-report-gates .*demo-campaign --out .*gates-site --baseline-md .*index\.md/);
    assert.match(calls, /check_victim_naming_publish --slug demo-campaign --site .* --publish/);
  } finally { h.cleanup(); }
});

test('without --vault-dir the vault-only steps are absent and the count says so (25)', () => {
  const h = H.mk();
  try {
    const r = h.run(['preview', h.slug, '--out', h.out]);
    assert.strictEqual(r.status, 0, r.stdout + r.stderr);
    assert.deepStrictEqual(h.stepIds(), ORDER.filter((i) => i !== '1d-tabs-vault' && i !== '5-gates-vault'));
    assert.match(fs.readFileSync(path.join(h.out, 'steps.log'), 'utf8'), /note: no --keys given/);
  } finally { h.cleanup(); }
});

// [step id, env that makes it exit N, call number or null]
const WIRED = [
  ['0a-check-record', 'STUB_RC_case_ledger'], ['1a-check-report', 'STUB_RC_check-report'],
  ['1b-generate-manifests', 'STUB_RC_generate-detection-manifests'], ['1b-check-manifest', 'STUB_RC_check-detection-manifest'],
  ['1c-figure-nav', 'STUB_RC_check-figure-nav'], ['1d-tiers', 'STUB_RC_check-tiers'],
  ['1d-tabs-site', 'STUB_SEQ_check-tabs', '#N,0'], ['1d-tabs-vault', 'STUB_SEQ_check-tabs', '0,#N'],
  ['1e-check-wire', 'STUB_RC_check-wire'], ['1h-ioc-feeds', 'STUB_RC_check-ioc-feeds'],
  ['1h5-generate-attack', 'STUB_RC_generate-detection-attack'], ['1h5-check-attack', 'STUB_RC_check-detection-attack'],
  ['align-offline', 'STUB_RC_verify_detection_alignment'], ['6-stix-generate', 'STUB_RC_generate'],
  ['6-bundle-safety', 'STUB_RC_check_bundle_safety'], ['6-bundle-staleness', 'STUB_RC_check_bundle_staleness'],
  ['1i-victim-naming', 'STUB_RC_check_victim_naming'], ['5-victim-publish', 'STUB_RC_check_victim_naming_publish'],
  ['5-gates-vault', 'STUB_SEQ_new_report_gates', '#N,0'], ['5-gates-site', 'STUB_SEQ_new_report_gates', '0,#N'],
  ['5-companions', 'STUB_RC_check-companions'], ['5-catalog-kind', 'STUB_RC_check-catalog-kind'], ['5-defang', 'STUB_RC_check-defang']
];

for (const code of [1, 2]) {
  test('each wired step stops the run: exit ' + code + ' at it gives overall ' + code + ', no later step runs, and the receipt is written', () => {
    const h = H.mk();
    try {
      WIRED.forEach((w, i) => {
        const out = path.join(h.root, 'out-' + code + '-' + i);
        fs.writeFileSync(path.join(h.root, 'stub.log'), '');
        fs.rmSync(path.join(h.root, 'state'), { recursive: true, force: true }); fs.mkdirSync(path.join(h.root, 'state'));
        const env = {}; env[w[1]] = w[2] ? w[2].replace('#N', String(code)) : String(code);
        const r = spawnSync('bash', [path.join(h.tools, 'publish.sh')].concat(withVault(Object.assign({}, h, { out: out }))),
          { cwd: h.site, encoding: 'utf8', env: Object.assign({}, process.env, h.env(), env) });
        assert.strictEqual(r.status, code, w[0] + ': ' + r.stdout + r.stderr);
        const ids = fs.readFileSync(path.join(out, 'steps.log'), 'utf8').split('\n').filter((l) => /^\d\d:\d\d:\d\d\S*\s+\S/.test(l)).map((l) => l.split(/\s{2,}/)[3]);
        assert.strictEqual(ids[ids.length - 1], w[0], 'the run must end at ' + w[0] + ', got ' + ids.join(','));
        assert.deepStrictEqual(ids, ORDER.slice(0, ORDER.indexOf(w[0]) + 1), 'no step after ' + w[0] + ' may have run');
        const rc = JSON.parse(fs.readFileSync(path.join(out, 'receipt.json'), 'utf8'));
        assert.strictEqual(rc.overall_exit, code, w[0]);
        assert.strictEqual(rc.steps[rc.steps.length - 1].verdict, code === 1 ? 'FAIL' : 'NOT CHECKED');
        assert.match(lastLine(r.stdout), new RegExp('^publish preview demo-campaign: ' + (code === 1 ? 'FAIL' : 'NOT CHECKED')), r.stdout);
      });
    } finally { h.cleanup(); }
  });
}

test('an exit that is neither 0 nor 2 (here 3, or a crash 139) is a FAIL, never a pass; the wire fetch failing is NOT CHECKED, not FAIL', () => {
  const h = H.mk();
  try {
    let r = h.run(withVault(h), { 'STUB_RC_check-report': '3' });
    assert.strictEqual(r.status, 1);
    assert.match(fs.readFileSync(path.join(h.out, 'steps.log'), 'utf8'), /FAIL\s+exit=1\s+1a-check-report/);
    const out2 = path.join(h.root, 'out2');
    r = h.run(['preview', h.slug, '--out', out2], { 'STUB_RC_wire-pull': '1' });
    assert.strictEqual(r.status, 2, r.stdout);
    assert.match(fs.readFileSync(path.join(out2, 'steps.log'), 'utf8'), /NOT CHECKED\s+exit=2\s+1e-wire-pull/);
  } finally { h.cleanup(); }
});

test('the authoring preconditions are real: a live catalog entry, or a report without unlisted: true, FAILs at step 0 and nothing else runs', () => {
  const h = H.mk();
  try {
    fs.appendFileSync(path.join(h.site, '_data', 'catalog.yml'), '  - title: "Demo"\n    report_url: /reports/' + h.slug + '/\n');
    let r = h.run(['preview', h.slug, '--out', h.out]);
    assert.strictEqual(r.status, 1, r.stdout);
    assert.deepStrictEqual(h.stepIds(), ['0a-check-record', '0-preview-files']);
    assert.match(fs.readFileSync(path.join(h.out, 'steps', '0-preview-files.txt'), 'utf8'), /catalog: a LIVE entry/);
    fs.writeFileSync(path.join(h.site, '_data', 'catalog.yml'), 'entries:\n  #  - title: "Demo"\n  #    report_url: /reports/' + h.slug + '/\n');
    const rp = path.join(h.site, 'reports', h.slug, 'index.md');
    fs.writeFileSync(rp, fs.readFileSync(rp, 'utf8').replace('unlisted: true\n', ''));
    r = h.run(['preview', h.slug, '--out', path.join(h.root, 'o2')]);
    assert.strictEqual(r.status, 1);
    assert.match(fs.readFileSync(path.join(h.root, 'o2', 'steps', '0-preview-files.txt'), 'utf8'), /`unlisted: true` missing/);
  } finally { h.cleanup(); }
});

test('--keep-going runs every step after a stop; the overall exit is the worst verdict (FAIL beats NOT CHECKED) and the receipt says keep_going', () => {
  const h = H.mk();
  try {
    const r = h.run(withVault(h).concat(['--keep-going']), { 'STUB_RC_check-tiers': '2', 'STUB_RC_check-wire': '1' });
    assert.strictEqual(r.status, 1, r.stdout);
    assert.deepStrictEqual(h.stepIds(), ORDER);
    const rc = h.receipt();
    assert.strictEqual(rc.keep_going, true);
    assert.strictEqual(rc.overall_exit, 1);
    assert.deepStrictEqual(rc.denominator, { steps_run: 26, pass: 24, fail: 1, not_checked: 1, not_applicable: 0 });
  } finally { h.cleanup(); }
});

test('a generator that rewrites a file is named in its step line and in the receipt', () => {
  const h = H.mk();
  try {
    const r = h.run(withVault(h), { 'STUB_WRITE_generate-detection-attack': '_data/detection_attack.yml' });
    assert.strictEqual(r.status, 0, r.stdout);
    const log = fs.readFileSync(path.join(h.out, 'steps.log'), 'utf8');
    assert.match(log, /1h5-generate-attack\s+stub generate-detection-attack exit 0 \[rewrote: _data\/detection_attack\.yml\]/, log);
    const step = h.receipt().steps.find((s) => s.id === '1h5-generate-attack');
    assert.deepStrictEqual(step.changed_files, ['_data/detection_attack.yml']);
    // control: a step that rewrote nothing names nothing
    assert.deepStrictEqual(h.receipt().steps.find((s) => s.id === '1b-generate-manifests').changed_files, []);
  } finally { h.cleanup(); }
});

test('the receipt has the shape the pre-push hook reads: slug, sha256 of the bytes, steps with verdict and exit, overall exit, UTC time, site HEAD; and a copy sits in the git common dir', () => {
  const h = H.mk();
  try {
    const r = h.run(withVault(h));
    assert.strictEqual(r.status, 0, r.stdout);
    const rc = h.receipt();
    const rep = path.join(h.site, 'reports', h.slug, 'index.md');
    assert.strictEqual(rc.slug, h.slug);
    assert.strictEqual(rc.report_sha256, sha(rep));
    assert.strictEqual(rc.detection_sha256, sha(path.join(h.site, 'hunting-detections', h.slug + '-detections.md')));
    assert.strictEqual(rc.ioc_feed_sha256, sha(path.join(h.site, 'ioc-feeds', h.slug + '-iocs.json')));
    assert.strictEqual(rc.overall_exit, 0);
    assert.strictEqual(rc.overall_verdict, 'PASS');
    assert.match(rc.utc, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d+Z$/);
    assert.strictEqual(rc.site_head, spawnSync('git', ['rev-parse', 'HEAD'], { cwd: h.site, encoding: 'utf8' }).stdout.trim());
    assert.ok(rc.steps.every((s) => ['PASS', 'FAIL', 'NOT CHECKED'].indexOf(s.verdict) !== -1 && Number.isInteger(s.exit) && typeof s.last_line === 'string'));
    const copy = path.join(h.site, '.git', 'hl-receipts', h.slug + '.json');
    assert.strictEqual(fs.readFileSync(copy, 'utf8'), fs.readFileSync(path.join(h.out, 'receipt.json'), 'utf8'));
    const tracked = spawnSync('git', ['ls-files', '--others', '--exclude-standard'], { cwd: h.site, encoding: 'utf8' }).stdout;
    assert.doesNotMatch(tracked, /hl-receipts|receipt\.json/, 'a receipt must never be in the tracked tree: ' + tracked);
  } finally { h.cleanup(); }
});

test('a stop leaves a receipt with overall exit 1 or 2 that the pre-push hook would refuse; editing the report afterwards changes its sha', () => {
  const h = H.mk();
  try {
    h.run(withVault(h), { 'STUB_RC_check-report': '1' });
    const rc = h.receipt();
    assert.strictEqual(rc.overall_exit, 1);
    const rep = path.join(h.site, 'reports', h.slug, 'index.md');
    assert.strictEqual(rc.report_sha256, sha(rep));
    fs.appendFileSync(rep, 'a late edit\n');
    assert.notStrictEqual(rc.report_sha256, sha(rep));
  } finally { h.cleanup(); }
});

test('a missing node is NOT CHECKED, not a pass; golive is its own arm (publish-golive.test.js), and --push is not a go-live option', () => {
  const h = H.mk();
  try {
    let r = h.run(['golive', h.slug, '--out', h.out, '--push']);
    assert.strictEqual(r.status, 2);
    assert.match(r.stderr, /no --push for a go-live/);
    assert.strictEqual(h.log().length, 0);
    r = h.run(['preview', h.slug, '--out', h.out], { HL_NODE: '/nonexistent/node' });
    assert.strictEqual(r.status, 2, r.stdout);
    assert.match(lastLine(r.stdout), /NOT CHECKED/);
  } finally { h.cleanup(); }
});

// ---- the --push arm, against the throwaway clone and its local bare remote ----
function remoteTip(h) { return spawnSync('git', ['--git-dir', h.remote, 'rev-parse', 'main'], { encoding: 'utf8' }).stdout.trim(); }

test('--push after a PASS: stages the explicit preview set only, commits "Add report: <title>", pushes through the real pre-push hook on the driver\'s own receipt, then runs the post-push tab check; the browser step is skipped by flag and says so', () => {
  const h = H.mk();
  try {
    fs.writeFileSync(path.join(h.site, 'unrelated.txt'), 'wip\n');                       // untracked WIP must stay out
    fs.appendFileSync(path.join(h.site, '_data', 'metrics.yml'), 'reports: 2\n');         // a go-live file must stay out
    const before = remoteTip(h);
    const r = h.run(withVault(h).concat(['--push', '--no-browser']), { 'STUB_WRITE_generate-detection-manifests': '_data/detection_manifests.yml' });
    assert.strictEqual(r.status, 2, 'review r1 B1: --no-browser is NOT CHECKED, never a pass: ' + r.stdout + r.stderr);
    assert.notStrictEqual(remoteTip(h), before, 'the push must have reached the throwaway remote');
    const head = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: h.site, encoding: 'utf8' }).stdout.trim();
    assert.strictEqual(remoteTip(h), head);
    const subject = spawnSync('git', ['log', '-1', '--format=%s'], { cwd: h.site, encoding: 'utf8' }).stdout.trim();
    assert.strictEqual(subject, 'Add report: Demo Campaign Report');
    const files = spawnSync('git', ['show', '--name-only', '--format=', 'HEAD'], { cwd: h.site, encoding: 'utf8' }).stdout.trim().split('\n').sort();
    assert.deepStrictEqual(files, ['_data/detection_manifests.yml', 'hunting-detections/demo-campaign-detections.md', 'ioc-feeds/demo-campaign-iocs.json', 'reports/demo-campaign/index.md']);
    assert.match(spawnSync('git', ['status', '--porcelain'], { cwd: h.site, encoding: 'utf8' }).stdout, /unrelated\.txt/);
    assert.match(spawnSync('git', ['status', '--porcelain'], { cwd: h.site, encoding: 'utf8' }).stdout, /_data\/metrics\.yml/);
    // post-push: the tab check ran against the live URL with --against; the browser step did not run
    const calls = h.log().join('\n');
    assert.match(calls, /check-tabs-live https:\/\/example\.invalid\/reports\/demo-campaign\/ --against .*index\.md/);
    assert.doesNotMatch(calls, /verify-browser-report/);
    const log = fs.readFileSync(path.join(h.out, 'steps.log'), 'utf8');
    assert.match(log, /NOT CHECKED\s+exit=2\s+post-check-browser\s+--no-browser given: verify:browser:report was NOT RUN/);
    assert.match(lastLine(r.stdout), /^publish preview demo-campaign: NOT CHECKED /);
    assert.match(lastLine(r.stdout), /post-push browser pass NOT RUN \(--no-browser\): NOT CHECKED, not a pass/);
    assert.doesNotMatch(lastLine(r.stdout), /THE PUSH HAPPENED and a post-push step did not pass/);
    const rc = h.receipt();
    assert.strictEqual(rc.overall_exit, 2);
    assert.strictEqual(rc.overall_verdict, 'NOT CHECKED');
    assert.strictEqual(rc.steps.find((x) => x.id === 'post-check-browser').verdict, 'NOT CHECKED');
    assert.strictEqual(rc.steps.find((x) => x.id === 'push-push').verdict, 'PASS');
  } finally { h.cleanup(); }
});

test('--push without --no-browser runs the browser step (a stub here: no browser in tests)', () => {
  const h = H.mk();
  try {
    const r = h.run(withVault(h).concat(['--push']));
    assert.strictEqual(r.status, 0, r.stdout + r.stderr);
    assert.match(h.log().join('\n'), /verify-browser-report demo-campaign --md .* --shots /);
  } finally { h.cleanup(); }
});

test('--push after a stop: nothing is staged, committed or pushed, and the line says --push was not run', () => {
  const h = H.mk();
  try {
    const before = remoteTip(h);
    const headBefore = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: h.site, encoding: 'utf8' }).stdout.trim();
    const r = h.run(withVault(h).concat(['--push', '--no-browser']), { 'STUB_RC_check-defang': '2' });
    assert.strictEqual(r.status, 2, r.stdout);
    assert.strictEqual(remoteTip(h), before);
    assert.strictEqual(spawnSync('git', ['rev-parse', 'HEAD'], { cwd: h.site, encoding: 'utf8' }).stdout.trim(), headBefore);
    assert.strictEqual(spawnSync('git', ['diff', '--cached', '--name-only'], { cwd: h.site, encoding: 'utf8' }).stdout.trim(), '');
    assert.match(lastLine(r.stdout), /--push NOT RUN/);
  } finally { h.cleanup(); }
});

test('the pre-push hook refuses a push the driver did not clear: with no receipt in the common dir, the same commit is refused (control for the pass above)', () => {
  const h = H.mk();
  try {
    const g = (a) => spawnSync('git', a, { cwd: h.site, encoding: 'utf8' });
    g(['add', '--', 'reports/' + h.slug, 'hunting-detections', 'ioc-feeds']);
    g(['commit', '-q', '--no-verify', '-m', 'by hand']);
    const p = g(['push', 'origin', 'HEAD']);
    assert.notStrictEqual(p.status, 0, p.stdout + p.stderr);
    assert.match(p.stderr, /REFUSED/);
    assert.match(p.stderr, /publish\.sh preview demo-campaign/);
  } finally { h.cleanup(); }
});

test('post-push: NOT CHECKED while Pages is still building is retried (bounded), then passes; if it never answers the run ends NOT CHECKED after the push', () => {
  let h = H.mk();
  try {
    const r = h.run(withVault(h).concat(['--push']), { 'STUB_SEQ_check-tabs-live': '2,2,0' });
    assert.strictEqual(r.status, 0, r.stdout + r.stderr);
    assert.match(fs.readFileSync(path.join(h.out, 'steps.log'), 'utf8'), /post-check-tabs-live: exit 2 on try 1 of 3/);
    assert.strictEqual(h.log().filter((l) => /^check-tabs-live/.test(l)).length, 3);
  } finally { h.cleanup(); }
  h = H.mk();
  try {
    const r = h.run(withVault(h).concat(['--push', '--no-browser']), { 'STUB_RC_check-tabs-live': '2' });
    assert.strictEqual(r.status, 2, r.stdout);
    assert.strictEqual(h.log().filter((l) => /^check-tabs-live/.test(l)).length, 3, 'bounded by HL_POST_PUSH_TRIES');
    assert.match(lastLine(r.stdout), /THE PUSH HAPPENED/);
  } finally { h.cleanup(); }
});

// ---- T-0838 F1: review r1 findings B1, A2, B3 ----
test('B1: --no-browser records post-check-browser as NOT CHECKED in steps.log and the receipt and exits 2; control: without the flag the same run exits 0', () => {
  let h = H.mk();
  try {
    const r = h.run(withVault(h).concat(['--push', '--no-browser']));
    assert.strictEqual(r.status, 2, r.stdout);
    assert.match(fs.readFileSync(path.join(h.out, 'steps.log'), 'utf8'), /NOT CHECKED\s+exit=2\s+post-check-browser/);
    assert.strictEqual(h.receipt().steps.find((x) => x.id === 'post-check-browser').verdict, 'NOT CHECKED');
    assert.doesNotMatch(h.log().join('\n'), /verify-browser-report/);
  } finally { h.cleanup(); }
  h = H.mk();
  try {
    const r = h.run(withVault(h).concat(['--push']));
    assert.strictEqual(r.status, 0, r.stdout);
    assert.strictEqual(h.receipt().overall_exit, 0);
  } finally { h.cleanup(); }
});

const ADVISORY = '---\ntitle: "Demo Advisory"\npermalink: /reports/demo-campaign/\nunlisted: true\nsitemap: false\ndetection_page: /hunting-detections/demo-campaign-detections\n---\n' +
  '**Advisory:** CVE-2026-0001 in Example 1.0\n**Highest Severity:** HIGH\n\n## 1. Executive Summary\n{: .hl-tier-1}\n{: .hl-overview}\n\nText.\n';
const STIX_STEPS = ['6-stix-generate', '6-bundle-safety', '6-bundle-staleness'];
function asAdvisory(h) {
  fs.writeFileSync(path.join(h.site, 'reports', h.slug, 'index.md'), ADVISORY);
  fs.writeFileSync(path.join(h.vault, 'reports', h.slug, 'index.md'), ADVISORY);
  fs.rmSync(path.join(h.site, 'ioc-feeds'), { recursive: true });
}

test('A2: a feedless vulnerability research report records the three Step 6 STIX steps NOT APPLICABLE (not run, not PASS, not counted) and exits 0; control: a threat report runs them', () => {
  let h = H.mk();
  try {
    asAdvisory(h);
    const r = h.run(withVault(h));
    assert.strictEqual(r.status, 0, r.stdout);
    const calls = h.log().join('\n');
    assert.doesNotMatch(calls, /^generate |^check_bundle_safety |^check_bundle_staleness /m, 'the STIX tools must not be called: ' + calls);
    const log = fs.readFileSync(path.join(h.out, 'steps.log'), 'utf8');
    STIX_STEPS.forEach((id) => assert.match(log, new RegExp('NOT APPLICABLE\\s+exit=0\\s+' + id + '\\s+vulnerability research report'), id));
    const rc = h.receipt();
    STIX_STEPS.forEach((id) => assert.strictEqual(rc.steps.find((x) => x.id === id).verdict, 'NOT APPLICABLE'));
    assert.deepStrictEqual(rc.denominator, { steps_run: 23, pass: 23, fail: 0, not_checked: 0, not_applicable: 3 });
    assert.strictEqual(rc.overall_exit, 0);
    assert.match(lastLine(r.stdout), /PASS  \(23 steps run: 23 PASS, 0 FAIL, 0 NOT CHECKED, 3 NOT APPLICABLE/);
    // the steps either side still ran
    assert.ok(rc.steps.some((x) => x.id === 'align-offline' && x.verdict === 'PASS') && rc.steps.some((x) => x.id === '1i-victim-naming' && x.verdict === 'PASS'));
  } finally { h.cleanup(); }
  h = H.mk();
  try {
    const r = h.run(withVault(h));
    assert.strictEqual(r.status, 0, r.stdout);
    assert.match(h.log().join('\n'), /^generate .*demo-campaign/m);
    assert.ok(h.receipt().steps.filter((x) => STIX_STEPS.indexOf(x.id) !== -1).every((x) => x.verdict === 'PASS'));
    assert.strictEqual(h.receipt().denominator.not_applicable, 0);
  } finally { h.cleanup(); }
});

test('A2: an Advisory header on a report that has a vault IOC feed, or a Threat Level line, is a threat report: the STIX steps run (the mixed-header guard)', () => {
  for (const variant of ['vault-feed', 'threat-level']) {
    const h = H.mk();
    try {
      asAdvisory(h);
      if (variant === 'vault-feed') {
        fs.mkdirSync(path.join(h.vault, 'ioc-feeds'), { recursive: true });
        fs.writeFileSync(path.join(h.vault, 'ioc-feeds', h.slug + '-iocs.json'), '{}\n');
      } else {
        const p = path.join(h.site, 'reports', h.slug, 'index.md');
        fs.writeFileSync(p, ADVISORY.replace('**Highest Severity:** HIGH', '**Threat Level:** HIGH'));
      }
      const r = h.run(withVault(h));
      assert.strictEqual(r.status, 0, variant + ': ' + r.stdout);
      assert.ok(h.receipt().steps.filter((x) => STIX_STEPS.indexOf(x.id) !== -1).every((x) => x.verdict === 'PASS'), variant);
    } finally { h.cleanup(); }
  }
});

// ---- T-1069: the victim steps are NOT APPLICABLE when check_victim_naming.py says so ----
const VICTIM_STEPS = ['1i-victim-naming', '5-victim-publish'];
const NA_RC = { STUB_RC_check_victim_naming_applicability: '0', STUB_RC_check_victim_naming: '2' };

test('T-1069: a vulnerability research report records 1i-victim-naming and 5-victim-publish NOT APPLICABLE from the gate\'s own --applicability decision, runs neither victim check, and exits 0 with no --accept-victim-not-checked', () => {
  const h = H.mk();
  try {
    asAdvisory(h);
    // the stubbed victim gate would exit 2 (NOT CHECKED) if the step ran: only the N/A decision gets the run through
    const r = h.run(withVault(h), NA_RC);
    assert.strictEqual(r.status, 0, r.stdout);
    const calls = h.log().join('\n');
    assert.match(calls, /^check_victim_naming_applicability --slug demo-campaign --site .* --applicability/m, calls);
    assert.doesNotMatch(calls, /^check_victim_naming --slug/m, 'the victim step must not run: ' + calls);
    assert.doesNotMatch(calls, /^check_victim_naming_publish /m, 'the victim publish step must not run: ' + calls);
    const log = fs.readFileSync(path.join(h.out, 'steps.log'), 'utf8');
    VICTIM_STEPS.forEach((id) => assert.match(log, new RegExp('NOT APPLICABLE\\s+exit=0\\s+' + id + '\\s+.*names no victim'), id));
    VICTIM_STEPS.forEach((id) => assert.match(fs.readFileSync(path.join(h.out, 'steps', id + '.txt'), 'utf8'),
      /^NOT APPLICABLE: [^\n]*\n[^\n]*\d+ artifact\(s\) scanned[^\n]*\d+ candidate\(s\)[^\n]*\n\s*CANDIDATE  site:reports\/demo\/index\.md:12 /, id + ': the step file carries the gate\'s decision, its count line and every CANDIDATE row'));
    const rc = h.receipt();
    VICTIM_STEPS.forEach((id) => assert.strictEqual(rc.steps.find((x) => x.id === id).verdict, 'NOT APPLICABLE', id));
    assert.deepStrictEqual(rc.accepted_not_checked, []);
    // every step that ran passed; the count itself is the driver's step list, pinned by the order test, not here
    const d = rc.denominator;
    assert.deepStrictEqual({ fail: d.fail, not_checked: d.not_checked, not_applicable: d.not_applicable, all_pass: d.steps_run > 0 && d.pass === d.steps_run },
      { fail: 0, not_checked: 0, not_applicable: 5, all_pass: true });
    assert.strictEqual(rc.overall_exit, 0);
    assert.match(lastLine(r.stdout), new RegExp('PASS  \\(' + d.steps_run + ' steps run: ' + d.steps_run + ' PASS, 0 FAIL, 0 NOT CHECKED, 5 NOT APPLICABLE'));
  } finally { h.cleanup(); }
});

test('T-1069 control: a threat report still runs both victim steps as before: NOT CHECKED stops the run (exit 2), and --accept-victim-not-checked still accepts it; and the N/A is the gate\'s decision, not publish.sh\'s kind (an Advisory report the gate says applies keeps both steps)', () => {
  let h = H.mk();
  try {
    const r = h.run(withVault(h), { STUB_RC_check_victim_naming: '2' });
    assert.strictEqual(r.status, 2, r.stdout);
    assert.strictEqual(h.stepIds().pop(), '1i-victim-naming');
    assert.strictEqual(h.receipt().steps.find((x) => x.id === '1i-victim-naming').verdict, 'NOT CHECKED');
  } finally { h.cleanup(); }
  h = H.mk();
  try {
    const r = h.run(withVault(h).concat(['--accept-victim-not-checked']), { STUB_RC_check_victim_naming: '2', STUB_RC_check_victim_naming_publish: '2' });
    assert.strictEqual(r.status, 0, r.stdout);
    const rc = h.receipt();
    assert.deepStrictEqual(rc.accepted_not_checked, VICTIM_STEPS);
    VICTIM_STEPS.forEach((id) => assert.strictEqual(rc.steps.find((x) => x.id === id).verdict, 'NOT CHECKED', id));
    assert.strictEqual(rc.denominator.not_applicable, 0);
  } finally { h.cleanup(); }
  h = H.mk();
  try {
    asAdvisory(h); // publish.sh reads this as a vulnerability research report (Step 6 N/A); the gate says the victim gate applies
    const r = h.run(withVault(h), { STUB_RC_check_victim_naming: '2' });
    assert.strictEqual(r.status, 2, r.stdout);
    assert.strictEqual(h.stepIds().pop(), '1i-victim-naming');
    assert.strictEqual(h.receipt().steps.find((x) => x.id === '1i-victim-naming').verdict, 'NOT CHECKED');
  } finally { h.cleanup(); }
});

test('B3: without --accept-victim-not-checked a NOT CHECKED victim gate stops the run (exit 2); with it the run continues, the step stays NOT CHECKED, the receipt lists it, the exit is 0 and pre-push accepts the receipt', () => {
  let h = H.mk();
  try {
    const r = h.run(withVault(h), { STUB_RC_check_victim_naming: '2' });
    assert.strictEqual(r.status, 2, r.stdout);
    assert.strictEqual(h.stepIds().pop(), '1i-victim-naming');
    assert.deepStrictEqual(h.receipt().accepted_not_checked, []);
  } finally { h.cleanup(); }
  h = H.mk();
  try {
    const r = h.run(withVault(h).concat(['--accept-victim-not-checked', '--push', '--no-browser']),
      { STUB_RC_check_victim_naming: '2', STUB_RC_check_victim_naming_publish: '2' });
    // the push arm ran: the real pre-push hook accepted the receipt
    assert.notStrictEqual(spawnSync('git', ['--git-dir', h.remote, 'rev-parse', 'main'], { encoding: 'utf8' }).stdout.trim(), '');
    const rc = h.receipt();
    assert.deepStrictEqual(rc.accepted_not_checked, ['1i-victim-naming', '5-victim-publish']);
    ['1i-victim-naming', '5-victim-publish'].forEach((id) => assert.strictEqual(rc.steps.find((x) => x.id === id).verdict, 'NOT CHECKED', id));
    assert.match(fs.readFileSync(path.join(h.out, 'steps.log'), 'utf8'), /NOT CHECKED\s+exit=2\s+1i-victim-naming .*accepted/);
    assert.strictEqual(h.stepIds().length >= 26, true);
    assert.match(lastLine(r.stdout), /accepted NOT CHECKED \(--accept-victim-not-checked\): 1i-victim-naming 5-victim-publish/);
    assert.strictEqual(r.status, 2, r.stdout);
  } finally { h.cleanup(); }
  h = H.mk();
  try {
    const r = h.run(withVault(h).concat(['--accept-victim-not-checked', '--push']),
      { STUB_RC_check_victim_naming: '2', STUB_RC_check_victim_naming_publish: '2' });
    assert.strictEqual(r.status, 0, r.stdout + r.stderr);
    const head = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: h.site, encoding: 'utf8' }).stdout.trim();
    assert.strictEqual(spawnSync('git', ['--git-dir', h.remote, 'rev-parse', 'main'], { encoding: 'utf8' }).stdout.trim(), head, 'pre-push accepted the receipt and the push landed');
    const rc = h.receipt();
    assert.strictEqual(rc.overall_exit, 0);
    assert.strictEqual(rc.overall_verdict, 'PASS WITH ACCEPTED NOT CHECKED');
    assert.deepStrictEqual(rc.accepted_not_checked, ['1i-victim-naming', '5-victim-publish']);
    assert.match(lastLine(r.stdout), /^publish preview demo-campaign: PASS .*accepted NOT CHECKED \(--accept-victim-not-checked\): 1i-victim-naming 5-victim-publish/);
  } finally { h.cleanup(); }
});

test('B3: the flag accepts only the victim steps: another NOT CHECKED step still gives exit 2, and a victim FAIL (exit 1) is never accepted', () => {
  let h = H.mk();
  try {
    const r = h.run(withVault(h).concat(['--accept-victim-not-checked']), { STUB_RC_check_victim_naming: '2', 'STUB_RC_check-defang': '2' });
    assert.strictEqual(r.status, 2, r.stdout);
    assert.deepStrictEqual(h.receipt().accepted_not_checked, ['1i-victim-naming']);
    assert.strictEqual(h.stepIds().pop(), '5-defang');
  } finally { h.cleanup(); }
  h = H.mk();
  try {
    const r = h.run(withVault(h).concat(['--accept-victim-not-checked']), { STUB_RC_check_victim_naming: '1' });
    assert.strictEqual(r.status, 1, r.stdout);
    assert.strictEqual(h.stepIds().pop(), '1i-victim-naming');
    const r2 = h.run(withVault(h).concat(['--accept-victim-not-checked']), { 'STUB_RC_check-tiers': '2' });
    assert.strictEqual(r2.status, 2, 'the flag does not widen to other steps');
  } finally { h.cleanup(); }
});

// ---- T-0964: T-0838 sol r2 finding, publish.sh post-push receipt rewrite ----
// The harness's copy of lib/publish-receipt.js is swapped for a wrapper that runs the real writer on the first call
// (the pre-push receipt the hook reads) and fails on the second (the rewrite after the push arm).
const FAIL_SECOND_RECEIPT = `'use strict';
var fs = require('fs'), path = require('path'), cp = require('child_process');
var f = path.join(process.env.STUB_STATE, 'receipt.n'), n = 0;
try { n = Number(fs.readFileSync(f, 'utf8')); } catch (e) { n = 0; }
fs.writeFileSync(f, String(n + 1));
if (n >= 1) { console.error('NOT CHECKED  simulated receipt write failure'); process.exit(3); }
var r = cp.spawnSync(process.execPath, [path.join(__dirname, 'publish-receipt-real.js')].concat(process.argv.slice(2)), { stdio: 'inherit' });
process.exit(r.status == null ? 1 : r.status);
`;
function failSecondReceipt(h) {
  const lib = path.join(h.tools, 'lib');
  fs.renameSync(path.join(lib, 'publish-receipt.js'), path.join(lib, 'publish-receipt-real.js'));
  fs.writeFileSync(path.join(lib, 'publish-receipt.js'), FAIL_SECOND_RECEIPT);
}

test('T-0964: the receipt rewrite after a pushed PASS fails: the run ends NOT CHECKED (exit 2), never PASS; the stale receipt is named; a FAIL stays a FAIL; control: the same run with a working writer exits 0', () => {
  let h = H.mk();
  try {
    failSecondReceipt(h);
    const before = spawnSync('git', ['--git-dir', h.remote, 'rev-parse', 'main'], { encoding: 'utf8' }).stdout.trim();
    const r = h.run(withVault(h).concat(['--push']));
    assert.strictEqual(r.status, 2, r.stdout + r.stderr);
    assert.strictEqual(Number(fs.readFileSync(path.join(h.env().STUB_STATE, 'receipt.n'), 'utf8')), 2, 'the writer was called twice');
    assert.notStrictEqual(spawnSync('git', ['--git-dir', h.remote, 'rev-parse', 'main'], { encoding: 'utf8' }).stdout.trim(), before, 'the push landed on the first receipt');
    assert.match(r.stdout, /NOT CHECKED\s+the receipt could not be rewritten after the push arm/);
    assert.match(lastLine(r.stdout), /: NOT CHECKED /);
    assert.match(lastLine(r.stdout), /receipt rewrite after the push FAILED: receipt\.json is stale/);
    // the receipt on disk is the pre-push one: overall 0 and no post-push steps, which is why the exit must not be 0
    const rc = h.receipt();
    assert.strictEqual(rc.overall_exit, 0);
    assert.ok(!rc.steps.some((x) => /^post-/.test(x.id)));
    assert.strictEqual(JSON.parse(fs.readFileSync(path.join(h.out, 'push.json'), 'utf8')).overall_exit, 2);
  } finally { h.cleanup(); }
  h = H.mk();
  try {
    failSecondReceipt(h);
    const r = h.run(withVault(h).concat(['--push']), { 'STUB_RC_verify-browser-report': '1' });
    assert.strictEqual(r.status, 1, 'a post-push FAIL stays exit 1 when the rewrite also fails: ' + r.stdout);
    assert.match(lastLine(r.stdout), /: FAIL /);
  } finally { h.cleanup(); }
  h = H.mk();
  try {
    const r = h.run(withVault(h).concat(['--push']));
    assert.strictEqual(r.status, 0, r.stdout);
    assert.ok(h.receipt().steps.some((x) => x.id === 'post-check-browser'), 'control: the working writer rewrites the receipt with the post-push steps');
  } finally { h.cleanup(); }
});

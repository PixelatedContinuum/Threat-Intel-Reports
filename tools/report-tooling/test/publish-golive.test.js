'use strict';

/* T-0945 P1 (C2): publish.sh golive, with stubbed generators and gates (test/lib/publish-harness.js, mkGolive: the REAL publish.sh,
   receipt writer, lib/golive-flip.js, lib/golive-request.js and preview-file preconditions; every other tool a stub that logs
   its call and exits with the code the test sets). Nothing real is run: no Jekyll, no browser, no network, no sensor.

   Proved here: a full PASS run on a throwaway fixture makes the flip's edits, runs the steps in the documented order, makes two
   LOCAL commits with explicit paths and writes go-live-request.md; every stubbed step is wired (a FAIL at it stops the run
   with exit 1, a NOT CHECKED with exit 2, no later step runs, no commit is made); the real flip steps stop on a stale catalog
   title, on a report that is not a preview, and off main; NO ref of either throwaway remote moves and the arm holds no push;
   the request carries every field of the rule, its Repo lines are the format the approval gate reads, and it has no
   Approved line. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const H = require('./lib/publish-harness.js');

const TOOLS = path.join(__dirname, '..');
const GATE = path.join(TOOLS, '..', '..', '..', '..', '.claude', 'scripts', 'check_golive_approval.py');

const ORDER = ['0a-check-record', '0-main-branch', '0-preview-files', '0-site-clean', '0-stix-clean', '2-catalog-uncomment', '2-strip-flags', '2-tlp-clear',
  '1f-generate-ioc-index', '1f-check-ioc-index', '1g-generate-ioc-tables', '1g-check-ioc-tables', '2-repoint-ioc-feed',
  '4f-generate-actors', '4f-link-actors', '4f-check-actors', '1b-generate-manifests', '1b-check-manifest', '1h5-generate-attack', '1h5-check-attack',
  '4g-generate-xref', '4g-check-xref', '4d-suricata-generate', '4d-suricata-validate', '4d-suricata-publish', '4d-feed-shipped', 'align-offline',
  '4b-metrics', '4b-impact', '4c-social-card', '4c-thumbnail', '6-stix-generate', '6-bundle-safety', '6-bundle-staleness', '6-stix-index',
  '6-public-copy', '6-public-bundle-safety', '1i-victim-naming', '4h-generate-misp', '4h-check-misp', '4h-generate-stix-manifest',
  '4h-check-stix-manifest', '1a-check-report', '1c-figure-nav', '1d-tiers', '1d-tabs-site', '1d-tabs-vault', '1h-ioc-feeds', '5-victim-publish',
  '5-uta-log', '5-gates-vault', '5-gates-site', '5-companions', '5-catalog-kind', '5-defang', '5c-sponsors', '7-site-commit', '7-stix-commit'];

const lastLine = (s) => s.trim().split('\n').pop();
const read = (p) => fs.readFileSync(p, 'utf8');
const req = (h) => read(path.join(h.out, 'go-live-request.md'));
const stepLog = (out) => read(path.join(out, 'steps.log'));
// a stub writes its changes so the run's changed set is not empty; every generator that "rewrites" the site
const WRITES = { 'STUB_WRITE_generate-detection-manifests': '_data/detection_manifests.yml', STUB_WRITE_generate_card: 'assets/images/cards/demo-campaign.png' };

test('a full PASS run: the flip edits are made, every step runs in order, two local commits with explicit paths, the request is written, exit 0', () => {
  const h = H.mkGolive();
  try {
    const r = h.golive([], Object.assign({ STUB_WRITE_generate: 'bundles/demo-campaign.json' }, WRITES));
    assert.strictEqual(r.status, 0, r.stdout + r.stderr);
    assert.deepStrictEqual(h.stepIds(), ORDER);
    assert.match(lastLine(r.stdout), new RegExp('^publish golive demo-campaign: PASS  \\(' + ORDER.length + ' steps run: ' + ORDER.length + ' PASS, 0 FAIL, 0 NOT CHECKED'), r.stdout);
    // the flip's edits, in the site tree
    const rep = read(path.join(h.site, 'reports', h.slug, 'index.md'));
    assert.doesNotMatch(rep, /^unlisted:|^sitemap:|^preview_cover_label|^preview_severity/m, rep);
    assert.match(rep, /^hide: true$/m, 'hide: true stays');
    assert.match(rep, /^ioc_feed: \/ioc-feeds\/demo-campaign\/$/m, 'ioc_feed repointed to the indicator page');
    assert.match(rep, /^stix_bundle: \/stix\/demo-campaign\.json$/m);
    const det = read(path.join(h.site, 'hunting-detections', h.slug + '-detections.md'));
    assert.doesNotMatch(det, /unlisted|sitemap/);
    assert.doesNotMatch(read(path.join(h.vault, 'hunting-detections', h.slug + '-detections.md')), /unlisted|sitemap/, 'the vault copy too');
    const cat = read(path.join(h.site, '_data', 'catalog.yml'));
    assert.match(cat, /^  - title: "Demo Campaign Report"\n    date: 2026-11-17\n    severity: high\n/m);
    assert.match(cat, /^    report_url: \/reports\/demo-campaign\/\n    stix_url: \/stix\/demo-campaign\.json$/m);
    assert.doesNotMatch(cat, /PENDING GO-LIVE|^\s*#\s{2}/m, 'the banner and every commented line of the block are gone');
    assert.match(cat, /older\.json/, 'the other entry is untouched');
    assert.match(read(path.join(h.site, 'ioc-feeds', h.slug + '-iocs.json')), /"tlp": "CLEAR"/);
    assert.ok(fs.existsSync(path.join(h.site, 'stix', 'demo-campaign.json')));
    assert.ok(fs.existsSync(path.join(h.site, 'stix', 'hunters-ledger-stix-bundles.zip')));
    assert.match(read(path.join(h.site, 'feeds', 'suricata', 'hunters-ledger.rules')), /sid:3500001/);
    // two local commits, explicit paths, never the whole tree
    const subj = h.git(h.site, ['log', '-1', '--format=%s']);
    assert.strictEqual(subj, 'Go live: Demo Campaign Report');
    const files = h.git(h.site, ['show', '--name-only', '--format=', 'HEAD']).split('\n');
    ['reports/demo-campaign/index.md', '_data/catalog.yml', 'ioc-feeds/demo-campaign-iocs.json', 'stix/demo-campaign.json', 'stix/hunters-ledger-stix-bundles.zip',
      'feeds/suricata/hunters-ledger.rules', '_data/detection_manifests.yml', 'hunting-detections/demo-campaign-detections.md'].forEach((f) =>
      assert.ok(files.includes(f), f + ' missing from the site commit: ' + files.join(',')));
    assert.ok(!files.some((f) => /^tools\//.test(f) || /receipt/.test(f)), 'no tooling or receipt in the commit: ' + files.join(','));
    assert.strictEqual(h.git(h.site, ['status', '--porcelain']), '', 'the site tree is clean after the commit');
    assert.strictEqual(h.git(h.stix, ['log', '-1', '--format=%s']), 'Regenerate STIX bundle for go-live: demo-campaign');
    assert.deepStrictEqual(h.git(h.stix, ['show', '--name-only', '--format=', 'HEAD']).split('\n'), ['bundles/demo-campaign.json']);
    // the receipt
    const rc = h.receipt();
    assert.strictEqual(rc.kind, 'golive'); assert.strictEqual(rc.overall_exit, 0); assert.strictEqual(rc.golive.ready, true);
    assert.strictEqual(rc.golive.site.head, h.git(h.site, ['rev-parse', 'HEAD']));
    assert.ok(!fs.existsSync(path.join(h.site, '.git', 'hl-receipts', h.slug + '.json')), 'a go-live receipt does not overwrite the preview receipt the hook reads');
  } finally { h.cleanup(); }
});

test('NO push: both throwaway remotes keep every ref, the local commits are ahead of origin/main, and the go-live arm holds no push', () => {
  const h = H.mkGolive();
  try {
    const before = [h.refs(h.remote), h.refs(h.stixRemote)];
    const r = h.golive([], { STUB_WRITE_generate: 'bundles/demo-campaign.json' });
    assert.strictEqual(r.status, 0, r.stdout + r.stderr);
    assert.deepStrictEqual([h.refs(h.remote), h.refs(h.stixRemote)], before, 'a ref of a remote moved');
    assert.strictEqual(h.git(h.site, ['rev-list', '--count', 'origin/main..HEAD']), '1');
    assert.strictEqual(h.git(h.stix, ['rev-list', '--count', 'origin/main..HEAD']), '1');
    assert.ok(!h.log().some((l) => /push/i.test(l)), 'a stub saw a push');
    // grep: the golive section of publish.sh and the two go-live scripts name no `git push`
    const sh = read(path.join(TOOLS, 'publish.sh'));
    const arm = sh.slice(sh.indexOf('THE GO-LIVE ARM'), sh.indexOf('SITE_BASE="$(git'));
    assert.ok(arm.length > 5000, 'the go-live arm was found (' + arm.length + ' bytes)');
    assert.doesNotMatch(arm, /git\s+(-C\s+\S+\s+)?push|\bpush\b.*\borigin\b|\$REMOTE/, 'the go-live arm must contain no push');
    ['golive-flip.js', 'golive-request.js'].forEach((f) => assert.doesNotMatch(read(path.join(TOOLS, 'lib', f)), /\bgit\s+push|['"]push['"]/, f));
    // control: the grep would catch one (the preview arm's push line is exactly that shape)
    assert.match(sh, /git push "\$REMOTE" HEAD/, 'control: the pattern finds the preview arm push');
    // --push is refused for go-live, and nothing runs
    const r2 = h.golive(['--push']);
    assert.strictEqual(r2.status, 2);
    assert.match(r2.stderr, /no --push for a go-live/);
  } finally { h.cleanup(); }
});

test('the request: every field of the rule, the Repo lines in the format the approval gate reads, no Approved line, and the gate says not approved', () => {
  const h = H.mkGolive();
  try {
    const r = h.golive([], { STUB_WRITE_generate: 'bundles/demo-campaign.json', STUB_SIDMAP: '1' });
    assert.strictEqual(r.status, 0, r.stdout + r.stderr);
    const t = req(h);
    const siteSha = h.git(h.site, ['rev-parse', 'HEAD']), stixSha = h.git(h.stix, ['rev-parse', 'HEAD']);
    assert.match(t, /^Status: READY FOR HIS GO/m);
    assert.ok(t.split('\n').includes('Repo: Threat-Intel-Reports  branch: main  sha: ' + siteSha), t);
    assert.ok(t.split('\n').includes('Repo: hunters-ledger-stix  branch: main  sha: ' + stixSha), t);
    assert.strictEqual(t.split('\n').filter((l) => /^Repo:/.test(l)).length, 2);
    assert.doesNotMatch(t, /^Approved:/m, 'no Approved line');
    assert.doesNotMatch(lastLine(t), /^Approved:/);
    // mode, review verdict (absent: NOT CHECKED), Stage 6.8 path and Verdict line
    assert.match(t, /\*\*Mode:\*\* go-live/);
    assert.match(t, /Review verdict: NOT CHECKED: no .*review-result\.json/);
    assert.match(t, /Stage 6\.8 adversarial-pass record: .*stage6\.8-adversarial-pass\.md/);
    assert.match(t, /Its Verdict line: Verdict: PASS \(demo\)/);
    // files per commit, gates with results, URLs, rollback, NOT CHECKED, the person's checklist
    assert.match(t, /### Threat-Intel-Reports[\s\S]*"Go live: Demo Campaign Report"[\s\S]*M reports\/demo-campaign\/index\.md/);
    assert.match(t, /### hunters-ledger-stix[\s\S]*bundles\/demo-campaign\.json/);
    assert.match(t, /\| 4d-suricata-validate \| PASS \|/);
    assert.match(t, new RegExp('Denominator: ' + ORDER.length + ' step\\(s\\) recorded: ' + ORDER.length + ' PASS'));
    assert.match(t, /https:\/\/example\.invalid\/reports\/demo-campaign\//);
    assert.match(t, /https:\/\/example\.invalid\/stix\/demo-campaign\.json/);
    assert.match(t, /## Rollback[\s\S]*reset --hard[\s\S]*revert/);
    assert.match(t, /## NOT CHECKED[\s\S]*SOC groups of `verify_detection_alignment\.py`/);
    assert.match(t, /## A person must judge[\s\S]*Catalog entry, re-read against the report front matter[\s\S]*title: "Demo Campaign Report"[\s\S]*Social card/);
    // workflow-repo edits the driver did not commit: the vault detection copy, the vault feed (tlp already CLEAR: untouched), sid-map
    assert.match(t, /Edited in the workflow repo and NOT committed[\s\S]*sid-map\.json[\s\S]*hunting-detections\/demo-campaign-detections\.md/);
    assert.doesNotMatch(t, /threat-intel-vault\/ioc-feeds\/demo-campaign-iocs\.json/, 'the vault feed already read CLEAR: not edited');
    const gj = JSON.parse(read(path.join(h.out, 'golive.json')));
    assert.strictEqual(gj.ready, true); assert.strictEqual(gj.site.head, siteSha);
    // the approval gate's own parser, when this checkout sits in the workflow repo
    if (fs.existsSync(GATE)) {
      const run = (file, site) => spawnSync('/usr/bin/python3', [GATE, '--approval', file, '--root', h.root, '--site', site], { encoding: 'utf8' });
      let g = run(path.join(h.out, 'go-live-request.md'), h.site);
      assert.strictEqual(g.status, 1, g.stdout + g.stderr);
      assert.match(g.stdout, /go-live approval: FAIL: no Approved line as the last line/);
      // control: with an Approved line appended the parser reads the Repo line, and the SHA is not on origin/main yet (nothing was pushed)
      const approved = path.join(h.root, 'approved.md');
      fs.writeFileSync(approved, t + 'Approved: joseph 2026-12-02 "go"\n');
      g = run(approved, h.site);
      assert.strictEqual(g.status, 1, g.stdout + g.stderr);
      assert.match(g.stdout, new RegExp('go-live approval: FAIL: ' + siteSha + ' is not on origin/main'));
      // after the person pushes the commit (the test does it, not the arm) the same file passes
      h.git(h.site, ['push', '-q', '--no-verify', 'origin', 'main']);
      g = run(approved, h.site);
      assert.strictEqual(g.status, 0, g.stdout + g.stderr);
      assert.match(g.stdout, /PASS, 1 site sha\(s\) on origin\/main/);
    }
  } finally { h.cleanup(); }
});

// [step id, stub env that sets its exit, '#N,0'-style sequence marker or null]
const WIRED = [
  ['0a-check-record', 'STUB_RC_case_ledger'], ['1f-generate-ioc-index', 'STUB_RC_generate-ioc-index'], ['1f-check-ioc-index', 'STUB_RC_check-ioc-index'],
  ['1g-generate-ioc-tables', 'STUB_RC_generate-ioc-tables'], ['1g-check-ioc-tables', 'STUB_RC_check-ioc-tables'],
  ['4f-generate-actors', 'STUB_RC_generate-actors'], ['4f-link-actors', 'STUB_RC_link-actors'], ['4f-check-actors', 'STUB_RC_check-actors'],
  ['1b-generate-manifests', 'STUB_RC_generate-detection-manifests'], ['1b-check-manifest', 'STUB_RC_check-detection-manifest'],
  ['1h5-generate-attack', 'STUB_RC_generate-detection-attack'], ['1h5-check-attack', 'STUB_RC_check-detection-attack'],
  ['4g-generate-xref', 'STUB_RC_generate-xref'], ['4g-check-xref', 'STUB_RC_check-xref'],
  ['4d-suricata-generate', 'STUB_RC_generate_suricata_feed'], ['4d-suricata-validate', 'STUB_RC_validate_feed'], ['4d-feed-shipped', 'STUB_RC_check_feed_shipped'],
  ['align-offline', 'STUB_RC_verify_detection_alignment'], ['4b-metrics', 'STUB_RC_update-metrics'], ['4b-impact', 'STUB_RC_disclosure_outcomes'],
  ['4c-social-card', 'STUB_RC_generate_card'], ['4c-thumbnail', 'STUB_RC_ensure_thumbnail'],
  ['6-stix-generate', 'STUB_RC_generate'], ['6-bundle-safety', 'STUB_SEQ_check_bundle_safety', '#N,0'], ['6-bundle-staleness', 'STUB_RC_check_bundle_staleness'],
  ['6-public-bundle-safety', 'STUB_SEQ_check_bundle_safety', '0,#N'],
  ['1i-victim-naming', 'STUB_RC_check_victim_naming'], ['4h-generate-misp', 'STUB_RC_generate-misp-feed'], ['4h-check-misp', 'STUB_RC_check-misp-feed'],
  ['4h-generate-stix-manifest', 'STUB_RC_generate-stix-manifest'], ['4h-check-stix-manifest', 'STUB_RC_check-stix-manifest'],
  ['1a-check-report', 'STUB_RC_check-report'], ['1c-figure-nav', 'STUB_RC_check-figure-nav'], ['1d-tiers', 'STUB_RC_check-tiers'],
  ['1d-tabs-site', 'STUB_SEQ_check-tabs', '#N,0'], ['1d-tabs-vault', 'STUB_SEQ_check-tabs', '0,#N'], ['1h-ioc-feeds', 'STUB_RC_check-ioc-feeds'],
  ['5-victim-publish', 'STUB_RC_check_victim_naming_publish'], ['5-gates-vault', 'STUB_SEQ_new_report_gates', '#N,0'], ['5-gates-site', 'STUB_SEQ_new_report_gates', '0,#N'],
  ['5-companions', 'STUB_RC_check-companions'], ['5-catalog-kind', 'STUB_RC_check-catalog-kind'], ['5-defang', 'STUB_RC_check-defang']
];

for (const code of [1, 2]) {
  test('each wired step stops the run: exit ' + code + ' at it gives overall ' + code + ', no later step runs, no commit is made, a NOT READY request is written', () => {
    const h = H.mkGolive();
    try {
      const head0 = h.git(h.site, ['rev-parse', 'HEAD']), stix0 = h.git(h.stix, ['rev-parse', 'HEAD']);
      // the flip also edits the vault copies and the sid-map in the workflow root: keep a pristine copy of both and restore it each pass
      const keep = path.join(h.root, 'pristine');
      fs.cpSync(path.join(h.wf, 'threat-intel-vault'), path.join(keep, 'vault'), { recursive: true });
      fs.cpSync(path.join(h.wf, 'Projects', 'detection-feeds'), path.join(keep, 'df'), { recursive: true });
      WIRED.forEach((w, i) => {
        fs.rmSync(path.join(h.wf, 'threat-intel-vault'), { recursive: true, force: true }); fs.cpSync(path.join(keep, 'vault'), path.join(h.wf, 'threat-intel-vault'), { recursive: true });
        fs.rmSync(path.join(h.wf, 'Projects', 'detection-feeds'), { recursive: true, force: true }); fs.cpSync(path.join(keep, 'df'), path.join(h.wf, 'Projects', 'detection-feeds'), { recursive: true });
        // each pass starts from the committed preview again
        h.git(h.site, ['reset', '-q', '--hard', head0]); h.git(h.site, ['clean', '-qfd', '-e', 'tools/report-tooling/node_modules']);
        h.git(h.stix, ['reset', '-q', '--hard', stix0]);
        const out = path.join(h.root, 'out-' + code + '-' + i);
        fs.writeFileSync(path.join(h.root, 'stub.log'), '');
        fs.rmSync(path.join(h.root, 'state'), { recursive: true, force: true }); fs.mkdirSync(path.join(h.root, 'state'));
        const env = {}; env[w[1]] = w[2] ? w[2].replace('#N', String(code)) : String(code);
        const r = h.run(['golive', h.slug, '--out', out, '--vault-dir', path.join(h.vault, 'reports', h.slug), '--keys', 'a,b'], env);
        assert.strictEqual(r.status, code, w[0] + ': ' + r.stdout + r.stderr);
        const ids = stepLog(out).split('\n').filter((l) => /^\d\d:\d\d:\d\d\S*\s+\S/.test(l)).map((l) => l.split(/\s{2,}/)[3]);
        assert.strictEqual(ids[ids.length - 1], w[0], 'the run must end at ' + w[0] + ', got ' + ids.slice(-3).join(','));
        assert.deepStrictEqual(ids, ORDER.slice(0, ORDER.indexOf(w[0]) + 1), 'no step after ' + w[0] + ' may have run');
        assert.strictEqual(h.git(h.site, ['rev-parse', 'HEAD']), head0, 'no site commit after a stop at ' + w[0]);
        assert.strictEqual(h.git(h.stix, ['rev-parse', 'HEAD']), stix0, 'no STIX commit after a stop at ' + w[0]);
        const rc = JSON.parse(read(path.join(out, 'receipt.json')));
        assert.strictEqual(rc.overall_exit, code, w[0]); assert.strictEqual(rc.kind, 'golive');
        assert.strictEqual(rc.steps[rc.steps.length - 1].verdict, code === 1 ? 'FAIL' : 'NOT CHECKED');
        const t = read(path.join(out, 'go-live-request.md'));
        assert.match(t, /^Status: NOT READY/m, w[0]);
        assert.doesNotMatch(t, /^Repo:/m, 'a stopped run has no Repo line, so it can never be approved: ' + w[0]);
        assert.doesNotMatch(t, /^Approved:/m);
        assert.match(lastLine(r.stdout), new RegExp('^publish golive demo-campaign: ' + (code === 1 ? 'FAIL' : 'NOT CHECKED')), r.stdout);
      });
    } finally { h.cleanup(); }
  });
}

test('the real flip steps stop the run: a stale catalog title, a report that is not a preview, a repo off main, a dirty STIX repo; --keep-going runs on and commits nothing', () => {
  const h = H.mkGolive();
  try {
    const cat = path.join(h.site, '_data', 'catalog.yml'), orig = read(cat);
    // a parked block whose title predates a retitle (flip-list miss 1)
    fs.writeFileSync(cat, orig.replace('title: "Demo Campaign Report"', 'title: "Old Name"'));
    h.git(h.site, ['commit', '-q', '-a', '-m', 'retitle', '--no-verify']); // 0-site-clean wants a clean tree: the edit is committed, not loose
    let r = h.golive();
    assert.strictEqual(r.status, 1, r.stdout);
    assert.deepStrictEqual(h.stepIds().slice(-1), ['2-catalog-uncomment']);
    assert.match(read(path.join(h.out, 'steps', '2-catalog-uncomment.txt')), /catalog title "Old Name" differs from the report "Demo Campaign Report": the parked block is stale/);
    assert.strictEqual(read(cat), orig.replace('title: "Demo Campaign Report"', 'title: "Old Name"'), 'nothing was written on a FAIL');
    fs.writeFileSync(cat, orig);
    h.git(h.site, ['commit', '-q', '-a', '-m', 'retitle back', '--no-verify']);
    // not a preview: unlisted already gone
    const rp = path.join(h.site, 'reports', h.slug, 'index.md');
    fs.writeFileSync(rp, read(rp).replace('unlisted: true\n', ''));
    r = h.golive();
    assert.strictEqual(r.status, 1);
    assert.deepStrictEqual(h.stepIds().slice(-1), ['0-preview-files']);
    assert.match(read(path.join(h.out, 'steps', '0-preview-files.txt')), /`unlisted: true` missing/);
    h.git(h.site, ['checkout', '--', '.']);
    // off main
    h.git(h.site, ['checkout', '-q', '-b', 'staging']);
    r = h.golive();
    assert.strictEqual(r.status, 1);
    assert.deepStrictEqual(h.stepIds().slice(-1), ['0-main-branch']);
    assert.match(read(path.join(h.out, 'steps', '0-main-branch.txt')), /is on 'staging', not main/);
    assert.ok(!h.log().length || !h.log().some((l) => /^generate/.test(l)), 'nothing ran after the guard');
    h.git(h.site, ['checkout', '-q', 'main']);
    // dirty STIX repo
    fs.writeFileSync(path.join(h.stix, 'stray.txt'), 'x');
    r = h.golive();
    assert.strictEqual(r.status, 1);
    assert.deepStrictEqual(h.stepIds().slice(-1), ['0-stix-clean']);
    fs.rmSync(path.join(h.stix, 'stray.txt'));
    // --keep-going: one failing gate, every step still runs, nothing is committed, the request says NOT READY and names it
    const head0 = h.git(h.site, ['rev-parse', 'HEAD']);
    r = h.golive(['--keep-going'], { 'STUB_RC_check-defang': '1' });
    assert.strictEqual(r.status, 1, r.stdout);
    assert.deepStrictEqual(h.stepIds(), ORDER.filter((i) => !/^7-/.test(i)));
    assert.strictEqual(h.git(h.site, ['rev-parse', 'HEAD']), head0, 'no commit after a FAIL');
    assert.match(req(h), /Status: NOT READY[\s\S]*5-defang FAIL/);
    assert.match(stepLog(h.out), /no commit made: a step above was not PASS/);
  } finally { h.cleanup(); }
});

test('a feed stricter than CLEAR is set to CLEAR by the flip; a per-indicator marking that is not CLEAR is a FAIL; the vault feed is not rewritten when it already reads CLEAR', () => {
  const h = H.mkGolive();
  try {
    const feed = path.join(h.site, 'ioc-feeds', h.slug + '-iocs.json');
    const r = h.golive([], { STUB_WRITE_generate: 'bundles/demo-campaign.json' });
    assert.strictEqual(r.status, 0, r.stdout);
    assert.match(read(path.join(h.out, 'steps', '2-tlp-clear.txt')), /metadata\.tlp read "AMBER\+STRICT", set to "CLEAR"/);
    assert.match(read(feed), /"tlp": "CLEAR"/);
    // a marking on an indicator
    const h2 = H.mkGolive();
    try {
      const f2 = path.join(h2.site, 'ioc-feeds', h2.slug + '-iocs.json');
      fs.writeFileSync(f2, '{"metadata":{"tlp":"AMBER"},"network_indicators":[{"value":"x","tlp":"RED"}]}\n');
      h2.git(h2.site, ['commit', '-q', '-a', '-m', 'marked', '--no-verify']);
      const r2 = h2.golive();
      assert.strictEqual(r2.status, 1, r2.stdout);
      assert.match(read(path.join(h2.out, 'steps', '2-tlp-clear.txt')), /1 tlp marking\(s\) other than metadata\.tlp do not read CLEAR \(RED\)/);
    } finally { h2.cleanup(); }
  } finally { h.cleanup(); }
});

test('a validate-feed exit 3 (sensor unreachable) is NOT CHECKED and stops the run; the informational sponsor step does not stop it; a vulnerability research report marks the STIX steps NOT APPLICABLE', () => {
  const h = H.mkGolive();
  try {
    let r = h.golive([], { STUB_RC_validate_feed: '3' });
    assert.strictEqual(r.status, 2, r.stdout);
    assert.deepStrictEqual(h.stepIds().slice(-1), ['4d-suricata-validate']);
    assert.match(read(path.join(h.out, 'steps', '4d-suricata-validate.txt')), /NOT CHECKED: validate-feed exit 3/);
    assert.ok(!fs.existsSync(path.join(h.site, 'feeds', 'suricata', 'hunters-ledger.rules.new')), 'sanity');
    assert.strictEqual(read(path.join(h.site, 'feeds', 'suricata', 'hunters-ledger.rules')), '# old\n', 'an unvalidated feed was NOT copied onto the site');
  } finally { h.cleanup(); }
  const h2 = H.mkGolive();
  try {
    const r = h2.golive([], { STUB_RC_check_sponsor_interests: '2', STUB_WRITE_generate: 'bundles/demo-campaign.json' });
    assert.strictEqual(r.status, 0, r.stdout);
    assert.match(stepLog(h2.out), /NOT CHECKED\s+exit=2\s+5c-sponsors.*informational/);
    assert.match(lastLine(r.stdout), /informational NOT CHECKED .*: 5c-sponsors/);
    assert.deepStrictEqual(h2.receipt().accepted_not_checked, ['5c-sponsors']);
    assert.match(req(h2), /## NOT CHECKED[\s\S]*- 5c-sponsors:/);
    assert.match(req(h2), /^Status: READY FOR HIS GO/m);
    // sponsor step exit 1 is a FAIL, never informational
    const h3 = H.mkGolive();
    try {
      const r3 = h3.golive([], { STUB_RC_check_sponsor_interests: '1' });
      assert.strictEqual(r3.status, 1);
    } finally { h3.cleanup(); }
  } finally { h2.cleanup(); }
  const h4 = H.mkGolive();
  try {
    const rp = path.join(h4.site, 'reports', h4.slug, 'index.md');
    fs.writeFileSync(rp, read(rp).replace('\n---\n## 1.', '\n---\n**Advisory:** CVE-2026-0001\n\n## 1.'));
    fs.rmSync(path.join(h4.vault, 'ioc-feeds', h4.slug + '-iocs.json'));
    h4.git(h4.site, ['commit', '-q', '-a', '-m', 'vuln', '--no-verify']);
    const r4 = h4.golive(['--keep-going']);
    const log = stepLog(h4.out);
    assert.match(log, /NOT APPLICABLE\s+exit=0\s+6-stix-generate/);
    assert.doesNotMatch(log, /7-site-commit|7-stix-commit/, 'a run with a NOT CHECKED step makes no commit (the vulnerability rows the docs mark "not run to date" stop a go-live)');
    assert.match(req(h4), /^Status: NOT READY/m);
    assert.match(log, /NOT CHECKED\s+exit=2\s+4b-metrics.*not run to date/);
    assert.ok(!/6-stix-generate\s+stub/.test(log) && !h4.log().some((l) => /^generate\s+-m|^generate /.test(l)), 'the STIX generator did not run');
    assert.strictEqual(r4.status, 2, r4.stdout);
  } finally { h4.cleanup(); }
});

test('golive needs the same arguments as preview, a report that exists, and is not the preview arm: it never writes the preview receipt copy; help mentions golive', () => {
  const h = H.mkGolive();
  try {
    let r = h.run(['golive', 'no-such-report', '--out', h.out]);
    assert.strictEqual(r.status, 2);
    assert.match(r.stderr, /no reports\/no-such-report\/index\.md/);
    r = h.run(['golive', h.slug]);
    assert.strictEqual(r.status, 2);
    assert.match(r.stderr, /usage: bash tools\/report-tooling\/publish\.sh golive <slug> --out DIR/);
    r = h.run(['--help']);
    assert.match(r.stdout, /publish\.sh golive <slug> --out DIR/);
    assert.match(r.stdout, /go-live-request\.md/);
    r = h.run(['bogus', h.slug, '--out', h.out]);
    assert.strictEqual(r.status, 2);
    assert.match(r.stderr, /unknown mode 'bogus' \(preview, golive\)/);
  } finally { h.cleanup(); }
});

test('F1 (a): a site tree with any uncommitted change stops at 0-site-clean, exit 1, no commit; the message names the authored inputs; an untracked file stops it too', () => {
  const h = H.mkGolive();
  try {
    const head0 = h.git(h.site, ['rev-parse', 'HEAD']), stix0 = h.git(h.stix, ['rev-parse', 'HEAD']);
    // an authored input written before the run and not committed (review C1: it would feed the generators but stay out of the commit)
    fs.mkdirSync(path.join(h.site, '_data'), { recursive: true });
    fs.writeFileSync(path.join(h.site, '_data', 'actors.yml'), 'UTA-9999:\n  summary: new\n');
    let r = h.golive([], { STUB_WRITE_generate: 'bundles/demo-campaign.json' });
    assert.strictEqual(r.status, 1, r.stdout + r.stderr);
    assert.deepStrictEqual(h.stepIds().slice(-1), ['0-site-clean']);
    const msg = read(path.join(h.out, 'steps', '0-site-clean.txt'));
    assert.match(msg, /FAIL: .* has uncommitted changes/);
    assert.match(msg, /_data\/actors\.yml/);
    assert.match(msg, /Commit your authored inputs/);
    assert.strictEqual(h.git(h.site, ['rev-parse', 'HEAD']), head0, 'no site commit');
    assert.strictEqual(h.git(h.stix, ['rev-parse', 'HEAD']), stix0, 'no STIX commit');
    assert.match(req(h), /^Status: NOT READY/m);
    assert.doesNotMatch(req(h), /^Repo:/m);
    // a tracked, modified file stops it as well
    fs.rmSync(path.join(h.site, '_data', 'actors.yml'));
    fs.appendFileSync(path.join(h.site, 'feeds', 'suricata', 'hunters-ledger.rules'), '# edit\n');
    r = h.golive();
    assert.strictEqual(r.status, 1, r.stdout);
    assert.deepStrictEqual(h.stepIds().slice(-1), ['0-site-clean']);
    h.git(h.site, ['checkout', '--', '.']);
    // control: the same authored input committed first lets the run through, and it travels in the outgoing range
    fs.writeFileSync(path.join(h.site, '_data', 'actors.yml'), 'UTA-9999:\n  summary: new\n');
    h.git(h.site, ['add', '_data/actors.yml']); h.git(h.site, ['commit', '-q', '-m', 'actors', '--no-verify']);
    r = h.golive([], { STUB_WRITE_generate: 'bundles/demo-campaign.json' });
    assert.strictEqual(r.status, 0, r.stdout + r.stderr);
  } finally { h.cleanup(); }
});

test('F1 (b): an unpushed commit made before the run is listed, with its files, under "Also goes out with this push: N commits made before this run"', () => {
  const h = H.mkGolive();
  try {
    fs.mkdirSync(path.join(h.site, '_data'), { recursive: true });
    fs.writeFileSync(path.join(h.site, '_data', 'families.yml'), 'demo: decision\n');
    h.git(h.site, ['add', '_data/families.yml']); h.git(h.site, ['commit', '-q', '-m', 'family decision for the demo', '--no-verify']);
    const early = h.git(h.site, ['rev-parse', 'HEAD']);
    const r = h.golive([], { STUB_WRITE_generate: 'bundles/demo-campaign.json' });
    assert.strictEqual(r.status, 0, r.stdout + r.stderr);
    const t = req(h);
    assert.match(t, /^Status: READY FOR HIS GO/m, 'READY is unchanged by earlier commits that resolve');
    assert.match(t, /Also goes out with this push: 1 commit\(s\) made before this run \(Threat-Intel-Reports\)/);
    const sec = t.slice(t.indexOf('Also goes out with this push'));
    assert.ok(sec.includes(early.slice(0, 12)), 'the earlier commit sha is listed');
    assert.match(sec, /"family decision for the demo"/);
    assert.match(sec, /A _data\/families\.yml/);
    // the outgoing range counts it too: the run's own commit plus the earlier one
    assert.match(t, /Outgoing range \(Threat-Intel-Reports\), origin\/main\.\.HEAD: 2 commit\(s\)/);
    assert.match(t, /Outgoing range \(hunters-ledger-stix\), origin\/main\.\.HEAD: 1 commit\(s\)/);
    const gj = JSON.parse(read(path.join(h.out, 'golive.json')));
    assert.strictEqual(gj.site.before_run.length, 1); assert.strictEqual(gj.site.before_run[0].sha, early);
    assert.strictEqual(gj.stix.before_run.length, 0);
  } finally { h.cleanup(); }
});

test('F1 (c): no upstream ref for a repo: that repo\'s section says NOT CHECKED and the request is NOT READY with no Repo line', () => {
  const h = H.mkGolive();
  try {
    h.git(h.site, ['update-ref', '-d', 'refs/remotes/origin/main']);
    h.git(h.site, ['branch', '--unset-upstream']);
    const r = h.golive([], { STUB_WRITE_generate: 'bundles/demo-campaign.json' });
    assert.strictEqual(r.status, 2, r.stdout + r.stderr); // NOT READY request: the run is NOT CHECKED, never PASS (sol r1 follow-up)
    const t = req(h);
    assert.match(t, /^Status: NOT READY/m);
    assert.match(t, /the push destination ref origin\/main does not resolve/);
    assert.match(t, /Outgoing range \(Threat-Intel-Reports\): NOT CHECKED/);
    assert.doesNotMatch(t, /^Repo:/m);
    assert.strictEqual(JSON.parse(read(path.join(h.out, 'golive.json'))).ready, false);
  } finally { h.cleanup(); }
});

test('T-1034: a configured upstream other than the push destination (main tracking local main) does not shrink the outgoing range: it is counted against origin/main and the differing upstream is named', () => {
  const h = H.mkGolive();
  try {
    fs.mkdirSync(path.join(h.site, '_data'), { recursive: true });
    fs.writeFileSync(path.join(h.site, '_data', 'families.yml'), 'demo: decision\n');
    h.git(h.site, ['add', '_data/families.yml']); h.git(h.site, ['commit', '-q', '-m', 'family decision for the demo', '--no-verify']);
    const early = h.git(h.site, ['rev-parse', 'HEAD']);
    // main tracks local main: @{u}..HEAD is empty while origin/main..HEAD holds the earlier commit and the run's own
    h.git(h.site, ['config', 'branch.main.remote', '.']); h.git(h.site, ['config', 'branch.main.merge', 'refs/heads/main']);
    assert.strictEqual(h.git(h.site, ['rev-parse', '--abbrev-ref', '--symbolic-full-name', '@{u}']), 'main', 'fixture: the upstream is local main');
    const r = h.golive([], { STUB_WRITE_generate: 'bundles/demo-campaign.json' });
    assert.strictEqual(r.status, 0, r.stdout + r.stderr);
    const t = req(h);
    assert.match(t, /Outgoing range \(Threat-Intel-Reports\), origin\/main\.\.HEAD: 2 commit\(s\)/);
    assert.match(t, /Also goes out with this push: 1 commit\(s\) made before this run \(Threat-Intel-Reports\)/);
    assert.ok(t.slice(t.indexOf('Also goes out with this push')).includes(early.slice(0, 12)), 'the earlier commit is listed');
    assert.match(t, /The configured upstream `main` is not the push destination `origin\/main`/);
    const gj = JSON.parse(read(path.join(h.out, 'golive.json')));
    assert.strictEqual(gj.site.upstream, 'origin/main'); assert.strictEqual(gj.site.configured_upstream, 'main'); assert.strictEqual(gj.site.outgoing, 2);
  } finally { h.cleanup(); }
});

test('T-1034 r1: a local branch named origin/main cannot shadow the remote-tracking ref: the range is counted against refs/remotes/origin/main', () => {
  const h = H.mkGolive();
  try {
    fs.mkdirSync(path.join(h.site, '_data'), { recursive: true });
    fs.writeFileSync(path.join(h.site, '_data', 'families.yml'), 'demo: decision\n');
    h.git(h.site, ['add', '_data/families.yml']); h.git(h.site, ['commit', '-q', '-m', 'family decision for the demo', '--no-verify']);
    h.git(h.site, ['branch', 'origin/main']); // refs/heads/origin/main at the earlier commit: the short name now resolves to it
    const r = h.golive([], { STUB_WRITE_generate: 'bundles/demo-campaign.json' });
    assert.strictEqual(r.status, 0, r.stdout + r.stderr);
    const t = req(h);
    assert.match(t, /Outgoing range \(Threat-Intel-Reports\), origin\/main\.\.HEAD: 2 commit\(s\)/);
    assert.strictEqual(JSON.parse(read(path.join(h.out, 'golive.json'))).site.outgoing, 2);
  } finally { h.cleanup(); }
});

test('T-1034 r1: destination ref missing and a different upstream configured: NOT READY, and the configured upstream is named as not used', () => {
  const h = H.mkGolive();
  try {
    h.git(h.site, ['update-ref', '-d', 'refs/remotes/origin/main']);
    h.git(h.site, ['config', 'branch.main.remote', '.']); h.git(h.site, ['config', 'branch.main.merge', 'refs/heads/main']);
    const r = h.golive([], { STUB_WRITE_generate: 'bundles/demo-campaign.json' });
    assert.strictEqual(r.status, 2, r.stdout + r.stderr);
    const t = req(h);
    assert.match(t, /^Status: NOT READY/m);
    assert.match(t, /The configured upstream `main` is not the push destination `origin\/main`, and was not used/);
    assert.doesNotMatch(t, /^Repo:/m);
  } finally { h.cleanup(); }
});

// ---- T-1017: the vault copy of the report gets the same stix_bundle and ioc_feed as the site copy ----
const fmLine = (t, k) => { const m = new RegExp('^' + k + ':.*$', 'm').exec(t); return m ? m[0] : null; };

test('T-1017: a READY go-live writes stix_bundle and the repointed ioc_feed onto the vault copy of the report too, and the request lists the vault report as an uncommitted workflow-repo edit', () => {
  const h = H.mkGolive();
  try {
    const vrep = path.join(h.vault, 'reports', h.slug, 'index.md');
    assert.doesNotMatch(read(vrep), /^stix_bundle:/m, 'the fixture vault report starts without stix_bundle');
    const r = h.golive([], Object.assign({ STUB_WRITE_generate: 'bundles/demo-campaign.json' }, WRITES));
    assert.strictEqual(r.status, 0, r.stdout + r.stderr);
    const site = read(path.join(h.site, 'reports', h.slug, 'index.md')), vault = read(vrep);
    assert.strictEqual(fmLine(vault, 'stix_bundle'), 'stix_bundle: /stix/demo-campaign.json');
    assert.strictEqual(fmLine(site, 'stix_bundle'), fmLine(vault, 'stix_bundle'), 'same stix_bundle as the site copy');
    assert.strictEqual(fmLine(vault, 'ioc_feed'), 'ioc_feed: /ioc-feeds/demo-campaign/');
    assert.strictEqual(fmLine(site, 'ioc_feed'), fmLine(vault, 'ioc_feed'), 'same ioc_feed as the site copy');
    assert.match(read(path.join(h.out, 'steps', '2-repoint-ioc-feed.txt')), /PASS\s+ioc_feed \(vault\): ioc_feed set to \/ioc-feeds\/demo-campaign\/ in /);
    assert.match(read(path.join(h.out, 'steps', '6-public-copy.txt')), /STIX surfaced for the vault copy: stix_bundle: \/stix\/demo-campaign\.json in /);
    // C3: the vault report is among the workflow-repo files the request says the driver did not commit
    const t = req(h);
    const sec = /Edited in the workflow repo and NOT committed[\s\S]*?(?=\n## |\n### |$)/.exec(t);
    assert.ok(sec, t);
    assert.ok(sec[0].includes('threat-intel-vault/reports/demo-campaign/index.md'), 'vault report path in the list: ' + sec[0]);
  } finally { h.cleanup(); }
});

test('T-1017: an absent vault report is NOT CHECKED for the vault half of repoint and of the public copy (as strip and tlp treat an absent vault half), never PASS, and the site copy is still written', () => {
  const h = H.mkGolive();
  try {
    fs.rmSync(path.join(h.vault, 'reports', h.slug), { recursive: true, force: true });
    // no --vault-dir: the driver rejects one without an index.md; the vault root is the harness's, the report is gone
    const r = h.run(['golive', h.slug, '--out', h.out, '--keys', 'a,b', '--keep-going'], Object.assign({ STUB_WRITE_generate: 'bundles/demo-campaign.json' }, WRITES));
    assert.strictEqual(r.status, 2, r.stdout + r.stderr);
    const log = stepLog(h.out);
    assert.match(log, /NOT CHECKED\s+exit=2\s+2-repoint-ioc-feed/, log);
    assert.match(log, /NOT CHECKED\s+exit=2\s+6-public-copy/, log);
    assert.match(read(path.join(h.out, 'steps', '2-repoint-ioc-feed.txt')), /NOT CHECKED ioc_feed \(vault\): .*reports\/demo-campaign\/index\.md does not exist/);
    assert.match(read(path.join(h.out, 'steps', '6-public-copy.txt')), /NOT CHECKED: vault report .*does not exist/);
    const site = read(path.join(h.site, 'reports', h.slug, 'index.md'));
    assert.match(site, /^ioc_feed: \/ioc-feeds\/demo-campaign\/$/m, 'the site half is still done');
    assert.match(site, /^stix_bundle: \/stix\/demo-campaign\.json$/m);
    assert.match(req(h), /^Status: NOT READY/m);
  } finally { h.cleanup(); }
});

test('T-1017 r1: a READY run WITHOUT --vault-dir still lists the vault report it edited among the uncommitted workflow-repo files', () => {
  const h = H.mkGolive();
  try {
    const r = h.run(['golive', h.slug, '--out', h.out, '--keys', 'a,b'], Object.assign({ STUB_WRITE_generate: 'bundles/demo-campaign.json' }, WRITES));
    assert.strictEqual(r.status, 0, r.stdout + r.stderr);
    assert.match(read(path.join(h.vault, 'reports', h.slug, 'index.md')), /^stix_bundle: \/stix\/demo-campaign\.json$/m, 'the vault report was edited');
    const sec = /Edited in the workflow repo and NOT committed[\s\S]*?(?=\n## |\n### |$)/.exec(req(h));
    assert.ok(sec && sec[0].includes('threat-intel-vault/reports/demo-campaign/index.md'), 'vault report path in the list: ' + (sec && sec[0]));
  } finally { h.cleanup(); }
});

// ---- T-1401.4: the defects of the INV-2026-094 go-live ----
test('T-1401.4: the sponsor step reads the catalog and sponsors of the repo being published, not the script\'s default (the main checkout)', () => {
  const h = H.mkGolive();
  try {
    const r = h.golive([], { STUB_WRITE_generate: 'bundles/demo-campaign.json' });
    assert.strictEqual(r.status, 0, r.stdout + r.stderr);
    const call = h.log().filter((l) => /^check_sponsor_interests /.test(l));
    assert.strictEqual(call.length, 1, call.join('\n'));
    const site = fs.realpathSync(h.site);
    assert.ok(call[0].includes('--catalog ' + path.join(site, '_data', 'catalog.yml')), call[0]);
    assert.ok(call[0].includes('--sponsors ' + path.join(site, '_data', 'sponsors.yml')), call[0]);
  } finally { h.cleanup(); }
});

test('T-1401.4: the generated indexes are built from a catalog that already carries stix_url, so the committed family index is not stale', () => {
  const h = H.mkGolive();
  try {
    // generators that, like the real ones, copy the entry's stix_url into their index (the real check regenerates and diffs)
    const gen = "require('fs').writeFileSync('../../_data/NAME.yml', 'stix_url: ' + /stix_url: \\/stix\\/demo-campaign\\.json/.test(require('fs').readFileSync('../../_data/catalog.yml', 'utf8')) + '\\n');\n";
    ['family_index:generate-xref', 'actor_index:generate-actors'].forEach((p) => {
      const [name, tool] = p.split(':');
      fs.writeFileSync(path.join(h.tools, tool + '.js'), gen.replace('NAME', name));
    });
    h.git(h.site, ['commit', '-q', '-a', '-m', 'copying generators', '--no-verify']);
    const r = h.golive([], { STUB_WRITE_generate: 'bundles/demo-campaign.json' });
    assert.strictEqual(r.status, 0, r.stdout + r.stderr);
    for (const name of ['family_index', 'actor_index']) assert.strictEqual(h.git(h.site, ['show', 'HEAD:_data/' + name + '.yml']), 'stix_url: true', name);
    const cat = read(path.join(h.site, '_data', 'catalog.yml'));
    assert.strictEqual(cat.match(/stix_url: \/stix\/demo-campaign\.json/g).length, 1, 'added once: ' + cat);
  } finally { h.cleanup(); }
});

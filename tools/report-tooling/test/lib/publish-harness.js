'use strict';

/* A throwaway site repo for testing publish.sh (T-0838 P2): the REAL publish.sh, lib/publish-receipt.js,
   check-preview-files.js and lib/preview-files.js, with every other tool it calls replaced by a stub
   that logs its arguments and exits with the code the test sets (STUB_RC_<name>). The workflow root
   (HL_WF) is a throwaway tree holding stubs for the Python gates. Nothing real is run and nothing
   touches a network or a browser. The site repo is a CLONE of a throwaway bare remote, so --push has
   somewhere to go that is not a real repository.

   A stub's name is the script's base name; check-tabs.js called with a URL is `check-tabs-live`.
   STUB_RC_<name>=N sets the exit; STUB_SEQ_<name>=a,b,c gives the exit of the 1st, 2nd, 3rd call (the
   last repeats); STUB_WRITE_<name>=relpath makes the stub write that file in the site repo. */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const TOOLS = path.join(__dirname, '..', '..');
const HOOKS = path.join(TOOLS, '..', 'git-hooks');

/* Adds the '_' spelling of every STUB_ variable whose name holds a '-' (see E() in NODE_STUB). */
function stubEnv(env) {
  Object.keys(env).forEach((k) => { if (/^STUB_/.test(k) && k.indexOf('-') !== -1) env[k.replace(/-/g, '_')] = env[k]; });
  return env;
}

const NODE_STUB = `'use strict';
var fs = require('fs'), path = require('path');
var name = path.basename(__filename, '.js');
if (name === 'stub-npm') name = process.argv[2];
var args = process.argv.slice(name === process.argv[2] ? 3 : 2);
if (name === 'check-tabs' && /^http/.test(args[0] || '')) name = 'check-tabs-live';
fs.appendFileSync(process.env.STUB_LOG, name + ' ' + args.join(' ') + '\\n');
/* npm runs scripts through sh; dash (Ubuntu's sh, so CI's) drops variables whose names hold a '-',
   so each STUB_ variable is also read under its '_' spelling, which run() always sets */
function E(k) { return process.env[k] !== undefined ? process.env[k] : process.env[k.replace(/-/g, '_')]; }
var w = E('STUB_WRITE_' + name);
if (w) { fs.mkdirSync(path.dirname(path.join(process.env.STUB_REPO, w)), { recursive: true }); fs.appendFileSync(path.join(process.env.STUB_REPO, w), 'changed by ' + name + '\\n'); }
var rc = Number(E('STUB_RC_' + name) || 0);
var seq = E('STUB_SEQ_' + name);
if (seq) {
  var f = path.join(process.env.STUB_STATE, name + '.n'), n = 0;
  try { n = Number(fs.readFileSync(f, 'utf8')); } catch (e) { n = 0; }
  fs.writeFileSync(f, String(n + 1));
  var list = seq.split(',').map(Number); rc = list[Math.min(n, list.length - 1)];
}
console.log('stub ' + name + ' exit ' + rc);
process.exit(rc);
`;

const PY_STUB = `import os, sys
name = '__NAME__'
if '--publish' in sys.argv:
    name += '_publish'
if '--applicability' in sys.argv:
    # T-1069: the gate's own N/A decision. Default 1 = the gate applies; STUB_RC_<name>_applicability=0 = NOT APPLICABLE.
    name += '_applicability'
    with open(os.environ['STUB_LOG'], 'a') as f:
        f.write(name + ' ' + ' '.join(sys.argv[1:]) + '\\n')
    if int(os.environ.get('STUB_RC_' + name, '1')) == 0:
        print('NOT APPLICABLE: stub reason, a vulnerability research report names no victim')
        print('  1 artifact(s) scanned for organisation-shaped text (stub); 1 candidate(s).')
        print("  CANDIDATE  site:reports/demo/index.md:12  IPv4 address '203.0.113.9'")
        sys.exit(0)
    print('APPLICABLE: stub')
    sys.exit(0)
with open(os.environ['STUB_LOG'], 'a') as f:
    f.write(name + ' ' + ' '.join(sys.argv[1:]) + '\\n')
w = os.environ.get('STUB_WRITE_' + name)
if w:
    p = os.path.join(os.environ['STUB_REPO_WRITE_' + name], w)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, 'a').write('changed by ' + name + '\\n')
rc = int(os.environ.get('STUB_RC_' + name, '0'))
seq = os.environ.get('STUB_SEQ_' + name)
if seq:
    f = os.path.join(os.environ['STUB_STATE'], name + '.n')
    try:
        n = int(open(f).read())
    except Exception:
        n = 0
    open(f, 'w').write(str(n + 1))
    lst = [int(x) for x in seq.split(',')]
    rc = lst[min(n, len(lst) - 1)]
print('stub ' + name + ' exit ' + str(rc))
sys.exit(rc)
`;

const NODE_TOOLS = ['check-report', 'generate-detection-manifests', 'check-detection-manifest', 'lib/check-figure-nav', 'lib/check-tiers',
  'check-tabs', 'check-wire', 'check-ioc-feeds', 'generate-detection-attack', 'check-detection-attack', 'check-companions',
  'check-catalog-kind', 'check-defang'];

function w(p, text, mode) {
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, text, mode ? { mode } : undefined);
}
function g(cwd, args) {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' });
  if (r.status !== 0) throw new Error('git ' + args.join(' ') + ': ' + r.stderr);
  return r.stdout.trim();
}

const SLUG = 'demo-campaign';
const REPORT = '---\ntitle: "Demo Campaign Report"\npermalink: /reports/' + SLUG + '/\nunlisted: true\nsitemap: false\n' +
  'detection_page: /hunting-detections/' + SLUG + '-detections\nioc_feed: /ioc-feeds/' + SLUG + '-iocs.json\n---\n' +
  '## 1. Executive Summary\n{: .hl-tier-1}\n{: .hl-tab-overview}\n\nText.\n';
const DETECTION = '---\npermalink: /hunting-detections/' + SLUG + '-detections/\nunlisted: true\nsitemap: false\n---\nrules\n';

/* Returns { root, wf, site, remote, vault, tools, out, run(args, env), log(), cleanup() } */
function mk(opts) {
  opts = opts || {};
  const base = process.env.HL_TEST_SCRATCH || os.tmpdir();
  fs.mkdirSync(base, { recursive: true });
  const root = fs.mkdtempSync(path.join(base, 'hl-publish-'));
  const wf = path.join(root, 'wf');
  const remote = path.join(root, 'remote.git');
  const site = path.join(wf, 'repos', 'Threat-Intel-Reports');
  const tools = path.join(site, 'tools', 'report-tooling');
  const vault = path.join(wf, 'threat-intel-vault');
  g(root, ['init', '-q', '--bare', '-b', 'main', remote]);

  // the site repo: clone of the bare remote, so there is an origin to push to
  fs.mkdirSync(path.dirname(site), { recursive: true });
  spawnSync('git', ['clone', '-q', remote, site], { encoding: 'utf8' });
  g(site, ['checkout', '-q', '-b', 'main']);
  g(site, ['config', 'user.email', 't@example.invalid']);
  g(site, ['config', 'user.name', 't']);

  // real files under test
  w(path.join(tools, 'publish.sh'), fs.readFileSync(path.join(TOOLS, 'publish.sh'), 'utf8'), 0o755);
  ['lib/publish-receipt.js', 'check-preview-files.js', 'lib/preview-files.js'].forEach((f) =>
    w(path.join(tools, f), fs.readFileSync(path.join(TOOLS, f), 'utf8')));
  // stubs
  NODE_TOOLS.forEach((t) => w(path.join(tools, t + '.js'), NODE_STUB));
  w(path.join(tools, 'new-report-gates.sh'),
    '#!/usr/bin/env bash\necho "new-report-gates $*" >> "$STUB_LOG"\nrc=${STUB_RC_new_report_gates:-0}\n' +
    'if [ -n "${STUB_SEQ_new_report_gates:-}" ]; then n=$(cat "$STUB_STATE/ng.n" 2>/dev/null || echo 0); echo $((n+1)) > "$STUB_STATE/ng.n"; IFS=, read -ra L <<< "$STUB_SEQ_new_report_gates"; i=$n; [ $i -ge ${#L[@]} ] && i=$((${#L[@]}-1)); rc=${L[$i]}; fi\n' +
    'echo "gates: stub exit $rc"; exit $rc\n', 0o755);
  w(path.join(tools, 'stub-npm.js'), NODE_STUB);
  w(path.join(tools, 'package.json'), JSON.stringify({ name: 'stub', scripts: {
    'wire:pull': 'node stub-npm.js wire-pull', 'verify:browser:report': 'node stub-npm.js verify-browser-report' } }));
  // python gates in the workflow root
  const py = (rel, name) => w(path.join(wf, rel), PY_STUB.replace('__NAME__', name));
  py('.claude/scripts/case_ledger.py', 'case_ledger');
  py('.claude/scripts/check_victim_naming.py', 'check_victim_naming');
  py('Projects/detection-feeds/verify_detection_alignment.py', 'verify_detection_alignment');
  py('Projects/report-to-stix/check_bundle_safety.py', 'check_bundle_safety');
  py('Projects/report-to-stix/check_bundle_staleness.py', 'check_bundle_staleness');
  w(path.join(wf, 'Projects/report-to-stix/report_to_stix/__init__.py'), '');
  py('Projects/report-to-stix/report_to_stix/generate.py', 'generate');
  fs.mkdirSync(path.join(wf, 'repos', 'hunters-ledger-stix', 'bundles'), { recursive: true });

  // site content: a preview in the shape the preconditions want
  w(path.join(site, 'reports', SLUG, 'index.md'), REPORT);
  w(path.join(site, 'hunting-detections', SLUG + '-detections.md'), DETECTION);
  w(path.join(site, 'ioc-feeds', SLUG + '-iocs.json'), '{"metadata":{}}\n');
  w(path.join(site, '_data', 'catalog.yml'), 'entries:\n  # ===== PENDING GO-LIVE =====\n  #  - title: "Demo"\n  #    report_url: /reports/' + SLUG + '/\n');
  w(path.join(site, '_data', 'metrics.yml'), 'reports: 1\n');
  w(path.join(vault, 'hunting-detections', SLUG + '-detections.md'), DETECTION);
  w(path.join(vault, 'reports', SLUG, 'index.md'), REPORT);
  // the real pre-push hook, so --push is judged by it
  w(path.join(site, 'tools', 'git-hooks', 'pre-push'), fs.readFileSync(path.join(HOOKS, 'pre-push'), 'utf8'), 0o755);
  w(path.join(site, 'tools', 'git-hooks', 'prepush.js'), fs.readFileSync(path.join(HOOKS, 'prepush.js'), 'utf8'));
  w(path.join(site, '.gitignore'), 'node_modules/\n');
  g(site, ['config', 'core.hooksPath', 'tools/git-hooks']);
  // base commit holds everything except what a publish adds; the report itself starts untracked
  const rep = fs.readFileSync(path.join(site, 'reports', SLUG, 'index.md'), 'utf8');
  fs.rmSync(path.join(site, 'reports'), { recursive: true });
  fs.rmSync(path.join(site, 'hunting-detections'), { recursive: true });
  fs.rmSync(path.join(site, 'ioc-feeds'), { recursive: true });
  g(site, ['add', '-A']);
  g(site, ['commit', '-q', '-m', 'base', '--no-verify']);
  g(site, ['push', '-q', '--no-verify', 'origin', 'main']);
  w(path.join(site, 'reports', SLUG, 'index.md'), rep);
  w(path.join(site, 'hunting-detections', SLUG + '-detections.md'), DETECTION);
  w(path.join(site, 'ioc-feeds', SLUG + '-iocs.json'), '{"metadata":{}}\n');

  const out = path.join(root, 'out');
  const logf = path.join(root, 'stub.log'), state = path.join(root, 'state');
  fs.mkdirSync(state);
  fs.writeFileSync(logf, '');
  const base_env = {
    STUB_LOG: logf, STUB_STATE: state, STUB_REPO: site, HL_WF: wf, HL_PY: '/usr/bin/python3', HL_GATES_PY: '/usr/bin/python3',
    NODE_PATH: path.join(TOOLS, 'node_modules'), HL_POST_PUSH_TRIES: '3', HL_POST_PUSH_SLEEP: '0', HL_SITE_URL: 'https://example.invalid'
  };
  ['case_ledger', 'check_victim_naming', 'verify_detection_alignment', 'check_bundle_safety', 'check_bundle_staleness', 'generate']
    .forEach((n) => { base_env['STUB_REPO_WRITE_' + n] = n === 'generate' ? path.join(wf, 'repos', 'hunters-ledger-stix') : site; });
  return {
    root, wf, site, remote, vault, tools, out, slug: SLUG, env() { return base_env; },
    run(args, env) {
      return spawnSync('bash', [path.join(tools, 'publish.sh')].concat(args || ['preview', SLUG, '--out', out]),
        { cwd: site, encoding: 'utf8', env: stubEnv(Object.assign({}, process.env, base_env, env || {})) });
    },
    log() { return fs.readFileSync(logf, 'utf8').split('\n').filter(Boolean); },
    stepIds() { return fs.readFileSync(path.join(out, 'steps.log'), 'utf8').split('\n').filter((l) => /^\d\d:\d\d:\d\d\S*\s+\S/.test(l)).map((l) => l.split(/\s{2,}/)[3]).filter(Boolean); },
    receipt() { return JSON.parse(fs.readFileSync(path.join(out, 'receipt.json'), 'utf8')); },
    cleanup() { fs.rmSync(root, { recursive: true, force: true }); }
  };
}

/* ---- the go-live fixture (T-0945): a COMMITTED preview, the parked catalog block in its real shape, a vault with the
   detection copy and both IOC feeds, a STIX repo (a clone of its own throwaway bare remote) holding the preview bundle, and
   stubs for every generator and gate the go-live arm calls. REAL: publish.sh, lib/publish-receipt.js, lib/golive-flip.js,
   lib/golive-request.js, check-preview-files.js. The stubs log their arguments like the preview's. The throwaway remotes are
   exposed (remote, stixRemote) so a test can prove no ref moved. */
const GOLIVE_NODE_TOOLS = ['generate-ioc-index', 'check-ioc-index', 'generate-ioc-tables', 'check-ioc-tables', 'generate-actors', 'link-actors',
  'check-actors', 'generate-xref', 'check-xref', 'generate-misp-feed', 'check-misp-feed', 'generate-stix-manifest', 'check-stix-manifest'];

const CATALOG_PARKED = 'entries:\n  # ===== PENDING GO-LIVE: demo (uncomment at launch) =====\n  # Withheld on purpose: an unlisted PREVIEW.\n' +
  '  #  - title: "Demo Campaign Report"\n  #    date: 2026-11-17\n  #    severity: high\n  #    tags: [Open Dir, C2]\n' +
  '  #    report_url: /reports/' + SLUG + '/\n  #    cover_label: "Demo"\n  #    detection_url: /hunting-detections/' + SLUG + '-detections\n' +
  '  #    ioc_url: /ioc-feeds/' + SLUG + '-iocs.json\n  # ==========================================================\n' +
  '  - title: "An older report"\n    date: 2026-01-01\n    severity: low\n    report_url: /reports/older/\n    stix_url: /stix/older.json\n';
const GOLIVE_REPORT = '---\ntitle: "Demo Campaign Report"\ndate: \'2026-11-17\'\npermalink: /reports/' + SLUG + '/\nhide: true\nunlisted: true\nsitemap: false\n' +
  'preview_cover_label: "Demo"   # preview only\npreview_severity: high\ndetection_page: /hunting-detections/' + SLUG + '-detections\n' +
  'ioc_feed: /ioc-feeds/' + SLUG + '-iocs.json\n---\n## 1. Executive Summary\n{: .hl-tier-1}\n{: .hl-tab-overview}\n\nText.\n';
const SITE_PY = `import pathlib, zipfile
def add_catalog_stix_url(catalog_text, slug, indent="    "):
    v = f"/stix/{slug}.json"
    if f"stix_url: {v}" in catalog_text: return catalog_text
    t = f"report_url: /reports/{slug}/"; out = []
    for ln in catalog_text.split("\\n"):
        out.append(ln)
        if ln.strip() == t: out.append(f"{indent}stix_url: {v}")
    return "\\n".join(out)
def add_front_matter_field(md, field, value):
    return md.replace("\\n---\\n", f"\\n{field}: {value}\\n---\\n", 1)
def build_site_zip(stix_dir, zip_path):
    files = sorted(p for p in pathlib.Path(stix_dir).glob("*.json") if p.name != "manifest.json")
    with zipfile.ZipFile(zip_path, "w") as z:
        for p in files: z.write(p, p.name)
    return len(files)
`;

function mkGolive(opts) {
  opts = opts || {};
  const h = mk(opts);
  const { root, wf, site, tools, vault } = h;
  const stixDir = path.join(wf, 'repos', 'hunters-ledger-stix');
  const stixRemote = path.join(root, 'stix-remote.git');
  // real files of the go-live arm, and its stubs
  ['lib/golive-flip.js', 'lib/golive-request.js'].forEach((f) => w(path.join(tools, f), fs.readFileSync(path.join(TOOLS, f), 'utf8')));
  GOLIVE_NODE_TOOLS.forEach((t) => w(path.join(tools, t + '.js'), NODE_STUB));
  const py = (rel, name) => w(path.join(wf, rel), PY_STUB.replace('__NAME__', name));
  w(path.join(tools, 'update-metrics.py'), PY_STUB.replace('__NAME__', 'update-metrics'));
  w(path.join(site, 'tools', 'social-card', 'generate_card.py'), PY_STUB.replace('__NAME__', 'generate_card'));
  w(path.join(site, 'tools', 'social-card', 'ensure_thumbnail.py'), PY_STUB.replace('__NAME__', 'ensure_thumbnail'));
  py('.claude/scripts/disclosure_outcomes.py', 'disclosure_outcomes');
  py('.claude/scripts/check_sponsor_interests.py', 'check_sponsor_interests');
  py('Projects/detection-feeds/check_feed_shipped.py', 'check_feed_shipped');
  w(path.join(wf, 'Projects/detection-feeds/generate_suricata_feed.py'), PY_STUB.replace('__NAME__', 'generate_suricata_feed') +
    "\nout = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'out'); os.makedirs(out, exist_ok=True)\n" +
    "open(os.path.join(out, 'hunters-ledger.rules'), 'w').write('alert tcp any any -> any any (msg:\"demo\"; sid:3500001;)\\n')\n");
  // PY_STUB exits before the lines above; move the exit to the end for this one
  const gp = path.join(wf, 'Projects/detection-feeds/generate_suricata_feed.py');
  fs.writeFileSync(gp, fs.readFileSync(gp, 'utf8').replace('sys.exit(rc)\n', '').replace(/$/, 'if os.environ.get("STUB_SIDMAP"): open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "sid-map.json"), "a").write("x")\nsys.exit(rc)\n'));
  w(path.join(wf, 'Projects/detection-feeds/validate-feed.sh'),
    '#!/usr/bin/env bash\necho "validate_feed $*" >> "$STUB_LOG"\nrc=${STUB_RC_validate_feed:-0}\necho "validate-feed stub exit $rc"; exit $rc\n', 0o755);
  w(path.join(wf, 'Projects/detection-feeds/sid-map.json'), '{}\n');
  w(path.join(wf, 'Projects/report-to-stix/report_to_stix/site.py'), SITE_PY);
  // the vault: detection copy (flags), IOC feeds, a stage-6.8 record
  w(path.join(vault, 'ioc-feeds', SLUG + '-iocs.json'), '{"metadata":{"tlp":"CLEAR"}}\n');
  w(path.join(vault, 'research', SLUG, 'stage6.8-adversarial-pass.md'), '# pass\nVerdict: PASS (demo)\n');
  // the site: the preview committed, catalog parked, IOC feed marked stricter, tables fixture
  w(path.join(site, 'reports', SLUG, 'index.md'), GOLIVE_REPORT);
  w(path.join(vault, 'reports', SLUG, 'index.md'), GOLIVE_REPORT);
  w(path.join(site, '_data', 'catalog.yml'), CATALOG_PARKED);
  w(path.join(site, 'ioc-feeds', SLUG + '-iocs.json'), '{"metadata":{"tlp":"AMBER+STRICT"}}\n');
  w(path.join(site, '_data', 'ioc_tables.yml'), '"' + SLUG + '":\n  slug: "' + SLUG + '"\n  page_url: "/ioc-feeds/' + SLUG + '/"\n  feed_url: "/ioc-feeds/' + SLUG + '-iocs.json"\n');
  w(path.join(site, 'feeds', 'suricata', 'hunters-ledger.rules'), '# old\n');
  w(path.join(site, 'stix', 'older.json'), '{}\n');
  g(site, ['add', '-A']);
  g(site, ['commit', '-q', '-m', 'preview', '--no-verify']);
  g(site, ['push', '-q', '--no-verify', 'origin', 'main']);
  // the STIX repo: its own remote, the preview bundle and index committed
  g(root, ['init', '-q', '--bare', '-b', 'main', stixRemote]);
  fs.rmSync(stixDir, { recursive: true, force: true });
  spawnSync('git', ['clone', '-q', stixRemote, stixDir], { encoding: 'utf8' });
  g(stixDir, ['checkout', '-q', '-b', 'main']);
  g(stixDir, ['config', 'user.email', 't@example.invalid']); g(stixDir, ['config', 'user.name', 't']);
  w(path.join(stixDir, 'bundles', SLUG + '.json'), '{"type":"bundle","preview":true}\n');
  w(path.join(stixDir, 'collection', 'index.json'), JSON.stringify({ name: 'hunters-ledger', description: 'Hunters Ledger campaign STIX 2.1 bundles', bundles: [SLUG + '.json'] }, null, 2));
  g(stixDir, ['add', '-A']); g(stixDir, ['commit', '-q', '-m', 'preview bundle']); g(stixDir, ['push', '-q', 'origin', 'main']);
  const env = h.env();
  env.HL_STIX_REPO = stixDir;
  env.STUB_REPO_WRITE_generate = stixDir;
  ['generate_card', 'ensure_thumbnail', 'update-metrics', 'disclosure_outcomes', 'generate_suricata_feed'].forEach((n) => { env['STUB_REPO_WRITE_' + n] = site; });
  const refs = (dir) => g(dir, ['for-each-ref', '--format=%(refname) %(objectname)']);
  const git = (cwd, args) => g(cwd, args);
  return Object.assign(h, {
    stix: stixDir, stixRemote, git, refs,
    run(args, extra) {
      return spawnSync('bash', [path.join(tools, 'publish.sh')].concat(args), { cwd: site, encoding: 'utf8', env: stubEnv(Object.assign({}, process.env, env, extra || {})) });
    },
    golive(extraArgs, extraEnv) {
      return this.run(['golive', SLUG, '--out', h.out, '--vault-dir', path.join(vault, 'reports', SLUG), '--keys', 'a,b'].concat(extraArgs || []), extraEnv);
    }
  });
}

module.exports = { mk, mkGolive, SLUG, REPORT, NODE_STUB, PY_STUB };

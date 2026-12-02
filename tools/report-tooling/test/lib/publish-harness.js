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

const NODE_STUB = `'use strict';
var fs = require('fs'), path = require('path');
var name = path.basename(__filename, '.js');
if (name === 'stub-npm') name = process.argv[2];
var args = process.argv.slice(name === process.argv[2] ? 3 : 2);
if (name === 'check-tabs' && /^http/.test(args[0] || '')) name = 'check-tabs-live';
fs.appendFileSync(process.env.STUB_LOG, name + ' ' + args.join(' ') + '\\n');
var w = process.env['STUB_WRITE_' + name];
if (w) { fs.mkdirSync(path.dirname(path.join(process.env.STUB_REPO, w)), { recursive: true }); fs.appendFileSync(path.join(process.env.STUB_REPO, w), 'changed by ' + name + '\\n'); }
var rc = Number(process.env['STUB_RC_' + name] || 0);
var seq = process.env['STUB_SEQ_' + name];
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
with open(os.environ['STUB_LOG'], 'a') as f:
    f.write(name + ' ' + ' '.join(sys.argv[1:]) + '\\n')
w = os.environ.get('STUB_WRITE_' + name)
if w:
    p = os.path.join(os.environ['STUB_REPO_WRITE_' + name], w)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, 'a').write('changed by ' + name + '\\n')
rc = int(os.environ.get('STUB_RC_' + name, '0'))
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
    HL_POST_PUSH_TRIES: '3', HL_POST_PUSH_SLEEP: '0', HL_SITE_URL: 'https://example.invalid'
  };
  ['case_ledger', 'check_victim_naming', 'verify_detection_alignment', 'check_bundle_safety', 'check_bundle_staleness', 'generate']
    .forEach((n) => { base_env['STUB_REPO_WRITE_' + n] = n === 'generate' ? path.join(wf, 'repos', 'hunters-ledger-stix') : site; });
  return {
    root, wf, site, remote, vault, tools, out, slug: SLUG, env() { return base_env; },
    run(args, env) {
      return spawnSync('bash', [path.join(tools, 'publish.sh')].concat(args || ['preview', SLUG, '--out', out]),
        { cwd: site, encoding: 'utf8', env: Object.assign({}, process.env, base_env, env || {}) });
    },
    log() { return fs.readFileSync(logf, 'utf8').split('\n').filter(Boolean); },
    stepIds() { return fs.readFileSync(path.join(out, 'steps.log'), 'utf8').split('\n').filter((l) => /^\d\d:\d\d:\d\d\S*\s+\S/.test(l)).map((l) => l.split(/\s{2,}/)[3]).filter(Boolean); },
    receipt() { return JSON.parse(fs.readFileSync(path.join(out, 'receipt.json'), 'utf8')); },
    cleanup() { fs.rmSync(root, { recursive: true, force: true }); }
  };
}

module.exports = { mk, SLUG, REPORT };

'use strict';

/* A scratch git repo whose tools/report-tooling is a real COPY of this checkout's, not a
   symlink: node realpaths a symlinked script before running it, so a checker spawned through
   tools/report-tooling-as-symlink computes __dirname in the REAL checkout and reads the real
   repo's ioc-feeds/ and reports/ instead of the scratch tree. A copy (node_modules symlinked
   back in) keeps every checker reading the scratch tree while the hook under test is the
   real, unmodified hook. Same shape as precommit-companions.test.js, which needs no
   checker-side scratch and can afford the symlink. */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const TOOLS = path.join(__dirname, '..', '..');
const HOOK = path.join(__dirname, '..', '..', '..', 'git-hooks', 'precommit.js');

function mkRoot(prefix) { return fs.mkdtempSync(path.join(os.tmpdir(), prefix)); }

function rmRoot(root) { fs.rmSync(root, { recursive: true, force: true }); }

function git(d, args) {
  const r = spawnSync('git', args, { cwd: d, encoding: 'utf8' });
  if (r.status !== 0) throw new Error('git ' + args.join(' ') + ': ' + r.stderr);
  return r;
}

function copyTools(root) {
  const tools = path.join(root, 'tools');
  fs.mkdirSync(tools, { recursive: true });
  fs.cpSync(TOOLS, path.join(tools, 'report-tooling'), {
    recursive: true,
    filter: function (src) { return path.basename(src) !== 'node_modules'; }
  });
  fs.symlinkSync(path.join(TOOLS, 'node_modules'),
    path.join(tools, 'report-tooling', 'node_modules'));
  // Read-only site inputs the checkers require from the repo root (assets/js/ioc-classify.js,
  // assets/js/attack-coverage.js): symlinked, not copied, so the scratch tree stays small.
  fs.symlinkSync(path.join(TOOLS, '..', '..', 'assets'), path.join(root, 'assets'));
  // T-1082: the ATT&CK shapes and tactics are one shared file that check-report.js, check-browser-report.js and attack-coverage.js read.
  fs.mkdirSync(path.join(root, '_data'), { recursive: true });
  fs.copyFileSync(path.join(TOOLS, '..', '..', '_data', 'attack_shapes.json'), path.join(root, '_data', 'attack_shapes.json'));
  return path.join(tools, 'report-tooling');
}

function write(root, rel, text) {
  const p = path.join(root, rel);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, text);
  return p;
}

/* Runs the real hook in the scratch repo. opts.env REPLACES the environment: pass a PATH
   that has (or deliberately lacks) exactly what the test wants the hook to find. */
function hook(root, opts) {
  return spawnSync(process.execPath, [HOOK],
    Object.assign({ cwd: root, encoding: 'utf8' }, opts || {}));
}

module.exports = {
  HOOK: HOOK,
  mkRoot: mkRoot,
  rmRoot: rmRoot,
  git: git,
  copyTools: copyTools,
  write: write,
  hook: hook
};

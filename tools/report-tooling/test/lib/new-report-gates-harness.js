'use strict';

/* Drives the REAL new-report-gates.sh end to end against a controlled environment, for the
   tests that must reach the script's server-start and run_step machinery without a render and
   without the live site:

   - `ruby` is a stub that writes the four files the script reads from a render
     (tagged.html, untagged.html, custom.css, render.json with the slug). The render itself is
     not what is under test, and a real one needs the jekyll gems.
   - `node` is a PATH wrapper that appends `--live <url the test controls>` to gate-server.js
     only; every other node invocation is the real node, untouched.
   - PATH is a symlink farm of /usr/bin WITHOUT timeout(1), so the run_step contract can be
     exercised (nothing else in the script needs timeout; run_step is its only caller of it).

   The script under test is the real file, unmodified, run with its real tool neighbours. */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const https = require('node:https');
const { spawnSync } = require('node:child_process');

const TOOLS = path.join(__dirname, '..', '..');
const SCRIPT = path.join(TOOLS, 'new-report-gates.sh');

function sh(dir) { fs.mkdirSync(dir, { recursive: true }); return dir; }

function write(dir, rel, text) {
  const p = path.join(dir, rel);
  sh(path.dirname(p));
  fs.writeFileSync(p, text);
  return p;
}

/* A never-answering TCP listener: gate-server's pre-listen https.get connects, is accepted,
   and no response ever arrives, so it hangs before it ever binds its ports. Resolves on the
   'listening' event -- server.address() is null before it -- and is unref'd so a failed test
   can never leave node --test waiting on the event loop. */
function hangListener() {
  const server = net.createServer(function () { /* accept and never answer */ });
  server.unref();
  return new Promise(function (resolve) {
    server.listen(0, '127.0.0.1', function () {
      resolve({
        port: server.address().port,
        close: function () { server.close(); }
      });
    });
  });
}

/* A local https stand-in for the live site that serves the one theme asset gate-server needs
   before it will listen. NODE_TLS_REJECT_UNAUTHORIZED=0 in runEnv() lets gate-server's
   https.get accept the throwaway certificate. */
function stubLiveServer(root) {
  const key = path.join(root, 'stub-key.pem');
  const cert = path.join(root, 'stub-cert.pem');
  const r = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', key, '-out', cert, '-days', '1', '-subj', '/CN=127.0.0.1'],
    { encoding: 'utf8' });
  if (r.status !== 0) throw new Error('openssl stub cert failed: ' + r.stderr);
  const server = https.createServer({ key: fs.readFileSync(key), cert: fs.readFileSync(cert) },
    function (req, res) {
      if (req.url.split('?')[0] === '/assets/css/main.css') {
        res.writeHead(200, { 'content-type': 'text/css' });
        return res.end('body{margin:0}\n');
      }
      res.writeHead(404);
      res.end('not found');
    });
  server.unref();
  return new Promise(function (resolve) {
    server.listen(0, '127.0.0.1', function () {
      resolve({
        port: server.address().port,
        close: function () { server.close(); }
      });
    });
  });
}

/* The bin farm: every /usr/bin executable except timeout(1) (whose absence is the point),
   plus the ruby stub and the node wrapper. */
function makeBin(root, liveUrl) {
  const bin = sh(path.join(root, 'bin'));
  fs.readdirSync('/usr/bin').forEach(function (f) {
    if (f === 'timeout' || f === 'node' || f === 'ruby') return;
    const p = path.join('/usr/bin', f);
    let st;
    try { st = fs.statSync(p); } catch (e) { return; }
    if (!st.isFile()) return;
    try { fs.symlinkSync(p, path.join(bin, f)); } catch (e) { /* not executable: skip */ }
  });
  write(bin, 'ruby', [
    '#!/usr/bin/env bash',
    '# render double: writes the four files new-report-gates.sh reads from $OUT/render',
    'out="$3"',
    'mkdir -p "$out"',
    'printf \'<html><body>rendered</body></html>\\n\' > "$out/tagged.html"',
    'cp "$out/tagged.html" "$out/untagged.html"',
    'printf \'body{margin:0}\\n\' > "$out/custom.css"',
    'printf \'{"slug":"cleanup-test"}\\n\' > "$out/render.json"',
    'exit 0',
    ''
  ].join('\n'));
  write(bin, 'node', [
    '#!/usr/bin/env bash',
    '# routes only gate-server.js through a --live the test controls;',
    '# every other invocation is the real node (the one running the test), untouched',
    'for a in "$@"; do',
    '  case "$a" in',
    '    *lib/gate-server.js*) exec ' + JSON.stringify(process.execPath) + ' "$@" --live "$HL_TEST_LIVE" ;;',
    '  esac',
    'done',
    'exec ' + JSON.stringify(process.execPath) + ' "$@"',
    ''
  ].join('\n'));
  fs.chmodSync(path.join(bin, 'ruby'), 0o755);
  fs.chmodSync(path.join(bin, 'node'), 0o755);
  return bin;
}

/* The report folder the gates run on: minimal, no media, no indicators. */
function makeReport(root) {
  return write(root, 'report/index.md',
    '---\ntitle: Cleanup Test\n---\n\nA body with no indicators and no media.\n');
}

/* Runs the script ASYNC, not spawnSync: the stub live server lives in THIS process, and a
   synchronous spawn would block the event loop for the whole run, freezing the server the
   script's gate-server is fetching from. Awaited by every caller. */
function runGates(root, bin, livePort, extraEnv) {
  const out = sh(path.join(root, 'out'));
  const env = Object.assign({}, process.env, {
    PATH: bin,
    HL_TEST_LIVE: 'https://127.0.0.1:' + livePort,
    // the throwaway certificate on the stub live server, and no real browser:
    // the browser gate must exit fast rather than launch one
    NODE_TLS_REJECT_UNAUTHORIZED: '0',
    HL_CHROME: path.join(root, 'no-such-browser')
  }, extraEnv || {});
  delete env.HL_CDP_RUN_TAG;  // the script sets its own
  const { spawn } = require('node:child_process');
  return new Promise(function (resolve) {
    const child = spawn('bash', [SCRIPT, path.join(root, 'report'), '--out', out],
      { env: env });
    let stdout = '', stderr = '';
    child.stdout.on('data', function (d) { stdout += d; });
    child.stderr.on('data', function (d) { stderr += d; });
    const killer = setTimeout(function () { child.kill('KILL'); }, 120000);
    child.on('error', function (e) {
      clearTimeout(killer);
      resolve({ out: out, r: { error: e, stdout: stdout, stderr: stderr } });
    });
    child.on('close', function (code) {
      clearTimeout(killer);
      resolve({ out: out, r: { status: code, stdout: stdout, stderr: stderr, error: undefined } });
    });
  });
}

/* gate-server processes this run started, found by the --live port unique to the test run.
   Matched on the command line, so the caller can kill exactly these and nothing else. */
function gateServerPids(livePort) {
  const r = spawnSync('pgrep', ['-f', 'lib/gate-server\\.js .*--live https://127\\.0\\.0\\.1:' + livePort + '\\b'],
    { encoding: 'utf8' });
  return (r.stdout || '').split('\n').map(function (s) { return s.trim(); })
    .filter(function (s) { return /^\d+$/.test(s); });
}

function killPids(pids) {
  pids.forEach(function (p) { try { process.kill(Number(p), 'KILL'); } catch (e) { /* gone */ } });
}

function rmRoot(root) { fs.rmSync(root, { recursive: true, force: true }); }

function mkRoot(prefix) { return fs.mkdtempSync(path.join(os.tmpdir(), prefix)); }

module.exports = {
  SCRIPT: SCRIPT,
  sh: sh,
  mkRoot: mkRoot,
  hangListener: hangListener,
  stubLiveServer: stubLiveServer,
  makeBin: makeBin,
  makeReport: makeReport,
  runGates: runGates,
  gateServerPids: gateServerPids,
  killPids: killPids,
  rmRoot: rmRoot
};
